package enumeration

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	bedrockcc "github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
)

// BedrockRuntimeEnumerator enumerates Bedrock AgentCore runtimes with the role
// that their agents run as. Whoever may run commands in a runtime runs them in
// the container of the agent.
type BedrockRuntimeEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewBedrockRuntimeEnumerator creates a BedrockRuntimeEnumerator that uses the native AgentCore SDK.
func NewBedrockRuntimeEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *BedrockRuntimeEnumerator {
	return &BedrockRuntimeEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// EnumerateAll enumerates all AgentCore runtimes of the account across configured regions.
func (l *BedrockRuntimeEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listRuntimesInRegion(region, accountID, out)
	})
}

func (l *BedrockRuntimeEnumerator) listRuntimesInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create Bedrock AgentCore client for %s: %w", region, err)
	}
	client := bedrockcc.NewFromConfig(*cfg)

	var skipped []SkippedOp
	defer func() { l.skipReport.RecordBatch(skipped) }()
	paginator := bedrockcc.NewListAgentRuntimesPaginator(client, &bedrockcc.ListAgentRuntimesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "bedrock-agentcore", "ListAgentRuntimes", region); op != nil {
				skipped = append(skipped, *op)
				return nil
			}
			return fmt.Errorf("list agent runtimes in %s: %w", region, err)
		}
		for _, summary := range page.AgentRuntimes {
			// The summary carries no role; describe per ID.
			detail, err := client.GetAgentRuntime(context.Background(), &bedrockcc.GetAgentRuntimeInput{AgentRuntimeId: summary.AgentRuntimeId})
			if err != nil {
				if op := ClassifySkippable(err, "bedrock-agentcore", "GetAgentRuntime", region); op != nil {
					skipped = append(skipped, *op)
					continue
				}
				return fmt.Errorf("get agent runtime %s in %s: %w", aws.ToString(summary.AgentRuntimeId), region, err)
			}
			inboundAuth := "IAM"
			if detail.AuthorizerConfiguration != nil {
				inboundAuth = "JWT"
			}
			out.Send(output.AWSResource{
				ResourceType: "AWS::BedrockAgentCore::Runtime",
				ResourceID:   aws.ToString(detail.AgentRuntimeId),
				ARN:          aws.ToString(detail.AgentRuntimeArn),
				AccountRef:   accountID,
				Region:       region,
				DisplayName:  aws.ToString(detail.AgentRuntimeName),
				Properties: map[string]any{
					"AgentRuntimeId":   aws.ToString(detail.AgentRuntimeId),
					"AgentRuntimeName": aws.ToString(detail.AgentRuntimeName),
					"Status":           string(detail.Status),
					"RoleArn":          aws.ToString(detail.RoleArn),
					"InboundAuth":      inboundAuth,
					"RequireMMDSV2":    detail.MetadataConfiguration != nil && aws.ToBool(detail.MetadataConfiguration.RequireMMDSV2),
				},
			})
		}
	}
	return nil
}
