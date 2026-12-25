package enumeration

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	athenatypes "github.com/aws/aws-sdk-go-v2/service/athena/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// AthenaWorkGroupEnumerator enumerates Athena workgroups with the role that
// their Spark sessions run as. CloudControl nests that role in
// WorkGroupConfiguration and identifies a workgroup by its bare name, from
// which no correct ARN is built.
type AthenaWorkGroupEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewAthenaWorkGroupEnumerator creates an AthenaWorkGroupEnumerator that uses the native Athena SDK.
func NewAthenaWorkGroupEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *AthenaWorkGroupEnumerator {
	return &AthenaWorkGroupEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// ResourceType returns the CloudControl type string for Athena workgroups.
func (l *AthenaWorkGroupEnumerator) ResourceType() string {
	return "AWS::Athena::WorkGroup"
}

// EnumerateByARN leaves single lookups to CloudControl.
func (l *AthenaWorkGroupEnumerator) EnumerateByARN(string, *pipeline.P[output.AWSResource]) error {
	return errFallbackToCloudControl
}

// EnumerateAll enumerates all Athena workgroups of the account across configured regions.
func (l *AthenaWorkGroupEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listWorkGroupsInRegion(region, accountID, out)
	})
}

func (l *AthenaWorkGroupEnumerator) listWorkGroupsInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create Athena client for %s: %w", region, err)
	}
	client := athena.NewFromConfig(*cfg)

	paginator := athena.NewListWorkGroupsPaginator(client, &athena.ListWorkGroupsInput{})
	var skipped []SkippedOp
	defer func() { l.skipReport.RecordBatch(skipped) }()
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "athena", "ListWorkGroups", region); op != nil {
				skipped = append(skipped, *op)
				return nil
			}
			return fmt.Errorf("list workgroups in %s: %w", region, err)
		}
		for _, summary := range page.WorkGroups {
			// The summary carries no role; describe per name.
			detail, err := client.GetWorkGroup(context.Background(), &athena.GetWorkGroupInput{WorkGroup: summary.Name})
			if err != nil {
				if op := ClassifySkippable(err, "athena", "GetWorkGroup", region); op != nil {
					skipped = append(skipped, *op)
					continue
				}
				return fmt.Errorf("get workgroup %s in %s: %w", aws.ToString(summary.Name), region, err)
			}
			if detail.WorkGroup != nil {
				out.Send(buildAthenaWorkGroupResource(detail.WorkGroup, accountID, region))
			}
		}
	}
	return nil
}

func buildAthenaWorkGroupResource(workGroup *athenatypes.WorkGroup, accountID, region string) output.AWSResource {
	name := aws.ToString(workGroup.Name)
	var executionRole, engine string
	if configuration := workGroup.Configuration; configuration != nil {
		executionRole = aws.ToString(configuration.ExecutionRole)
		if configuration.EngineVersion != nil {
			engine = aws.ToString(configuration.EngineVersion.EffectiveEngineVersion)
		}
	}
	return output.AWSResource{
		ResourceType: "AWS::Athena::WorkGroup",
		ResourceID:   name,
		ARN:          fmt.Sprintf("arn:%s:athena:%s:%s:workgroup/%s", types.PartitionOfRegion(region), region, accountID, name),
		AccountRef:   accountID,
		Region:       region,
		DisplayName:  name,
		Properties: map[string]any{
			"Name":          name,
			"State":         string(workGroup.State),
			"EngineVersion": engine,
			"ExecutionRole": executionRole,
		},
	}
}
