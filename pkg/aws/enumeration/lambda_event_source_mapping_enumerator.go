package enumeration

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// EventSourceMappingEnumerator enumerates the Lambda event source mappings. Each
// names a queue or stream and the function that Lambda invokes with its records.
type EventSourceMappingEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewEventSourceMappingEnumerator creates a EventSourceMappingEnumerator that uses the native Lambda SDK.
func NewEventSourceMappingEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *EventSourceMappingEnumerator {
	return &EventSourceMappingEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// EnumerateAll enumerates the event source mappings of the account across configured regions.
func (l *EventSourceMappingEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listInRegion(region, accountID, out)
	})
}

func (l *EventSourceMappingEnumerator) listInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create Lambda client for %s: %w", region, err)
	}

	paginator := lambda.NewListEventSourceMappingsPaginator(lambda.NewFromConfig(*cfg), &lambda.ListEventSourceMappingsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "lambda", "ListEventSourceMappings", region); op != nil {
				l.skipReport.RecordBatch([]SkippedOp{*op})
				return nil
			}
			return fmt.Errorf("list event source mappings in %s: %w", region, err)
		}
		for _, mapping := range page.EventSourceMappings {
			id := aws.ToString(mapping.UUID)
			arn := aws.ToString(mapping.EventSourceMappingArn)
			if arn == "" {
				arn = fmt.Sprintf("arn:%s:lambda:%s:%s:event-source-mapping:%s", types.PartitionOfRegion(region), region, accountID, id)
			}
			out.Send(output.AWSResource{
				ResourceType: "AWS::Lambda::EventSourceMapping",
				ResourceID:   id,
				ARN:          arn,
				AccountRef:   accountID,
				Region:       region,
				DisplayName:  id,
				Properties: map[string]any{
					"EventSourceArn": aws.ToString(mapping.EventSourceArn),
					"FunctionArn":    aws.ToString(mapping.FunctionArn),
					"State":          aws.ToString(mapping.State),
				},
			})
		}
	}
	return nil
}
