package enumeration

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/batch"
	batchtypes "github.com/aws/aws-sdk-go-v2/service/batch/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
)

// BatchJobQueueEnumerator enumerates the enabled Batch job queues. Submitting a
// job needs one, and a disabled queue accepts no jobs.
type BatchJobQueueEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewBatchJobQueueEnumerator creates a BatchJobQueueEnumerator that uses the native Batch SDK.
func NewBatchJobQueueEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *BatchJobQueueEnumerator {
	return &BatchJobQueueEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// EnumerateAll enumerates the enabled job queues of the account across configured regions.
func (l *BatchJobQueueEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listQueuesInRegion(region, accountID, out)
	})
}

func (l *BatchJobQueueEnumerator) listQueuesInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create Batch client for %s: %w", region, err)
	}

	paginator := batch.NewDescribeJobQueuesPaginator(batch.NewFromConfig(*cfg), &batch.DescribeJobQueuesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "batch", "DescribeJobQueues", region); op != nil {
				l.skipReport.RecordBatch([]SkippedOp{*op})
				return nil
			}
			return fmt.Errorf("describe job queues in %s: %w", region, err)
		}
		for _, queue := range page.JobQueues {
			if queue.State != batchtypes.JQStateEnabled {
				continue
			}
			name := aws.ToString(queue.JobQueueName)
			out.Send(output.AWSResource{
				ResourceType: "AWS::Batch::JobQueue",
				ResourceID:   name,
				ARN:          aws.ToString(queue.JobQueueArn),
				AccountRef:   accountID,
				Region:       region,
				DisplayName:  name,
				Properties:   map[string]any{"JobQueueName": name, "State": string(queue.State)},
			})
		}
	}
	return nil
}
