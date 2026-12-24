package enumeration

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsarn "github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
)

// SNSSubscriptionEnumerator enumerates the confirmed SNS subscriptions. Each names
// a topic and the endpoint that receives its messages.
type SNSSubscriptionEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewSNSSubscriptionEnumerator creates a SNSSubscriptionEnumerator that uses the native SNS SDK.
func NewSNSSubscriptionEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *SNSSubscriptionEnumerator {
	return &SNSSubscriptionEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// EnumerateAll enumerates the subscriptions of the account across configured regions.
func (l *SNSSubscriptionEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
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

func (l *SNSSubscriptionEnumerator) listInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create SNS client for %s: %w", region, err)
	}

	paginator := sns.NewListSubscriptionsPaginator(sns.NewFromConfig(*cfg), &sns.ListSubscriptionsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "sns", "ListSubscriptions", region); op != nil {
				l.skipReport.RecordBatch([]SkippedOp{*op})
				return nil
			}
			return fmt.Errorf("list subscriptions in %s: %w", region, err)
		}
		for _, subscription := range page.Subscriptions {
			arn := aws.ToString(subscription.SubscriptionArn)
			if !awsarn.IsARN(arn) {
				continue // "PendingConfirmation" or "Deleted"
			}
			out.Send(output.AWSResource{
				ResourceType: "AWS::SNS::Subscription",
				ResourceID:   arn,
				ARN:          arn,
				AccountRef:   accountID,
				Region:       region,
				DisplayName:  arn,
				Properties: map[string]any{
					"TopicArn": aws.ToString(subscription.TopicArn),
					"Protocol": aws.ToString(subscription.Protocol),
					"Endpoint": aws.ToString(subscription.Endpoint),
				},
			})
		}
	}
	return nil
}
