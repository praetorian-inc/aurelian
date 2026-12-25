package enumeration

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"golang.org/x/sync/errgroup"
)

// S3NotificationEnumerator enumerates the event notifications that S3 buckets send
// to Lambda functions. Each names a bucket, a function and the events.
type S3NotificationEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewS3NotificationEnumerator creates a S3NotificationEnumerator that uses the native S3 SDK.
func NewS3NotificationEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *S3NotificationEnumerator {
	return &S3NotificationEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// EnumerateAll reads the notifications of each bucket in the configured regions. It
// lists the buckets itself, because the collectors of a scan run at the same time.
func (l *S3NotificationEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	listed := pipeline.New[output.AWSResource]()
	go func() {
		listed.CloseWithError(NewS3Enumerator(l.AWSCommonRecon, l.provider, l.skipReport).EnumerateAll(listed))
	}()
	buckets, err := listed.Collect()
	if err != nil {
		return err
	}

	var group errgroup.Group
	group.SetLimit(max(1, l.Concurrency))
	for _, bucket := range buckets {
		group.Go(func() error { return l.readBucket(bucket, out) })
	}
	return group.Wait()
}

func (l *S3NotificationEnumerator) readBucket(bucket output.AWSResource, out *pipeline.P[output.AWSResource]) error {
	const operation = "GetBucketNotificationConfiguration"
	cfg, err := l.provider.GetAWSConfig(bucket.Region)
	if err != nil {
		return fmt.Errorf("create S3 client for %s: %w", bucket.Region, err)
	}
	notifications, err := s3.NewFromConfig(*cfg).GetBucketNotificationConfiguration(context.Background(),
		&s3.GetBucketNotificationConfigurationInput{Bucket: &bucket.ResourceID})
	if err != nil {
		err = fmt.Errorf("read notifications of bucket %s: %w", bucket.ResourceID, err)
		if op := ClassifySkippable(err, "s3", operation, bucket.Region); op != nil {
			l.skipReport.Record(*op)
			return nil
		}
		return err
	}

	// The rules in EventBridge decide who receives these events. They are not read,
	// so the bucket must not look like one that notifies nobody.
	if notifications.EventBridgeConfiguration != nil {
		l.skipReport.Record(SkippedOp{Region: bucket.Region, Service: "s3", Operation: operation, ErrorCode: "EventBridgeNotFollowed",
			Detail: fmt.Sprintf("bucket %s sends its events to EventBridge, whose rules are not read", bucket.ResourceID)})
	}
	for i, configuration := range notifications.LambdaFunctionConfigurations {
		events := make([]string, 0, len(configuration.Events))
		for _, event := range configuration.Events {
			events = append(events, string(event))
		}
		id := fmt.Sprintf("%s#notification-%d", bucket.ARN, i) // notifications have no ARN
		out.Send(output.AWSResource{
			ResourceType: "AWS::S3::BucketNotification",
			ResourceID:   id,
			ARN:          id,
			AccountRef:   bucket.AccountRef,
			Region:       bucket.Region,
			DisplayName:  id,
			Properties: map[string]any{
				"BucketArn":   bucket.ARN,
				"FunctionArn": aws.ToString(configuration.LambdaFunctionArn),
				"Events":      events,
			},
		})
	}
	return nil
}
