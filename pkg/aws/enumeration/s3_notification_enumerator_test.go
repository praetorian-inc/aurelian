package enumeration

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeBuckets answers S3 requests: the list of buckets, and the notifications of each.
type fakeBuckets map[string]fakeAWSResponse

func (f fakeBuckets) RoundTrip(req *http.Request) (*http.Response, error) {
	var resp fakeAWSResponse
	if req.URL.Query().Has("notification") {
		bucket, _, _ := strings.Cut(req.URL.Host, ".")
		resp = f[bucket]
	} else {
		list := ""
		for name := range f {
			list += "<Bucket><Name>" + name + "</Name></Bucket>"
		}
		resp = fakeAWSResponse{http.StatusOK, "<ListAllMyBucketsResult><Buckets>" + list + "</Buckets></ListAllMyBucketsResult>"}
	}
	return &http.Response{StatusCode: resp.status, Header: http.Header{"Content-Type": {"application/xml"}}, Body: io.NopCloser(strings.NewReader(resp.body)), Request: req}, nil
}

func TestS3NotificationEnumerator(t *testing.T) {
	const (
		function     = "arn:aws:lambda:us-east-1:123456789012:function:worker"
		otherAccount = "arn:aws:lambda:us-east-1:222222222222:function:worker"
	)
	notifications := func(content string) fakeAWSResponse {
		return fakeAWSResponse{http.StatusOK, "<NotificationConfiguration>" + content + "</NotificationConfiguration>"}
	}
	lambda := func(function, events string) string {
		return "<CloudFunctionConfiguration><Id>same</Id><CloudFunction>" + function + "</CloudFunction>" + events + "</CloudFunctionConfiguration>"
	}
	provider := newFakeProvider(newFakeAWS(t), "us-east-1")
	provider.configs["us-east-1"].HTTPClient = &http.Client{Transport: fakeBuckets{
		"uploads": notifications(lambda(function, "<Event>s3:ObjectCreated:Put</Event><Event>s3:ObjectRemoved:*</Event>") + lambda(function+":live", "<Event>s3:ObjectCreated:*</Event>") + lambda(otherAccount, "<Event>s3:ObjectCreated:*</Event>") +
			"<QueueConfiguration><Queue>arn:aws:sqs:us-east-1:123456789012:jobs</Queue><Event>s3:ObjectCreated:*</Event></QueueConfiguration>"),
		"plain":  notifications(""),
		"events": notifications("<EventBridgeConfiguration></EventBridgeConfiguration>"),
		"denied": {http.StatusForbidden, "<Error><Code>AccessDenied</Code><Message>denied</Message></Error>"},
	}}
	skipReport := NewSkipReport()
	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewS3NotificationEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	})
	require.NoError(t, err)

	resource := func(id, function string, events ...string) output.AWSResource {
		id = "arn:aws:s3:::uploads#notification-" + id
		return output.AWSResource{ResourceType: "AWS::S3::BucketNotification", ResourceID: id, ARN: id, AccountRef: fakeAccountID, Region: "us-east-1", DisplayName: id,
			Properties: map[string]any{"BucketArn": "arn:aws:s3:::uploads", "FunctionArn": function, "Events": events}}
	}
	assert.ElementsMatch(t, []output.AWSResource{
		resource("0", function, "s3:ObjectCreated:Put", "s3:ObjectRemoved:*"), resource("1", function+":live", "s3:ObjectCreated:*"),
		resource("2", otherAccount, "s3:ObjectCreated:*"),
	}, resources)

	skipped := map[string]string{}
	for _, op := range skipReport.Snapshot() {
		assert.Equal(t, "s3:GetBucketNotificationConfiguration us-east-1", op.Service+":"+op.Operation+" "+op.Region)
		skipped[op.ErrorCode] = op.Detail
	}
	require.Len(t, skipped, 2, "a denied read and EventBridge are reported, not fatal")
	assert.Contains(t, skipped["AccessDenied"], "bucket denied")
	assert.Contains(t, skipped["EventBridgeNotFollowed"], "bucket events")
}

func TestS3NotificationEnumerator_EveryBucketDenied(t *testing.T) {
	denied := fakeAWSResponse{http.StatusForbidden, "<Error><Code>AccessDenied</Code><Message>denied</Message></Error>"}
	provider := newFakeProvider(newFakeAWS(t), "us-east-1")
	provider.configs["us-east-1"].HTTPClient = &http.Client{Transport: fakeBuckets{"first": denied, "second": denied}}
	skipReport := NewSkipReport()
	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewS3NotificationEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	})
	require.NoError(t, err, "the rest of the scan must go on")
	assert.Empty(t, resources)
	assert.Equal(t, 2, skipReport.Len(), "each bucket is reported")
}

func TestS3NotificationEnumerator_GovCloud(t *testing.T) {
	const region, function = "us-gov-west-1", "arn:aws-us-gov:lambda:us-gov-west-1:123456789012:function:worker"
	provider := newFakeProvider(newFakeAWS(t), region)
	provider.configs[region].HTTPClient = &http.Client{Transport: fakeBuckets{"uploads": {http.StatusOK,
		"<NotificationConfiguration><CloudFunctionConfiguration><CloudFunction>" + function + "</CloudFunction><Event>s3:ObjectCreated:*</Event></CloudFunctionConfiguration></NotificationConfiguration>"}}}
	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewS3NotificationEnumerator(provider.AWSCommonRecon, provider, NewSkipReport()).EnumerateAll(out)
	})
	require.NoError(t, err)
	require.Len(t, resources, 1)
	assert.Equal(t, "arn:aws-us-gov:s3:::uploads", resources[0].Properties["BucketArn"])
	assert.Equal(t, function, resources[0].Properties["FunctionArn"])
}
