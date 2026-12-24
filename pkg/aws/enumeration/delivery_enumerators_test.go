package enumeration

import (
	"net/http"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEventSourceMappingEnumerator(t *testing.T) {
	const (
		operation = "GET /2015-03-31/event-source-mappings"
		queue     = "arn:aws:sqs:us-east-1:123456789012:jobs"
		function  = "arn:aws:lambda:us-east-1:123456789012:function:worker"
		arn       = "arn:aws:lambda:us-east-1:123456789012:event-source-mapping:"
	)
	fake := newFakeAWS(t)
	pages := 0
	fake.on(operation, func(string) fakeAWSResponse {
		pages++
		if pages == 1 {
			return fakeAWSResponse{http.StatusOK, `{"NextMarker": "page2", "EventSourceMappings": [{"UUID": "u1", "EventSourceMappingArn": "` + arn + `u1", "EventSourceArn": "` + queue + `", "FunctionArn": "` + function + `", "State": "Enabled"}]}`}
		}
		return fakeAWSResponse{http.StatusOK, `{"EventSourceMappings": [{"UUID": "u2", "EventSourceArn": "` + queue + `", "FunctionArn": "` + function + `:live", "State": "Disabled"}]}`}
	})
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")
	enumerate := func(out *pipeline.P[output.AWSResource]) error {
		return NewEventSourceMappingEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	}

	resources, err := collectFakeResources(t, enumerate)
	require.NoError(t, err)
	resource := func(id, function, state string) output.AWSResource {
		return output.AWSResource{
			ResourceType: "AWS::Lambda::EventSourceMapping", ResourceID: id, ARN: arn + id, AccountRef: fakeAccountID, Region: "us-east-1", DisplayName: id,
			Properties: map[string]any{"EventSourceArn": queue, "FunctionArn": function, "State": state},
		}
	}
	assert.Equal(t, []output.AWSResource{resource("u1", function, "Enabled"), resource("u2", function+":live", "Disabled")}, resources)
	assert.Equal(t, 0, skipReport.Len())

	fake.fail(operation, http.StatusForbidden, `{"__type": "AccessDeniedException", "message": "denied"}`)
	resources, err = collectFakeResources(t, enumerate)
	require.NoError(t, err)
	assert.Empty(t, resources)
	assert.Equal(t, 1, skipReport.Len(), "a denied call is reported, not fatal")
}

func TestSNSSubscriptionEnumerator(t *testing.T) {
	const (
		topic    = "arn:aws:sns:us-east-1:123456789012:news"
		function = "arn:aws:lambda:us-east-1:123456789012:function:worker"
	)
	member := func(arn, protocol, endpoint string) string {
		return "<member><SubscriptionArn>" + arn + "</SubscriptionArn><TopicArn>" + topic + "</TopicArn><Protocol>" + protocol + "</Protocol><Endpoint>" + endpoint + "</Endpoint></member>"
	}
	list := func(members, next string) fakeAWSResponse {
		return fakeAWSResponse{http.StatusOK, "<ListSubscriptionsResponse><ListSubscriptionsResult><Subscriptions>" + members + "</Subscriptions>" + next + "</ListSubscriptionsResult></ListSubscriptionsResponse>"}
	}
	fake := newFakeAWS(t)
	pages := 0
	fake.on("ListSubscriptions", func(string) fakeAWSResponse {
		pages++
		if pages == 1 {
			return list(member("PendingConfirmation", "lambda", function)+member("Deleted", "lambda", function), "<NextToken>page2</NextToken>")
		}
		return list(member(topic+":s1", "lambda", function), "")
	})
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")
	enumerate := func(out *pipeline.P[output.AWSResource]) error {
		return NewSNSSubscriptionEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	}

	resources, err := collectFakeResources(t, enumerate)
	require.NoError(t, err)
	assert.Equal(t, []output.AWSResource{{
		ResourceType: "AWS::SNS::Subscription", ResourceID: topic + ":s1", ARN: topic + ":s1", AccountRef: fakeAccountID, Region: "us-east-1", DisplayName: topic + ":s1",
		Properties: map[string]any{"TopicArn": topic, "Protocol": "lambda", "Endpoint": function},
	}}, resources, "subscriptions that are not confirmed or are deleted deliver nothing")
	assert.Equal(t, 0, skipReport.Len())

	fake.fail("ListSubscriptions", http.StatusForbidden, "<ErrorResponse><Error><Code>AuthorizationError</Code><Message>denied</Message></Error></ErrorResponse>")
	resources, err = collectFakeResources(t, enumerate)
	require.NoError(t, err)
	assert.Empty(t, resources)
	assert.Equal(t, 1, skipReport.Len(), "a denied call is reported, not fatal")
}
