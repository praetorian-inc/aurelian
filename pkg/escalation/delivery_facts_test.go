package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
)

func TestCollectStructuralFacts_Delivery(t *testing.T) {
	const (
		function = "arn:aws:lambda:us-east-1:111111111111:function:worker"
		queue    = "arn:aws:sqs:us-east-1:111111111111:jobs"
		table    = "arn:aws:dynamodb:us-east-1:111111111111:table/orders"
		topic    = "arn:aws:sns:us-east-1:111111111111:news"
	)
	mapping := func(source, function, state string) output.AWSResource {
		return output.AWSResource{ResourceType: "AWS::Lambda::EventSourceMapping", Properties: map[string]any{"EventSourceArn": source, "FunctionArn": function, "State": state}}
	}
	subscription := func(protocol, endpoint string) output.AWSResource {
		return output.AWSResource{ResourceType: "AWS::SNS::Subscription", Properties: map[string]any{"TopicArn": topic, "Protocol": protocol, "Endpoint": endpoint}}
	}
	fact := func(factType StructuralFactType, from string) []StructuralFact {
		return []StructuralFact{{Type: factType, From: from, To: function, Confidence: 1}}
	}
	for name, tc := range map[string]struct {
		resources []output.AWSResource
		want      []StructuralFact
	}{
		"queue":                        {[]output.AWSResource{mapping(queue, function, "Enabled")}, fact("sqs_event_source", queue)},
		"queue, function alias":        {[]output.AWSResource{mapping(queue, function+":live", "Enabled")}, fact("sqs_event_source", queue)},
		"queue, two aliases":           {[]output.AWSResource{mapping(queue, function+":live", "Enabled"), mapping(queue, function+":7", "Enabled")}, fact("sqs_event_source", queue)},
		"queue, being updated":         {[]output.AWSResource{mapping(queue, function, "Updating")}, fact("sqs_event_source", queue)},
		"queue, disabled":              {[]output.AWSResource{mapping(queue, function, "Disabled")}, nil},
		"queue, being disabled":        {[]output.AWSResource{mapping(queue, function, "Disabling")}, nil},
		"queue, being deleted":         {[]output.AWSResource{mapping(queue, function, "Deleting")}, nil},
		"disabled and enabled":         {[]output.AWSResource{mapping(queue, function+":old", "Disabled"), mapping(queue, function, "Enabled")}, fact("sqs_event_source", queue)},
		"table stream":                 {[]output.AWSResource{mapping(table+"/stream/2026-01-01T00:00:00.000", function, "Enabled")}, fact("dynamodb_stream_consumer", table)},
		"Kinesis stream":               {[]output.AWSResource{mapping("arn:aws:kinesis:us-east-1:111111111111:stream/s", function, "Enabled")}, nil},
		"Kafka cluster without an ARN": {[]output.AWSResource{mapping("", function, "Enabled")}, nil},
		"topic":                        {[]output.AWSResource{subscription("lambda", function)}, fact("sns_subscription_target", topic)},
		"topic, function version":      {[]output.AWSResource{subscription("lambda", function+":3")}, fact("sns_subscription_target", topic)},
		"topic to a queue":             {[]output.AWSResource{subscription("sqs", queue)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			resources := store.NewMap[output.AWSResource]()
			for i, r := range tc.resources {
				resources.Set(string(rune('a'+i)), r)
			}
			gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
			assert.Equal(t, tc.want, CollectStructuralFacts(gaad, resources))
		})
	}
}
