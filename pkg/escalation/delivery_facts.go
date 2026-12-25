package escalation

import (
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
)

// Facts that link a queue, topic, table or bucket to the Lambda function that AWS
// invokes with what is written to it.
const (
	FactSQSEventSource         StructuralFactType = "sqs_event_source"
	FactSNSSubscriptionTarget  StructuralFactType = "sns_subscription_target"
	FactDynamoDBStreamConsumer StructuralFactType = "dynamodb_stream_consumer"
	FactS3PipelineSource       StructuralFactType = "s3_pipeline_source"
)

// deliveryFacts derives the facts from event source mappings, subscriptions and
// bucket notifications.
// Those with a filter count too, because the sender can often match it.
func deliveryFacts(resources store.Map[output.AWSResource]) []StructuralFact {
	var facts []StructuralFact
	resources.Range(func(_ string, r output.AWSResource) bool {
		var fact StructuralFact
		switch r.ResourceType {
		case "AWS::Lambda::EventSourceMapping":
			state, _ := extractProperty(r, "State")
			if slices.Contains([]string{"Disabled", "Disabling", "Deleting"}, state) {
				return true
			}
			source, _ := extractProperty(r, "EventSourceArn")
			function, _ := extractProperty(r, "FunctionArn")
			fact = eventSourceFact(source, function)
		case "AWS::SNS::Subscription":
			topic, _ := extractProperty(r, "TopicArn")
			endpoint, _ := extractProperty(r, "Endpoint")
			if protocol, _ := extractProperty(r, "Protocol"); protocol == "lambda" {
				fact = StructuralFact{Type: FactSNSSubscriptionTarget, From: topic, To: unqualifiedFunctionARN(endpoint), Confidence: 1}
			}
		case "AWS::S3::BucketNotification":
			if !namesNewObjects(r.Properties["Events"]) {
				return true
			}
			bucket, _ := extractProperty(r, "BucketArn")
			function, _ := extractProperty(r, "FunctionArn")
			fact = StructuralFact{Type: FactS3PipelineSource, From: bucket, To: unqualifiedFunctionARN(function), Confidence: 1}
		}
		// Several mappings can name the same function by different aliases.
		known := slices.ContainsFunc(facts, func(f StructuralFact) bool {
			return f.Type == fact.Type && f.From == fact.From && f.To == fact.To
		})
		if fact.From != "" && fact.To != "" && !known {
			facts = append(facts, fact)
		}
		return true
	})
	return facts
}

// namesNewObjects reports whether a list of bucket events includes new objects. Only
// these count: their name and content come from the writer.
func namesNewObjects(events any) bool {
	names, _ := events.([]string)
	read, _ := events.([]any) // from a snapshot or a plan
	for _, event := range read {
		name, _ := event.(string)
		names = append(names, name)
	}
	return slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(name, "s3:ObjectCreated:") })
}

// eventSourceFact returns an empty fact for other sources, such as Kinesis.
func eventSourceFact(source, function string) StructuralFact {
	fact := StructuralFact{From: source, To: unqualifiedFunctionARN(function), Confidence: 1}
	parsed, err := arn.Parse(source)
	switch {
	case err == nil && parsed.Service == "sqs":
		fact.Type = FactSQSEventSource
	case err == nil && parsed.Service == "dynamodb":
		fact.Type = FactDynamoDBStreamConsumer
		fact.From, _, _ = strings.Cut(source, "/stream/")
	default:
		return StructuralFact{}
	}
	return fact
}

// unqualifiedFunctionARN removes the version or alias from a function ARN, so that
// it equals the ARN under which the function is listed.
func unqualifiedFunctionARN(functionARN string) string {
	parts := strings.Split(functionARN, ":")
	return strings.Join(parts[:min(len(parts), 7)], ":")
}
