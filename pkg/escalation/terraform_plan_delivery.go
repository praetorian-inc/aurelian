package escalation

import (
	"fmt"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

// terraformDeliverySources are the planned resources that can send data to a Lambda
// function. Attributes lists those that name the source in a mapping or subscription.
var terraformDeliverySources = map[string]struct {
	AWSResourceType, ARNFormat string
	Attributes                 map[string]string // attribute => suffix of the ARN
}{
	"aws_sqs_queue": {"AWS::SQS::Queue", "arn:%s:sqs:%s:%s:%s", map[string]string{"arn": ""}},
	"aws_sns_topic": {"AWS::SNS::Topic", "arn:%s:sns:%s:%s:%s", map[string]string{"arn": "", "id": ""}},
	// The label of a stream is its creation time. The facts name only the table.
	"aws_dynamodb_table": {"AWS::DynamoDB::Table", "arn:%s:dynamodb:%s:%s:table/%s", map[string]string{"stream_arn": "/stream/planned"}},
}

// addTerraformDelivery adds planned queues, topics and tables, and the event source
// mappings and subscriptions that link them to Lambda functions, in the shape of a live
// scan. Resource policies are not read, so their coverage stays false.
func addTerraformDelivery(snapshot *CollectionSnapshot, planned []terraformResource, configured map[string]terraformConfigResource, opts TerraformPlanOptions) {
	unknown := func(resource terraformResource, field, reason string) {
		snapshot.Unknowns = append(snapshot.Unknowns, CollectionUnknown{Address: resource.Address, Field: field, Reason: reason, SecurityCritical: true})
	}
	add := func(resource output.AWSResource, opts TerraformPlanOptions) {
		resource.AccountRef, resource.Region = opts.AccountID, opts.Region
		snapshot.Resources = append(snapshot.Resources, resource)
	}

	sources, functions := map[string]string{}, map[string]string{} // by address and attribute
	for _, resource := range planned {
		source, isSource := terraformDeliverySources[resource.Type]
		if !isSource && resource.Type != "aws_lambda_function" {
			continue
		}
		if !isSource && configured[resource.Address].UnknownRegion {
			continue // reported with the role of the function
		}
		opts, ok := opts.inRegionOf(snapshot, resource, configured[resource.Address])
		if !ok {
			continue
		}
		if isSource {
			name, sourceARN := stringValue(resource.Values, "name"), stringValue(resource.Values, "arn")
			if sourceARN == "" && name != "" {
				sourceARN = fmt.Sprintf(source.ARNFormat, opts.Partition, opts.Region, opts.AccountID, name)
			}
			if sourceARN == "" {
				unknown(resource, "arn", "resource identity is unknown after plan")
				continue
			}
			for attribute, suffix := range source.Attributes {
				sources[resource.Address+"."+attribute] = sourceARN + suffix
			}
			add(output.AWSResource{ResourceType: source.AWSResourceType, ResourceID: name, ARN: sourceARN}, opts)
		}
		if name := stringValue(resource.Values, "function_name"); resource.Type == "aws_lambda_function" && name != "" {
			for _, attribute := range []string{"arn", "qualified_arn", "function_name", "id"} {
				functions[resource.Address+"."+attribute] = terraformFunctionARN(name, opts)
			}
		}
	}

	for _, resource := range planned {
		config, isConfigured := configured[resource.Address]
		if resource.Type != "aws_lambda_event_source_mapping" && resource.Type != "aws_sns_topic_subscription" {
			continue
		}
		opts, ok := opts.inRegionOf(snapshot, resource, config)
		if !ok {
			continue
		}
		switch resource.Type {
		case "aws_lambda_event_source_mapping":
			enabled, known := resource.Values["enabled"].(bool)
			if _, set := config.Expressions["enabled"]; !known && (set || !isConfigured) {
				unknown(resource, "enabled", "whether the mapping is enabled is unknown after plan")
				continue
			}
			if known && !enabled {
				continue
			}
			source, ok := resolveTerraformDelivery(resource, config, "event_source_arn", sources)
			if !ok {
				if !isConfigured || !namesOtherEventSource(config) {
					unknown(resource, "event_source_arn", "event source is unknown after plan")
				}
				continue
			}
			if eventSourceFact(source, "").Type == "" {
				continue
			}
			function, ok := resolveTerraformDelivery(resource, config, "function_name", functions)
			if !ok {
				unknown(resource, "function_name", "function is unknown after plan")
				continue
			}
			add(output.AWSResource{ResourceType: "AWS::Lambda::EventSourceMapping", ResourceID: resource.Address, Properties: map[string]any{
				"EventSourceArn": source, "FunctionArn": terraformFunctionARN(function, opts), "State": "Enabled",
			}}, opts)
		case "aws_sns_topic_subscription":
			protocol := stringValue(resource.Values, "protocol")
			if protocol == "" {
				unknown(resource, "protocol", "subscription protocol is unknown after plan")
			}
			if protocol != "lambda" {
				continue
			}
			topic, ok := resolveTerraformDelivery(resource, config, "topic_arn", sources)
			if !ok {
				unknown(resource, "topic_arn", "topic is unknown after plan")
				continue
			}
			function, ok := resolveTerraformDelivery(resource, config, "endpoint", functions)
			if !ok {
				unknown(resource, "endpoint", "function is unknown after plan")
				continue
			}
			add(output.AWSResource{ResourceType: "AWS::SNS::Subscription", ResourceID: resource.Address, Properties: map[string]any{
				"TopicArn": topic, "Protocol": protocol, "Endpoint": terraformFunctionARN(function, opts),
			}}, opts)
		}
	}
}

// resolveTerraformDelivery returns the planned value of a field or, if it is unknown,
// the value of the one attribute that it refers to. An expression with any other
// reference, such as a conditional, stays unresolved.
func resolveTerraformDelivery(resource terraformResource, config terraformConfigResource, field string, attributes map[string]string) (string, bool) {
	if value := stringValue(resource.Values, field); value != "" {
		return value, true
	}
	var found string
	for _, reference := range completeReferences(config.Expressions[field].References) {
		value := attributes[config.ModulePath+reference]
		if value == "" || found != "" && found != value {
			return "", false
		}
		found = value
	}
	return found, found != ""
}

// completeReferences leaves out the parents that Terraform lists after each reference:
// "aws_sqs_queue.jobs" after "aws_sqs_queue.jobs.arn".
func completeReferences(references []string) []string {
	var complete []string
	for i, reference := range references {
		if i > 0 && (strings.HasPrefix(references[i-1], reference+".") || strings.HasPrefix(references[i-1], reference+"[")) {
			continue
		}
		complete = append(complete, reference)
	}
	return complete
}

// namesOtherEventSource reports whether a mapping surely reads no queue or table: it
// has no source ARN (self-managed Kafka), or only one of these resources.
func namesOtherEventSource(config terraformConfigResource) bool {
	expression, set := config.Expressions["event_source_arn"]
	if !set {
		return true
	}
	references := completeReferences(expression.References)
	for _, reference := range references {
		switch kind, _, _ := strings.Cut(reference, "."); kind {
		case "aws_kinesis_stream", "aws_kinesis_stream_consumer", "aws_msk_cluster", "aws_msk_serverless_cluster", "aws_mq_broker", "aws_docdb_cluster":
		default:
			return false
		}
	}
	return len(references) > 0
}

// terraformFunctionARN completes the forms in which a mapping can name its function:
// an ARN, a partial ARN (123456789012:function:worker) or a name, each with or without
// a version or alias.
func terraformFunctionARN(function string, opts TerraformPlanOptions) string {
	switch {
	case strings.HasPrefix(function, "arn:"):
		return function
	case strings.Contains(function, ":function:"):
		return fmt.Sprintf("arn:%s:lambda:%s:%s", opts.Partition, opts.Region, function)
	}
	return fmt.Sprintf("arn:%s:lambda:%s:%s:function:%s", opts.Partition, opts.Region, opts.AccountID, function)
}
