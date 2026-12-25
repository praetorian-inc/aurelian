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

// terraformDeliveryLinks are the planned resources that link a source to a function, with
// the operation that reads them in a live scan.
var terraformDeliveryLinks = map[string]string{
	"aws_lambda_event_source_mapping": "lambda:ListEventSourceMappings",
	"aws_sns_topic_subscription":      "sns:ListSubscriptions",
	"aws_s3_bucket_notification":      "s3:GetBucketNotificationConfiguration",
}

// addTerraformDelivery adds planned queues, topics, tables and buckets, and the event
// source mappings, subscriptions and notifications that link them to Lambda functions,
// in the shape of a live scan. Resource policies are not read, so their coverage stays false.
//
// An unknown value, often a name that Terraform generates, does not stop the assembly.
// If it hides what a function reads, the model says that this link is missing.
func addTerraformDelivery(snapshot *CollectionSnapshot, planned []terraformResource, configured map[string]terraformConfigResource, opts TerraformPlanOptions) {
	incomplete := func(source, code, detail string, opts TerraformPlanOptions) {
		snapshot.CollectionErrors = append(snapshot.CollectionErrors, CollectionError{
			Source: source, Regions: []string{opts.Region}, Error: code + ": " + detail,
		})
	}
	add := func(resource output.AWSResource, opts TerraformPlanOptions) {
		resource.AccountRef, resource.Region = opts.AccountID, opts.Region
		snapshot.Resources = append(snapshot.Resources, resource)
	}

	sources, functions := map[string]string{}, map[string]string{} // by address and attribute
	for _, resource := range planned {
		source, isSource := terraformDeliverySources[resource.Type]
		isFunction := resource.Type == "aws_lambda_function"
		if !isSource && !isFunction && resource.Type != "aws_s3_bucket" {
			continue
		}
		if isFunction && configured[resource.Address].UnknownRegion {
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
				continue // Terraform generates the name. A link to a function is reported below.
			}
			for attribute, suffix := range source.Attributes {
				sources[resource.Address+"."+attribute] = sourceARN + suffix
			}
			add(output.AWSResource{ResourceType: source.AWSResourceType, ResourceID: name, ARN: sourceARN}, opts)
		}
		if resource.Type == "aws_s3_bucket" {
			name := stringValue(resource.Values, "bucket")
			if name == "" {
				continue // as above
			}
			for _, attribute := range []string{"id", "bucket"} {
				sources[resource.Address+"."+attribute] = name
			}
			add(output.AWSResource{ResourceType: "AWS::S3::Bucket", ResourceID: name, ARN: terraformBucketARN(name, opts)}, opts)
		}
		if name := stringValue(resource.Values, "function_name"); isFunction && name != "" {
			for _, attribute := range []string{"arn", "qualified_arn", "function_name", "id"} {
				functions[resource.Address+"."+attribute] = terraformFunctionARN(name, opts)
			}
		}
	}

	for _, resource := range planned {
		config, isConfigured := configured[resource.Address]
		if _, isLink := terraformDeliveryLinks[resource.Type]; !isLink {
			continue
		}
		opts, ok := opts.inRegionOf(snapshot, resource, config)
		if !ok {
			continue
		}
		missing := func(field string) {
			incomplete(terraformDeliveryLinks[resource.Type], "UnknownAfterPlan", resource.Address+"."+field, opts)
		}
		switch resource.Type {
		case "aws_lambda_event_source_mapping":
			enabled, known := resource.Values["enabled"].(bool)
			if _, set := config.Expressions["enabled"]; !known && (set || !isConfigured) {
				missing("enabled")
				continue
			}
			if known && !enabled {
				continue
			}
			source, ok := resolveTerraformDelivery(resource, config, "event_source_arn", sources)
			if !ok {
				if !isConfigured || !namesOtherEventSource(config) {
					missing("event_source_arn")
				}
				continue
			}
			if eventSourceFact(source, "").Type == "" {
				continue
			}
			function, ok := resolveTerraformDelivery(resource, config, "function_name", functions)
			if !ok {
				missing("function_name")
				continue
			}
			add(output.AWSResource{ResourceType: "AWS::Lambda::EventSourceMapping", ResourceID: resource.Address, Properties: map[string]any{
				"EventSourceArn": source, "FunctionArn": terraformFunctionARN(function, opts), "State": "Enabled",
			}}, opts)
		case "aws_sns_topic_subscription":
			protocol := stringValue(resource.Values, "protocol")
			if protocol == "" {
				missing("protocol")
			}
			if protocol != "lambda" {
				continue
			}
			topic, ok := resolveTerraformDelivery(resource, config, "topic_arn", sources)
			if !ok {
				missing("topic_arn")
				continue
			}
			function, ok := resolveTerraformDelivery(resource, config, "endpoint", functions)
			if !ok {
				missing("endpoint")
				continue
			}
			add(output.AWSResource{ResourceType: "AWS::SNS::Subscription", ResourceID: resource.Address, Properties: map[string]any{
				"TopicArn": topic, "Protocol": protocol, "Endpoint": terraformFunctionARN(function, opts),
			}}, opts)
		case "aws_s3_bucket_notification":
			bucket, hasBucket := resolveTerraformDelivery(resource, config, "bucket", sources)
			if eventBridge, known := resource.Values["eventbridge"].(bool); !known {
				missing("eventbridge")
			} else if eventBridge {
				source := "bucket " + bucket
				if !hasBucket {
					source = "the bucket of " + resource.Address
				}
				incomplete(terraformDeliveryLinks[resource.Type], "EventBridgeNotFollowed", source+" sends its events to EventBridge, whose rules are not read", opts)
			}
			targets, known := resource.Values["lambda_function"].([]any)
			if !known {
				missing("lambda_function")
			}
			// Dynamic blocks are missing in the configuration, so with one of them it
			// does not show which planned block a reference belongs to.
			blocks := config.Expressions["lambda_function"].Blocks
			reported := false
			for i, item := range targets {
				values, _ := item.(map[string]any)
				block := terraformConfigResource{ModulePath: config.ModulePath}
				if len(blocks) == len(targets) {
					block.Expressions = blocks[i]
				}
				field := fmt.Sprintf("lambda_function[%d]", i)
				events, _ := values["events"].([]any)
				function, hasFunction := resolveTerraformDelivery(terraformResource{Values: values}, block, "lambda_function_arn", functions)
				switch {
				case len(events) == 0:
					missing(field + ".events")
				case !namesNewObjects(events):
				case !hasBucket:
					if !reported {
						missing("bucket")
					}
					reported = true
				case !hasFunction:
					missing(field + ".lambda_function_arn")
				default:
					add(output.AWSResource{ResourceType: "AWS::S3::BucketNotification", ResourceID: resource.Address + "." + field, Properties: map[string]any{
						"BucketArn": terraformBucketARN(bucket, opts), "FunctionArn": terraformFunctionARN(function, opts), "Events": events,
					}}, opts)
				}
			}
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

func terraformBucketARN(name string, opts TerraformPlanOptions) string {
	return fmt.Sprintf("arn:%s:s3:::%s", opts.Partition, name)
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
