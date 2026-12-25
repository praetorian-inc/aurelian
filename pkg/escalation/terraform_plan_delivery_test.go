package escalation

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// deliveryPlan returns a plan with a queue, a topic, a table and a function, and with
// one more resource. Its values and references are those that Terraform writes.
func deliveryPlan(t *testing.T, kind string, values map[string]any, references map[string][]string) []byte {
	t.Helper()
	expressions := map[string]any{}
	for field, list := range references {
		expressions[field] = map[string]any{"references": list}
	}
	for field := range values {
		expressions[field] = map[string]any{"constant_value": values[field]}
	}
	plan, err := json.Marshal(map[string]any{
		"format_version": "1.2",
		"planned_values": map[string]any{"root_module": map[string]any{"resources": []any{
			map[string]any{"address": "aws_iam_user.someone", "type": "aws_iam_user", "values": map[string]any{"name": "someone"}},
			map[string]any{"address": "aws_sqs_queue.jobs", "type": "aws_sqs_queue", "values": map[string]any{"name": "jobs"}},
			map[string]any{"address": "aws_sqs_queue.other", "type": "aws_sqs_queue", "values": map[string]any{"name": "other"}},
			// Terraform names these during the apply.
			map[string]any{"address": "aws_sqs_queue.prefixed", "type": "aws_sqs_queue", "values": map[string]any{"name_prefix": "jobs-"}},
			map[string]any{"address": "aws_sqs_queue.unnamed", "type": "aws_sqs_queue", "values": map[string]any{}},
			map[string]any{"address": "aws_sns_topic.prefixed", "type": "aws_sns_topic", "values": map[string]any{"name_prefix": "news-"}},
			map[string]any{"address": "aws_dynamodb_table.computed", "type": "aws_dynamodb_table", "values": map[string]any{}},
			map[string]any{"address": "aws_sns_topic.news", "type": "aws_sns_topic", "values": map[string]any{"name": "news"}},
			map[string]any{"address": "aws_dynamodb_table.orders", "type": "aws_dynamodb_table", "values": map[string]any{"name": "orders"}},
			map[string]any{"address": "aws_lambda_function.worker", "type": "aws_lambda_function", "values": map[string]any{
				"function_name": "worker", "role": "arn:aws:iam::111111111111:role/admin"}},
			map[string]any{"address": kind + ".link", "type": kind, "values": values},
		}}},
		"configuration": map[string]any{"root_module": map[string]any{"resources": []any{
			map[string]any{"address": kind + ".link", "type": kind, "expressions": expressions},
		}}},
	})
	require.NoError(t, err)
	return plan
}

// planDelivery returns the delivery facts of a plan and the unknown fields of its links.
func planDelivery(t *testing.T, plan []byte) (facts []StructuralFact, unknown []string) {
	t.Helper()
	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	require.Empty(t, snapshot.Unknowns, "nothing stops the assembly")
	model, err := snapshot.Assemble()
	require.NoError(t, err)
	for _, item := range model.CollectionErrors {
		link, isUnknown := strings.CutPrefix(item.Error, "UnknownAfterPlan: ")
		require.True(t, isUnknown, item.Error)
		kind, _, _ := strings.Cut(strings.TrimPrefix(link, "module.app."), ".")
		require.Equal(t, map[string]string{
			"aws_lambda_event_source_mapping": "lambda:ListEventSourceMappings",
			"aws_sns_topic_subscription":      "sns:ListSubscriptions",
		}[kind], item.Source)
		require.Equal(t, []string{"us-east-1"}, item.Regions, "nothing in the region counts as complete")
		unknown = append(unknown, link[strings.LastIndex(link, ".")+1:])
	}
	for _, fact := range model.StructuralFacts {
		if slices.Contains([]StructuralFactType{FactSQSEventSource, FactSNSSubscriptionTarget, FactDynamoDBStreamConsumer, FactS3PipelineSource}, fact.Type) {
			facts = append(facts, fact)
		}
	}
	return facts, unknown
}

func TestTerraformPlanEventSourceMappings(t *testing.T) {
	const queue, table = "arn:aws:sqs:us-east-1:111111111111:jobs", "arn:aws:dynamodb:us-east-1:111111111111:table/orders"
	jobs, worker := []string{"aws_sqs_queue.jobs.arn", "aws_sqs_queue.jobs"}, []string{"aws_lambda_function.worker.arn", "aws_lambda_function.worker"}
	fromQueue := map[string][]string{"event_source_arn": jobs}
	sqs := &StructuralFact{Type: FactSQSEventSource, From: queue}
	for _, tt := range []struct {
		name       string
		values     map[string]any
		references map[string][]string
		want       *StructuralFact
		unknown    []string
	}{
		{"queue", map[string]any{"enabled": true}, map[string][]string{"event_source_arn": jobs, "function_name": worker}, sqs, nil},
		{"table", map[string]any{"function_name": "worker"}, map[string][]string{"event_source_arn": {"aws_dynamodb_table.orders.stream_arn", "aws_dynamodb_table.orders"}},
			&StructuralFact{Type: FactDynamoDBStreamConsumer, From: table}, nil},
		{"known ARNs", map[string]any{"event_source_arn": queue, "function_name": "arn:aws:lambda:us-east-1:111111111111:function:worker"}, nil, sqs, nil},
		{"function name with alias", map[string]any{"function_name": "worker:live"}, fromQueue, sqs, nil},
		{"partial function ARN", map[string]any{"function_name": "111111111111:function:worker"}, fromQueue, sqs, nil},
		{"disabled", map[string]any{"function_name": "worker", "enabled": false}, fromQueue, nil, nil},
		{"known Kinesis stream", map[string]any{"event_source_arn": "arn:aws:kinesis:us-east-1:111111111111:stream/s"}, nil, nil, nil},
		{"planned Kinesis stream", map[string]any{"function_name": "worker"}, map[string][]string{"event_source_arn": {"aws_kinesis_stream.s.arn", "aws_kinesis_stream.s"}}, nil, nil},
		{"self-managed Kafka", map[string]any{"function_name": "worker"}, nil, nil, nil},

		{"queue with a name prefix", map[string]any{"function_name": "worker"}, map[string][]string{"event_source_arn": {"aws_sqs_queue.prefixed.arn", "aws_sqs_queue.prefixed"}}, nil, []string{"event_source_arn"}},
		{"queue without a name", map[string]any{"function_name": "worker"}, map[string][]string{"event_source_arn": {"aws_sqs_queue.unnamed.arn", "aws_sqs_queue.unnamed"}}, nil, []string{"event_source_arn"}},
		{"queue with a name prefix, disabled", map[string]any{"function_name": "worker", "enabled": false}, map[string][]string{"event_source_arn": {"aws_sqs_queue.prefixed.arn", "aws_sqs_queue.prefixed"}}, nil, nil},
		{"table with an unknown name", map[string]any{"function_name": "worker"}, map[string][]string{"event_source_arn": {"aws_dynamodb_table.computed.stream_arn", "aws_dynamodb_table.computed"}}, nil, []string{"event_source_arn"}},
		{"enabled unknown", map[string]any{"function_name": "worker"}, map[string][]string{"event_source_arn": jobs, "enabled": {"var.on"}}, nil, []string{"enabled"}},
		{"source from a variable", map[string]any{"function_name": "worker"}, map[string][]string{"event_source_arn": {"var.source"}}, nil, []string{"event_source_arn"}},
		{"one of two queues", map[string]any{"function_name": "worker"}, map[string][]string{"event_source_arn": {
			"aws_sqs_queue.jobs.arn", "aws_sqs_queue.jobs", "aws_sqs_queue.other.arn", "aws_sqs_queue.other"}}, nil, []string{"event_source_arn"}},
		{"queue or stream", map[string]any{"function_name": "worker"}, map[string][]string{"event_source_arn": {
			"aws_kinesis_stream.s.arn", "aws_kinesis_stream.s", "aws_sqs_queue.jobs.arn", "aws_sqs_queue.jobs"}}, nil, []string{"event_source_arn"}},
		{"table instead of its stream", map[string]any{"function_name": "worker"}, map[string][]string{"event_source_arn": {"aws_dynamodb_table.orders.arn", "aws_dynamodb_table.orders"}}, nil, []string{"event_source_arn"}},
		{"function unknown", map[string]any{}, map[string][]string{"event_source_arn": jobs, "function_name": {"aws_lambda_alias.live.arn", "aws_lambda_alias.live"}}, nil, []string{"function_name"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			facts, unknown := planDelivery(t, deliveryPlan(t, "aws_lambda_event_source_mapping", tt.values, tt.references))
			require.Equal(t, tt.unknown, unknown)
			requireDelivery(t, tt.want, facts)
		})
	}
}

func TestTerraformPlanSubscriptions(t *testing.T) {
	const topicARN = "arn:aws:sns:us-east-1:111111111111:news"
	topic := []string{"aws_sns_topic.news.arn", "aws_sns_topic.news"}
	worker := []string{"aws_lambda_function.worker.arn", "aws_lambda_function.worker"}
	lambda := map[string]any{"protocol": "lambda"}
	for _, tt := range []struct {
		name       string
		values     map[string]any
		references map[string][]string
		want       bool
		unknown    []string
	}{
		{"function", lambda, map[string][]string{"topic_arn": topic, "endpoint": worker}, true, nil},
		{"topic by ID", lambda, map[string][]string{"topic_arn": {"aws_sns_topic.news.id", "aws_sns_topic.news"}, "endpoint": worker}, true, nil},
		{"known ARNs", map[string]any{"protocol": "lambda", "topic_arn": topicARN, "endpoint": "arn:aws:lambda:us-east-1:111111111111:function:worker:live"}, nil, true, nil},
		{"queue", map[string]any{"protocol": "sqs"}, map[string][]string{"topic_arn": topic, "endpoint": {"aws_sqs_queue.jobs.arn", "aws_sqs_queue.jobs"}}, false, nil},
		{"topic with a name prefix", lambda, map[string][]string{"topic_arn": {"aws_sns_topic.prefixed.arn", "aws_sns_topic.prefixed"}, "endpoint": worker}, false, []string{"topic_arn"}},
		{"topic with a name prefix, to a queue", map[string]any{"protocol": "sqs"}, map[string][]string{"topic_arn": {"aws_sns_topic.prefixed.arn", "aws_sns_topic.prefixed"}}, false, nil},
		{"protocol unknown", map[string]any{}, map[string][]string{"topic_arn": topic, "endpoint": worker, "protocol": {"var.protocol"}}, false, []string{"protocol"}},
		{"topic unknown", lambda, map[string][]string{"topic_arn": {"var.topic"}, "endpoint": worker}, false, []string{"topic_arn"}},
		{"function unknown", lambda, map[string][]string{"topic_arn": topic, "endpoint": {"var.function"}}, false, []string{"endpoint"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			facts, unknown := planDelivery(t, deliveryPlan(t, "aws_sns_topic_subscription", tt.values, tt.references))
			require.Equal(t, tt.unknown, unknown)
			var want *StructuralFact
			if tt.want {
				want = &StructuralFact{Type: FactSNSSubscriptionTarget, From: topicARN}
			}
			requireDelivery(t, want, facts)
		})
	}
}

// requireDelivery checks for exactly one fact, to the function, or for none.
func requireDelivery(t *testing.T, want *StructuralFact, facts []StructuralFact) {
	t.Helper()
	if want == nil {
		require.Empty(t, facts)
		return
	}
	want.To, want.Confidence = "arn:aws:lambda:us-east-1:111111111111:function:worker", 1
	require.Equal(t, []StructuralFact{*want}, facts)
}

func TestTerraformPlanDeliveryResources(t *testing.T) {
	plan := deliveryPlan(t, "aws_sqs_queue", map[string]any{"name": "third"}, nil)
	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	model, err := snapshot.Assemble()
	require.NoError(t, err)
	// Those with a generated name are left out. Nothing reads them, so that is no gap.
	require.Empty(t, model.CollectionErrors)
	found := map[string]ResourceType{}
	for _, resource := range model.Resources {
		if slices.Contains([]ResourceType{ResourceTypeSQSQueue, ResourceTypeSNSTopic, ResourceTypeDynamoDBTable}, resource.Type) {
			found[resource.ARN] = resource.Type
		}
	}
	require.Equal(t, map[string]ResourceType{
		"arn:aws:sqs:us-east-1:111111111111:jobs":              ResourceTypeSQSQueue,
		"arn:aws:sqs:us-east-1:111111111111:other":             ResourceTypeSQSQueue,
		"arn:aws:sqs:us-east-1:111111111111:third":             ResourceTypeSQSQueue,
		"arn:aws:sns:us-east-1:111111111111:news":              ResourceTypeSNSTopic,
		"arn:aws:dynamodb:us-east-1:111111111111:table/orders": ResourceTypeDynamoDBTable,
	}, found)
}

func TestTerraformPlanDeliveryInsideAModule(t *testing.T) {
	plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"resources": [
    {"address":"module.app.aws_iam_user.someone","type":"aws_iam_user","values":{"name":"someone"}},
    {"address":"module.app.aws_sqs_queue.jobs","type":"aws_sqs_queue","values":{"name":"jobs"}},
    {"address":"module.app.aws_lambda_event_source_mapping.link","type":"aws_lambda_event_source_mapping","values":{"function_name":"worker"}}
  ]}]}},
  "configuration": {"root_module": {"module_calls": {"app": {"module": {"resources": [
    {"address":"aws_lambda_event_source_mapping.link","expressions":{"event_source_arn":{"references":["aws_sqs_queue.jobs.arn","aws_sqs_queue.jobs"]}}}
  ]}}}}}
}`)
	facts, unknown := planDelivery(t, plan)
	require.Empty(t, unknown)
	requireDelivery(t, &StructuralFact{Type: FactSQSEventSource, From: "arn:aws:sqs:us-east-1:111111111111:jobs"}, facts)

	// A mapping without a configuration entry, such as one with count, is not guessed.
	repeated := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address":"aws_iam_user.someone","type":"aws_iam_user","values":{"name":"someone"}},
    {"address":"aws_lambda_event_source_mapping.link[0]","type":"aws_lambda_event_source_mapping","values":{"function_name":"worker","enabled":true}}
  ]}},
  "configuration": {"root_module": {}}
}`)
	_, unknown = planDelivery(t, repeated)
	require.Equal(t, []string{"event_source_arn"}, unknown)
}

// A topic can call a function in another region. Every ARN has the region of its
// own resource, not the one from the command line.
func TestTerraformPlanDeliveryUsesTheRegionOfEachResource(t *testing.T) {
	snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2","planned_values":{"root_module":{"resources":[
		{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}},
		{"address":"aws_lambda_function.f","type":"aws_lambda_function","values":{"region":"eu-west-1","function_name":"f","role":"arn:aws:iam::111111111111:role/r"}},
		{"address":"aws_sqs_queue.q","type":"aws_sqs_queue","values":{"region":"eu-west-1","name":"q"}},
		{"address":"aws_sns_topic.t","type":"aws_sns_topic","values":{"region":"us-west-2","name":"t"}},
		{"address":"aws_s3_bucket.b","type":"aws_s3_bucket","values":{"region":"eu-west-1","bucket":"b"}},
		{"address":"aws_s3_bucket_notification.n","type":"aws_s3_bucket_notification","values":{"region":"eu-west-1","bucket":"b","eventbridge":true,"lambda_function":[{"events":["s3:ObjectCreated:*"]}]}},
		{"address":"aws_lambda_event_source_mapping.m","type":"aws_lambda_event_source_mapping","values":{"region":"eu-west-1","enabled":true,"function_name":"f"}},
		{"address":"aws_sns_topic_subscription.s","type":"aws_sns_topic_subscription","values":{"region":"us-west-2","protocol":"lambda"}}
	]}},"configuration":{"root_module":{"resources":[
		{"address":"aws_s3_bucket_notification.n","expressions":{"lambda_function":[{"lambda_function_arn":{"references":["aws_lambda_function.f.arn","aws_lambda_function.f"]}}]}},
		{"address":"aws_lambda_event_source_mapping.m","expressions":{"enabled":{},"event_source_arn":{"references":["aws_sqs_queue.q.arn","aws_sqs_queue.q"]},"function_name":{}}},
		{"address":"aws_sns_topic_subscription.s","expressions":{"topic_arn":{"references":["aws_sns_topic.t.arn","aws_sns_topic.t"]},"endpoint":{"references":["aws_lambda_function.f.arn","aws_lambda_function.f"]}}}
	]}}}`), TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	assert.Empty(t, snapshot.Unknowns)
	model, err := snapshot.Assemble()
	require.NoError(t, err)

	links := make(map[string]string)
	for _, fact := range model.StructuralFacts {
		if strings.HasSuffix(fact.From, ":q") || strings.HasSuffix(fact.From, ":t") || strings.HasSuffix(fact.From, ":b") {
			links[fact.From] = fact.To
		}
	}
	const function = "arn:aws:lambda:eu-west-1:111111111111:function:f"
	assert.Equal(t, map[string]string{
		"arn:aws:sqs:eu-west-1:111111111111:q": function,
		"arn:aws:sns:us-west-2:111111111111:t": function,
		"arn:aws:s3:::b":                       function,
	}, links)
	require.Len(t, model.CollectionErrors, 1)
	assert.Equal(t, []string{"eu-west-1"}, model.CollectionErrors[0].Regions)
}

// Two readers use a function: one for its role, one for its links.
func TestTerraformPlanReportsAnUnknownFunctionRegionOnce(t *testing.T) {
	snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2","planned_values":{"root_module":{"resources":[
		{"address":"aws_lambda_function.f","type":"aws_lambda_function","values":{"function_name":"f","role":"arn:aws:iam::111111111111:role/r"}}
	]}},"configuration":{"root_module":{"resources":[
		{"address":"aws_lambda_function.f","expressions":{"region":{"references":["terraform_data.r.output","terraform_data.r"]}}}
	]}}}`), TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	require.Len(t, snapshot.Unknowns, 1)
	assert.Equal(t, "region", snapshot.Unknowns[0].Field)
}

func TestTerraformPlanBucketNotifications(t *testing.T) {
	type object = map[string]any
	refs := func(list ...string) object { return object{"references": list} }
	bucketID, worker := refs("aws_s3_bucket.uploads.id", "aws_s3_bucket.uploads"), refs("aws_lambda_function.worker.arn", "aws_lambda_function.worker")
	created, removed := []string{"s3:ObjectCreated:*"}, []string{"s3:ObjectRemoved:*"}
	plan := func(values, expressions object) []byte {
		if _, set := values["eventbridge"]; !set {
			values["eventbridge"] = false
		}
		data, err := json.Marshal(object{
			"format_version": "1.2",
			"planned_values": object{"root_module": object{"resources": []object{
				{"address": "aws_iam_user.attacker", "type": "aws_iam_user", "values": object{"name": "attacker"}},
				{"address": "aws_s3_bucket.uploads", "type": "aws_s3_bucket", "values": object{"bucket": "uploads"}},
				// Terraform names these during the apply. Most such buckets notify nobody.
				{"address": "aws_s3_bucket.prefixed", "type": "aws_s3_bucket", "values": object{"bucket_prefix": "uploads-"}},
				{"address": "aws_s3_bucket.unnamed", "type": "aws_s3_bucket", "values": object{}},
				{"address": "aws_lambda_function.worker", "type": "aws_lambda_function", "values": object{"function_name": "worker", "role": "arn:aws:iam::111111111111:role/admin"}},
				{"address": "aws_s3_bucket_notification.n", "type": "aws_s3_bucket_notification", "values": values},
			}}},
			"configuration": object{"root_module": object{"resources": []object{{"address": "aws_s3_bucket_notification.n", "expressions": expressions}}}},
		})
		require.NoError(t, err)
		return data
	}
	// blocks has the same nested block for each list of events, without the unknown ARN.
	blocks := func(events ...[]string) (list []object) {
		for _, e := range events {
			list = append(list, object{"events": e, "filter_prefix": "in/"})
		}
		return list
	}
	assemble := func(t *testing.T, plan []byte) *Model {
		t.Helper()
		snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
		require.NoError(t, err)
		require.Empty(t, snapshot.Unknowns)
		model, err := snapshot.Assemble()
		require.NoError(t, err)
		return model
	}
	fact := &StructuralFact{Type: FactS3PipelineSource, From: "arn:aws:s3:::uploads"}
	for _, tt := range []struct {
		name                string
		values, expressions object
		want                *StructuralFact
		gaps                []string // fields in the collection errors
	}{
		{"function", object{"lambda_function": blocks(created)}, object{"bucket": bucketID, "lambda_function": []object{{"lambda_function_arn": worker}}}, fact, nil},
		{"known values", object{"bucket": "uploads", "lambda_function": []object{{"events": created, "lambda_function_arn": "arn:aws:lambda:us-east-1:111111111111:function:worker:live"}}}, nil, fact, nil},
		{"only removed objects", object{"lambda_function": blocks(removed)}, object{"bucket": bucketID, "lambda_function": []object{{"lambda_function_arn": worker}}}, nil, nil},
		{"second block", object{"lambda_function": blocks(removed, created)}, object{"bucket": bucketID, "lambda_function": []object{{"lambda_function_arn": worker}, {"lambda_function_arn": worker}}}, fact, nil},
		{"no function", object{"lambda_function": []object{}}, object{"bucket": bucketID}, nil, nil},

		{"bucket with a generated name", object{"lambda_function": blocks(created)}, object{"bucket": refs("aws_s3_bucket.prefixed.id", "aws_s3_bucket.prefixed"), "lambda_function": []object{{"lambda_function_arn": worker}}}, nil, []string{"bucket"}},
		{"bucket with a generated name, only removed objects", object{"lambda_function": blocks(removed)}, object{"bucket": refs("aws_s3_bucket.prefixed.id", "aws_s3_bucket.prefixed"), "lambda_function": []object{{"lambda_function_arn": worker}}}, nil, nil},
		{"bucket with a generated name, no function", object{"lambda_function": []object{}}, object{"bucket": refs("aws_s3_bucket.prefixed.id", "aws_s3_bucket.prefixed")}, nil, nil},
		{"function unknown, only removed objects", object{"lambda_function": blocks(removed)}, object{"bucket": bucketID, "lambda_function": []object{{"lambda_function_arn": refs("var.function")}}}, nil, nil},
		{"one of two functions unknown", object{"lambda_function": blocks(created, created)}, object{"bucket": bucketID, "lambda_function": []object{{"lambda_function_arn": refs("var.function")}, {"lambda_function_arn": worker}}}, fact, []string{"lambda_function[0].lambda_function_arn"}},
		{"bucket unknown, two functions", object{"lambda_function": blocks(created, created)}, object{"bucket": refs("var.bucket"), "lambda_function": []object{{"lambda_function_arn": worker}, {"lambda_function_arn": worker}}}, nil, []string{"bucket"}},
		{"bucket unknown", object{"lambda_function": blocks(created)}, object{"bucket": refs("var.bucket"), "lambda_function": []object{{"lambda_function_arn": worker}}}, nil, []string{"bucket"}},
		{"function unknown", object{"lambda_function": blocks(created)}, object{"bucket": bucketID, "lambda_function": []object{{"lambda_function_arn": refs("var.function")}}}, nil, []string{"lambda_function[0].lambda_function_arn"}},
		{"events unknown", object{"lambda_function": []object{{}}}, object{"bucket": bucketID, "lambda_function": []object{{"lambda_function_arn": worker}}}, nil, []string{"lambda_function[0].events"}},
		{"one of two blocks is dynamic", object{"lambda_function": blocks(removed, created)}, object{"bucket": bucketID, "lambda_function": []object{{"lambda_function_arn": worker}}},
			nil, []string{"lambda_function[1].lambda_function_arn"}},
		{"dynamic blocks unknown", object{}, object{"bucket": bucketID}, nil, []string{"lambda_function"}},
		{"EventBridge unknown", object{"eventbridge": nil, "lambda_function": []object{}}, object{"bucket": bucketID}, nil, []string{"eventbridge"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			model := assemble(t, plan(tt.values, tt.expressions))
			var gaps []string
			for _, item := range model.CollectionErrors {
				require.Equal(t, "s3:GetBucketNotificationConfiguration", item.Source)
				require.Equal(t, []string{"us-east-1"}, item.Regions, "nothing in the region counts as complete")
				field, _, _ := strings.Cut(strings.TrimPrefix(item.Error, "UnknownAfterPlan: aws_s3_bucket_notification.n."), ": ")
				gaps = append(gaps, field)
			}
			require.Equal(t, tt.gaps, gaps)
			var facts []StructuralFact
			for _, fact := range model.StructuralFacts {
				if fact.Type == FactS3PipelineSource {
					facts = append(facts, fact)
				}
			}
			requireDelivery(t, tt.want, facts)
			buckets := slices.DeleteFunc(slices.Clone(model.Resources), func(r Resource) bool { return r.Type != ResourceTypeS3Bucket })
			require.Equal(t, []Resource{{ARN: "arn:aws:s3:::uploads", Type: ResourceTypeS3Bucket, Account: "111111111111"}}, buckets)
		})
	}

	for name, reference := range map[string]string{"bucket uploads": "aws_s3_bucket.uploads", "aws_s3_bucket_notification.n": "aws_s3_bucket.prefixed"} {
		model := assemble(t, plan(object{"eventbridge": true, "lambda_function": []object{}}, object{"bucket": refs(reference+".id", reference)}))
		require.Len(t, model.CollectionErrors, 1, "the model says that EventBridge is not covered")
		require.Contains(t, model.CollectionErrors[0].Error, name+" sends its events to EventBridge")
	}
}
