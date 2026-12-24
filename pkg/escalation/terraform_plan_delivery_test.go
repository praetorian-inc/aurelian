package escalation

import (
	"encoding/json"
	"slices"
	"testing"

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

// planDelivery returns the delivery facts of a plan and the unknown fields.
func planDelivery(t *testing.T, plan []byte) (facts []StructuralFact, unknown []string) {
	t.Helper()
	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	for _, item := range snapshot.Unknowns {
		require.True(t, item.SecurityCritical)
		unknown = append(unknown, item.Field)
	}
	model, err := snapshot.Assemble()
	if len(unknown) > 0 {
		require.ErrorContains(t, err, unknown[0])
		return nil, unknown
	}
	require.NoError(t, err)
	for _, fact := range model.StructuralFacts {
		if slices.Contains([]StructuralFactType{FactSQSEventSource, FactSNSSubscriptionTarget, FactDynamoDBStreamConsumer}, fact.Type) {
			facts = append(facts, fact)
		}
	}
	return facts, nil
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
	for arn, kind := range map[string]ResourceType{
		"arn:aws:sqs:us-east-1:111111111111:third":             ResourceTypeSQSQueue,
		"arn:aws:sns:us-east-1:111111111111:news":              ResourceTypeSNSTopic,
		"arn:aws:dynamodb:us-east-1:111111111111:table/orders": ResourceTypeDynamoDBTable,
	} {
		require.Contains(t, model.Resources, Resource{ARN: arn, Type: kind, Account: "111111111111"})
	}

	_, unknown := planDelivery(t, deliveryPlan(t, "aws_sqs_queue", map[string]any{"name_prefix": "jobs-"}, nil))
	require.Equal(t, []string{"arn"}, unknown)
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
    {"address":"aws_lambda_event_source_mapping.link[0]","type":"aws_lambda_event_source_mapping","values":{"function_name":"worker","enabled":true}}
  ]}},
  "configuration": {"root_module": {}}
}`)
	_, unknown = planDelivery(t, repeated)
	require.Equal(t, []string{"event_source_arn"}, unknown)
}
