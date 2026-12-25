package recon

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/escalation"
	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Runs the module against a local server. Calls that do not matter here are denied.
func TestGraphCollectsDeliveryFacts(t *testing.T) {
	const (
		function = "arn:aws:lambda:us-east-1:111111111111:function:worker"
		queue    = "arn:aws:sqs:us-east-1:111111111111:jobs"
		table    = "arn:aws:dynamodb:us-east-1:111111111111:table/orders"
		topic    = "arn:aws:sns:us-east-1:111111111111:news"
		bucket   = "arn:aws:s3:::uploads"
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body := string(data)
		switch {
		case strings.Contains(body, "Action=GetCallerIdentity"):
			_, _ = fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::111111111111:user/u</Arn><Account>111111111111</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case strings.Contains(body, "Action=GetAccountAuthorizationDetails"):
			_, _ = fmt.Fprint(w, `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><UserDetailList><member><Arn>arn:aws:iam::111111111111:user/u</Arn><UserName>u</UserName></member></UserDetailList></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`)
		case strings.Contains(body, "Action=ListSubscriptions"):
			_, _ = fmt.Fprintf(w, `<ListSubscriptionsResponse><ListSubscriptionsResult><Subscriptions><member><SubscriptionArn>%s:s</SubscriptionArn><TopicArn>%s</TopicArn><Protocol>lambda</Protocol><Endpoint>%s</Endpoint></member></Subscriptions></ListSubscriptionsResult></ListSubscriptionsResponse>`, topic, topic, function)
		case strings.Contains(r.URL.Path, "/event-source-mappings"):
			_, _ = fmt.Fprintf(w, `{"EventSourceMappings": [{"UUID": "1", "EventSourceArn": %q, "FunctionArn": %q, "State": "Enabled"}, {"UUID": "2", "EventSourceArn": "%s/stream/2026-01-01T00:00:00.000", "FunctionArn": "%s:live", "State": "Enabled"}]}`, queue, function, table, function)
		case r.URL.Query().Has("notification"):
			_, _ = fmt.Fprintf(w, `<NotificationConfiguration><CloudFunctionConfiguration><Id>n</Id><CloudFunction>%s</CloudFunction><Event>s3:ObjectCreated:*</Event></CloudFunctionConfiguration><EventBridgeConfiguration></EventBridgeConfiguration></NotificationConfiguration>`, function)
		case r.Method == http.MethodGet && r.URL.Query().Has("bucket-region"):
			_, _ = fmt.Fprint(w, `<ListAllMyBucketsResult><Buckets><Bucket><Name>uploads</Name></Bucket></Buckets></ListAllMyBucketsResult>`)
		case strings.Contains(body, "AWS::DynamoDB::Table"):
			_, _ = fmt.Fprint(w, `{"TypeName": "AWS::DynamoDB::Table", "ResourceDescriptions": [{"Identifier": "orders", "Properties": "{\"TableName\": \"orders\"}"}]}`)
		default:
			w.Header().Set("X-Amzn-ErrorType", "AccessDeniedException")
			w.WriteHeader(http.StatusForbidden)
			switch {
			case strings.Contains(body, "Version=2016-11-15"): // EC2
				_, _ = fmt.Fprint(w, `<Response><Errors><Error><Code>UnauthorizedOperation</Code></Error></Errors></Response>`)
			case strings.Contains(body, "Action="):
				_, _ = fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>`)
			default:
				_, _ = fmt.Fprint(w, `{}`)
			}
		}
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	m := &AWSGraphModule{}
	m.Regions = []string{"us-east-1"}
	m.Concurrency = 2
	m.OutputDir = t.TempDir()
	m.Format = "escalation-solver-v1"
	m.ResourceType = []string{"all"}
	out := pipeline.New[model.AurelianModel]()
	var err error
	go func() {
		defer out.Close()
		err = m.Run(plugin.Config{Log: plugin.NewLogger(nil, true, true)}, out)
	}()
	var got *escalation.Model
	for result := range out.Range() {
		got, _ = result.(*escalation.Model)
	}

	require.NoError(t, err)
	require.NotNil(t, got)
	assert.ElementsMatch(t, []escalation.StructuralFact{
		{Type: "sqs_event_source", From: queue, To: function, Confidence: 1},
		{Type: "dynamodb_stream_consumer", From: table, To: function, Confidence: 1},
		{Type: "sns_subscription_target", From: topic, To: function, Confidence: 1},
		{Type: "s3_pipeline_source", From: bucket, To: function, Confidence: 1},
	}, got.StructuralFacts)
	assert.Contains(t, got.Resources, escalation.Resource{ARN: bucket, Type: "s3_bucket", Account: "111111111111"})
	assert.Contains(t, got.Resources, escalation.Resource{ARN: table, Type: "dynamodb_table", Account: "111111111111"})

	// A Terraform plan of the same account gives the same.
	plan := fmt.Sprintf(`{"format_version":"1.2","planned_values":{"root_module":{"resources":[
		{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}},
		{"address":"aws_s3_bucket.b","type":"aws_s3_bucket","values":{"bucket":"uploads"}},
		{"address":"aws_dynamodb_table.t","type":"aws_dynamodb_table","values":{"name":"orders"}},
		{"address":"aws_lambda_event_source_mapping.q","type":"aws_lambda_event_source_mapping","values":{"enabled":true,"event_source_arn":%q,"function_name":%q}},
		{"address":"aws_lambda_event_source_mapping.t","type":"aws_lambda_event_source_mapping","values":{"enabled":true,"event_source_arn":"%s/stream/x","function_name":"%s:live"}},
		{"address":"aws_sns_topic_subscription.s","type":"aws_sns_topic_subscription","values":{"protocol":"lambda","topic_arn":%q,"endpoint":%q}},
		{"address":"aws_s3_bucket_notification.n","type":"aws_s3_bucket_notification","values":{"bucket":"uploads","eventbridge":true,"lambda_function":[{"events":["s3:ObjectCreated:*"],"lambda_function_arn":%q}]}}
	]}}}`, queue, function, table, function, topic, function, function)
	snapshot, err := escalation.CollectionSnapshotFromTerraformPlan([]byte(plan), escalation.TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	planned, err := snapshot.Assemble()
	require.NoError(t, err)
	delivery := func(m *escalation.Model) (facts []escalation.StructuralFact, errors []escalation.CollectionError) {
		for _, fact := range m.StructuralFacts {
			if fact.To == function {
				facts = append(facts, fact)
			}
		}
		for _, e := range m.CollectionErrors {
			if e.Source == "s3:GetBucketNotificationConfiguration" {
				assert.Contains(t, e.Error, "EventBridgeNotFollowed")
				e.Error = "" // only a plan names the bucket here
				errors = append(errors, e)
			}
		}
		return facts, errors
	}
	liveFacts, liveErrors := delivery(got)
	plannedFacts, plannedErrors := delivery(planned)
	require.Len(t, plannedFacts, 4)
	require.Len(t, plannedErrors, 1)
	assert.ElementsMatch(t, liveFacts, plannedFacts)
	assert.Equal(t, liveErrors, plannedErrors)
	assert.Contains(t, planned.Resources, escalation.Resource{ARN: bucket, Type: "s3_bucket", Account: "111111111111"})
}
