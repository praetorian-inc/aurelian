package recon

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/graph/transformers/aws"
	"github.com/praetorian-inc/aurelian/pkg/model"
	_ "github.com/praetorian-inc/aurelian/pkg/modules/aws/enrichers"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	fakeTaskDefinitionARN = "arn:aws:ecs:us-east-1:123456789012:task-definition/web:1"
	fakeInstanceID        = "i-0123456789abcdef0"
	fakeDistributionID    = "EDFDVBD6EXAMPLE"
	fakeServiceARN        = "arn:aws:apprunner:us-east-1:123456789012:service/web/8fe1e10304f84fd2b0df550fe98a71fa"
	fakeGraphQLARN        = "arn:aws:appsync:us-east-1:123456789012:apis/exampleapi"
	// The example key pair of the AWS documentation, in the form that the scanner knows.
	fakeSecret   = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	fakeUserData = "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nexport AWS_SECRET_ACCESS_KEY=" + fakeSecret
)

// TestSecretValuesReachOnlyFindSecrets runs the commands against a fake AWS endpoint.
// Each resource has the same secret in every field that often holds one.
func TestSecretValuesReachOnlyFindSecrets(t *testing.T) {
	startFakeAWS(t)
	common := plugin.AWSCommonRecon{
		AWSReconBase: plugin.AWSReconBase{OutputDir: t.TempDir()},
		Concurrency:  2,
		Regions:      []string{"us-east-1"},
	}
	taskNames := []string{"AWS_SECRET_ACCESS_KEY", "splunk-token", "traefik.auth"}

	for resourceType, names := range map[string][]string{
		"AWS::ECS::TaskDefinition":      taskNames,
		"AWS::EC2::Instance":            {fakeInstanceID, "UserData"},
		"AWS::CloudFront::Distribution": {fakeDistributionID, "X-Origin-Auth"},
		"AWS::AppRunner::Service":       {fakeServiceARN, "DB_PASSWORD"},
		"AWS::AppSync::GraphQLApi":      {"exampleapi", "API_TOKEN"},
	} {
		t.Run("list-all "+resourceType, func(t *testing.T) {
			m := &AWSListAllResourcesModule{}
			m.AWSCommonRecon = common
			m.ResourceType = []string{resourceType}
			results := collectResults(t, m)
			require.Len(t, results, 1)
			assertNamesWithoutValue(t, results, names)
		})
	}

	t.Run("graph", func(t *testing.T) {
		m := &AWSGraphModule{}
		m.AWSCommonRecon = common
		m.ResourceType = []string{"all"}
		results := collectResults(t, m)
		assertNamesWithoutValue(t, results, taskNames)

		var nodes []any
		relationships := 0
		for _, result := range results {
			switch r := result.(type) {
			case output.AWSIAMResource:
				nodes = append(nodes, aws.NodeFromAWSIAMResource(r))
			case output.AWSIAMRelationship:
				if r.Resource.ARN == fakeTaskDefinitionARN {
					relationships++
				}
				nodes = append(nodes, aws.RelationshipFromAWSIAMRelationship(r))
			}
		}
		assert.Positive(t, relationships, "a relationship to the task definition carries its properties too")
		assertNamesWithoutValue(t, nodes, taskNames)
	})

	t.Run("find-secrets", func(t *testing.T) {
		m := &AWSFindSecretsModule{}
		m.AWSCommonRecon = common
		m.DBPath = filepath.Join(t.TempDir(), "titus.db")
		results := collectResults(t, m)
		for _, resource := range []string{fakeTaskDefinitionARN, fakeInstanceID} {
			assert.True(t, slices.ContainsFunc(results, func(result model.AurelianModel) bool {
				data := toJSON(t, result)
				return strings.Contains(data, resource) && strings.Contains(data, fakeSecret)
			}), resource)
		}
	})
}

func assertNamesWithoutValue(t *testing.T, results any, names []string) {
	t.Helper()
	data := toJSON(t, results)
	for _, name := range names {
		assert.Contains(t, data, name)
	}
	assert.NotContains(t, data, fakeSecret)
	assert.NotContains(t, data, base64.StdEncoding.EncodeToString([]byte(fakeUserData)))
}

func toJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	require.NoError(t, err)
	return string(data)
}

func collectResults(t *testing.T, m plugin.Module) []model.AurelianModel {
	t.Helper()
	out := pipeline.New[model.AurelianModel]()
	done := make(chan error, 1)
	go func() {
		defer out.Close()
		done <- m.Run(plugin.Config{Log: plugin.NewLogger(io.Discard, true, true)}, out)
	}()
	results, err := out.Collect()
	require.NoError(t, err)
	require.NoError(t, <-done)
	return results
}

// startFakeAWS sends all AWS calls of this test to a local server. It knows one user,
// who may run every task, and one resource of each type. Everything else is denied.
func startFakeAWS(t *testing.T) {
	t.Helper()
	policy := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ecs:RunTask","Resource":"*"}]}`)
	userData := base64.StdEncoding.EncodeToString([]byte(fakeUserData))
	cloudControl := map[string]map[string]any{
		"AWS::EC2::Instance": {"InstanceId": fakeInstanceID, "UserData": userData},
		"AWS::CloudFront::Distribution": {"Id": fakeDistributionID, "DistributionConfig": map[string]any{"Origins": []any{
			map[string]any{"OriginCustomHeaders": []any{map[string]any{"HeaderName": "X-Origin-Auth", "HeaderValue": fakeSecret}}},
		}}},
	}
	runtime := map[string]any{
		"StartCommand": fakeSecret, "RuntimeEnvironmentVariables": []any{map[string]any{"Name": "DB_PASSWORD", "Value": fakeSecret}},
	}
	// These are listed without their properties. An enricher then reads all of them.
	enriched := map[string]map[string]any{
		fakeServiceARN: {"ServiceArn": fakeServiceARN, "SourceConfiguration": map[string]any{
			"ImageRepository": map[string]any{"ImageConfiguration": runtime},
			"CodeRepository":  map[string]any{"CodeConfiguration": map[string]any{"CodeConfigurationValues": runtime}},
		}},
		fakeGraphQLARN: {"ApiId": "exampleapi", "EnvironmentVariables": map[string]any{"API_TOKEN": fakeSecret}},
	}
	listed := map[string]string{"AWS::AppRunner::Service": fakeServiceARN, "AWS::AppSync::GraphQLApi": fakeGraphQLARN}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, target, _ := strings.Cut(r.Header.Get("X-Amz-Target"), ".")
		form, _ := url.ParseQuery(string(body))
		switch {
		case form.Get("Action") == "GetCallerIdentity":
			_, _ = fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case form.Get("Action") == "GetAccountAuthorizationDetails":
			_, _ = fmt.Fprintf(w, `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><UserDetailList><member>
				<UserName>runner</UserName><UserId>AIDAEXAMPLE</UserId><Path>/</Path><Arn>arn:aws:iam::123456789012:user/runner</Arn>
				<UserPolicyList><member><PolicyName>run</PolicyName><PolicyDocument>%s</PolicyDocument></member></UserPolicyList>
				</member></UserDetailList></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`, policy)
		case target == "ListTaskDefinitions":
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			_, _ = fmt.Fprintf(w, `{"taskDefinitionArns":[%q]}`, fakeTaskDefinitionARN)
		case target == "DescribeTaskDefinition":
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			_, _ = fmt.Fprint(w, strings.ReplaceAll(`{"taskDefinition":{"family":"web","taskDefinitionArn":"`+fakeTaskDefinitionARN+`","containerDefinitions":[{
				"name":"app","command":["--key=<value>"],"entryPoint":["<value>"],"healthCheck":{"command":["CMD","<value>"]},
				"environment":[{"name":"AWS_ACCESS_KEY_ID","value":"AKIAIOSFODNN7EXAMPLE"},{"name":"AWS_SECRET_ACCESS_KEY","value":"<value>"}],
				"dockerLabels":{"traefik.auth":"<value>"},"logConfiguration":{"logDriver":"splunk","options":{"splunk-token":"<value>"}},
				"firelensConfiguration":{"type":"fluentbit","options":{"key":"<value>"}}}],
				"volumes":[{"name":"share","dockerVolumeConfiguration":{"driverOpts":{"o":"<value>"},"labels":{"owner":"<value>"}}}]}}`, "<value>", fakeSecret))
		case target == "ListResources":
			var input struct{ TypeName string }
			_ = json.Unmarshal(body, &input)
			descriptions := []any{}
			if resource, ok := cloudControl[input.TypeName]; ok {
				properties, _ := json.Marshal(resource)
				id := resource["InstanceId"]
				if id == nil {
					id = resource["Id"]
				}
				descriptions = append(descriptions, map[string]any{"Identifier": id, "Properties": string(properties)})
			}
			if id, ok := listed[input.TypeName]; ok {
				descriptions = append(descriptions, map[string]any{"Identifier": id, "Properties": "{}"})
			}
			w.Header().Set("Content-Type", "application/x-amz-json-1.0")
			_ = json.NewEncoder(w).Encode(map[string]any{"TypeName": input.TypeName, "ResourceDescriptions": descriptions})
		case target == "GetResource":
			var input struct{ TypeName, Identifier string }
			_ = json.Unmarshal(body, &input)
			for arn, resource := range enriched {
				if strings.HasSuffix(arn, input.Identifier) {
					properties, _ := json.Marshal(resource)
					w.Header().Set("Content-Type", "application/x-amz-json-1.0")
					_ = json.NewEncoder(w).Encode(map[string]any{"TypeName": input.TypeName,
						"ResourceDescription": map[string]any{"Identifier": arn, "Properties": string(properties)}})
				}
			}
		case form.Get("Action") == "DescribeInstanceAttribute":
			_, _ = fmt.Fprintf(w, `<DescribeInstanceAttributeResponse><userData><value>%s</value></userData></DescribeInstanceAttributeResponse>`, userData)
		case form.Get("Action") != "":
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>`)
		default:
			w.Header().Set("X-Amzn-Errortype", "AccessDeniedException")
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, `{"message":"denied"}`)
		}
	}))
	t.Cleanup(server.Close)

	missing := filepath.Join(t.TempDir(), "missing")
	for name, value := range map[string]string{
		"AWS_ENDPOINT_URL":                    server.URL,
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "false",
		"AWS_ACCESS_KEY_ID":                   "test",
		"AWS_SECRET_ACCESS_KEY":               "test",
		"AWS_SESSION_TOKEN":                   "",
		"AWS_PROFILE":                         "",
		"AWS_CONFIG_FILE":                     missing,
		"AWS_SHARED_CREDENTIALS_FILE":         missing,
		"AWS_EC2_METADATA_DISABLED":           "true",
	} {
		t.Setenv(name, value)
	}

	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
}
