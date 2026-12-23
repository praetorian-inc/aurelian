package recon

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/graph/transformers/aws"
	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	fakeTaskDefinitionARN = "arn:aws:ecs:us-east-1:123456789012:task-definition/web:1"
	fakeVariableName      = "AWS_SECRET_ACCESS_KEY"
	// The example key pair of the AWS documentation, in the form that the scanner knows.
	fakeSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

// TestEnvironmentValuesReachOnlyFindSecrets runs the commands against a fake AWS
// endpoint with one ECS task definition that has a secret in its environment.
func TestEnvironmentValuesReachOnlyFindSecrets(t *testing.T) {
	startFakeAWS(t)
	common := plugin.AWSCommonRecon{
		AWSReconBase: plugin.AWSReconBase{OutputDir: t.TempDir()},
		Concurrency:  2,
		Regions:      []string{"us-east-1"},
		ResourceType: []string{"AWS::ECS::TaskDefinition"},
	}

	t.Run("list-all", func(t *testing.T) {
		m := &AWSListAllResourcesModule{}
		m.AWSCommonRecon = common
		results := collectResults(t, m)
		require.Len(t, results, 1)
		assertNameWithoutValue(t, results)
	})

	t.Run("graph", func(t *testing.T) {
		m := &AWSGraphModule{}
		m.AWSCommonRecon = common
		m.ResourceType = []string{"all"}
		results := collectResults(t, m)
		assertNameWithoutValue(t, results)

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
		assertNameWithoutValue(t, nodes)
	})

	t.Run("find-secrets", func(t *testing.T) {
		m := &AWSFindSecretsModule{}
		m.AWSCommonRecon = common
		m.DBPath = filepath.Join(t.TempDir(), "titus.db")
		results := collectResults(t, m)
		require.NotEmpty(t, results)
		assert.Contains(t, toJSON(t, results), fakeSecret)
	})
}

func assertNameWithoutValue(t *testing.T, results any) {
	t.Helper()
	data := toJSON(t, results)
	assert.Contains(t, data, fakeVariableName)
	assert.NotContains(t, data, fakeSecret)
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
// who may run every task, and one task definition. Everything else is denied.
func startFakeAWS(t *testing.T) {
	t.Helper()
	policy := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ecs:RunTask","Resource":"*"}]}`)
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
			_, _ = fmt.Fprintf(w, `{"taskDefinition":{"family":"web","taskDefinitionArn":%q,"containerDefinitions":[{"name":"app","environment":[
				{"name":"AWS_ACCESS_KEY_ID","value":"AKIAIOSFODNN7EXAMPLE"},{"name":%q,"value":%q}]}]}}`, fakeTaskDefinitionARN, fakeVariableName, fakeSecret)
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
