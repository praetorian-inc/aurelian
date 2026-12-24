package resourcepolicies

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResourcePolicyCollector_CollectAgentRuntime(t *testing.T) {
	const runtime = "arn:aws:bedrock-agentcore:us-east-1:111111111111:runtime/agent-1"
	const endpoint = runtime + "/runtime-endpoint/"
	const policy = `{"policy": "{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"AWS\": \"222222222222\"}, \"Action\": \"*\", \"Resource\": \"*\"}]}"}`

	for _, tt := range []struct {
		name     string
		answers  map[string]string // anything else is denied
		want     []string
		failures []string
	}{
		{"policies of the runtime and one endpoint", map[string]string{"endpoints": "", runtime: policy, endpoint + "DEFAULT": policy, endpoint + "beta": "none"}, []string{runtime, endpoint + "DEFAULT"}, nil},
		{"no policy", map[string]string{"endpoints": "", runtime: "none", endpoint + "DEFAULT": "none", endpoint + "beta": "none"}, nil, nil},
		{"policy of one endpoint denied", map[string]string{"endpoints": "", runtime: policy, endpoint + "beta": policy}, []string{runtime, endpoint + "beta"}, []string{endpoint + "DEFAULT"}},
		{"endpoint list denied", map[string]string{runtime: policy}, []string{runtime}, []string{runtime}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				key := "endpoints"
				if escaped, ok := strings.CutPrefix(r.URL.EscapedPath(), "/resourcepolicy/"); ok {
					key, _ = url.PathUnescape(escaped)
				}
				answer, ok := tt.answers[key]
				switch {
				case !ok:
					w.Header().Set("X-Amzn-ErrorType", "AccessDeniedException")
					w.WriteHeader(http.StatusForbidden)
				case answer == "none":
					w.Header().Set("X-Amzn-ErrorType", "ResourceNotFoundException")
					w.WriteHeader(http.StatusNotFound)
				case key == "endpoints" && r.URL.Query().Get("nextToken") == "":
					_, _ = w.Write([]byte(`{"runtimeEndpoints": [{"name": "DEFAULT", "agentRuntimeEndpointArn": "` + endpoint + `DEFAULT"}], "nextToken": "2"}`))
				case key == "endpoints":
					_, _ = w.Write([]byte(`{"runtimeEndpoints": [{"name": "beta", "agentRuntimeEndpointArn": "` + endpoint + `beta"}]}`))
				default:
					_, _ = w.Write([]byte(answer))
				}
			}))
			defer server.Close()
			t.Setenv("AWS_ENDPOINT_URL", server.URL)
			t.Setenv("AWS_ACCESS_KEY_ID", "test")
			t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
			c := New(plugin.AWSCommonRecon{Regions: []string{"us-east-1"}})
			out := pipeline.New[output.AWSResource]()
			go func() {
				defer out.Close()
				assert.NoError(t, c.CollectAgentRuntime(output.AWSResource{
					ResourceType: "AWS::BedrockAgentCore::Runtime", ResourceID: "agent-1", ARN: runtime, AccountRef: "111111111111", Region: "us-east-1",
					Properties: map[string]any{"RoleArn": "arn:role"},
				}, out))
			}()
			var got []string
			for r := range out.Range() {
				got = append(got, r.ARN)
				assert.NotNil(t, r.ResourcePolicy)
				if r.ARN == runtime {
					assert.Equal(t, "arn:role", r.Properties["RoleArn"])
				} else {
					assert.Equal(t, "AWS::BedrockAgentCore::RuntimeEndpoint", r.ResourceType)
				}
			}

			assert.ElementsMatch(t, tt.want, got)
			failures := c.Failures()
			require.Len(t, failures, len(tt.failures))
			for i, want := range tt.failures {
				assert.Equal(t, want, failures[i].Resource.ARN)
				assert.ErrorContains(t, failures[i].Err, "AccessDeniedException")
			}
		})
	}
}
