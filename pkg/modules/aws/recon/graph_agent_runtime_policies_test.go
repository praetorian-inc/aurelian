package recon

import (
	"encoding/json"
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
func TestGraphCollectsAgentRuntimePolicies(t *testing.T) {
	const runtime = "arn:aws:bedrock-agentcore:us-east-1:111111111111:runtime/agent-1"
	const endpoint = runtime + "/runtime-endpoint/DEFAULT"
	const shared = runtime + "/runtime-endpoint/shared"
	const plain = runtime + "/runtime-endpoint/plain"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body := string(data)
		switch {
		case strings.Contains(body, "Action=GetCallerIdentity"):
			_, _ = fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::111111111111:user/u</Arn><Account>111111111111</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case strings.Contains(body, "Action=GetAccountAuthorizationDetails"):
			_, _ = fmt.Fprint(w, `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><UserDetailList><member><Arn>arn:aws:iam::111111111111:user/u</Arn><UserName>u</UserName></member></UserDetailList></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`)
		case r.Method == http.MethodPost && r.URL.Path == "/runtimes/":
			_, _ = fmt.Fprint(w, `{"agentRuntimes": [{"agentRuntimeId": "agent-1"}]}`)
		case r.URL.Path == "/runtimes/agent-1/":
			_, _ = fmt.Fprintf(w, `{"agentRuntimeId": "agent-1", "agentRuntimeArn": %q, "roleArn": "arn:aws:iam::111111111111:role/agent", "metadataConfiguration": {"requireMMDSV2": true}}`, runtime)
		case r.URL.Path == "/runtimes/agent-1/runtime-endpoints/":
			_, _ = fmt.Fprintf(w, `{"runtimeEndpoints": [{"name": "DEFAULT", "agentRuntimeEndpointArn": %q}, {"name": "shared", "agentRuntimeEndpointArn": %q}, {"name": "plain", "agentRuntimeEndpointArn": %q}]}`, endpoint, shared, plain)
		case r.URL.Path == "/resourcepolicy/"+plain:
			w.Header().Set("X-Amzn-ErrorType", "ResourceNotFoundException")
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/resourcepolicy/"+runtime, r.URL.Path == "/resourcepolicy/"+shared:
			_, _ = fmt.Fprint(w, `{"policy": "{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"AWS\": \"222222222222\"}, \"Action\": \"*\", \"Resource\": \"*\"}]}"}`)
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
	m.Regions, m.AllRegions = []string{"us-east-1"}, true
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
	policies := map[string]string{}
	for _, p := range got.ResourcePolicies {
		policy, err := json.Marshal(p.Policy)
		require.NoError(t, err)
		policies[p.Resource] = string(policy)
	}
	require.Len(t, policies, 3, "none for the endpoint whose policy was denied")
	assert.Contains(t, policies[runtime], "222222222222")
	assert.Contains(t, policies[shared], "222222222222")
	assert.JSONEq(t, `{"Version": "2012-10-17", "Statement": []}`, policies[plain])
	// The endpoints keep the link to their runtime, with or without a policy.
	for _, arn := range []string{endpoint, shared, plain} {
		assert.Contains(t, got.StructuralFacts, escalation.StructuralFact{Type: escalation.FactBedrockRuntimeEndpoint, From: runtime, To: arn, Confidence: 1})
	}
	assert.Contains(t, got.Resources, escalation.Resource{ARN: runtime, Type: "bedrock_agentcore_runtime", Account: "111111111111"})
	coverage, err := json.Marshal(got.CollectionCoverage)
	require.NoError(t, err)
	assert.Contains(t, string(coverage), `"bedrock_agentcore_runtime_policies":true`)
	var unread []string
	for _, e := range got.CollectionErrors {
		if e.Source == "bedrock_agentcore_runtime_policies" {
			unread = append(unread, e.Error)
		}
	}
	require.Len(t, unread, 1)
	assert.Contains(t, unread[0], endpoint+": ")
}
