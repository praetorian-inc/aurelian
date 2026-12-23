package enumeration

import (
	"net/http"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBedrockRuntimeEnumerator(t *testing.T) {
	const arn = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/"
	fake := newFakeAWS(t)
	pages := 0
	fake.on("POST /runtimes/", func(string) fakeAWSResponse {
		pages++
		if pages == 1 {
			return fakeAWSResponse{http.StatusOK, `{"agentRuntimes": [{"agentRuntimeId": "agent-1"}], "nextToken": "page2"}`}
		}
		return fakeAWSResponse{http.StatusOK, `{"agentRuntimes": [{"agentRuntimeId": "denied-1"}, {"agentRuntimeId": "agent-2"}, {"agentRuntimeId": "agent-3"}, {"agentRuntimeId": "agent-4"}]}`}
	})
	runtime := func(id, more string) string {
		return `{"agentRuntimeId": "` + id + `", "agentRuntimeName": "agent", "status": "READY", "agentRuntimeArn": "` + arn + id + `", "roleArn": "arn:role/` + id + `"` + more + `}`
	}
	fake.reply("GET /runtimes/agent-1/", runtime("agent-1", `, "metadataConfiguration": {"requireMMDSV2": true}`))
	fake.reply("GET /runtimes/agent-2/", runtime("agent-2", `, "authorizerConfiguration": {"customJWTAuthorizer": {"discoveryUrl": "https://example.com"}}`))
	fake.fail("GET /runtimes/denied-1/", http.StatusForbidden, `{"__type": "AccessDeniedException", "message": "denied"}`)
	fake.reply("GET /runtimes/agent-3/", runtime("agent-3", `, "metadataConfiguration": {"requireMMDSV2": true}`))
	fake.reply("GET /runtimes/agent-4/", runtime("agent-4", ``))
	// AWS documents two spellings of the endpoint ARN, so it must come from the API.
	endpointPages := 0
	fake.on("POST /runtimes/agent-1/runtime-endpoints/", func(string) fakeAWSResponse {
		endpointPages++
		if endpointPages == 1 {
			return fakeAWSResponse{http.StatusOK, `{"runtimeEndpoints": [{"name": "DEFAULT", "status": "READY", "agentRuntimeEndpointArn": "arn:endpoint/1"}], "nextToken": "page2"}`}
		}
		return fakeAWSResponse{http.StatusOK, `{"runtimeEndpoints": [{"name": "prod", "status": "READY", "agentRuntimeEndpointArn": "arn:endpoint/2"}]}`}
	})
	fake.fail("POST /runtimes/agent-3/runtime-endpoints/", http.StatusForbidden, `{"__type": "AccessDeniedException", "message": "denied"}`)
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")

	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewBedrockRuntimeEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	})
	require.NoError(t, err)

	want := func(id, inboundAuth string, mmdsv2 bool) output.AWSResource {
		return output.AWSResource{
			ResourceType: "AWS::BedrockAgentCore::Runtime", ResourceID: id, DisplayName: "agent",
			ARN: arn + id, AccountRef: fakeAccountID, Region: "us-east-1",
			Properties: map[string]any{
				"AgentRuntimeId": id, "AgentRuntimeName": "agent", "Status": "READY", "RoleArn": "arn:role/" + id,
				"InboundAuth": inboundAuth, "RequireMMDSV2": mmdsv2,
			},
		}
	}
	endpoint := func(endpointARN, name string) output.AWSResource {
		return output.AWSResource{
			ResourceType: "AWS::BedrockAgentCore::RuntimeEndpoint", ResourceID: endpointARN, DisplayName: name,
			ARN: endpointARN, AccountRef: fakeAccountID, Region: "us-east-1",
			Properties: map[string]any{"Name": name, "Status": "READY", "AgentRuntimeArn": arn + "agent-1"},
		}
	}
	// The endpoints of agent-2 and agent-4 are not listed: they refuse IAM requests.
	assert.ElementsMatch(t, []output.AWSResource{
		want("agent-1", "IAM", true), endpoint("arn:endpoint/1", "DEFAULT"), endpoint("arn:endpoint/2", "prod"),
		want("agent-2", "JWT", false), want("agent-3", "IAM", true), want("agent-4", "IAM", false),
	}, resources)
	assert.Equal(t, 2, skipReport.Len(), "the denied runtime and the denied endpoint list are reported, not fatal")
}
