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
		return fakeAWSResponse{http.StatusOK, `{"agentRuntimes": [{"agentRuntimeId": "denied-1"}, {"agentRuntimeId": "agent-2"}]}`}
	})
	runtime := func(id, more string) string {
		return `{"agentRuntimeId": "` + id + `", "agentRuntimeName": "agent", "status": "READY", "agentRuntimeArn": "` + arn + id + `", "roleArn": "arn:role/` + id + `"` + more + `}`
	}
	fake.reply("GET /runtimes/agent-1/", runtime("agent-1", `, "metadataConfiguration": {"requireMMDSV2": true}`))
	fake.reply("GET /runtimes/agent-2/", runtime("agent-2", `, "authorizerConfiguration": {"customJWTAuthorizer": {"discoveryUrl": "https://example.com"}}`))
	fake.fail("GET /runtimes/denied-1/", http.StatusForbidden, `{"__type": "AccessDeniedException", "message": "denied"}`)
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
	assert.ElementsMatch(t, []output.AWSResource{want("agent-1", "IAM", true), want("agent-2", "JWT", false)}, resources)
	assert.Equal(t, 1, skipReport.Len(), "the denied runtime is reported, not fatal")
}
