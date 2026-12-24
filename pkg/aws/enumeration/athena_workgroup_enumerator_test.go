package enumeration

import (
	"net/http"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAthenaWorkGroupEnumerator(t *testing.T) {
	fake := newFakeAWS(t)
	fake.on("ListWorkGroups", func(body string) fakeAWSResponse {
		if strings.Contains(body, "page2") {
			return fakeAWSResponse{http.StatusOK, `{"WorkGroups": [{"Name": "denied"}, {"Name": "sql"}]}`}
		}
		return fakeAWSResponse{http.StatusOK, `{"WorkGroups": [{"Name": "spark"}], "NextToken": "page2"}`}
	})
	fake.on("GetWorkGroup", func(body string) fakeAWSResponse {
		switch {
		case strings.Contains(body, "spark"):
			return fakeAWSResponse{http.StatusOK, `{"WorkGroup": {"Name": "spark", "State": "ENABLED", "Configuration": {
				"ExecutionRole": "arn:aws:iam::123456789012:role/Spark",
				"EngineVersion": {"SelectedEngineVersion": "AUTO", "EffectiveEngineVersion": "PySpark engine version 3"}}}}`}
		case strings.Contains(body, "sql"):
			return fakeAWSResponse{http.StatusOK, `{"WorkGroup": {"Name": "sql", "State": "ENABLED"}}`}
		}
		return fakeAWSResponse{http.StatusBadRequest, `{"__type": "AccessDeniedException", "message": "denied"}`}
	})
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")

	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewEnumeratorWithProvider(provider.AWSCommonRecon, provider, skipReport).List("AWS::Athena::WorkGroup", out)
	})
	require.NoError(t, err)

	assert.ElementsMatch(t, []output.AWSResource{
		{
			ResourceType: "AWS::Athena::WorkGroup", ResourceID: "spark", DisplayName: "spark",
			ARN: "arn:aws:athena:us-east-1:123456789012:workgroup/spark", AccountRef: fakeAccountID, Region: "us-east-1",
			Properties: map[string]any{
				"Name": "spark", "State": "ENABLED", "EngineVersion": "PySpark engine version 3",
				"ExecutionRole": "arn:aws:iam::123456789012:role/Spark",
			},
		},
		{
			ResourceType: "AWS::Athena::WorkGroup", ResourceID: "sql", DisplayName: "sql",
			ARN: "arn:aws:athena:us-east-1:123456789012:workgroup/sql", AccountRef: fakeAccountID, Region: "us-east-1",
			Properties: map[string]any{"Name": "sql", "State": "ENABLED", "EngineVersion": "", "ExecutionRole": ""},
		},
	}, resources)
	assert.Equal(t, 1, skipReport.Len(), "the denied workgroup is reported, not fatal")
}
