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

func TestStackSetEnumeratorAsksOnlyForActiveStackSets(t *testing.T) {
	member := func(name, status string) string {
		return `<member><StackSetName>` + name + `</StackSetName><Status>` + status + `</Status></member>`
	}
	fake := newFakeAWS(t)
	fake.on("ListStackSets", func(body string) fakeAWSResponse {
		members := member("live", "ACTIVE")
		if !strings.Contains(body, "Status=ACTIVE") {
			members += member("deleted", "DELETED")
		}
		return fakeAWSResponse{http.StatusOK, `<ListStackSetsResponse><ListStackSetsResult><Summaries>` + members + `</Summaries></ListStackSetsResult></ListStackSetsResponse>`}
	})
	fake.on("DescribeStackSet", func(body string) fakeAWSResponse {
		if strings.Contains(body, "StackSetName=deleted") {
			return fakeAWSResponse{http.StatusNotFound, `<ErrorResponse><Error><Code>StackSetNotFoundException</Code><Message>not found</Message></Error></ErrorResponse>`}
		}
		return fakeAWSResponse{http.StatusOK, `<DescribeStackSetResponse><DescribeStackSetResult><StackSet><StackSetName>live</StackSetName></StackSet></DescribeStackSetResult></DescribeStackSetResponse>`}
	})
	provider, skipReport := newFakeProvider(fake, "us-east-1"), NewSkipReport()

	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewCloudFormationStackSetEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	})
	require.NoError(t, err)
	require.Len(t, resources, 1)
	assert.Equal(t, "live", resources[0].ResourceID)
	assert.Empty(t, skipReport.Snapshot())
}

func TestGlueDevEndpointEnumeratorReportsOnlyRealFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		message string
		skipped int
	}{
		"switched off by AWS": {"GetDevEndpoints operation is currently disabled.", 0},
		"missing permission":  {"User is not authorized to perform: glue:GetDevEndpoints", 1},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeAWS(t)
			fake.fail("GetDevEndpoints", http.StatusBadRequest, `{"__type":"AccessDeniedException","Message":"`+tc.message+`"}`)
			provider, skipReport := newFakeProvider(fake, "us-east-1"), NewSkipReport()

			resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
				return NewGlueDevEndpointEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
			})
			require.NoError(t, err)
			assert.Empty(t, resources)
			assert.Len(t, skipReport.Snapshot(), tc.skipped)
		})
	}
}
