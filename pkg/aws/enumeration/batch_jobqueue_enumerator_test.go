package enumeration

import (
	"net/http"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBatchJobQueueEnumerator(t *testing.T) {
	const arn = "arn:aws:batch:us-east-1:123456789012:job-queue/"
	fake := newFakeAWS(t)
	pages := 0
	fake.on("POST /v1/describejobqueues", func(string) fakeAWSResponse {
		pages++
		if pages == 1 {
			return fakeAWSResponse{http.StatusOK, `{"nextToken": "page2", "jobQueues": [{"jobQueueName": "a", "jobQueueArn": "` + arn + `a", "state": "ENABLED"}]}`}
		}
		return fakeAWSResponse{http.StatusOK, `{"jobQueues": [{"jobQueueName": "off", "jobQueueArn": "` + arn + `off", "state": "DISABLED"}]}`}
	})
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")
	enumerate := func(out *pipeline.P[output.AWSResource]) error {
		return NewBatchJobQueueEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	}

	resources, err := collectFakeResources(t, enumerate)
	require.NoError(t, err)
	assert.Equal(t, []output.AWSResource{{
		ResourceType: "AWS::Batch::JobQueue", ResourceID: "a", ARN: arn + "a", AccountRef: fakeAccountID,
		Region: "us-east-1", DisplayName: "a", Properties: map[string]any{"JobQueueName": "a", "State": "ENABLED"},
	}}, resources, "a disabled queue accepts no jobs")
	assert.Equal(t, 0, skipReport.Len())

	fake.fail("POST /v1/describejobqueues", http.StatusForbidden, `{"__type": "AccessDeniedException", "message": "denied"}`)
	resources, err = collectFakeResources(t, enumerate)
	require.NoError(t, err)
	assert.Empty(t, resources)
	assert.Equal(t, 1, skipReport.Len(), "a denied call is reported, not fatal")
}
