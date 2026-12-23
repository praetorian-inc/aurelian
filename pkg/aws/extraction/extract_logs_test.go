package extraction

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// goneStreamTransport lists two streams. FilterLogEvents on "gone" returns
// ResourceNotFoundException. FilterLogEvents on "live" waits until the "gone"
// read has failed, so a shared context that cancels on error cancels it.
type goneStreamTransport struct {
	goneFailed chan struct{}
}

func (f *goneStreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	status, resp := http.StatusOK, `{"logStreams":[{"logStreamName":"gone"},{"logStreamName":"live"}]}`
	if strings.HasSuffix(req.Header.Get("X-Amz-Target"), ".FilterLogEvents") {
		if strings.Contains(string(body), `"gone"`) {
			defer close(f.goneFailed)
			status, resp = http.StatusBadRequest, `{"__type":"ResourceNotFoundException","message":"The specified log stream does not exist."}`
		} else {
			<-f.goneFailed
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-time.After(200 * time.Millisecond):
			}
			resp = `{"events":[{"logStreamName":"live","message":"secret","timestamp":1}]}`
		}
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/x-amz-json-1.1"}},
		Body:       io.NopCloser(strings.NewReader(resp)),
		Request:    req,
	}, nil
}

// A stream deleted mid-scan must not stop the other streams of its log group
// from being read; otherwise a checkpointed run succeeds without reading them.
func TestExtractLogs_GoneStreamDoesNotCancelOtherStreams(t *testing.T) {
	skipped := enumeration.NewSkipReport()
	ctx := extractContext{
		Context: context.Background(),
		AWSConfig: aws.Config{
			Region:           "us-east-1",
			Credentials:      aws.AnonymousCredentials{},
			HTTPClient:       &http.Client{Transport: &goneStreamTransport{goneFailed: make(chan struct{})}},
			RetryMaxAttempts: 1,
		},
		Config:      Config{MaxEvents: 100, MaxStreams: 10, Skipped: skipped},
		Concurrency: 2,
	}
	r := output.AWSResource{ResourceType: "AWS::Logs::LogGroup", ResourceID: "/app/api", Region: "us-east-1"}

	out := pipeline.New[output.ScanInput]()
	var extractErr error
	go func() {
		extractErr = extractLogs(ctx, r, out)
		out.Close()
	}()
	items, err := out.Collect()
	require.NoError(t, err)
	require.NoError(t, extractErr)
	require.Len(t, items, 1, "the live stream is read")
	assert.Equal(t, "live", items[0].Label)

	ops := skipped.Snapshot()
	require.Len(t, ops, 1, "the gone stream is recorded as skipped")
	assert.Equal(t, "FilterLogEvents", ops[0].Operation)
	assert.Equal(t, "ResourceNotFoundException", ops[0].ErrorCode)
	assert.Equal(t, "us-east-1", ops[0].Region)
}
