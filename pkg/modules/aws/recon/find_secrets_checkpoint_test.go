package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A checkpointed run must fail when it skipped something a retry could read,
// so Guard does not advance its checkpoint past it.
func TestFindSecrets_CheckpointRejectsPartialScan(t *testing.T) {
	for _, test := range checkpointCases() {
		t.Run(test.checkpoint+"/"+test.failedOperation, func(t *testing.T) {
			failures, err := runCheckpointedFindSecrets(t, test.checkpoint, test.failedOperation, http.StatusBadRequest, "ThrottlingException")
			require.Error(t, err)
			assert.Contains(t, err.Error(), test.failedOperation)
			assert.Positive(t, failures)
		})
	}
}

// An SCP or IAM denial reads the same on every retry. Failing on it would fail
// the job on every run without protecting the checkpoint (LAB-9019). The
// denial must still show in enumeration-skips.json.
func TestFindSecrets_CheckpointToleratesAccessDenied(t *testing.T) {
	for _, test := range checkpointCases() {
		t.Run(test.checkpoint+"/"+test.failedOperation, func(t *testing.T) {
			outDir := t.TempDir()
			failures, err := runFindSecretsAgainst(t, test.checkpoint, "arn:aws:logs:us-east-1:123456789012:log-group:/test", outDir, test.failedOperation, http.StatusForbidden, "AccessDeniedException")
			require.NoError(t, err)
			assert.Positive(t, failures)

			detail, readErr := os.ReadFile(filepath.Join(outDir, "enumeration-skips.json"))
			require.NoError(t, readErr, "a tolerated denial is written to the skip detail file")
			assert.Contains(t, string(detail), `"operation": "`+test.failedOperation+`"`)
		})
	}
}

// The prod case behind LAB-9019: an SCP denies lambda:GetFunction, which
// Lambda reports over its REST protocol.
func TestFindSecrets_CheckpointToleratesLambdaSCPDenial(t *testing.T) {
	for _, checkpoint := range []string{"logs-since", "modified-since"} {
		t.Run(checkpoint, func(t *testing.T) {
			outDir := t.TempDir()
			failures, err := runFindSecretsAgainst(t, checkpoint, "arn:aws:lambda:us-east-1:123456789012:function:fn", outDir, "GetFunction", http.StatusForbidden, "AccessDeniedException")
			require.NoError(t, err)
			assert.Positive(t, failures)

			detail, readErr := os.ReadFile(filepath.Join(outDir, "enumeration-skips.json"))
			require.NoError(t, readErr, "a tolerated denial is written to the skip detail file")
			assert.Contains(t, string(detail), `"operation": "GetFunction"`)
			assert.Contains(t, string(detail), `"error_code": "AccessDeniedException"`)
		})
	}
}

type checkpointCase struct {
	checkpoint      string
	failedOperation string
}

func checkpointCases() []checkpointCase {
	return []checkpointCase{
		{"logs-since", "GetResource"},
		{"logs-since", "FilterLogEvents"},
		{"modified-since", "GetResource"},
		{"modified-since", "FilterLogEvents"},
	}
}

// runCheckpointedFindSecrets runs find-secrets in ARN mode on a log group
// against a fake AWS endpoint that answers failedOperation with the given
// status and error code.
func runCheckpointedFindSecrets(t *testing.T, checkpoint, failedOperation string, status int, code string) (int32, error) {
	t.Helper()
	return runFindSecretsAgainst(t, checkpoint, "arn:aws:logs:us-east-1:123456789012:log-group:/test", t.TempDir(), failedOperation, status, code)
}

func runFindSecretsAgainst(t *testing.T, checkpoint, arn, outDir, failedOperation string, status int, code string) (int32, error) {
	t.Helper()
	var failures atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, operation, _ := strings.Cut(r.Header.Get("X-Amz-Target"), ".")
		if strings.HasPrefix(r.URL.Path, "/2015-03-31/functions/") {
			operation = "GetFunction" // Lambda uses the REST protocol.
		}
		if operation == failedOperation {
			failures.Add(1)
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			w.Header().Set("X-Amzn-Errortype", code)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"__type":"` + code + `","message":"injected"}`))
			return
		}
		var body string
		switch operation {
		case "": // STS uses the query protocol.
			w.Header().Set("Content-Type", "text/xml")
			body = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:user/test</Arn><UserId>test</UserId></GetCallerIdentityResult></GetCallerIdentityResponse>`
		case "GetResource":
			if strings.Contains(arn, ":lambda:") {
				body = `{"TypeName":"AWS::Lambda::Function","ResourceDescription":{"Identifier":"fn","Properties":"{\"FunctionName\":\"fn\"}"}}`
			} else {
				body = `{"TypeName":"AWS::Logs::LogGroup","ResourceDescription":{"Identifier":"/test","Properties":"{\"LogGroupName\":\"/test\"}"}}`
			}
		case "DescribeLogStreams":
			body = `{"logStreams":[{"logStreamName":"stream"}]}`
		default:
			assert.Fail(t, "unexpected AWS operation", "%s", operation)
			w.WriteHeader(http.StatusBadRequest)
		}
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/config")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/credentials")

	cfg := plugin.Config{Context: context.Background(), Args: map[string]any{
		"regions":      []string{"us-east-1"},
		"resource-arn": []string{arn},
		"output-dir":   outDir,
		checkpoint:     "0001-01-01T00:00:00Z",
	}}
	mod := plugin.ModuleWrapper{Module: &AWSFindSecretsModule{}}
	out := pipeline.New[model.AurelianModel]()
	pipeline.Pipe(pipeline.From(cfg), mod.Run, out)
	_, err := out.Collect()
	return failures.Load(), err
}
