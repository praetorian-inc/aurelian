package resourcepolicies

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
)

func TestResourcePolicyCollector_EmitEmptyPolicies(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code, status := "AccessDeniedException", http.StatusForbidden
		if strings.Contains(r.URL.Path, "plain") {
			code, status = "ResourceNotFoundException", http.StatusNotFound
		}
		w.Header().Set("X-Amzn-ErrorType", code)
		w.WriteHeader(status)
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	for _, emit := range []bool{false, true} {
		c := New(plugin.AWSCommonRecon{Regions: []string{"us-east-1"}})
		c.EmitEmptyPolicies = emit
		out := pipeline.New[output.AWSResource]()
		go func() {
			defer out.Close()
			for name, properties := range map[string]map[string]any{
				"plain":    {"FunctionName": "plain"},
				"denied":   {"FunctionName": "denied"},
				"nameless": nil, // its policy is never requested
			} {
				assert.NoError(t, c.Collect(output.AWSResource{ResourceType: "AWS::Lambda::Function", ARN: name, Region: "us-east-1", Properties: properties}, out))
			}
		}()
		var got []string
		for r := range out.Range() {
			got = append(got, r.ARN)
			assert.Empty(t, *r.ResourcePolicy.Statement)
		}
		var want []string
		if emit {
			want = []string{"plain"}
		}
		assert.Equal(t, want, got)
		assert.Len(t, c.Failures(), 2)
	}
}

func TestResourcePolicyCollector_BucketWithoutName(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	c := New(plugin.AWSCommonRecon{Regions: []string{"us-east-1"}})
	c.EmitEmptyPolicies = true
	out := pipeline.New[output.AWSResource]()
	go func() {
		defer out.Close()
		assert.NoError(t, c.Collect(output.AWSResource{ResourceType: "AWS::S3::Bucket", ARN: "arn:aws:s3:::b", Region: "us-east-1"}, out))
	}()
	got, err := out.Collect()
	assert.NoError(t, err)
	assert.Empty(t, got, "its policy is never requested")
	assert.Len(t, c.Failures(), 1)
}
