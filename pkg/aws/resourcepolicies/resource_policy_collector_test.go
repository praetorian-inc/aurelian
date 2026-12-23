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
	"github.com/stretchr/testify/require"
)

func TestResourcePolicyCollector_SupportedResourceTypes(t *testing.T) {
	c := New(plugin.AWSCommonRecon{})
	types := c.SupportedResourceTypes()

	assert.Len(t, types, 9)

	expected := []string{
		"AWS::S3::Bucket",
		"AWS::Lambda::Function",
		"AWS::SNS::Topic",
		"AWS::SQS::Queue",
		"AWS::EFS::FileSystem",
		"AWS::OpenSearchService::Domain",
		"AWS::Elasticsearch::Domain",
		"AWS::DynamoDB::Table",
		"AWS::SecretsManager::Secret",
	}
	for _, e := range expected {
		assert.Contains(t, types, e)
	}
}

func TestResourcePolicyCollector_SupportedResourceTypes_MatchesLegacy(t *testing.T) {
	collector := New(plugin.AWSCommonRecon{})
	newTypes := collector.SupportedResourceTypes()
	legacyTypes := SupportedResourceTypes()

	assert.ElementsMatch(t, legacyTypes, newTypes,
		"New collector must support the same resource types as the legacy Fetchers map")
}

func TestResourcePolicyCollector_RegistryHasAllMethods(t *testing.T) {
	c := New(plugin.AWSCommonRecon{AWSReconBase: plugin.AWSReconBase{Profile: "test-profile", ProfileDir: "/test/dir"}})
	reg := c.registry()

	for rt, method := range reg {
		assert.NotNil(t, method, "registry entry for %s should not be nil", rt)
	}
}

func TestResourcePolicyCollector_Collect_UnsupportedType(t *testing.T) {
	c := New(plugin.AWSCommonRecon{Regions: []string{"us-east-1"}})

	out := pipeline.New[output.AWSResource]()
	err := c.Collect(output.AWSResource{ResourceType: "AWS::Unsupported::Thing"}, out)
	out.Close()

	assert.NoError(t, err)

	var results []output.AWSResource
	for r := range out.Range() {
		results = append(results, r)
	}
	assert.Empty(t, results)
}

func TestResourcePolicyCollector_Failures(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "denied"):
			w.Header().Set("X-Amzn-ErrorType", "AccessDeniedException")
			w.WriteHeader(http.StatusForbidden)
		case strings.Contains(r.URL.Path, "plain"):
			w.Header().Set("X-Amzn-ErrorType", "ResourceNotFoundException")
			w.WriteHeader(http.StatusNotFound)
		default:
			_, _ = w.Write([]byte(`{"Policy": "{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": \"*\", \"Action\": \"lambda:InvokeFunction\", \"Resource\": \"*\"}]}"}`))
		}
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	function := func(name string, properties map[string]any) output.AWSResource {
		return output.AWSResource{ResourceType: "AWS::Lambda::Function", ARN: "arn:" + name, Region: "us-east-1", Properties: properties}
	}
	c := New(plugin.AWSCommonRecon{Regions: []string{"us-east-1"}})
	out := pipeline.New[output.AWSResource]()
	go func() {
		defer out.Close()
		for _, name := range []string{"plain", "denied-b", "readable", "denied-a"} {
			assert.NoError(t, c.Collect(function(name, map[string]any{"FunctionName": name}), out))
		}
		assert.NoError(t, c.Collect(function("nameless", nil), out))
	}()
	var read []string
	for r := range out.Range() {
		read = append(read, r.ARN)
	}

	assert.Equal(t, []string{"arn:readable"}, read)
	failures := c.Failures()
	require.Len(t, failures, 3)
	assert.Equal(t, "arn:denied-a", failures[0].Resource.ARN)
	assert.ErrorContains(t, failures[0].Err, "AccessDeniedException")
	assert.Equal(t, "arn:denied-b", failures[1].Resource.ARN)
	assert.Equal(t, "arn:nameless", failures[2].Resource.ARN)
	assert.ErrorContains(t, failures[2].Err, "FunctionName")
}
