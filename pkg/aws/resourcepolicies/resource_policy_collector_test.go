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

func TestResourcePolicyCollector_CollectLambdaQualifiers(t *testing.T) {
	denied := map[string]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, call, _ := strings.Cut(r.URL.Path, "/functions/worker/")
		if qualifier := r.URL.Query().Get("Qualifier"); qualifier != "" {
			call += ":" + qualifier
		}
		if r.URL.Query().Get("Marker") != "" {
			call += " page 2"
		}
		switch {
		case denied[call]:
			w.Header().Set("X-Amzn-ErrorType", "AccessDeniedException")
			w.WriteHeader(http.StatusForbidden)
		case call == "aliases":
			_, _ = w.Write([]byte(`{"Aliases": [{"Name": "live"}, {"Name": "plain"}]}`))
		case call == "versions":
			_, _ = w.Write([]byte(`{"Versions": [{"Version": "$LATEST"}, {"Version": "1"}], "NextMarker": "m"}`))
		case call == "versions page 2":
			_, _ = w.Write([]byte(`{"Versions": [{"Version": "2"}]}`))
		case call == "policy:live", call == "policy:2":
			_, _ = w.Write([]byte(`{"Policy": "{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": \"*\", \"Action\": \"lambda:InvokeFunction\", \"Resource\": \"*\"}]}"}`))
		case call == "policy:plain", call == "policy:1":
			w.Header().Set("X-Amzn-ErrorType", "ResourceNotFoundException")
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("unexpected call %q", call)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	const arn = "arn:aws:lambda:us-east-1:111111111111:function:worker"

	for _, tt := range []struct {
		name     string
		denied   []string
		want     map[string]string
		failures []string
	}{
		{name: "all readable", want: map[string]string{arn + ":live": "AWS::Lambda::Alias", arn + ":2": "AWS::Lambda::Version"}},
		{name: "aliases denied", denied: []string{"aliases"}, want: map[string]string{arn + ":2": "AWS::Lambda::Version"}, failures: []string{"list aliases"}},
		{name: "second page of versions denied", denied: []string{"versions page 2"}, want: map[string]string{arn + ":live": "AWS::Lambda::Alias"}, failures: []string{"list versions"}},
		{name: "policies denied", denied: []string{"policy:live", "policy:1", "policy:2"}, want: map[string]string{}, failures: []string{"3 of 4"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			clear(denied)
			for _, call := range tt.denied {
				denied[call] = true
			}
			c := New(plugin.AWSCommonRecon{Regions: []string{"us-east-1"}})
			out := pipeline.New[output.AWSResource]()
			go func() {
				defer out.Close()
				assert.NoError(t, c.CollectLambdaQualifiers(output.AWSResource{
					ResourceType: "AWS::Lambda::Function", ResourceID: "worker", ARN: arn, AccountRef: "111111111111", Region: "us-east-1",
					Properties: map[string]any{"FunctionName": "worker"},
				}, out))
			}()
			got := map[string]string{}
			for r := range out.Range() {
				got[r.ARN] = r.ResourceType
				assert.NotNil(t, r.ResourcePolicy)
				assert.Equal(t, "111111111111", r.AccountRef)
				assert.Equal(t, "us-east-1", r.Region)
			}

			assert.Equal(t, tt.want, got)
			failures := c.Failures()
			require.Len(t, failures, len(tt.failures))
			for i, want := range tt.failures {
				assert.Equal(t, arn, failures[i].Resource.ARN)
				assert.ErrorContains(t, failures[i].Err, want)
				assert.ErrorContains(t, failures[i].Err, "AccessDeniedException")
			}
		})
	}
}
