package recon

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/resourcepolicies"
	"github.com/praetorian-inc/aurelian/pkg/escalation"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeepAllAndCollectReadsAliasPolicies(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.RequestURI() {
		case "/2015-03-31/functions/worker/aliases":
			_, _ = w.Write([]byte(`{"Aliases": [{"Name": "live"}]}`))
		case "/2015-03-31/functions/worker/versions":
			_, _ = w.Write([]byte(`{"Versions": [{"Version": "$LATEST"}]}`))
		case "/2015-03-31/functions/worker/policy?Qualifier=live":
			_, _ = w.Write([]byte(`{"Policy": "{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": \"*\", \"Action\": \"lambda:*\", \"Resource\": \"*\"}]}"}`))
		default:
			w.Header().Set("X-Amzn-ErrorType", "ResourceNotFoundException")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	const arn = "arn:aws:lambda:us-east-1:111111111111:function:worker"
	collector := resourcepolicies.New(plugin.AWSCommonRecon{Regions: []string{"us-east-1"}})

	out := pipeline.New[output.AWSResource]()
	var err error
	go func() {
		defer out.Close()
		err = keepAllAndCollect(collector)(output.AWSResource{
			ResourceType: "AWS::Lambda::Function", ARN: arn, Region: "us-east-1", Properties: map[string]any{"FunctionName": "worker"},
		}, out)
	}()
	resources := store.NewMap[output.AWSResource]()
	for r := range out.Range() {
		resources.Set(r.ARN, r)
	}

	require.NoError(t, err)
	assert.Empty(t, collector.Failures())
	_, listed := resources.Get(arn)
	assert.True(t, listed)
	policies := escalation.CollectResourcePolicies(resources)
	require.Len(t, policies, 1)
	assert.Equal(t, arn+":live", policies[0].Resource)
}
