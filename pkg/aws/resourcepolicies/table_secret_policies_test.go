package resourcepolicies

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResourcePolicyCollector_TablesAndSecrets(t *testing.T) {
	const policy = `"{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"AWS\": \"222222222222\"}, \"Action\": \"*\", \"Resource\": \"*\"}]}"`
	const table, secret = "arn:aws:dynamodb:us-east-1:111111111111:table/", "arn:aws:secretsmanager:us-east-1:111111111111:secret:"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fail := func(code string) {
			w.Header().Set("X-Amzn-ErrorType", code)
			w.WriteHeader(http.StatusBadRequest)
		}
		switch target := r.Header.Get("X-Amz-Target"); target + " " + string(body) {
		case `DynamoDB_20120810.GetResourcePolicy {"ResourceArn":"` + table + `shared"}`:
			_, _ = w.Write([]byte(`{"Policy": ` + policy + `}`))
		case `DynamoDB_20120810.GetResourcePolicy {"ResourceArn":"` + table + `plain"}`:
			fail("PolicyNotFoundException")
		case `secretsmanager.GetResourcePolicy {"SecretId":"` + secret + `shared-AbCdEf"}`:
			_, _ = w.Write([]byte(`{"ResourcePolicy": ` + policy + `}`))
		case `secretsmanager.GetResourcePolicy {"SecretId":"` + secret + `plain-AbCdEf"}`:
			_, _ = w.Write([]byte(`{"Name": "plain"}`))
		default:
			fail("AccessDeniedException")
		}
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	c := New(plugin.AWSCommonRecon{Regions: []string{"us-east-1"}})
	out := pipeline.New[output.AWSResource]()
	go func() {
		defer out.Close()
		for arn, resourceType := range map[string]string{
			table + "shared": "AWS::DynamoDB::Table", table + "plain": "AWS::DynamoDB::Table", table + "denied": "AWS::DynamoDB::Table",
			secret + "shared-AbCdEf": "AWS::SecretsManager::Secret", secret + "plain-AbCdEf": "AWS::SecretsManager::Secret", secret + "denied-AbCdEf": "AWS::SecretsManager::Secret",
		} {
			assert.NoError(t, c.Collect(output.AWSResource{ResourceType: resourceType, ARN: arn, Region: "us-east-1"}, out))
		}
	}()
	var read []string
	for r := range out.Range() {
		read = append(read, r.ARN)
		assert.Len(t, *r.ResourcePolicy.Statement, 1)
	}

	assert.ElementsMatch(t, []string{table + "shared", secret + "shared-AbCdEf"}, read)
	failures := c.Failures()
	require.Len(t, failures, 2)
	assert.Equal(t, table+"denied", failures[0].Resource.ARN)
	assert.ErrorContains(t, failures[0].Err, "AccessDeniedException")
	assert.Equal(t, secret+"denied-AbCdEf", failures[1].Resource.ARN)
	assert.ErrorContains(t, failures[1].Err, "AccessDeniedException")
}
