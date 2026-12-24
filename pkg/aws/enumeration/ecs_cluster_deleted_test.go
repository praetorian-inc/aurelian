package enumeration

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestECSClusterEnumeratorLeavesOutDeletedClusters(t *testing.T) {
	const cluster = "arn:aws:ecs:us-east-1:123456789012:cluster/"
	fake := newFakeAWS(t)
	fake.reply("ListClusters", `{"clusterArns": ["`+cluster+`web", "`+cluster+`deleted"]}`)
	fake.reply("DescribeClusters", `{"clusters": [
		{"clusterArn": "`+cluster+`web", "clusterName": "web", "status": "ACTIVE"},
		{"clusterArn": "`+cluster+`deleted", "clusterName": "deleted", "status": "INACTIVE"}]}`)
	provider := newFakeProvider(fake, "us-east-1")

	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewECSClusterEnumerator(provider.AWSCommonRecon, provider, NewSkipReport()).EnumerateAll(out)
	})
	require.NoError(t, err)
	require.Len(t, resources, 1)
	assert.Equal(t, cluster+"web", resources[0].ARN)
}
