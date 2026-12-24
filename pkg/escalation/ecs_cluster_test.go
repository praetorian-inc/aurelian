package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCollectResources_ECSCluster(t *testing.T) {
	const clusterARN = "arn:aws:ecs:us-east-1:111111111111:cluster/web"
	resources := store.NewMap[output.AWSResource]()
	resources.Set(clusterARN, output.AWSResource{ResourceType: "AWS::ECS::Cluster", ARN: clusterARN, AccountRef: "111111111111"})
	assert.Equal(t, []Resource{{ARN: clusterARN, Type: "ecs_cluster", Account: "111111111111"}}, CollectResources(resources))
}

func TestTerraformPlanECSCluster(t *testing.T) {
	const web = `{"address":"aws_ecs_cluster.web","type":"aws_ecs_cluster","values":{"name":"web"}}`
	convert := func(resources string) *CollectionSnapshot {
		snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2","planned_values":{"root_module":{"resources":[
			{"address":"aws_iam_role.app","type":"aws_iam_role","values":{"name":"app","assume_role_policy":"{}"}},`+resources+`]}}}`),
			TerraformPlanOptions{AccountID: "111111111111", Region: "eu-west-1", Partition: "aws-cn"})
		require.NoError(t, err)
		return snapshot
	}

	model, err := convert(web).Assemble()
	require.NoError(t, err)
	assert.Equal(t, []Resource{{ARN: "arn:aws-cn:ecs:eu-west-1:111111111111:cluster/web", Type: "ecs_cluster", Account: "111111111111"}}, model.Resources)

	// One missing cluster would make the list of clusters look complete.
	_, err = convert(web + `,{"address":"aws_ecs_cluster.generated","type":"aws_ecs_cluster","values":{}}`).Assemble()
	assert.ErrorContains(t, err, "aws_ecs_cluster.generated")
}
