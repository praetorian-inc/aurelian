package enumeration

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	batchtypes "github.com/aws/aws-sdk-go-v2/service/batch/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildJobDefinitionResource(t *testing.T) {
	jd := batchtypes.JobDefinition{
		JobDefinitionName: aws.String("etl-job"),
		JobDefinitionArn:  aws.String("arn:aws:batch:us-east-2:123456789012:job-definition/etl-job:3"),
		Status:            aws.String("ACTIVE"),
		ContainerProperties: &batchtypes.ContainerProperties{
			JobRoleArn:       aws.String("arn:aws:iam::123456789012:role/batch-job-role"),
			ExecutionRoleArn: aws.String("arn:aws:iam::123456789012:role/batch-exec-role"),
		},
	}

	r := buildJobDefinitionResource(jd, "123456789012", "us-east-2")

	assert.Equal(t, "AWS::Batch::JobDefinition", r.ResourceType)
	assert.Equal(t, "etl-job", r.ResourceID)
	assert.Equal(t, "arn:aws:batch:us-east-2:123456789012:job-definition/etl-job:3", r.ARN)
	assert.Equal(t, "123456789012", r.AccountRef)
	assert.Equal(t, "us-east-2", r.Region)
	assert.Equal(t, "ACTIVE", r.Properties["Status"])
	// Both role refs must be captured so resource_service_role.yaml can substring-match
	// whichever points at a privileged role and create the HAS_ROLE edge.
	assert.Equal(t, "arn:aws:iam::123456789012:role/batch-job-role", r.Properties["JobRoleArn"])
	assert.Equal(t, "arn:aws:iam::123456789012:role/batch-exec-role", r.Properties["ExecutionRoleArn"])
	// Job definitions carry no resource policy.
	assert.Nil(t, r.ResourcePolicy)
}

func TestBuildJobDefinitionResourceNoRole(t *testing.T) {
	// A job definition with no roles (containers run as the agent's creds) emits empty
	// role ARNs, the fail-closed case: resource_service_role.yaml will not match an
	// empty string to any role ARN, so no HAS_ROLE edge is created.
	jd := batchtypes.JobDefinition{
		JobDefinitionName:   aws.String("roleless"),
		JobDefinitionArn:    aws.String("arn:aws:batch:us-west-2:123456789012:job-definition/roleless:1"),
		ContainerProperties: &batchtypes.ContainerProperties{},
	}

	r := buildJobDefinitionResource(jd, "123456789012", "us-west-2")

	assert.Equal(t, "", r.Properties["JobRoleArn"])
	assert.Equal(t, "", r.Properties["ExecutionRoleArn"])
}

func TestBuildJobDefinitionResourceNilFields(t *testing.T) {
	// nil ContainerProperties / ARN must not panic; ARN falls back to a synthesized form.
	jd := batchtypes.JobDefinition{
		JobDefinitionName: aws.String("no-arn"),
	}

	r := buildJobDefinitionResource(jd, "123456789012", "eu-west-1")

	assert.Equal(t, "arn:aws:batch:eu-west-1:123456789012:job-definition/no-arn", r.ARN)
	assert.Equal(t, "no-arn", r.ResourceID)
	assert.Equal(t, "", r.Properties["JobRoleArn"])
	assert.Equal(t, "", r.Properties["ExecutionRoleArn"])
}

func TestBatchJobDefinitionEnumerator(t *testing.T) {
	const arn = "arn:aws:batch:us-east-1:123456789012:job-definition/"
	fake := newFakeAWS(t)
	fake.on("POST /v1/describejobdefinitions", func(body string) fakeAWSResponse {
		assert.Contains(t, body, `"status":"ACTIVE"`, "nobody can submit a job with an inactive revision")
		if !strings.Contains(body, "page2") {
			return fakeAWSResponse{http.StatusOK, `{"nextToken": "page2", "jobDefinitions": [
				{"jobDefinitionName": "app", "jobDefinitionArn": "` + arn + `app:1", "containerProperties": {"jobRoleArn": "one", "executionRoleArn": "pull"}},
				{"jobDefinitionName": "app", "jobDefinitionArn": "` + arn + `app:2", "containerProperties": {"executionRoleArn": "pull"}}]}`}
		}
		return fakeAWSResponse{http.StatusOK, `{"jobDefinitions": [
			{"jobDefinitionName": "ecs", "jobDefinitionArn": "` + arn + `ecs:1", "ecsProperties": {"taskProperties": [{"taskRoleArn": "task", "executionRoleArn": "pull"}]}},
			{"jobDefinitionName": "eks", "jobDefinitionArn": "` + arn + `eks:1", "eksProperties": {"podProperties": {"serviceAccountName": "sa"}}},
			{"jobDefinitionName": "nodes", "jobDefinitionArn": "` + arn + `nodes:3", "nodeProperties": {"mainNode": 0, "numNodes": 4, "nodeRangeProperties": [
				{"targetNodes": "0", "container": {"jobRoleArn": "main"}},
				{"targetNodes": "1", "container": {"jobRoleArn": "main"}},
				{"targetNodes": "2", "container": {}},
				{"targetNodes": "3", "ecsProperties": {"taskProperties": [{"taskRoleArn": "worker"}]}}]}},
			{"jobDefinitionName": "pods", "jobDefinitionArn": "` + arn + `pods:1", "nodeProperties": {"nodeRangeProperties": [
				{"targetNodes": "0:", "eksProperties": {"podProperties": {}}}]}},
			{"jobDefinitionName": "type", "jobDefinitionArn": "` + arn + `type:1", "containerOrchestrationType": "EKS"}]}`}
	})
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")
	enumerate := func(out *pipeline.P[output.AWSResource]) error {
		return NewBatchJobDefinitionEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	}

	resources, err := collectFakeResources(t, enumerate)
	require.NoError(t, err)
	roles := map[string]any{}
	var onEKS []string
	for _, r := range resources {
		roles[r.ARN] = r.Properties["ContainerRoleArns"]
		if r.Properties["RunsOnEKS"] == true {
			onEKS = append(onEKS, r.ARN)
		}
	}
	assert.Equal(t, map[string]any{
		arn + "app:1": []string{"one"}, arn + "app:2": []string{}, arn + "ecs:1": []string{"task"},
		arn + "eks:1": []string{}, arn + "nodes:3": []string{"main", "worker"},
		arn + "pods:1": []string{}, arn + "type:1": []string{},
	}, roles, "every active revision, and the roles of its containers only")
	assert.ElementsMatch(t, []string{arn + "eks:1", arn + "pods:1", arn + "type:1"}, onEKS)
	assert.Equal(t, 0, skipReport.Len())

	fake.fail("POST /v1/describejobdefinitions", http.StatusForbidden, `{"__type": "AccessDeniedException", "message": "denied"}`)
	resources, err = collectFakeResources(t, enumerate)
	require.NoError(t, err)
	assert.Empty(t, resources)
	assert.Equal(t, 1, skipReport.Len(), "a denied call is reported, not fatal")
}
