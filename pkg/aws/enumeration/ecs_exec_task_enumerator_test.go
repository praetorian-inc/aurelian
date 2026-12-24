package enumeration

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestECSExecTaskEnumerator(t *testing.T) {
	const (
		ecsARN  = "arn:aws:ecs:us-east-1:123456789012:"
		taskARN = ecsARN + "task/web/"
		denied  = `{"__type": "AccessDeniedException", "message": "denied"}`
	)
	fake := newFakeAWS(t)
	fake.reply("ListClusters", `{"clusterArns": ["`+ecsARN+`cluster/web", "`+ecsARN+`cluster/denied", "`+ecsARN+`cluster/empty"]}`)
	fake.on("ListTasks", func(body string) fakeAWSResponse {
		switch {
		case strings.Contains(body, "cluster/denied"):
			return fakeAWSResponse{http.StatusBadRequest, denied}
		case strings.Contains(body, "cluster/empty"):
			return fakeAWSResponse{http.StatusOK, `{"taskArns": []}`}
		case strings.Contains(body, "page2"):
			return fakeAWSResponse{http.StatusOK, `{"taskArns": ["` + taskARN + `b"]}`}
		}
		return fakeAWSResponse{http.StatusOK, `{"taskArns": ["` + taskARN + `a"], "nextToken": "page2"}`}
	})
	fake.on("DescribeTasks", func(body string) fakeAWSResponse {
		task := func(id, definition, more string) string {
			return `{"taskArn": "` + taskARN + id + `", "clusterArn": "` + ecsARN + `cluster/web", "taskDefinitionArn": "` + definition + `"` + more + `}`
		}
		if strings.Contains(body, taskARN+"b") {
			return fakeAWSResponse{http.StatusOK, `{"tasks": [` + task("b", "app:1", `, "enableExecuteCommand": true`) + `]}`}
		}
		return fakeAWSResponse{http.StatusOK, `{"tasks": [` + strings.Join([]string{
			task("a", "app:1", `, "enableExecuteCommand": true, "containers": [{"managedAgents": [{"name": "ExecuteCommandAgent", "lastStatus": "RUNNING"}]}]`),
			task("off", "app:1", ``),
			task("override", "app:1", `, "enableExecuteCommand": true, "overrides": {"taskRoleArn": "arn:role/Override"}`),
			task("unknown", "denied:1", `, "enableExecuteCommand": true`),
		}, ",") + `]}`}
	})
	fake.on("DescribeTaskDefinition", func(body string) fakeAWSResponse {
		if strings.Contains(body, "denied:1") {
			return fakeAWSResponse{http.StatusBadRequest, denied}
		}
		return fakeAWSResponse{http.StatusOK, `{"taskDefinition": {"taskRoleArn": "arn:role/App"}}`}
	})
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")

	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewECSExecTaskEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	})
	require.NoError(t, err)

	roles, agents := map[string]any{}, map[string]any{}
	for _, r := range resources {
		assert.Equal(t, "AWS::ECS::Task", r.ResourceType)
		assert.Equal(t, fakeAccountID, r.AccountRef)
		roles[r.ARN] = r.Properties["TaskRoleArn"]
		agents[r.ARN] = r.Properties["ExecAgentStatus"]
	}
	assert.Equal(t, map[string]any{
		taskARN + "a":        "arn:role/App",
		taskARN + "b":        "arn:role/App",
		taskARN + "override": "arn:role/Override",
		taskARN + "unknown":  "",
	}, roles)
	assert.Equal(t, map[string]any{taskARN + "a": "RUNNING", taskARN + "b": "", taskARN + "override": "", taskARN + "unknown": ""}, agents)
	assert.Len(t, fake.requests("DescribeTaskDefinition"), 2, "one lookup per task definition")
	assert.Equal(t, 2, skipReport.Len(), "denied calls are reported, not fatal")
}

func TestExecAgentStatus(t *testing.T) {
	container := func(statuses ...string) ecstypes.Container {
		c := ecstypes.Container{}
		for _, status := range statuses {
			agent := ecstypes.ManagedAgent{Name: ecstypes.ManagedAgentNameExecuteCommandAgent}
			if status != "" {
				agent.LastStatus = aws.String(status)
			}
			c.ManagedAgents = append(c.ManagedAgents, agent)
		}
		return c
	}
	tests := map[string]struct {
		containers []ecstypes.Container
		want       string
	}{
		"runs in one container":  {[]ecstypes.Container{container("STOPPED"), container("PENDING"), container("RUNNING")}, "RUNNING"},
		"starts in one":          {[]ecstypes.Container{container("STOPPED"), container("PENDING")}, "PENDING"},
		"stopped in all":         {[]ecstypes.Container{container("STOPPED"), container("STOPPED")}, "STOPPED"},
		"unknown in one":         {[]ecstypes.Container{container("STOPPED"), container("")}, ""},
		"not reported for one":   {[]ecstypes.Container{container("STOPPED"), container()}, ""},
		"no containers reported": {nil, ""},
		"another agent": {[]ecstypes.Container{{ManagedAgents: []ecstypes.ManagedAgent{
			{Name: "Other", LastStatus: aws.String("RUNNING")},
		}}}, ""},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, execAgentStatus(tc.containers))
		})
	}
}
