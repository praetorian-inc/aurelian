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

// Tasks on EC2 are linked to their instance, whose role they can also get.
func TestECSExecTaskEnumerator_ContainerInstances(t *testing.T) {
	const (
		cluster = "arn:aws:ecs:us-east-1:123456789012:cluster/web"
		taskARN = "arn:aws:ecs:us-east-1:123456789012:task/web/"
		hostARN = "arn:aws:ecs:us-east-1:123456789012:container-instance/web/"
		denied  = `{"__type": "AccessDeniedException", "message": "denied"}`
	)
	run := func(t *testing.T, instances fakeAWSResponse) (*fakeAWS, map[string]map[string]any, *SkipReport) {
		fake := newFakeAWS(t)
		fake.reply("ListClusters", `{"clusterArns": ["`+cluster+`"]}`)
		fake.reply("ListTasks", `{"taskArns": ["`+taskARN+`host"]}`)
		task := func(id, definition, more string) string {
			return `{"taskArn": "` + taskARN + id + `", "taskDefinitionArn": "` + definition + `", ` + more + `}`
		}
		fake.reply("DescribeTasks", `{"tasks": [`+strings.Join([]string{
			task("host", "host:1", `"enableExecuteCommand": true, "launchType": "EC2", "containerInstanceArn": "`+hostARN+`a"`),
			task("same", "unset:1", `"enableExecuteCommand": true, "launchType": "EC2", "containerInstanceArn": "`+hostARN+`a", "overrides": {"taskRoleArn": "arn:role/Override"}`),
			task("windows", "windows:1", `"enableExecuteCommand": true, "launchType": "EC2", "containerInstanceArn": "`+hostARN+`b"`),
			task("denied", "denied:1", `"enableExecuteCommand": true, "launchType": "EC2", "containerInstanceArn": "`+hostARN+`b"`),
			task("fargate", "host:1", `"enableExecuteCommand": true, "launchType": "FARGATE"`),
			task("off", "host:1", `"launchType": "EC2", "containerInstanceArn": "`+hostARN+`off"`),
		}, ",")+`]}`)
		fake.on("DescribeTaskDefinition", func(body string) fakeAWSResponse {
			switch {
			case strings.Contains(body, "host:1"):
				return fakeAWSResponse{http.StatusOK, `{"taskDefinition": {"networkMode": "host"}}`}
			case strings.Contains(body, "windows:1"):
				return fakeAWSResponse{http.StatusOK, `{"taskDefinition": {"runtimePlatform": {"operatingSystemFamily": "WINDOWS_SERVER_2022_CORE"}}}`}
			case strings.Contains(body, "denied:1"):
				return fakeAWSResponse{http.StatusBadRequest, denied}
			}
			return fakeAWSResponse{http.StatusOK, `{"taskDefinition": {}}`}
		})
		fake.on("DescribeContainerInstances", func(string) fakeAWSResponse { return instances })
		skipReport := NewSkipReport()
		provider := newFakeProvider(fake, "us-east-1")
		resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
			return NewECSExecTaskEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
		})
		require.NoError(t, err)
		tasks := map[string]map[string]any{}
		for _, r := range resources {
			tasks[strings.TrimPrefix(r.ARN, taskARN)] = r.Properties
		}
		return fake, tasks, skipReport
	}

	fake, tasks, skipReport := run(t, fakeAWSResponse{http.StatusOK, `{"containerInstances": [
		{"containerInstanceArn": "` + hostARN + `a", "ec2InstanceId": "i-a"},
		{"containerInstanceArn": "` + hostARN + `b", "ec2InstanceId": "i-b"}]}`})
	require.Len(t, tasks, 5)
	for id, want := range map[string][]any{ // instance, network mode, launch type, role not read
		"host":    {"i-a", "host", "EC2", false},
		"same":    {"i-a", "bridge", "EC2", false},
		"windows": {"i-b", "default", "EC2", false},
		"denied":  {"i-b", "", "EC2", true},
		"fargate": {"", "host", "FARGATE", false},
	} {
		p := tasks[id]
		assert.Equal(t, want, []any{p["InstanceId"], p["NetworkMode"], p["LaunchType"], p["TaskRoleUnread"]}, id)
	}
	assert.Equal(t, "arn:role/Override", tasks["same"]["TaskRoleArn"])
	calls := fake.requests("DescribeContainerInstances")
	require.Len(t, calls, 1, "one call for all instances")
	assert.Equal(t, 1, strings.Count(calls[0], hostARN+"a"), "each instance once")
	assert.NotContains(t, calls[0], hostARN+"off")
	assert.Equal(t, 1, skipReport.Len(), "only the denied task definition")

	_, tasks, skipReport = run(t, fakeAWSResponse{http.StatusBadRequest, denied})
	assert.Len(t, tasks, 5, "tasks are kept if their instances cannot be read")
	assert.Equal(t, "", tasks["host"]["InstanceId"])
	assert.Equal(t, 2, skipReport.Len(), "the denied call is reported")
}
