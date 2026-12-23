package enumeration

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodeDeployDeploymentGroupEnumerator(t *testing.T) {
	denied := fakeAWSResponse{http.StatusBadRequest, jsonError("AccessDeniedException")}
	fake := newFakeAWS(t)
	fake.reply("ListApplications", `{"applications": ["app", "denied"]}`)
	fake.on("ListDeploymentGroups", func(body string) fakeAWSResponse {
		if strings.Contains(body, "denied") {
			return denied
		}
		return fakeAWSResponse{http.StatusOK, `{"applicationName": "app", "deploymentGroups": ["any"]}`}
	})
	group := func(name, more string) string {
		return `{"applicationName": "app", "deploymentGroupName": "` + name + `", "computePlatform": "Server"` + more + `}`
	}
	fake.reply("BatchGetDeploymentGroups", `{"deploymentGroupsInfo": [`+strings.Join([]string{
		group("any-tag-of-a-group", `, "ec2TagSet": {"ec2TagSetList": [[
			{"Key": "env", "Value": "prod", "Type": "KEY_AND_VALUE"}, {"Key": "canary", "Type": "KEY_ONLY"}]]}`),
		group("all-tag-groups", `, "ec2TagSet": {"ec2TagSetList": [
			[{"Key": "env", "Value": "prod", "Type": "KEY_AND_VALUE"}], [{"Value": "web", "Type": "VALUE_ONLY"}]]}`),
		group("tag-filters", `, "lastSuccessfulDeployment": {"deploymentId": "d-1", "status": "Succeeded"}, "ec2TagFilters": [{"Key": "env", "Value": "dev", "Type": "KEY_AND_VALUE"}]`),
		group("scaling-group-and-tag", `, "autoScalingGroups": [{"name": "fleet"}], "ec2TagFilters": [{"Key": "canary", "Type": "KEY_ONLY"}]`),
		group("nothing-selected", `, "lastAttemptedDeployment": {"deploymentId": "d-2", "status": "Failed"}`),
		`{"applicationName": "app", "deploymentGroupName": "lambda", "computePlatform": "Lambda"}`,
	}, ",")+`]}`)
	instanceIn := func(state, id string, tags ...string) string {
		xml := "<item><instanceId>" + id + "</instanceId><instanceState><name>" + state + "</name></instanceState><tagSet>"
		for i := 0; i < len(tags); i += 2 {
			xml += "<item><key>" + tags[i] + "</key><value>" + tags[i+1] + "</value></item>"
		}
		return xml + "</tagSet></item>"
	}
	instance := func(id string, tags ...string) string { return instanceIn("running", id, tags...) }
	fake.reply("DescribeInstances", `<DescribeInstancesResponse><reservationSet><item><instancesSet>`+
		instance("i-web", "env", "prod", "role", "web")+
		instance("i-db", "env", "prod", "role", "db")+
		instance("i-canary", "env", "dev", "canary", "")+
		instance("i-fleet", "aws:autoscaling:groupName", "fleet")+
		instance("i-other", "aws:autoscaling:groupName", "other")+
		instanceIn("stopped", "i-stopped", "env", "dev")+
		instanceIn("stopping", "i-stopping", "env", "dev")+
		instanceIn("pending", "i-pending", "env", "dev")+
		instanceIn("stopped", "i-stopped-other", "env", "test")+
		`</instancesSet></item></reservationSet></DescribeInstancesResponse>`)
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")

	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewCodeDeployDeploymentGroupEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	})
	require.NoError(t, err)

	targets, notRunning := map[string][]string{}, map[string][]string{}
	var deployed []string
	for _, r := range resources {
		assert.Equal(t, "AWS::CodeDeploy::DeploymentGroup", r.ResourceType)
		name := strings.TrimPrefix(r.ARN, "arn:aws:codedeploy:us-east-1:123456789012:deploymentgroup:app/")
		if r.Properties["HasSuccessfulDeployment"] == true {
			deployed = append(deployed, name)
		}
		for _, arn := range r.Properties["TargetInstances"].([]string) {
			targets[name] = append(targets[name], strings.TrimPrefix(arn, "arn:aws:ec2:us-east-1:123456789012:instance/"))
		}
		for _, arn := range r.Properties["TargetInstancesNotRunning"].([]string) {
			notRunning[name] = append(notRunning[name], strings.TrimPrefix(arn, "arn:aws:ec2:us-east-1:123456789012:instance/"))
		}
	}
	assert.Len(t, resources, 5, "Lambda deployments run no scripts on instances")
	assert.Equal(t, map[string][]string{
		"any-tag-of-a-group":    {"i-web", "i-db", "i-canary"},
		"all-tag-groups":        {"i-web"},
		"tag-filters":           {"i-canary"},
		"scaling-group-and-tag": {"i-canary", "i-fleet"},
	}, targets)
	assert.Equal(t, map[string][]string{"tag-filters": {"i-stopped", "i-stopping", "i-pending"}}, notRunning)
	assert.Equal(t, []string{"tag-filters"}, deployed)
	assert.Len(t, fake.requests("DescribeInstances"), 1, "instances are listed once per region")
	assert.NotContains(t, fake.requests("DescribeInstances")[0], "terminated", "a terminated instance never starts again")
	assert.NotContains(t, fake.requests("DescribeInstances")[0], "shutting-down")
	for _, state := range []string{"running", "pending", "stopping", "stopped"} {
		assert.Contains(t, fake.requests("DescribeInstances")[0], "="+state)
	}
	assert.Equal(t, 1, skipReport.Len(), "the denied application is reported, not fatal")
}

func TestCodeDeployWarnsIfInstancesCannotBeListed(t *testing.T) {
	var log bytes.Buffer
	restore := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(restore) })

	fake := newFakeAWS(t)
	fake.reply("ListApplications", `{"applications": ["app"]}`)
	fake.reply("ListDeploymentGroups", `{"applicationName": "app", "deploymentGroups": ["group"]}`)
	fake.reply("BatchGetDeploymentGroups", `{"deploymentGroupsInfo": [{"applicationName": "app", "deploymentGroupName": "group", "computePlatform": "Server"}]}`)
	fake.fail("DescribeInstances", http.StatusForbidden, `<Response><Errors><Error><Code>UnauthorizedOperation</Code></Error></Errors></Response>`)
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")

	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewCodeDeployDeploymentGroupEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	})
	require.NoError(t, err)
	assert.Len(t, resources, 1)
	assert.Equal(t, 1, skipReport.Len())
	assert.Contains(t, log.String(), "targets of CodeDeploy deployment groups are missing")
}
