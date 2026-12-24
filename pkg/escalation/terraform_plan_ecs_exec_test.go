package escalation

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerraformPlanECSExec(t *testing.T) {
	const (
		ecs        = "arn:aws:ecs:us-east-1:111111111111:"
		taskRole   = "arn:aws:iam::111111111111:role/task"
		exec       = `"enable_execute_command":true`
		tag        = `"tags":{"aurelian:simulated-task-id":"0123456789abcdef0123456789abcdef"}`
		one        = `"desired_count":1`
		cluster    = `"cluster":"` + ecs + `cluster/web"`
		definition = `"task_definition":"app:1"`
		taskID     = "/0123456789abcdef0123456789abcdef"
	)
	convert := func(t *testing.T, service []string, expressions string) (*Model, error) {
		t.Helper()
		snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
			"planned_values":{"root_module":{"resources":[
				{"address":"aws_iam_role.task","type":"aws_iam_role","values":{"name":"task","assume_role_policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Principal\":{\"Service\":\"ecs-tasks.amazonaws.com\"}}]}"}},
				{"address":"aws_iam_role_policy.task","type":"aws_iam_role_policy","values":{"name":"exec","role":"task","policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"ssmmessages:*\",\"Resource\":\"*\"}]}"}},
				{"address":"aws_ecs_service.s","type":"aws_ecs_service","values":{`+strings.Join(service, ",")+`}},
				{"address":"aws_ecs_cluster.web","type":"aws_ecs_cluster","values":{"name":"web"}},
				{"address":"aws_ecs_task_definition.app[0]","type":"aws_ecs_task_definition","values":{"family":"app","task_role_arn":"`+taskRole+`"}},
				{"address":"aws_ecs_task_definition.plain","type":"aws_ecs_task_definition","values":{"family":"plain","task_role_arn":null}}]}},
			"configuration":{"root_module":{"resources":[{"address":"aws_ecs_service.s","type":"aws_ecs_service","expressions":{`+expressions+`}}]}}}`),
			TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
		require.NoError(t, err)
		return snapshot.Assemble()
	}
	facts := func(clusterName string) []StructuralFact {
		task := ecs + "task/" + clusterName + taskID
		return []StructuralFact{
			{Type: FactECSExecTaskRole, From: task, To: taskRole},
			{Type: FactECSTaskCluster, From: task, To: ecs + "cluster/" + clusterName},
		}
	}
	fields := func(f ...string) []string { return f }

	for name, tc := range map[string]struct {
		service     []string
		expressions string
		want        []StructuralFact
	}{
		"cluster ARN and revision": {fields(exec, tag, one, cluster, definition), "", facts("web")},
		"cluster name and family":  {fields(exec, tag, one, `"cluster":"web"`, `"task_definition":"app"`), "", facts("web")},
		"references": {fields(exec, tag, one),
			`"cluster":{"references":["aws_ecs_cluster.web.id","aws_ecs_cluster.web"]},
			 "task_definition":{"references":["aws_ecs_task_definition.app[0].arn","aws_ecs_task_definition.app[0]","aws_ecs_task_definition.app"]}`, facts("web")},
		"default cluster":        {fields(exec, tag, one, definition), "", facts("default")},
		"one task per instance":  {fields(exec, tag, `"desired_count":null,"scheduling_strategy":"DAEMON"`, cluster, definition), "", facts("web")},
		"ECS Exec off":           {fields(`"enable_execute_command":false`, tag, one, cluster, definition), "", nil},
		"no tasks":               {fields(exec, tag, `"desired_count":0`, cluster, definition), "", nil},
		"no tasks by default":    {fields(exec, tag, `"desired_count":null,"scheduling_strategy":"REPLICA"`, cluster, definition), "", nil},
		"definition has no role": {fields(exec, tag, one, cluster, `"task_definition":"plain:1"`), "", facts("web")[1:]}, // only its cluster
	} {
		t.Run(name, func(t *testing.T) {
			model, err := convert(t, tc.service, tc.expressions)
			require.NoError(t, err)
			var got []StructuralFact
			for _, fact := range model.StructuralFacts {
				if fact.Type == FactECSExecTaskRole || fact.Type == FactECSTaskCluster {
					assert.Positive(t, fact.Confidence)
					fact.Confidence = 0 // how sure it is that the agent runs is tested elsewhere
					got = append(got, fact)
				}
			}
			assert.ElementsMatch(t, tc.want, got)
		})
	}

	t.Run("region of the service", func(t *testing.T) {
		model, err := convert(t, fields(exec, tag, one, `"region":"eu-west-1"`, `"cluster":"web"`, definition), "")
		require.NoError(t, err)
		task := "arn:aws:ecs:eu-west-1:111111111111:task/web" + taskID
		var got []string
		for _, fact := range model.StructuralFacts {
			if fact.From == task {
				got = append(got, fact.To)
			}
		}
		assert.ElementsMatch(t, []string{taskRole, "arn:aws:ecs:eu-west-1:111111111111:cluster/web"}, got)
	})

	for name, tc := range map[string]struct {
		service     []string
		expressions string
		field       string
	}{
		"task ID":                    {fields(exec, one, cluster, definition), "", "id"},
		"ECS Exec setting":           {fields(tag, one, cluster, definition), "", "enable_execute_command"},
		"number of tasks":            {fields(exec, tag, cluster, definition), "", "desired_count"},
		"cluster":                    {fields(exec, tag, one, definition), `"cluster":{"references":["var.cluster"]}`, "cluster"},
		"task definition":            {fields(exec, tag, one, cluster), `"task_definition":{"references":["var.definition"]}`, "task_definition"},
		"region":                     {fields(exec, tag, one, cluster, definition), `"region":{"references":["terraform_data.r.output","terraform_data.r"]}`, "region"},
		"definition not in the plan": {fields(exec, tag, one, cluster, `"task_definition":"other:4"`), "", "task_definition"},
	} {
		t.Run("unknown "+name, func(t *testing.T) {
			_, err := convert(t, tc.service, tc.expressions)
			assert.ErrorContains(t, err, "aws_ecs_service.s."+tc.field+":")
		})
	}
}
