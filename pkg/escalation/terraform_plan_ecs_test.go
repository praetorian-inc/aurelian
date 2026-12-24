package escalation

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerraformPlanECSTaskDefinition(t *testing.T) {
	const (
		prefix  = "arn:aws:ecs:us-east-1:111111111111:task-definition/"
		role    = "arn:aws:iam::111111111111:role/task"
		literal = `"task_role_arn":"` + role + `"`
		roleRef = `"task_role_arn":{"references":["aws_iam_role.task.arn","aws_iam_role.task"]}`
		app     = "aws_ecs_task_definition.app"
	)
	definition := func(name, values string) string {
		return `,{"address":"aws_ecs_task_definition.` + name + `","type":"aws_ecs_task_definition","values":{` + values + `}}`
	}
	convert := func(t *testing.T, definitions, expressions, actions string) (*Model, error) {
		t.Helper()
		snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
			"planned_values":{"root_module":{"resources":[
				{"address":"aws_iam_role.task","type":"aws_iam_role","values":{"name":"task","assume_role_policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Principal\":{\"Service\":\"ecs-tasks.amazonaws.com\"}}]}"}}`+definitions+`]}},
			"resource_changes":[{"address":"`+app+`","change":{"actions":`+actions+`}}],
			"configuration":{"root_module":{"resources":[{"address":"`+app+`","type":"aws_ecs_task_definition","expressions":{`+expressions+`}}]}}}`),
			TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
		require.NoError(t, err)
		return snapshot.Assemble()
	}

	for name, tc := range map[string]struct {
		values, expressions, actions, arn string
		wantRole                          bool
	}{
		"new family starts at revision 1": {`"family":"app",` + literal, "", `["create"]`, prefix + "app:1", true},
		"reference to a role of the plan": {`"family":"app"`, roleRef, `["create"]`, prefix + "app:1", true},
		"no task role":                    {`"family":"app","task_role_arn":null`, "", `["create"]`, prefix + "app:1", false},
		"existing revision":               {`"family":"app","arn":"` + prefix + `app:7",` + literal, "", `["no-op"]`, prefix + "app:7", true},
	} {
		t.Run(name, func(t *testing.T) {
			model, err := convert(t, definition("app", tc.values), tc.expressions, tc.actions)
			require.NoError(t, err)
			assert.Equal(t, []Resource{{ARN: tc.arn, Type: ResourceTypeECSTask, Account: "111111111111"}}, model.Resources)
			var roles []StructuralFact
			for _, fact := range model.StructuralFacts {
				if fact.Type == FactECSTaskRole {
					roles = append(roles, fact)
				}
			}
			if tc.wantRole {
				assert.Equal(t, []StructuralFact{{Type: FactECSTaskRole, From: tc.arn, To: role, Confidence: 1}}, roles)
			} else {
				assert.Empty(t, roles)
			}
		})
	}

	for name, tc := range map[string]struct{ definitions, expressions, actions, field string }{
		"family":                        {definition("app", literal), "", `["create"]`, "family"},
		"role":                          {definition("app", `"family":"app"`), `"task_role_arn":{"references":["var.role"]}`, `["create"]`, "task_role_arn"},
		"revision after a replacement":  {definition("app", `"family":"app",`+literal), "", `["delete","create"]`, "arn"},
		"revision in a shared family":   {definition("app", `"family":"app",`+literal) + definition("other", `"family":"app","task_role_arn":null`), "", `["create"]`, "arn"},
		"revision beside a known older": {definition("app", `"family":"app",`+literal) + definition("other", `"family":"app","arn":"`+prefix+`app:3","task_role_arn":null`), "", `["create"]`, "arn"},
	} {
		t.Run("unknown "+name, func(t *testing.T) {
			_, err := convert(t, tc.definitions, tc.expressions, tc.actions)
			assert.ErrorContains(t, err, app+"."+tc.field)
		})
	}
}
