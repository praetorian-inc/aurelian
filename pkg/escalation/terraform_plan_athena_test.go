package escalation

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func athenaPlanModel(t *testing.T, name, configuration, expressions string) (*Model, error) {
	t.Helper()
	role := func(name, service string) string {
		return `{"address":"aws_iam_role.` + name + `","type":"aws_iam_role","values":{"name":"` + name + `","assume_role_policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Principal\":{\"Service\":\"` + service + `\"}}]}"}}`
	}
	snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
		"planned_values":{"root_module":{"resources":[
			`+role("spark", "athena.amazonaws.com")+`,`+role("lambda", "lambda.amazonaws.com")+`,
			{"address":"aws_athena_workgroup.w","type":"aws_athena_workgroup","values":{`+name+`"state":"ENABLED"`+configuration+`}}]}},
		"configuration":{"root_module":{"resources":[
			{"address":"aws_athena_workgroup.w","type":"aws_athena_workgroup","expressions":{`+expressions+`}}]}}}`),
		TerraformPlanOptions{AccountID: "111111111111", Region: "eu-west-1"})
	require.NoError(t, err)
	return snapshot.Assemble()
}

func TestTerraformPlanAthenaWorkgroup(t *testing.T) {
	const (
		arn     = "arn:aws:athena:eu-west-1:111111111111:workgroup/spark"
		name    = `"name":"spark",`
		role    = `"execution_role":"arn:aws:iam::111111111111:role/spark"`
		engine  = `"engine_version":[{"selected_engine_version":"PySpark engine version 3"}]`
		roleRef = `"configuration":[{"execution_role":{"references":["aws_iam_role.spark.arn","aws_iam_role.spark"]}}]`
	)
	block := func(fields ...string) string { return `,"configuration":[{` + strings.Join(fields, ",") + `}]` }

	for label, tc := range map[string]struct {
		configuration, expressions string
		wantRole                   bool
	}{
		"Spark role":                        {block(role, engine), "", true},
		"Spark Connect version":             {block(role, `"engine_version":[{"selected_engine_version":"Apache Spark version 3.5"}]`), "", true},
		"reference to a role of the plan":   {block(engine), roleRef, true},
		"role does not trust Athena":        {block(`"execution_role":"arn:aws:iam::111111111111:role/lambda"`, engine), "", false},
		"SQL engine":                        {block(role, `"engine_version":[{"selected_engine_version":"Athena engine version 3"}]`), "", false},
		"default engine runs SQL":           {block(role), "", false},
		"no role":                           {block(`"execution_role":null`, engine), "", false},
		"reference that the plan sets null": {block(`"execution_role":null`, engine), roleRef, false},
		"no configuration":                  {`,"configuration":[]`, "", false},
	} {
		t.Run(label, func(t *testing.T) {
			model, err := athenaPlanModel(t, name, tc.configuration, tc.expressions)
			require.NoError(t, err)
			assert.Equal(t, []Resource{{ARN: arn, Type: ResourceTypeAthenaWorkgroup, Account: "111111111111"}}, model.Resources)
			fact := StructuralFact{Type: FactAthenaWorkgroupRole, From: arn, To: "arn:aws:iam::111111111111:role/spark", Confidence: 1}
			if tc.wantRole {
				assert.Contains(t, model.StructuralFacts, fact)
				return
			}
			for _, f := range model.StructuralFacts {
				assert.NotEqual(t, FactAthenaWorkgroupRole, f.Type)
			}
		})
	}

	for label, tc := range map[string]struct{ name, configuration, expressions, field string }{
		"name":          {"", block(role, engine), "", "name"},
		"role":          {name, block(engine), `"configuration":[{"execution_role":{"references":["var.role"]}}]`, "execution_role"},
		"engine":        {name, block(role, `"engine_version":[{}]`), `"configuration":[{"engine_version":[{"selected_engine_version":{"references":["terraform_data.v.output"]}}]}]`, "engine_version"},
		"engine block":  {name, block(role), `"configuration":[{"engine_version":[{"selected_engine_version":{"references":["each.value"]}}]}]`, "engine_version"},
		"configuration": {name, "", `"configuration":[{"execution_role":{"references":["each.value"]}}]`, "configuration"},
	} {
		t.Run("unknown "+label, func(t *testing.T) {
			_, err := athenaPlanModel(t, tc.name, tc.configuration, tc.expressions)
			require.ErrorContains(t, err, "aws_athena_workgroup.w")
			assert.ErrorContains(t, err, tc.field)
		})
	}
}
