package escalation

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerraformPlanCodeInterpreter(t *testing.T) {
	const (
		role = "arn:aws:iam::111111111111:role/interpreter"
		tag  = `"tags":{"aurelian:simulated-code-interpreter-id":"calc-a1B2c3D4e5"}`
	)
	convert := func(t *testing.T, values, expressions string) (*Model, error) {
		t.Helper()
		snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
			"planned_values":{"root_module":{"resources":[
				{"address":"aws_bedrockagentcore_code_interpreter.c","type":"aws_bedrockagentcore_code_interpreter","values":{"name":"calc",`+values+`}},
				{"address":"aws_iam_role.r","type":"aws_iam_role","values":{"name":"interpreter","assume_role_policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Principal\":{\"Service\":\"bedrock-agentcore.amazonaws.com\"}}]}"}}]}},
			"configuration":{"root_module":{"resources":[
				{"address":"aws_bedrockagentcore_code_interpreter.c","type":"aws_bedrockagentcore_code_interpreter","expressions":{`+expressions+`}}]}}}`),
			TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
		require.NoError(t, err)
		return snapshot.Assemble()
	}

	for name, tc := range map[string]struct {
		values, expressions, wantID string
		wantRole                    bool
	}{
		"role ARN":             {tag + `,"execution_role_arn":"` + role + `"`, "", "calc-a1B2c3D4e5", true},
		"role of the plan":     {tag, `"execution_role_arn":{"references":["aws_iam_role.r.arn","aws_iam_role.r"]}`, "calc-a1B2c3D4e5", true},
		"no role":              {tag + `,"execution_role_arn":null`, "", "calc-a1B2c3D4e5", false},
		"existing interpreter": {`"code_interpreter_id":"calc-f6G7h8I9j0","execution_role_arn":"` + role + `"`, "", "calc-f6G7h8I9j0", true},
	} {
		t.Run(name, func(t *testing.T) {
			model, err := convert(t, tc.values, tc.expressions)
			require.NoError(t, err)
			arn := "arn:aws:bedrock-agentcore:us-east-1:111111111111:code-interpreter-custom/" + tc.wantID
			var got []StructuralFact
			for _, fact := range model.StructuralFacts {
				if fact.Type == FactBedrockInterpreterRole {
					got = append(got, fact)
				}
			}
			if tc.wantRole {
				assert.Equal(t, []StructuralFact{{Type: FactBedrockInterpreterRole, From: arn, To: role, Confidence: 1}}, got)
			} else {
				assert.Empty(t, got)
			}
		})
	}

	_, err := convert(t, `"execution_role_arn":"`+role+`"`, "")
	assert.ErrorContains(t, err, "aws_bedrockagentcore_code_interpreter.c.code_interpreter_id:")
	_, err = convert(t, tag, `"execution_role_arn":{"references":["var.role"]}`)
	assert.ErrorContains(t, err, "aws_bedrockagentcore_code_interpreter.c.execution_role_arn:")
}
