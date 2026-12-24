package escalation

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A plan marks the instance profile of a new instance as unknown even if it is
// null, because AWS computes the attribute. Only the configuration tells the
// difference: a value that depends on no resource is known.
func TestTerraformPlanInstanceWithoutProfile(t *testing.T) {
	const profile = `"references":["aws_iam_instance_profile.p.id","aws_iam_instance_profile.p"]`
	for name, tc := range map[string]struct {
		root              bool   // the instance is not in a module
		index             string // of the instance
		expression        string // of the profile
		forEach           string // of the instance
		call, callForEach string // of the module
		known             bool
	}{
		"literal null":                      {root: true, expression: `"constant_value":null`, known: true},
		"root variable":                     {root: true, expression: `"references":["var.profile"]`, known: true},
		"profile of the plan":               {root: true, expression: profile},
		"local value":                       {root: true, expression: `"references":["local.profile"]`},
		"variable or profile":               {root: true, expression: `"references":["var.on","aws_iam_instance_profile.p.id","aws_iam_instance_profile.p"]`},
		"module variable with its default":  {expression: `"references":["var.profile"]`, known: true},
		"module variable set to null":       {expression: `"references":["var.profile"]`, call: `"profile":{"constant_value":null}`, known: true},
		"module variable set to a profile":  {expression: `"references":["var.profile"]`, call: `"profile":{` + profile + `}`},
		"attribute of a module variable":    {expression: `"references":["var.node.profile","var.node"]`, call: `"node":{` + profile + `}`},
		"for_each over constants":           {index: `["a"]`, expression: `"references":["each.value"]`, forEach: `"references":["var.nodes"]`, call: `"nodes":{"constant_value":{"a":null}}`, known: true},
		"for_each over a profile":           {index: `["a"]`, expression: `"references":["each.value.profile","each.value"]`, forEach: `"references":["var.nodes"]`, call: `"nodes":{` + profile + `}`},
		"count":                             {index: "[0]", expression: `"references":["var.profiles","count.index"]`, known: true},
		"for_each of the module, constants": {expression: `"references":["var.profile"]`, call: `"profile":{"references":["each.value"]}`, callForEach: `"constant_value":{"a":null}`, known: true},
		"for_each of the module, a profile": {expression: `"references":["var.profile"]`, call: `"profile":{"references":["each.value"]}`, callForEach: profile},
	} {
		t.Run(name, func(t *testing.T) {
			prefix := "module.team."
			if tc.callForEach != "" {
				prefix = `module.team["a"].`
			}
			if tc.root {
				prefix = ""
			}
			address, err := json.Marshal(prefix + "aws_instance.i" + tc.index)
			require.NoError(t, err)
			planned := fmt.Sprintf(`{"resources":[
				{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}},
				{"address":%s,"type":"aws_instance","values":{"tags":{"aurelian:simulated-instance-id":"i-0123456789abcdef0"}}}]}`, address)
			resources := fmt.Sprintf(`{"resources":[{"address":"aws_instance.i","type":"aws_instance","expressions":{"iam_instance_profile":{%s}},"for_each_expression":{%s}}]}`, tc.expression, tc.forEach)
			configured := resources
			if !tc.root {
				configured = fmt.Sprintf(`{"module_calls":{"team":{"expressions":{%s},"for_each_expression":{%s},"module":%s}}}`, tc.call, tc.callForEach, resources)
			}
			snapshot, err := CollectionSnapshotFromTerraformPlan(fmt.Appendf(nil, `{"format_version":"1.2","planned_values":{"root_module":%s},"configuration":{"root_module":%s}}`, planned, configured),
				TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			_, err = snapshot.Assemble()
			if tc.known {
				require.NoError(t, err)
				require.Len(t, snapshot.Resources, 1)
				assert.NotContains(t, snapshot.Resources[0].Properties, "IamInstanceProfile")
			} else {
				assert.ErrorContains(t, err, ".iam_instance_profile:")
			}
		})
	}
}
