package escalation

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Terraform configures a resource with count or for_each once, but plans each of
// its instances under an own address. The same applies to modules.
func TestTerraformPlanRepeatedResources(t *testing.T) {
	const boundary = "arn:aws:iam::111111111111:policy/boundary"
	convert := func(t *testing.T, modulePath, userIndex, reference string) (*CollectionSnapshot, error) {
		t.Helper()
		planned := `{"resources":[
			{"address":"` + modulePath + `aws_iam_policy.b","type":"aws_iam_policy","values":{"name":"boundary","policy":"{\"Statement\":[]}"}},
			{"address":"` + modulePath + `aws_iam_user.u` + userIndex + `","type":"aws_iam_user","values":{"name":"ana"}}]}`
		configured := `{"resources":[
			{"address":"aws_iam_policy.b","type":"aws_iam_policy"},
			{"address":"aws_iam_user.u","type":"aws_iam_user","expressions":{"permissions_boundary":{"references":[` + reference + `]}}}]}`
		if modulePath != "" {
			planned = `{"child_modules":[` + planned + `]}`
			configured = `{"module_calls":{"team":{"module":` + configured + `}}}`
		}
		snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2","planned_values":{"root_module":`+planned+`},"configuration":{"root_module":`+configured+`}}`),
			TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
		require.NoError(t, err)
		_, err = snapshot.Assemble()
		return snapshot, err
	}

	ofThePlan := `"aws_iam_policy.b.arn","aws_iam_policy.b"`
	for name, tc := range map[string]struct{ modulePath, userIndex string }{
		"single":            {"", ""},
		"count":             {"", "[0]"},
		"for_each":          {"", `[\"ana\"]`},
		"key with brackets": {"", `[\"a].b[\\\"c\"]`},
		"module":            {"module.team.", ""},
		"module for_each":   {`module.team[\"x.y\"].`, `[\"ana\"]`},
		"module with count": {"module.team[1].", "[0]"},
	} {
		t.Run(name, func(t *testing.T) {
			snapshot, err := convert(t, tc.modulePath, tc.userIndex, ofThePlan)
			require.NoError(t, err)
			user, ok := snapshot.GAAD.Users.Get("arn:aws:iam::111111111111:user/ana")
			require.True(t, ok)
			assert.Equal(t, boundary, user.PermissionsBoundary.PolicyArn)

			_, err = convert(t, tc.modulePath, tc.userIndex, `"var.boundary"`)
			address := strings.ReplaceAll(strings.ReplaceAll(tc.modulePath+"aws_iam_user.u"+tc.userIndex, `\"`, `"`), `\\`, `\`)
			assert.ErrorContains(t, err, address+".permissions_boundary:")
		})
	}
}
