package serve

import (
	"bytes"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A boundary that was not read may deny what the identity policies allow.
func TestServe_UnreadBoundary(t *testing.T) {
	const (
		account  = "111111111111"
		unread   = "arn:aws:iam::111111111111:policy/unread"
		readable = "arn:aws:iam::111111111111:policy/readable"
	)
	everything := types.PolicyStatementList{{Effect: "Allow", Action: types.NewDynaString([]string{"*"}), Resource: types.NewDynaString([]string{"*"})}}
	inline := []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: &everything}}}
	role := func(name, boundary string) types.RoleDetail {
		return types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/" + name, RoleName: name, RolePolicyList: inline,
			PermissionsBoundary: types.ManagedPolicy{PolicyArn: boundary}}
	}
	gaad := types.NewAuthorizationAccountDetails(account,
		[]types.UserDetail{{Arn: "arn:aws:iam::111111111111:user/u", UserName: "u", UserPolicyList: inline, PermissionsBoundary: types.ManagedPolicy{PolicyArn: unread}}},
		nil, []types.RoleDetail{role("unread", unread), role("readable", readable), role("none", "")},
		[]types.ManagedPolicyDetail{{Arn: readable, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: &everything}}}}})
	handler := NewHandler(iam.NewPolicyEvaluator(iam.NewPolicyData(gaad, nil, nil, nil)), NewGaadState(gaad, nil))

	for principal, want := range map[string]string{"user/u": unread, "role/unread": unread, "role/readable": "", "role/none": ""} {
		t.Run(principal, func(t *testing.T) {
			triple := `{"actor":"arn:aws:iam::111111111111:` + principal + `","action":"iam:GetRole","resource":"arn:aws:iam::111111111111:role/none"}`
			var out bytes.Buffer
			require.NoError(t, handler.Serve(strings.NewReader(
				`{"id":1,"method":"check_specific","params":`+triple+"}\n"+
					`{"id":2,"method":"verify_pairs","params":{"pairs":[`+triple+"]}}\n"), &out))

			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			require.Len(t, lines, 2)
			for _, line := range lines {
				assert.Contains(t, line, `"allowed":true`)
				if want == "" {
					assert.NotContains(t, line, "unread_boundary")
				} else {
					assert.Contains(t, line, `"unread_boundary":"`+want+`"`)
				}
			}
		})
	}
}
