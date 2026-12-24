package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A principal whose boundary was not read must not look as if it had none: the
// boundary may block everything that the identity policies allow.
func TestAssemble_UnreadBoundary(t *testing.T) {
	const (
		account  = "111111111111"
		unread   = "arn:aws:iam::111111111111:policy/unread"
		noText   = "arn:aws:iam::111111111111:policy/no-default-version"
		readable = "arn:aws:iam::111111111111:policy/readable"
	)
	everything := types.PolicyStatementList{statement("Allow", "*")}
	inline := []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: &everything}}}
	boundary := func(arn string) types.ManagedPolicy { return types.ManagedPolicy{PolicyArn: arn} }
	role := func(name, boundaryARN string) types.RoleDetail {
		return types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/" + name, RoleName: name, RolePolicyList: inline, PermissionsBoundary: boundary(boundaryARN)}
	}
	gaad := types.NewAuthorizationAccountDetails(account,
		[]types.UserDetail{{Arn: "arn:aws:iam::111111111111:user/unread", UserName: "unread", UserPolicyList: inline, PermissionsBoundary: boundary(unread)}},
		nil,
		[]types.RoleDetail{role("unread", unread), role("no-text", noText), role("readable", readable), role("none", "")},
		[]types.ManagedPolicyDetail{
			{Arn: noText, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1"}}},
			{Arn: readable, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: &everything}}}},
		})

	m, err := Assemble(AssembleInput{GAAD: gaad, Resources: store.NewMap[output.AWSResource](), Coverage: NewCoverageTracker()})
	require.NoError(t, err)

	limit := func(arn string) []PolicyStatement {
		return []PolicyStatement{{Effect: "Allow", Action: "*", Resource: "*", Source: "boundary:" + arn,
			Conditions: []Condition{{Key: "content of the permissions boundary", Operator: "Unknown", Values: []string{arn}}}}}
	}
	want := map[string]struct {
		admin    bool
		boundary []PolicyStatement
	}{
		"arn:aws:iam::111111111111:user/unread":   {false, limit(unread)},
		"arn:aws:iam::111111111111:role/unread":   {false, limit(unread)},
		"arn:aws:iam::111111111111:role/no-text":  {false, limit(noText)},
		"arn:aws:iam::111111111111:role/readable": {true, []PolicyStatement{{Effect: "Allow", Action: "*", Resource: "*", Source: "boundary:" + readable}}},
		"arn:aws:iam::111111111111:role/none":     {true, nil},
	}
	admins := map[string]bool{}
	for _, p := range m.Principals {
		admins[p.ARN] = p.IsAdmin
	}
	statements := map[string][]PolicyStatement{}
	for _, e := range m.PermissionSource.Entries {
		statements[e.Principal] = e.EffectiveStatements
	}
	for arn, w := range want {
		assert.Equal(t, w.admin, admins[arn], "is_admin of %s", arn)
		require.NotEmpty(t, statements[arn], arn)
		assert.ElementsMatch(t, w.boundary, statements[arn][1:], "boundary of %s", arn)
	}

	// One error for each boundary, not for each principal that has it.
	require.Len(t, m.CollectionErrors, 2)
	for i, arn := range []string{noText, unread} {
		assert.Equal(t, "iam_gaad", m.CollectionErrors[i].Source)
		assert.Equal(t, account, m.CollectionErrors[i].Account)
		assert.Contains(t, m.CollectionErrors[i].Error, arn)
	}
}
