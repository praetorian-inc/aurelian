package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A boundary that was not read may block everything that the identity policies
// allow. The model says so, but does not hide a likely administrator. Only a boundary
// that was read takes administrator access away.
func TestAssemble_UnreadBoundary(t *testing.T) {
	const (
		account  = "111111111111"
		unread   = "arn:aws:iam::111111111111:policy/unread"
		noText   = "arn:aws:iam::111111111111:policy/no-default-version"
		readable = "arn:aws:iam::111111111111:policy/readable"
		narrow   = "arn:aws:iam::111111111111:policy/narrow"
	)
	everything := types.PolicyStatementList{statement("Allow", "*")}
	reading := types.PolicyStatementList{statement("Allow", "s3:GetObject")}
	inline := []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: &everything}}}
	boundary := func(arn string) types.ManagedPolicy { return types.ManagedPolicy{PolicyArn: arn} }
	role := func(name, boundaryARN string) types.RoleDetail {
		return types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/" + name, RoleName: name, RolePolicyList: inline, PermissionsBoundary: boundary(boundaryARN)}
	}
	gaad := types.NewAuthorizationAccountDetails(account,
		[]types.UserDetail{{Arn: "arn:aws:iam::111111111111:user/unread", UserName: "unread", UserPolicyList: inline, PermissionsBoundary: boundary(unread)}},
		nil,
		[]types.RoleDetail{role("unread", unread), role("no-text", noText), role("readable", readable), role("narrow", narrow), role("none", "")},
		[]types.ManagedPolicyDetail{
			{Arn: noText, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1"}}},
			{Arn: readable, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: &everything}}}},
			{Arn: narrow, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: &reading}}}},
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
		"arn:aws:iam::111111111111:user/unread":   {true, limit(unread)},
		"arn:aws:iam::111111111111:role/unread":   {true, limit(unread)},
		"arn:aws:iam::111111111111:role/no-text":  {true, limit(noText)},
		"arn:aws:iam::111111111111:role/readable": {true, []PolicyStatement{{Effect: "Allow", Action: "*", Resource: "*", Source: "boundary:" + readable}}},
		"arn:aws:iam::111111111111:role/narrow":   {false, []PolicyStatement{{Effect: "Allow", Action: "s3:GetObject", Resource: "*", Source: "boundary:" + narrow}}},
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

func TestAssemble_UnreadBoundaryInEvaluatedTriples(t *testing.T) {
	const unread = "arn:aws:iam::111111111111:policy/unread"
	limited := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/limited", RoleName: "limited", PermissionsBoundary: types.ManagedPolicy{PolicyArn: unread}}
	free := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/free", RoleName: "free"}
	// No permission was found for these two.
	silentRole := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/silent", RoleName: "silent", PermissionsBoundary: limited.PermissionsBoundary}
	silentUser := types.UserDetail{Arn: "arn:aws:iam::111111111111:user/silent", UserName: "silent", PermissionsBoundary: limited.PermissionsBoundary}
	details := types.NewAuthorizationAccountDetails("111111111111", []types.UserDetail{silentUser, {Arn: "arn:aws:iam::111111111111:user/free", UserName: "free"}}, nil, []types.RoleDetail{limited, free, silentRole}, nil)
	condition := []Condition{unreadBoundaryCondition(unread)}
	silent := []EvaluatedTriple{
		{Principal: silentRole.Arn, Action: "*", Target: "*", Allowed: false, Conditions: condition},
		{Principal: silentUser.Arn, Action: "*", Target: "*", Allowed: false, Conditions: condition},
	}
	relationships := store.NewMap[output.AWSIAMRelationship]()
	for _, role := range []types.RoleDetail{limited, free} {
		relationships.Set(role.Arn, output.AWSIAMRelationship{
			Principal: output.AWSIAMResource{AWSResource: output.AWSResource{ARN: role.Arn}}, Action: "iam:PassRole", Resource: output.AWSResource{ARN: free.Arn}})
	}

	m, err := Assemble(AssembleInput{
		GAAD:      details,
		Resources: store.NewMap[output.AWSResource](), Relationships: relationships, PermissionFormat: "evaluated_triples",
	})
	require.NoError(t, err)

	assert.ElementsMatch(t, append(silent,
		EvaluatedTriple{Principal: limited.Arn, Action: "iam:PassRole", Target: free.Arn, Allowed: true, Conditions: condition},
		EvaluatedTriple{Principal: free.Arn, Action: "iam:PassRole", Target: free.Arn, Allowed: true},
	), m.PermissionSource.Triples)
	assert.Len(t, m.CollectionErrors, 1)

	none := collectEvaluatedTriples(store.NewMap[output.AWSIAMRelationship](), details)
	assert.Subset(t, none, silent)
	assert.Len(t, none, 3, "also for the role with a permission above")
}
