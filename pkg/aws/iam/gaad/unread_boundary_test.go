package gaad

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam/orgpolicies"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The edges of a principal stay if its boundary was not read, but they name it.
// This includes synthetic edges, such as the use of a function that does not exist yet.
func TestAnalyze_UnreadBoundary(t *testing.T) {
	const (
		unread   = "arn:aws:iam::111111111111:policy/unread"
		noText   = "arn:aws:iam::111111111111:policy/no-default-version"
		readable = "arn:aws:iam::111111111111:policy/readable"
	)
	allow := types.PolicyStatementList{{
		Effect: "Allow", Action: types.NewDynaString([]string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}), Resource: types.NewDynaString([]string{"*"}),
	}}
	inline := []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: &allow}}}
	user := func(name, boundary string) types.UserDetail {
		return types.UserDetail{Arn: "arn:aws:iam::111111111111:user/" + name, UserName: name, UserPolicyList: inline, PermissionsBoundary: types.ManagedPolicy{PolicyArn: boundary}}
	}
	target := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/target", RoleName: "target"}
	limited := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/limited", RoleName: "limited", RolePolicyList: inline, PermissionsBoundary: types.ManagedPolicy{PolicyArn: unread}}
	gaad := types.NewAuthorizationAccountDetails("111111111111",
		[]types.UserDetail{user("unread", unread), user("no-text", noText), user("readable", readable), user("none", "")}, nil,
		[]types.RoleDetail{target, limited},
		[]types.ManagedPolicyDetail{
			{Arn: noText, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1"}}},
			{Arn: readable, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: &allow}}}},
		})

	resources := store.NewMap[output.AWSResource]()
	results, err := NewGaadAnalyzerWithActions([]string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}).Analyze(gaad, orgpolicies.NewDefaultOrgPolicies(), resources)
	require.NoError(t, err)

	got := make(map[string]map[string]string) // boundary by principal and action
	for _, rel := range collectRelationships(results) {
		if got[rel.Principal.ARN] == nil {
			got[rel.Principal.ARN] = make(map[string]string)
		}
		got[rel.Principal.ARN][rel.Action] = rel.UnreadBoundary
	}
	want := make(map[string]map[string]string)
	for principal, boundary := range map[string]string{"user/unread": unread, "user/no-text": noText, "user/readable": "", "user/none": "", "role/limited": unread} {
		want["arn:aws:iam::111111111111:"+principal] = map[string]string{"iam:PassRole": boundary, "lambda:CreateFunction": boundary, "lambda:InvokeFunction": boundary}
	}
	assert.Equal(t, want, got)
}
