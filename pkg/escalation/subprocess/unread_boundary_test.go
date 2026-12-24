package subprocess

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every answer that allows an action must say that an unread boundary may deny it.
func TestEvaluator_UnreadBoundary(t *testing.T) {
	const (
		unread = "arn:aws:iam::111111111111:policy/unread"
		target = "arn:aws:iam::111111111111:role/none"
		action = "iam:GetRole"
	)
	everything := types.PolicyStatementList{{Effect: "Allow", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}}}
	inline := []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: &everything}}}
	eval := NewEvaluator(types.NewAuthorizationAccountDetails("111111111111",
		[]types.UserDetail{{Arn: "arn:aws:iam::111111111111:user/u", UserName: "u", UserPolicyList: inline, PermissionsBoundary: types.ManagedPolicy{PolicyArn: unread}}}, nil,
		[]types.RoleDetail{
			{Arn: "arn:aws:iam::111111111111:role/r", RoleName: "r", RolePolicyList: inline, PermissionsBoundary: types.ManagedPolicy{PolicyArn: unread}},
			{Arn: target, RoleName: "none", RolePolicyList: inline},
		}, nil), nil, nil)

	limit := []Condition{{Key: "content of the permissions boundary", Operator: "Unknown", Values: []string{unread}}}
	for principal, want := range map[string][]Condition{
		"arn:aws:iam::111111111111:user/u": limit,
		"arn:aws:iam::111111111111:role/r": limit,
		target:                             nil,
	} {
		t.Run(principal, func(t *testing.T) {
			specific, err := eval.CheckSpecific(principal, action, target)
			require.NoError(t, err)
			anyTarget, err := eval.CheckAnyTarget(principal, action)
			require.NoError(t, err)
			counterfactual, err := eval.CheckCounterfactual(principal, action, target, nil)
			require.NoError(t, err)
			for name, got := range map[string]*CheckResponse{"specific": specific, "any target": anyTarget, "counterfactual": counterfactual} {
				assert.Equal(t, "allowed", got.Result, name)
				assert.Equal(t, want, got.Conditions, name)
			}

			bulk, err := eval.WhoCanBulk(action, []string{principal}, []string{target})
			require.NoError(t, err)
			require.Len(t, bulk, 1)
			assert.ElementsMatch(t, want, bulk[0].Conditions)
		})
	}
}

// Principals with the same policies share an answer only if they also have the same boundary.
func TestEvaluator_WhoCanKeepsBoundariesApart(t *testing.T) {
	const prefix = "arn:aws:iam::111111111111:"
	statements := func(action string) types.PolicyStatementList {
		return types.PolicyStatementList{{Effect: "Allow", Action: &types.DynaString{action}, Resource: &types.DynaString{"*"}}}
	}
	everything := statements("*")
	policy := func(name, action string) types.ManagedPolicyDetail {
		list := statements(action)
		return types.ManagedPolicyDetail{Arn: prefix + "policy/" + name, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: &list}}}}
	}
	user := func(name, boundary string) types.UserDetail {
		u := types.UserDetail{Arn: prefix + "user/" + name, UserName: name, UserPolicyList: []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: &everything}}}}
		if boundary != "" {
			u.PermissionsBoundary = types.ManagedPolicy{PolicyArn: prefix + "policy/" + boundary}
		}
		return u
	}
	eval := NewEvaluator(types.NewAuthorizationAccountDetails("111111111111",
		[]types.UserDetail{user("none", ""), user("allows", "iam"), user("blocks", "s3"), user("unread-a", "a"), user("unread-b", "b")}, nil, nil,
		[]types.ManagedPolicyDetail{policy("iam", "iam:*"), policy("s3", "s3:*")}), nil, nil)

	names := []string{"none", "allows", "blocks", "unread-a", "unread-b"}
	for first := range names { // the first one of a group answers for all
		var principals []string
		for i := range names {
			principals = append(principals, prefix+"user/"+names[(first+i)%len(names)])
		}
		grants, err := eval.WhoCan("iam:GetUser", principals)
		require.NoError(t, err)
		got := map[string][]string{}
		for _, grant := range grants {
			if grant.Target == prefix+"user/none" {
				name, boundaries := grant.Principal[len(prefix+"user/"):], []string{}
				for _, condition := range grant.Conditions {
					boundaries = append(boundaries, condition.Values...)
				}
				got[name] = boundaries
			}
		}
		assert.Equal(t, map[string][]string{"none": {}, "allows": {}, "unread-a": {prefix + "policy/a"}, "unread-b": {prefix + "policy/b"}}, got, principals[0])
	}
}
