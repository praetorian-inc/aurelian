package escalation

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/praetorian-inc/aurelian/pkg/types"
)

var (
	policyWrites = types.DynaString{
		"iam:AttachRolePolicy", "iam:AttachUserPolicy", "iam:AttachGroupPolicy",
		"iam:PutRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy",
		"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
	}
	denyRemovals = types.DynaString{
		"iam:DeleteRolePolicy", "iam:DetachRolePolicy", "iam:DeleteUserPolicy", "iam:DetachUserPolicy",
		"iam:DeleteGroupPolicy", "iam:DetachGroupPolicy", "iam:RemoveUserFromGroup",
		"iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary",
		"iam:PutRolePermissionsBoundary", "iam:PutUserPermissionsBoundary",
	}
	allAdminActions = slices.Concat(policyWrites, denyRemovals)
)

func without(actions types.DynaString, removed string) types.DynaString {
	return slices.DeleteFunc(slices.Clone(actions), func(a string) bool { return a == removed })
}

func statement(effect string, actions ...string) types.PolicyStatement {
	return types.PolicyStatement{Effect: effect, Action: (*types.DynaString)(&actions), Resource: &types.DynaString{"*"}}
}

func notActionStatement(effect string, actions ...string) types.PolicyStatement {
	return types.PolicyStatement{Effect: effect, NotAction: (*types.DynaString)(&actions), Resource: &types.DynaString{"*"}}
}

func withoutMFA(s types.PolicyStatement) types.PolicyStatement {
	s.Condition = &types.Condition{"BoolIfExists": {"aws:MultiFactorAuthPresent": {"false"}}}
	return s
}

func onResource(s types.PolicyStatement, resource string) types.PolicyStatement {
	s.Resource = &types.DynaString{resource}
	return s
}

func TestIsAdmin_Deny(t *testing.T) {
	notResource := statement("Deny", "*")
	notResource.Resource, notResource.NotResource = nil, &types.DynaString{"arn:aws:s3:::logs"}

	tests := []struct {
		name string
		deny []types.PolicyStatement
		want bool
	}{
		{"one harmless action", []types.PolicyStatement{statement("Deny", "s3:DeleteBucket")}, true},
		{"seven of eight policy writes", []types.PolicyStatement{statement("Deny", without(allAdminActions, "iam:PutRolePolicy")...)}, true},
		{"eight denied but DeleteRolePolicy allowed", []types.PolicyStatement{statement("Deny", without(allAdminActions, "iam:DeleteRolePolicy")...)}, true},
		{"policy writes only", []types.PolicyStatement{statement("Deny", policyWrites...)}, true},
		{"all needed actions on one resource", []types.PolicyStatement{onResource(statement("Deny", allAdminActions...), "arn:aws:iam::111111111111:role/other")}, true},
		{"everything outside NotResource", []types.PolicyStatement{notResource}, true},
		{"everything without MFA", []types.PolicyStatement{withoutMFA(statement("Deny", "*"))}, true},
		{"NotAction that leaves IAM alone", []types.PolicyStatement{notActionStatement("Deny", "iam:*", "lambda:*")}, true},
		{"NotAction that leaves one needed action alone", []types.PolicyStatement{notActionStatement("Deny", "iam:DeleteRolePolicy")}, true},

		{"all needed actions", []types.PolicyStatement{statement("Deny", allAdminActions...)}, false},
		{"all needed actions over two statements", []types.PolicyStatement{statement("Deny", policyWrites...), statement("Deny", denyRemovals...)}, false},
		{"iam:*", []types.PolicyStatement{statement("Deny", "iam:*")}, false},
		{"iam:* in other case", []types.PolicyStatement{statement("Deny", "IAM:*")}, false},
		{"everything", []types.PolicyStatement{statement("Deny", "*")}, false},
		{"NotAction that covers IAM", []types.PolicyStatement{notActionStatement("Deny", "s3:*")}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			star := append([]types.PolicyStatement{statement("Allow", "*")}, tt.deny...)
			assert.Equal(t, tt.want, isAdmin(star), "Allow *")
			iamAndSTS := append([]types.PolicyStatement{statement("Allow", "iam:*", "sts:AssumeRole")}, tt.deny...)
			assert.Equal(t, tt.want, isAdmin(iamAndSTS), "Allow iam:* and sts:AssumeRole")
		})
	}
}

// Every action in the list must be needed: leaving any single one allowed
// keeps the mark.
func TestIsAdmin_DenyNeedsEveryAction(t *testing.T) {
	for _, action := range allAdminActions {
		stmts := []types.PolicyStatement{statement("Allow", "*"), statement("Deny", without(allAdminActions, action)...)}
		assert.True(t, isAdmin(stmts), action)
	}
}

func TestIsAdmin_Boundary(t *testing.T) {
	const boundaryARN = "arn:aws:iam::111111111111:policy/limit"
	allow := statement("Allow", "*")
	tests := []struct {
		name               string
		identity, boundary []types.PolicyStatement
		want               bool
	}{
		{"boundary allows everything", []types.PolicyStatement{allow}, []types.PolicyStatement{allow}, true},
		{"boundary allows only reads", []types.PolicyStatement{allow}, []types.PolicyStatement{statement("Allow", "s3:Get*")}, false},
		{"boundary denies the eight but DeleteRolePermissionsBoundary is allowed", []types.PolicyStatement{allow},
			[]types.PolicyStatement{allow, statement("Deny", without(allAdminActions, "iam:DeleteRolePermissionsBoundary")...)}, true},
		{"boundary denies all needed actions", []types.PolicyStatement{allow},
			[]types.PolicyStatement{allow, statement("Deny", allAdminActions...)}, false},
		{"identity policy and boundary each deny a part",
			[]types.PolicyStatement{allow, statement("Deny", policyWrites...)},
			[]types.PolicyStatement{allow, statement("Deny", denyRemovals...)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			boundary := types.ManagedPolicy{PolicyName: "limit", PolicyArn: boundaryARN}
			inline := []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: (*types.PolicyStatementList)(&tt.identity)}}}
			gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, []types.ManagedPolicyDetail{{
				Arn: boundaryARN, PolicyName: "limit", DefaultVersionId: "v1",
				PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true,
					Document: types.Policy{Statement: (*types.PolicyStatementList)(&tt.boundary)}}},
			}})
			role := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/r", RoleName: "r", RolePolicyList: inline, PermissionsBoundary: boundary}
			assert.Equal(t, tt.want, isAdminRole(role, gaad), "role")
			user := types.UserDetail{Arn: "arn:aws:iam::111111111111:user/u", UserName: "u", UserPolicyList: inline, PermissionsBoundary: boundary}
			assert.Equal(t, tt.want, isAdminUser(user, gaad, nil), "user")
		})
	}
}

func TestIsAdmin_AllowNotAction(t *testing.T) {
	assumeRole := statement("Allow", "sts:AssumeRole")
	tests := []struct {
		name  string
		stmts []types.PolicyStatement
		want  bool
	}{
		{"everything but S3", []types.PolicyStatement{notActionStatement("Allow", "s3:*")}, true},
		{"everything but IAM reads", []types.PolicyStatement{notActionStatement("Allow", "iam:Get*", "iam:List*")}, true},
		{"everything but AssumeRole, which another statement allows", []types.PolicyStatement{notActionStatement("Allow", "sts:AssumeRole"), assumeRole}, true},
		{"PowerUserAccess with iam:*", []types.PolicyStatement{notActionStatement("Allow", "iam:*", "organizations:*", "account:*"), statement("Allow", "iam:*")}, true},
		{"harmless Deny", []types.PolicyStatement{notActionStatement("Allow", "s3:*"), statement("Deny", "s3:DeleteBucket")}, true},
		{"Deny with a condition", []types.PolicyStatement{notActionStatement("Allow", "s3:*"), withoutMFA(statement("Deny", "*"))}, true},

		{"PowerUserAccess", []types.PolicyStatement{notActionStatement("Allow", "iam:*", "organizations:*", "account:*")}, false},
		{"everything but one needed action", []types.PolicyStatement{notActionStatement("Allow", "iam:PutRolePolicy")}, false},
		{"everything but AssumeRole", []types.PolicyStatement{notActionStatement("Allow", "sts:AssumeRole")}, false},
		{"with a condition", []types.PolicyStatement{withoutMFA(notActionStatement("Allow", "s3:*"))}, false},
		{"on one resource", []types.PolicyStatement{onResource(notActionStatement("Allow", "s3:*"), "arn:aws:iam::111111111111:role/other")}, false},
		{"all needed actions denied", []types.PolicyStatement{notActionStatement("Allow", "s3:*"), statement("Deny", allAdminActions...)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isAdmin(tt.stmts))
		})
	}
}
