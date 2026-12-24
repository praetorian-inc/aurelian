package escalation

import (
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// adminActions are the actions that let a principal with broad permissions give
// itself any other permission. A Deny takes administrator access away only when
// it covers all of them: with one left, the principal can add a policy or
// remove the Deny.
var adminActions = []string{
	// Add or change a policy.
	"iam:AttachRolePolicy", "iam:AttachUserPolicy", "iam:AttachGroupPolicy",
	"iam:PutRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy",
	"iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
	// Remove the policy that holds the Deny. DeletePolicy and
	// DeletePolicyVersion are not here: they fail on a policy that is attached
	// and on its default version.
	"iam:DeleteRolePolicy", "iam:DetachRolePolicy",
	"iam:DeleteUserPolicy", "iam:DetachUserPolicy",
	"iam:DeleteGroupPolicy", "iam:DetachGroupPolicy", "iam:RemoveUserFromGroup",
	// Remove or replace the permissions boundary that holds the Deny.
	"iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary",
	"iam:PutRolePermissionsBoundary", "iam:PutUserPermissionsBoundary",
}

// isAdmin reports whether the statements allow administrator access and no Deny
// takes it away.
func isAdmin(stmts []types.PolicyStatement) bool {
	return allowsAdmin(stmts) && !deniesAdmin(stmts)
}

// isAdminWithin is isAdmin for a principal with a permissions boundary. The
// identity policies and the boundary must both allow administrator access, and
// their Deny statements count together. A boundary that was not read does not count:
// it may block administrator access, but the target must not be hidden for that.
// boundaryStatements and unreadBoundaryErrors report it.
func isAdminWithin(stmts []types.PolicyStatement, boundary types.ManagedPolicy, gaad *types.AuthorizationAccountDetails) bool {
	limits := gaad.ResolveManagedPolicyStatements(boundary.PolicyArn)
	if limits == nil {
		return isAdmin(stmts)
	}
	return allowsAdmin(stmts) && allowsAdmin(*limits) && !deniesAdmin(slices.Concat(stmts, *limits))
}

// allowsAdmin checks two heuristics from the spec (section 3.3):
//  1. Allow *:* on *, OR
//  2. iam:* on * plus sts:AssumeRole on *
//
// A NotAction statement counts as iam:* when it leaves out no admin action.
func allowsAdmin(stmts []types.PolicyStatement) bool {
	hasIAMStar := false
	hasAssumeRoleStar := false
	for _, s := range stmts {
		if !strings.EqualFold(s.Effect, "Allow") || s.Condition != nil || !resourceMatchesStar(s.Resource) {
			continue
		}
		hasIAMStar = hasIAMStar || actionMatchesPattern(s.Action, "iam:*") ||
			s.NotAction != nil && coversActions(s, adminActions)
		hasAssumeRoleStar = hasAssumeRoleStar || coversAction(s, "sts:AssumeRole")
	}
	return hasIAMStar && hasAssumeRoleStar
}

// deniesAdmin reports whether the Deny statements together cover every admin
// action on every resource. A Deny with a condition does not count: the
// principal is still an administrator when the condition does not hold, for
// example with MFA.
func deniesAdmin(stmts []types.PolicyStatement) bool {
	return !slices.ContainsFunc(adminActions, func(action string) bool {
		return !slices.ContainsFunc(stmts, func(s types.PolicyStatement) bool {
			return strings.EqualFold(s.Effect, "Deny") && s.Condition == nil &&
				resourceMatchesStar(s.Resource) && coversAction(s, action)
		})
	})
}

// coversAction reports whether the statement applies to the action, through
// Action or NotAction.
func coversAction(s types.PolicyStatement, action string) bool {
	matches := func(pattern string) bool { return iam.MatchesPattern(pattern, action) }
	if s.NotAction != nil {
		return !slices.ContainsFunc(*s.NotAction, matches)
	}
	return s.Action != nil && slices.ContainsFunc(*s.Action, matches)
}

// coversActions reports whether the statement applies to all of the actions.
func coversActions(s types.PolicyStatement, actions []string) bool {
	return !slices.ContainsFunc(actions, func(action string) bool { return !coversAction(s, action) })
}
