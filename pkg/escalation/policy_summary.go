package escalation

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam/orgpolicies"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// PolicySummaryInput holds all data needed to build the policy summary.
type PolicySummaryInput struct {
	GAAD        *types.AuthorizationAccountDetails
	OrgPolicies *orgpolicies.OrgPolicies
	Resources   store.Map[output.AWSResource]
}

// CollectPolicySummary builds PolicySummaryEntry for each principal by collapsing
// identity policies (inline + managed), permission boundaries, SCPs, and
// resource-policy grants into effective_statements per the spec (section 3.4).
func CollectPolicySummary(in PolicySummaryInput) []PolicySummaryEntry {
	var entries []PolicySummaryEntry

	// Build an index of resource policies that grant access to specific principals.
	resourcePolicyGrants := indexResourcePolicyGrants(in.Resources)
	addTrustPolicyGrants(resourcePolicyGrants, in.GAAD)
	groupsByName := BuildGroupsByName(in.GAAD)

	in.GAAD.Users.Range(func(_ string, u types.UserDetail) bool {
		stmts := collectUserEffectiveStatements(u, in.GAAD, groupsByName)
		stmts = append(stmts, scpStatements(u.Arn, in.OrgPolicies)...)
		stmts = append(stmts, resourcePolicyGrants[u.Arn]...)
		entries = append(entries, PolicySummaryEntry{
			Principal:           u.Arn,
			EffectiveStatements: ensureNonNil(stmts),
		})
		return true
	})

	in.GAAD.Roles.Range(func(_ string, r types.RoleDetail) bool {
		stmts := collectRoleEffectiveStatements(r, in.GAAD)
		stmts = append(stmts, scpStatements(r.Arn, in.OrgPolicies)...)
		stmts = append(stmts, resourcePolicyGrants[r.Arn]...)
		entries = append(entries, PolicySummaryEntry{
			Principal:           r.Arn,
			EffectiveStatements: ensureNonNil(stmts),
		})
		return true
	})

	in.GAAD.Groups.Range(func(_ string, g types.GroupDetail) bool {
		stmts := collectGroupEffectiveStatements(g, in.GAAD)
		stmts = append(stmts, resourcePolicyGrants[g.Arn]...)
		entries = append(entries, PolicySummaryEntry{
			Principal:           g.Arn,
			EffectiveStatements: ensureNonNil(stmts),
		})
		return true
	})

	return entries
}

// collectGroupEffectiveStatements gathers all identity statements for a group
// (inline, managed). The solver uses these for the add_user_to_group rule.
func collectGroupEffectiveStatements(group types.GroupDetail, gaad *types.AuthorizationAccountDetails) []PolicyStatement {
	return walkToFlatStatements(func(visit StatementVisitor) {
		WalkGroupStatements(&group, GAADPolicyResolver(gaad), visit)
	})
}

// scpStatements returns the SCP statements that apply to the principal's
// account. Each organization level (the account, its organizational units and
// the root) has its own source, "scp:<ID>", because AWS requires an Allow at
// every level.
//
// A level with unread policies must not rule anything out by a missing Allow, so
// it only gives its Denies. They have the source "unread_scp:<ID>", because the
// solver requires an Allow in every "scp:" source.
//
// SCPs do not apply to service-linked roles, so those get no statements.
func scpStatements(principalArn string, orgPolicies *orgpolicies.OrgPolicies) []PolicyStatement {
	if orgPolicies == nil || iam.IsServiceLinkedRole(principalArn) {
		return nil
	}
	parsed, err := arn.Parse(principalArn)
	if err != nil {
		return nil
	}
	var stmts []PolicyStatement
	for _, level := range orgPolicies.GetScpLevelsForTarget(parsed.AccountID) {
		if len(level.Unread) == 0 {
			stmts = append(stmts, flattenStatements(&level.Statements, "scp:"+level.ID)...)
			continue
		}
		for _, stmt := range flattenStatements(&level.Statements, "unread_scp:"+level.ID) {
			if stmt.Effect == "Deny" {
				stmts = append(stmts, stmt)
			}
		}
	}
	return stmts
}

// indexResourcePolicyGrants scans all resource policies and builds a map of
// principal ARN → PolicyStatements for grants found in resource policies.
// This covers spec section 3.4 point 5: resource-policy-only grants.
// A grant covers no more than the resource that has the policy.
func indexResourcePolicyGrants(resources store.Map[output.AWSResource]) map[string][]PolicyStatement {
	grants := make(map[string][]PolicyStatement)
	resources.Range(func(_ string, r output.AWSResource) bool {
		if r.ResourcePolicy == nil || r.ResourcePolicy.Statement == nil {
			return true
		}
		for _, stmt := range *r.ResourcePolicy.Statement {
			if !strings.EqualFold(stmt.Effect, "Allow") {
				continue
			}
			principals := stmt.ExtractPrincipals()
			if len(principals) == 0 {
				continue
			}
			actions := expandStmtActions(&stmt)
			covered := resourcePolicyScope(r, &stmt)
			source := fmt.Sprintf("resource_policy:%s", r.ARN)

			for _, principal := range principals {
				if principal == "" || principal == "*" {
					continue // skip wildcard principals — too noisy
				}
				for _, action := range actions {
					for _, resource := range covered {
						conditions := convertConditions(stmt.Condition)
						if resource.doubt != nil {
							conditions = append(conditions, *resource.doubt)
						}
						grants[principal] = append(grants[principal], PolicyStatement{
							Effect:     "Allow",
							Action:     action,
							Resource:   resource.pattern,
							Source:     source,
							Conditions: conditions,
						})
					}
				}
			}
		}
		return true
	})
	return grants
}

// addTrustPolicyGrants adds the roles that a user or role may assume because a
// trust policy in its own account names it. AWS then needs no identity policy.
// A trust policy that names the account, or a principal of another account,
// only permits what an identity policy grants, so it adds nothing here.
func addTrustPolicyGrants(grants map[string][]PolicyStatement, gaad *types.AuthorizationAccountDetails) {
	gaad.Roles.Range(func(_ string, role types.RoleDetail) bool {
		roleARN, err := arn.Parse(role.Arn)
		if err != nil || role.AssumeRolePolicyDocument.Statement == nil {
			return true
		}
		denied := make(map[string]bool)
		allowed := make(map[string][]PolicyStatement)
		for _, stmt := range *role.AssumeRolePolicyDocument.Statement {
			if stmt.Principal == nil || stmt.Principal.AWS == nil || stmt.Action == nil ||
				!slices.ContainsFunc(*stmt.Action, func(a string) bool { return iam.MatchesPattern(a, "sts:AssumeRole") }) {
				continue
			}
			for _, principal := range *stmt.Principal.AWS {
				if strings.EqualFold(stmt.Effect, "Deny") {
					// A Deny with a condition may not apply, so it hides nothing.
					denied[principal] = denied[principal] || stmt.Condition == nil
					continue
				}
				if parsed, err := arn.Parse(principal); err != nil || parsed.AccountID != roleARN.AccountID {
					continue
				}
				allowed[principal] = append(allowed[principal], PolicyStatement{
					Effect:     "Allow",
					Action:     "sts:AssumeRole",
					Resource:   role.Arn,
					Source:     "resource_policy:" + role.Arn,
					Conditions: convertConditions(stmt.Condition),
				})
			}
		}
		root := "arn:" + roleARN.Partition + ":iam::" + roleARN.AccountID + ":root"
		if denied["*"] || denied[roleARN.AccountID] || denied[root] {
			return true
		}
		for principal, statements := range allowed {
			if !denied[principal] {
				grants[principal] = append(grants[principal], statements...)
			}
		}
		return true
	})
}

// collectUserEffectiveStatements gathers all identity statements for a user
// (inline, managed, group) plus permission boundary statements.
func collectUserEffectiveStatements(user types.UserDetail, gaad *types.AuthorizationAccountDetails, groupsByName map[string]types.GroupDetail) []PolicyStatement {
	stmts := walkToFlatStatements(func(visit StatementVisitor) {
		WalkUserStatements(&user, groupsByName, GAADPolicyResolver(gaad), visit)
	})

	// Permission boundary (not part of the identity walk)
	if user.PermissionsBoundary.PolicyArn != "" {
		stmts = append(stmts, boundaryStatements(gaad, user.PermissionsBoundary)...)
	}

	return stmts
}

// collectRoleEffectiveStatements gathers all identity statements for a role
// (inline, managed) plus permission boundary statements.
func collectRoleEffectiveStatements(role types.RoleDetail, gaad *types.AuthorizationAccountDetails) []PolicyStatement {
	stmts := walkToFlatStatements(func(visit StatementVisitor) {
		WalkRoleStatements(&role, GAADPolicyResolver(gaad), visit)
	})

	// Permission boundary (not part of the identity walk)
	if role.PermissionsBoundary.PolicyArn != "" {
		stmts = append(stmts, boundaryStatements(gaad, role.PermissionsBoundary)...)
	}

	return stmts
}

// walkToFlatStatements drives a Walk* function and flattens each visited
// statement into solver-format PolicyStatements with a source label derived
// from the PolicyOrigin.
func walkToFlatStatements(walk func(visit StatementVisitor)) []PolicyStatement {
	var stmts []PolicyStatement
	walk(func(origin PolicyOrigin, s types.PolicyStatement) {
		stmts = append(stmts, flattenStatements(&types.PolicyStatementList{s}, originToSource(origin))...)
	})
	return stmts
}

// originToSource builds the human-readable source label from a PolicyOrigin:
//
//	inline:alice/my-policy   (user or role inline policy)
//	group-inline:devs/gp    (group inline policy, whether reached via user or group walk)
//	managed:<arn>            (attached managed policy)
func originToSource(o PolicyOrigin) string {
	switch o.Type {
	case OriginManaged:
		return fmt.Sprintf("managed:%s", o.PolicyARN)
	default: // OriginInline
		switch o.PrincipalType {
		case "group":
			return fmt.Sprintf("group-inline:%s/%s", o.PrincipalName, o.PolicyName)
		default:
			return fmt.Sprintf("inline:%s/%s", o.PrincipalName, o.PolicyName)
		}
	}
}

// boundaryStatements converts a permission boundary into solver-format statements.
// A boundary that was not read gives one Allow for everything with a condition
// that nobody can evaluate, because it may block any of the identity policies.
func boundaryStatements(gaad *types.AuthorizationAccountDetails, boundary types.ManagedPolicy) []PolicyStatement {
	stmts := gaad.ResolveManagedPolicyStatements(boundary.PolicyArn)
	source := fmt.Sprintf("boundary:%s", boundary.PolicyArn)
	if stmts == nil {
		return []PolicyStatement{{
			Effect:     "Allow",
			Action:     "*",
			Resource:   "*",
			Source:     source,
			Conditions: []Condition{unreadBoundaryCondition(boundary.PolicyArn)},
		}}
	}
	return flattenStatements(stmts, source)
}

func unreadBoundaryCondition(policyARN string) Condition {
	return Condition{Key: "content of the permissions boundary", Operator: "Unknown", Values: []string{policyARN}}
}

// UnreadBoundary returns a condition that nobody can evaluate if the user or role
// has a permissions boundary whose content was not read, and nil otherwise.
func UnreadBoundary(gaad *types.AuthorizationAccountDetails, principalARN string) *Condition {
	user, _ := gaad.Users.Get(principalARN)
	role, _ := gaad.Roles.Get(principalARN)
	boundary := cmp.Or(user.PermissionsBoundary.PolicyArn, role.PermissionsBoundary.PolicyArn)
	if boundary == "" || gaad.ResolveManagedPolicyStatements(boundary) != nil {
		return nil
	}
	condition := unreadBoundaryCondition(boundary)
	return &condition
}

// unreadBoundaryErrors reports each permissions boundary that a user or role has
// and whose content was not read.
func unreadBoundaryErrors(gaad *types.AuthorizationAccountDetails) []CollectionError {
	unread := map[string]bool{}
	check := func(boundary types.ManagedPolicy) {
		if boundary.PolicyArn != "" && gaad.ResolveManagedPolicyStatements(boundary.PolicyArn) == nil {
			unread[boundary.PolicyArn] = true
		}
	}
	gaad.Users.Range(func(_ string, user types.UserDetail) bool { check(user.PermissionsBoundary); return true })
	gaad.Roles.Range(func(_ string, role types.RoleDetail) bool { check(role.PermissionsBoundary); return true })

	var errs []CollectionError
	for _, policyARN := range slices.Sorted(maps.Keys(unread)) {
		errs = append(errs, CollectionError{
			Source: "iam_gaad",
			Error:  fmt.Sprintf("the content of the permissions boundary %s was not read, so it is not known what it blocks", policyARN),
		})
	}
	return errs
}

// flattenStatements converts AWS PolicyStatements into the solver's flat format.
// Each (action, resource) pair in a statement becomes a separate PolicyStatement
// so the solver can evaluate them individually.
//
// Deny statements with NotResource are dropped because the solver cannot
// represent inverse resource matching. Replacing NotResource with "*" would
// over-deny and create false negatives (e.g. Allow PassRole to * + Deny
// PassRole with NotResource "approved-role" should leave the approved role
// usable, but a wildcard deny blocks it). Dropping the deny under-denies,
// which is conservative-safe: it may surface more escalation paths, avoiding
// false negatives.
func flattenStatements(stmts *types.PolicyStatementList, source string) []PolicyStatement {
	if stmts == nil {
		return nil
	}
	var result []PolicyStatement
	for _, stmt := range *stmts {
		// Drop Deny+NotResource: we cannot model the inverse, and replacing
		// with "*" would over-deny (false negatives). Under-denying is safer.
		if strings.EqualFold(stmt.Effect, "Deny") && stmt.NotResource != nil {
			continue
		}

		actions := expandStmtActions(&stmt)
		resources := expandStmtResources(&stmt)
		conditions := convertConditions(stmt.Condition)

		for _, action := range actions {
			for _, resource := range resources {
				result = append(result, PolicyStatement{
					Effect:     normalizeEffect(stmt.Effect),
					Action:     action,
					Resource:   resource,
					Source:     source,
					Conditions: conditions,
				})
			}
		}
	}
	return result
}

// expandStmtActions returns all action patterns from a statement.
// For NotAction, we emit a special "NotAction:..." prefix that the solver
// understands as an inverse match.
func expandStmtActions(stmt *types.PolicyStatement) []string {
	if stmt.Action != nil {
		return []string(*stmt.Action)
	}
	if stmt.NotAction != nil {
		actions := make([]string, len(*stmt.NotAction))
		for i, a := range *stmt.NotAction {
			actions[i] = "NotAction:" + a
		}
		return actions
	}
	return []string{"*"}
}

// expandStmtResources returns all resource patterns from a statement.
// For Allow+NotResource, the resource is conservatively treated as "*" (applies
// to everything) because the solver cannot natively evaluate inverse resource
// matching and the over-allow interpretation avoids false negatives.
// Deny+NotResource is handled upstream in flattenStatements (the statement is
// dropped entirely), so this function only sees Allow+NotResource.
func expandStmtResources(stmt *types.PolicyStatement) []string {
	if stmt.Resource != nil {
		return []string(*stmt.Resource)
	}
	if stmt.NotResource != nil {
		return []string{"*"}
	}
	return []string{"*"}
}

// convertConditions transforms AWS IAM conditions into the solver's format.
func convertConditions(cond *types.Condition) []Condition {
	if cond == nil {
		return nil
	}
	var result []Condition
	operators := make([]string, 0, len(*cond))
	for operator := range *cond {
		operators = append(operators, operator)
	}
	slices.Sort(operators)
	for _, operator := range operators {
		condStmt := (*cond)[operator]
		keys := make([]string, 0, len(condStmt))
		for key := range condStmt {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			values := condStmt[key]
			result = append(result, Condition{
				Key:      key,
				Operator: operator,
				Values:   []string(values),
			})
		}
	}
	return result
}

// ensureNonNil returns the slice as-is if non-nil, otherwise returns an
// initialized empty slice. This ensures JSON serialization emits [] not null.
func ensureNonNil(stmts []PolicyStatement) []PolicyStatement {
	if stmts == nil {
		return []PolicyStatement{}
	}
	return stmts
}

func normalizeEffect(effect string) string {
	if strings.EqualFold(effect, "allow") {
		return "Allow"
	}
	return "Deny"
}
