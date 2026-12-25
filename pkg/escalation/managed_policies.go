package escalation

import (
	"regexp"
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam/orgpolicies"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// ManagedPolicy is the content of the default version of a managed policy.
type ManagedPolicy struct {
	ARN        string            `json:"arn"`
	Statements []PolicyStatement `json:"statements"`
}

// variableInValue matches a policy variable, such as ${aws:PrincipalAccount}.
var variableInValue = regexp.MustCompile(`\$\{[^}]*\}`)

// CollectManagedPolicies returns the content of each policy that a condition on
// iam:PolicyARN or iam:PermissionsBoundary names or matches, also if no principal
// has it. A policy whose content was not read is left out.
func CollectManagedPolicies(gaad *types.AuthorizationAccountDetails, orgPolicies *orgpolicies.OrgPolicies) []ManagedPolicy {
	named := conditionPolicyARNs(gaad, orgPolicies)
	if len(named) == 0 {
		return nil
	}
	var policies []ManagedPolicy
	gaad.Policies.Range(func(_ string, p types.ManagedPolicyDetail) bool {
		statements := gaad.ResolveManagedPolicyStatements(p.Arn)
		if statements != nil && slices.ContainsFunc(named, func(pattern string) bool { return iam.MatchesPattern(pattern, p.Arn) }) {
			policies = append(policies, ManagedPolicy{ARN: p.Arn, Statements: policyContent(*statements)})
		}
		return true
	})
	slices.SortFunc(policies, func(a, b ManagedPolicy) int { return strings.Compare(a.ARN, b.ARN) })
	return policies
}

// conditionPolicyARNs returns the values of all conditions on a policy ARN, with
// "*" in place of each variable.
func conditionPolicyARNs(gaad *types.AuthorizationAccountDetails, orgPolicies *orgpolicies.OrgPolicies) []string {
	var named []string
	add := func(statements *types.PolicyStatementList) {
		if statements == nil {
			return
		}
		for _, statement := range *statements {
			for _, condition := range convertConditions(statement.Condition) {
				if strings.EqualFold(condition.Key, "iam:PolicyARN") || strings.EqualFold(condition.Key, "iam:PermissionsBoundary") {
					for _, value := range condition.Values {
						named = append(named, variableInValue.ReplaceAllString(value, "*"))
					}
				}
			}
		}
	}
	inline := func(policies []types.InlinePolicy) {
		for _, policy := range policies {
			add(policy.PolicyDocument.Statement)
		}
	}
	gaad.Users.Range(func(_ string, u types.UserDetail) bool { inline(u.UserPolicyList); return true })
	gaad.Groups.Range(func(_ string, g types.GroupDetail) bool { inline(g.GroupPolicyList); return true })
	gaad.Roles.Range(func(_ string, r types.RoleDetail) bool { inline(r.RolePolicyList); return true })
	gaad.Policies.Range(func(_ string, p types.ManagedPolicyDetail) bool {
		add(gaad.ResolveManagedPolicyStatements(p.Arn))
		return true
	})
	if orgPolicies != nil {
		for _, level := range orgPolicies.GetScpLevelsForTarget(gaad.AccountID) {
			add(&level.Statements)
		}
	}
	slices.Sort(named)
	return slices.Compact(named)
}

// policyContent flattens the statements of a policy. The reader judges the policy
// as a whole, so unlike in flattenStatements, no statement may be missing: a Deny
// with NotResource counts for all resources, and an Allow with NotResource has a
// condition that shows its exceptions.
func policyContent(statements types.PolicyStatementList) []PolicyStatement {
	content := []PolicyStatement{}
	for _, statement := range statements {
		except := statement.NotResource
		if except != nil {
			statement.Resource, statement.NotResource = &types.DynaString{"*"}, nil
		}
		for _, flat := range flattenStatements(&types.PolicyStatementList{statement}, "") {
			if except != nil && flat.Effect == "Allow" {
				flat.Conditions = append(slices.Clone(flat.Conditions), Condition{Key: "NotResource", Operator: "Unknown", Values: *except})
			}
			content = append(content, flat)
		}
	}
	return content
}
