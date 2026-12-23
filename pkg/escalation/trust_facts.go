package escalation

import (
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// trustFacts reports whom the trust policy of a role allows or denies to call
// sts:AssumeRole: one fact per statement and principal, with the conditions of
// the statement. Statements are not combined, since only the solver knows which
// principal asks. AWS services have their own facts (serviceTrustFacts).
func trustFacts(role types.RoleDetail) []StructuralFact {
	if role.AssumeRolePolicyDocument.Statement == nil {
		return nil
	}
	var facts []StructuralFact
	for _, statement := range *role.AssumeRolePolicyDocument.Statement {
		kind, conditions := FactTrustRelationship, convertConditions(statement.Condition)
		principals := statement.ExtractPrincipals()
		if strings.EqualFold(statement.Effect, "Deny") {
			kind = FactTrustDenied
			if statement.NotPrincipal != nil {
				// Denies everyone except these. No condition key says that.
				except := (&types.PolicyStatement{Principal: statement.NotPrincipal}).ExtractPrincipals()
				conditions = append([]Condition{{Key: "NotPrincipal", Operator: "Unknown", Values: except}}, conditions...)
				principals = []string{"*"}
			}
		}
		assumable := coversAction(statement, "sts:AssumeRole")
		seen := make(map[string]bool)
		for _, p := range principals {
			if seen[p] || p != "*" && !arn.IsARN(p) {
				continue
			}
			seen[p] = true
			// Nobody calls sts:AssumeRole as an identity provider. The fact only
			// shows that the policy was read, so that no trust is guessed.
			provider := kind == FactTrustRelationship && p != "*" && isFederated(statement, p) && coversAssumeRole(statement)
			if assumable || provider {
				facts = append(facts, StructuralFact{Type: kind, From: role.Arn, To: p, Confidence: 1.0, Conditions: conditions})
			}
		}
	}
	return facts
}

func isFederated(statement types.PolicyStatement, principal string) bool {
	return statement.Principal != nil && statement.Principal.Federated != nil &&
		slices.Contains(*statement.Principal.Federated, principal)
}

// coversAction reports whether the Action or NotAction of a statement covers action.
func coversAction(statement types.PolicyStatement, action string) bool {
	matches := func(pattern string) bool { return iam.MatchesPattern(pattern, action) }
	if statement.Action != nil {
		return slices.ContainsFunc(*statement.Action, matches)
	}
	return statement.NotAction != nil && !slices.ContainsFunc(*statement.NotAction, matches)
}
