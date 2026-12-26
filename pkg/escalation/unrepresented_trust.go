package escalation

import (
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// FactUnrepresentedTrust links a role to a principal that its trust policy allows
// and that no other fact shows, or to "NotPrincipal".
const FactUnrepresentedTrust StructuralFactType = "unrepresented_trust"

// unrepresentedTrustFacts names what a trust policy allows and no other fact
// shows: every principal except those in a NotPrincipal, or a principal in a form
// that is skipped. Without them, a role would seem to trust fewer principals.
// There is one fact per statement and principal, with the conditions of the statement.
// Web identity providers named without an ARN, such as accounts.google.com, are
// included. Cognito identity pools have service_trust facts.
func unrepresentedTrustFacts(role types.RoleDetail) []StructuralFact {
	if role.AssumeRolePolicyDocument.Statement == nil {
		return nil
	}
	var facts []StructuralFact
	for _, statement := range *role.AssumeRolePolicyDocument.Statement {
		if !strings.EqualFold(statement.Effect, "Allow") || !coversAssumeRole(statement) {
			continue
		}
		var missing []string
		if statement.NotPrincipal != nil {
			missing = append(missing, "NotPrincipal")
		}
		services := assumingServices(statement)
		for _, p := range statement.ExtractPrincipals() {
			// AWS replaces a deleted user or role by its ID. Nobody can use it again.
			deleted := strings.HasPrefix(p, "AIDA") || strings.HasPrefix(p, "AROA")
			// A provider can use only this action. Without it, the statement allows it nothing.
			skipped := isFederated(statement, p) && (isIdentityPoolService(p) || !coversAction(statement, "sts:AssumeRoleWithWebIdentity"))
			if p != "*" && !arn.IsARN(p) && !deleted && !skipped && !slices.Contains(services, strings.TrimSuffix(strings.ToLower(p), ".cn")) {
				missing = append(missing, p)
			}
		}
		slices.Sort(missing)
		for _, p := range slices.Compact(missing) {
			facts = append(facts, StructuralFact{Type: FactUnrepresentedTrust, From: role.Arn, To: p, Confidence: 1, Conditions: convertConditions(statement.Condition)})
		}
	}
	return facts
}

// coversAssumeRole reports whether a statement covers an action that gives out
// credentials for the role. Others, such as sts:TagSession, do not.
func coversAssumeRole(statement types.PolicyStatement) bool {
	return slices.ContainsFunc([]string{"sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity"}, func(action string) bool {
		return coversAction(statement, action)
	})
}
