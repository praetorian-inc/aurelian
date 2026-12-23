package escalation

import (
	"maps"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// FactUnrepresentedTrust links a role to a principal that its trust policy allows
// and that no other fact shows, or to "NotPrincipal".
const FactUnrepresentedTrust StructuralFactType = "unrepresented_trust"

// unrepresentedTrustFacts names what a trust policy allows and no other fact
// shows: every principal except those in a NotPrincipal, or a principal in a form
// that is skipped. Without them, a role would seem to trust fewer principals.
// Web identity providers named without an ARN, such as accounts.google.com, are
// left out: nobody calls sts:AssumeRole as one, so they hide no such trust.
func unrepresentedTrustFacts(role types.RoleDetail) []StructuralFact {
	if role.AssumeRolePolicyDocument.Statement == nil {
		return nil
	}
	confidences := map[string]float64{}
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
			provider := statement.Principal.Federated != nil && slices.Contains(*statement.Principal.Federated, p)
			if p != "*" && !arn.IsARN(p) && !deleted && !provider && !slices.Contains(services, strings.TrimSuffix(strings.ToLower(p), ".cn")) {
				missing = append(missing, p)
			}
		}
		confidence := 1.0
		if statement.Condition != nil {
			confidence = unconfirmedServiceTrust
		}
		for _, p := range missing {
			confidences[p] = max(confidences[p], confidence)
		}
	}
	var facts []StructuralFact
	for _, p := range slices.Sorted(maps.Keys(confidences)) {
		facts = append(facts, StructuralFact{Type: FactUnrepresentedTrust, From: role.Arn, To: p, Confidence: confidences[p]})
	}
	return facts
}

// coversAssumeRole reports whether a statement covers an action that gives out
// credentials for the role. Others, such as sts:TagSession, do not.
func coversAssumeRole(statement types.PolicyStatement) bool {
	return slices.ContainsFunc([]string{"sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity"}, func(action string) bool {
		return coversSTSAction(statement, action)
	})
}

// coversSTSAction reports whether the Action or NotAction of a statement covers action.
func coversSTSAction(statement types.PolicyStatement, action string) bool {
	matches := func(pattern string) bool { return iam.MatchesPattern(pattern, action) }
	if statement.Action != nil {
		return slices.ContainsFunc(*statement.Action, matches)
	}
	return statement.NotAction != nil && !slices.ContainsFunc(*statement.NotAction, matches)
}
