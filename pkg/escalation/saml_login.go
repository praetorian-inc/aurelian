package escalation

import (
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/types"
)

const (
	// A statement of a trust policy that allows or denies sts:AssumeRoleWithSAML.
	// From is the role, To the SAML provider as in the policy, or "*".
	FactSAMLLoginAllowed StructuralFactType = "saml_login_allowed"
	FactSAMLLoginDenied  StructuralFactType = "saml_login_denied"
)

// IdentitySources lists where the people come from who log in to an account
// without an IAM user.
type IdentitySources struct {
	Account string `json:"account"`
	// SAMLProviders are the ARNs of the SAML providers. nil means not read.
	SAMLProviders []string `json:"saml_providers"`
}

// samlLoginFacts is trustFacts for sts:AssumeRoleWithSAML. It also reports
// providers that do not exist or that belong to another account.
func samlLoginFacts(role types.RoleDetail) []StructuralFact {
	if role.AssumeRolePolicyDocument.Statement == nil {
		return nil
	}
	var facts []StructuralFact
	for _, statement := range *role.AssumeRolePolicyDocument.Statement {
		if !coversAction(statement, "sts:AssumeRoleWithSAML") {
			continue
		}
		kind, conditions := FactSAMLLoginAllowed, convertConditions(statement.Condition)
		if strings.EqualFold(statement.Effect, "Deny") {
			kind = FactSAMLLoginDenied
		}
		principals := statement.ExtractPrincipals()
		if statement.NotPrincipal != nil {
			except := (&types.PolicyStatement{Principal: statement.NotPrincipal}).ExtractPrincipals()
			conditions = append([]Condition{{Key: "NotPrincipal", Operator: "Unknown", Values: except}}, conditions...)
			principals = []string{"*"}
		}
		slices.Sort(principals)
		for _, p := range slices.Compact(principals) {
			if p == "*" || strings.Contains(p, ":saml-provider/") {
				facts = append(facts, StructuralFact{Type: kind, From: role.Arn, To: p, Confidence: 1, Conditions: conditions})
			}
		}
	}
	return facts
}
