package escalation

import (
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// AWS accepts a SAML assertion that is signed with a certificate from the
// provider's metadata, without looking at the caller's IAM permissions. Whoever
// can replace that metadata can therefore sign an assertion for every role that
// trusts the provider. This file finds those roles. Users whom the real identity
// provider maps to a role are not modeled, because that mapping is not in AWS.

const samlAction = "sts:AssumeRoleWithSAML"

// identityCenterProvider starts the name of the provider that IAM Identity Center
// creates in each account. AWS does not say whether customers can change it.
const identityCenterProvider = "saml-provider/AWSSSO_"

// CollectSAMLTrust returns a fact from each SAML provider to each role that
// accepts an assertion the attacker signs for it. A nil providers slice means
// that the account's providers were not collected.
func CollectSAMLTrust(gaad *types.AuthorizationAccountDetails, providers []string) []StructuralFact {
	var facts []StructuralFact
	gaad.Roles.Range(func(_ string, role types.RoleDetail) bool {
		// AssumeRoleWithSAML does not work on roles that IAM Identity Center manages.
		if strings.HasPrefix(role.RoleName, "AWSReservedSSO_") {
			return true
		}
		for _, provider := range samlProviders(role, providers) {
			confidence := samlTrust(role, provider)
			if confidence == trustNever {
				continue
			}
			kind := FactSAMLTrust
			if providers == nil {
				confidence = trustUnconfirmed
			} else if !slices.Contains(providers, provider.String()) {
				kind = FactSAMLTrustMissingProvider
			}
			if strings.HasPrefix(provider.Resource, identityCenterProvider) {
				confidence = min(confidence, trustUnconfirmed)
			}
			facts = append(facts, StructuralFact{Type: kind, From: provider.String(), To: role.Arn, Confidence: confidence})
		}
		return true
	})
	return facts
}

// samlProviders lists the SAML providers that a role's trust policy names, and
// all listed ones if it names everyone. AWS requires them to be in the role's own
// account.
func samlProviders(role types.RoleDetail, listed []string) []arn.ARN {
	roleARN, err := arn.Parse(role.Arn)
	if err != nil || role.AssumeRolePolicyDocument.Statement == nil {
		return nil
	}
	var providers []arn.ARN
	for _, statement := range *role.AssumeRolePolicyDocument.Statement {
		var names []string
		if statement.Principal != nil && statement.Principal.Federated != nil {
			names = *statement.Principal.Federated
		}
		if namesEveryone(statement) {
			names = slices.Concat(names, listed)
		}
		for _, name := range names {
			provider, err := arn.Parse(name)
			if err == nil && strings.HasPrefix(provider.Resource, "saml-provider/") &&
				provider.AccountID == roleARN.AccountID && !slices.Contains(providers, provider) {
				providers = append(providers, provider)
			}
		}
	}
	return providers
}

// samlTrust is how sure it is that the role accepts an assertion that the
// attacker signs for the provider.
func samlTrust(role types.RoleDetail, provider arn.ARN) float64 {
	best, limit := trustNever, trustAlways
	for _, statement := range *role.AssumeRolePolicyDocument.Statement {
		if !coversSAML(statement, provider.String()) {
			continue
		}
		if strings.EqualFold(statement.Effect, "Allow") {
			allowed := samlConditions(statement, provider, trustAlways)
			if !namesProvider(statement, provider.String()) {
				// The statement names everyone. AWS does not say whether this includes SAML callers.
				allowed = min(allowed, trustUnconfirmed)
			}
			best = max(best, allowed)
			continue
		}
		// A Deny on a value in the assertion can be avoided, unless it conflicts
		// with what an Allow needs, so it counts as undecided.
		denied := samlConditions(statement, provider, trustUnconfirmed)
		if statement.NotPrincipal != nil {
			denied = min(denied, trustUnconfirmed)
		}
		limit = min(limit, trustAlways-denied)
	}
	return min(best, limit)
}

func coversSAML(statement types.PolicyStatement, provider string) bool {
	switch {
	case statement.Action != nil:
		if !matchesAnyAction(*statement.Action, samlAction) {
			return false
		}
	case statement.NotAction != nil:
		if matchesAnyAction(*statement.NotAction, samlAction) {
			return false
		}
	default:
		return false
	}
	if statement.Principal == nil {
		return statement.NotPrincipal != nil && strings.EqualFold(statement.Effect, "Deny")
	}
	return namesEveryone(statement) || namesProvider(statement, provider)
}

// namesEveryone reports whether the principal is "*", the equivalent
// {"AWS": "*"}, or {"Federated": "*"}.
func namesEveryone(statement types.PolicyStatement) bool {
	principal := statement.Principal
	return principal != nil && ((principal.AWS != nil && slices.Contains(*principal.AWS, "*")) || namesProvider(statement, "*"))
}

func namesProvider(statement types.PolicyStatement, provider string) bool {
	principal := statement.Principal
	return principal != nil && principal.Federated != nil && slices.Contains(*principal.Federated, provider)
}

func matchesAnyAction(patterns []string, action string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool { return iam.MatchesPattern(pattern, action) })
}

// samlConditions is how sure it is that every condition of a statement holds.
// chosen is the result for values that the attacker writes into the assertion.
func samlConditions(statement types.PolicyStatement, provider arn.ARN, chosen float64) float64 {
	result := trustAlways
	forEachCondition(statement, func(operator, key string, values []string) {
		result = min(result, samlCondition(operator, strings.ToLower(key), values, provider, chosen))
	})
	return result
}

func samlCondition(operator, key string, values []string, provider arn.ARN, chosen float64) float64 {
	if key == "saml:doc" { // the only key that does not come from the assertion
		doc := provider.AccountID + "/" + strings.TrimPrefix(provider.Resource, "saml-provider/")
		var holds bool
		switch operator {
		case "stringequals":
			holds = slices.Contains(values, doc)
		case "stringequalsignorecase":
			holds = slices.ContainsFunc(values, func(value string) bool { return strings.EqualFold(value, doc) })
		case "stringnotequals":
			holds = !slices.Contains(values, doc)
		case "stringlike":
			holds = anyPattern(values, doc)
		case "stringnotlike":
			holds = !anyPattern(values, doc)
		default:
			return trustUnconfirmed
		}
		if holds {
			return trustAlways
		}
		return trustNever
	}
	// saml:namequalifier is a hash that includes the issuer name of the replaced
	// metadata, which the attacker may not know.
	if !strings.HasPrefix(key, "saml:") || key == "saml:namequalifier" {
		return trustUnconfirmed
	}
	switch operator {
	case "stringequals", "stringequalsignorecase", "stringlike", "stringnotequals", "stringnotequalsignorecase":
		return chosen
	case "stringnotlike":
		if !slices.Contains(values, "*") {
			return chosen
		}
	}
	return trustUnconfirmed
}
