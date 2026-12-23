package escalation

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/types"
)

// builtinProvider is an issuer that AWS accepts without an IAM provider, so no
// list of audiences limits its tokens. Anyone can register an app with it and
// sign in to that app. See the condition keys of each provider in
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html
type builtinProvider struct {
	name string
	// app is the claim that names the app.
	app string
	// user are the claims that name the user or the user's organization.
	user []string
	// optional are user claims that a token does not need to have.
	optional []string
	// free is a claim that the outsider can set to any value.
	free string
}

var builtinProviders = []builtinProvider{
	// A Google service account gets a token for any audience. As the token names the
	// account in azp, AWS compares the audience with oaud and not with aud.
	// https://cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateIdToken
	{
		name: "accounts.google.com", app: "aud", user: []string{"sub", "email", "google/organization_number"},
		optional: []string{"email", "google/organization_number"}, free: "oaud",
	},
	{name: "graph.facebook.com", app: "app_id", user: []string{"id"}},
	{name: "www.amazon.com", app: "app_id", user: []string{"user_id", "sub"}},
}

// CollectBuiltinProviderTrust returns an outsider for each built-in provider whose
// users can get a role, and a web_identity_trust fact for each such role.
func CollectBuiltinProviderTrust(gaad *types.AuthorizationAccountDetails) ([]Principal, []StructuralFact) {
	var outsiders []Principal
	var facts []StructuralFact
	for _, provider := range builtinProviders {
		arn := fmt.Sprintf("arn:aurelian:oidc::%s:web-identity/%s", gaad.AccountID, provider.name)
		found := false
		gaad.Roles.Range(func(_ string, role types.RoleDetail) bool {
			if !namesIssuer(role, provider.name) {
				return true
			}
			// With an app of their own, outsiders can certainly get a token.
			confidence := provider.trust(role, "")
			for _, app := range namedValues(role, provider.name+":"+provider.app) {
				// It is not known whether they can sign in to someone else's app.
				confidence = max(confidence, min(trustUnconfirmed, provider.trust(role, app)))
			}
			if confidence > trustNever {
				found = true
				facts = append(facts, StructuralFact{Type: FactWebIdentityTrust, From: arn, To: role.Arn, Confidence: confidence})
			}
			return true
		})
		if found {
			outsiders = append(outsiders, Principal{ARN: arn, Account: "external", Type: PrincipalTypeWebIdentity})
		}
	}
	slices.SortFunc(facts, func(a, b StructuralFact) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
	})
	return outsiders, facts
}

// trust is how sure it is that the role accepts an outsider's token for an app.
// An empty app is one that the outsider registered.
func (p builtinProvider) trust(role types.RoleDetail, app string) float64 {
	return policyTrust(role, p.name, func(statement types.PolicyStatement) float64 {
		return conditionsHold(statement, func(operator, key string, patterns []string) float64 {
			claim, ok := strings.CutPrefix(key, p.name+":")
			if !ok {
				return trustUnconfirmed
			}
			if slices.Contains(p.optional, claim) && strings.HasSuffix(operator, "ifexists") {
				return trustAlways // the outsider leaves the claim out
			}
			if p.free != "" && claim == p.free && app == "" {
				return trustAlways
			}
			return compareClaim(operator, func(operator string) []float64 {
				switch {
				case claim == p.app && app != "":
					return []float64{matchValue(operator, patterns, app)}
				case claim == p.app, slices.Contains(p.user, claim):
					return []float64{matchOwnID(operator, patterns)}
				}
				return []float64{trustUnconfirmed}
			})
		})
	})
}

// matchOwnID compares patterns with an ID of the outsider, which the provider
// makes up and which is therefore none of the IDs that a policy names.
func matchOwnID(operator string, patterns []string) float64 {
	best := trustNever
	for _, pattern := range patterns {
		if operator != "stringlike" || !strings.ContainsAny(pattern, "*?") {
			continue
		}
		if pattern == "*" {
			return trustAlways
		}
		best = trustUnconfirmed
	}
	return best
}
