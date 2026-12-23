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
		arn := fmt.Sprintf("arn:aurelian:oidc::%s:web-identity/%s/built-in", gaad.AccountID, provider.name)
		found := false
		gaad.Roles.Range(func(_ string, role types.RoleDetail) bool {
			if !namesIssuer(role, provider.name) {
				return true
			}
			confidence := trustNever
			for _, token := range provider.tokens(role) {
				confidence = max(confidence, provider.trust(role, token))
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

// builtinToken is one token that an outsider can present.
type builtinToken struct {
	app     string   // the app of someone else, or empty for the outsider's own
	omitted []string // optional claims that the token does not have
	free    string   // the value of the free claim, or empty for one that no policy names
}

// tokens lists the choices of an outsider that can matter for the role. Each one
// is checked as a whole, because an Allow and a Deny can need different choices.
func (p builtinProvider) tokens(role types.RoleDetail) []builtinToken {
	omissions := [][]string{nil}
	for _, claim := range p.optional {
		for _, omitted := range omissions {
			omissions = append(omissions, append(slices.Clone(omitted), claim))
		}
	}
	free := []string{""}
	if p.free != "" {
		for _, value := range namedValues(role, p.name+":"+p.free) {
			free = append(free, value, strings.NewReplacer("*", "x", "?", "x").Replace(value))
		}
	}
	apps := append([]string{""}, namedValues(role, p.name+":"+p.app)...)

	var tokens []builtinToken
	for _, app := range apps {
		for _, omitted := range omissions {
			for _, value := range free {
				tokens = append(tokens, builtinToken{app: app, omitted: omitted, free: value})
			}
		}
	}
	return tokens
}

// trust is how sure it is that the outsider can get the token and that the role
// accepts it.
func (p builtinProvider) trust(role types.RoleDetail, token builtinToken) float64 {
	accepted := policyTrust(role, p.name, func(statement types.PolicyStatement) float64 {
		return conditionsHold(statement, func(operator, key string, patterns []string) float64 {
			return p.meets(token, operator, key, patterns)
		})
	})
	if token.app != "" {
		// It is not known whether outsiders can sign in to someone else's app.
		return min(accepted, trustUnconfirmed)
	}
	return accepted
}

func (p builtinProvider) meets(token builtinToken, operator, key string, patterns []string) float64 {
	claim, ok := strings.CutPrefix(key, p.name+":")
	if !ok {
		return trustUnconfirmed
	}
	omitted := slices.Contains(token.omitted, claim)
	if omitted && strings.HasSuffix(operator, "ifexists") {
		return trustAlways
	}
	return compareClaim(operator, func(operator string) []float64 {
		switch {
		case omitted: // matches nothing, so a negated operator holds
			return []float64{trustNever}
		case claim == p.app && token.app != "":
			return []float64{matchValue(operator, patterns, token.app)}
		case claim == p.free && token.free != "":
			return []float64{matchValue(operator, patterns, token.free)}
		case claim == p.app, claim == p.free, slices.Contains(p.user, claim):
			return []float64{matchOwnID(operator, patterns)}
		}
		return []float64{trustUnconfirmed}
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
