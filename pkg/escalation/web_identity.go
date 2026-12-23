package escalation

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// AWS decides AssumeRoleWithWebIdentity from the role's trust policy and the
// token's claims, without looking at the caller's IAM permissions. The attacker
// is therefore someone outside IAM who can get a token from the issuer. This file
// models one such outsider per issuer and finds the roles that let them in: those
// whose conditions do not tie the token to a tenant or subject the outsider
// cannot be.

// tokenIssuer describes the subjects an outsider can get a token for.
type tokenIssuer struct {
	// public issuers give a token to anyone who signs up, for any audience. For
	// other issuers it is unknown whether an attacker can get a token at all.
	public bool
	// unconfirmed is set if it is not known that a customer of a public issuer can
	// use its token. In most cases only a service of the vendor uses the role.
	unconfirmed bool
	// A subject starts with namespace, then the tenant, which ends at delimiter.
	namespace, delimiter string
	// tenantClaims are other claims that name the tenant, without a namespace.
	tenantClaims []string
	// tenantAudience is set if the audience names the tenant, after audiencePrefix.
	// The issuer gives nobody else a token for that audience.
	tenantAudience bool
	audiencePrefix string
}

// publicIssuers are shared by all their customers, so only a claim separates one
// customer from another. These are the issuers on the AWS list, except for
//   - Amazon Cognito, which AWS has built in: it is no OIDC provider in IAM.
//   - Microsoft Sentinel (sts.windows.net/33e01921-...), which counts as private. It
//     names the customer only in sts:RoleSessionName, and it is not documented that
//     nobody else can choose that name.
//
// The formats come from documentation and were not tested with real tokens. See
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_oidc_secure-by-default.html
var publicIssuers = map[string]tokenIssuer{
	"token.actions.githubusercontent.com": {
		public: true, namespace: "repo:", delimiter: "/",
		tenantClaims: []string{"repository", "repository_id", "repository_owner", "repository_owner_id"},
	},
	"gitlab.com":          {public: true, namespace: "project_path:", delimiter: "/"},
	"app.terraform.io":    {public: true, namespace: "organization:", delimiter: ":"},
	"agent.buildkite.com": {public: true, namespace: "organization:", delimiter: ":"},
	// https://codefresh.io/docs/docs/integrations/oidc-pipelines/
	"oidc.codefresh.io": {public: true, namespace: "account:", delimiter: ":"},
	// https://docs.scalr.io/docs/aws
	"scalr.io": {public: true, namespace: "account:", delimiter: ":"},
	// https://www.pulumi.com/docs/esc/guides/configuring-oidc/aws/
	"api.pulumi.com/oidc": {public: true, namespace: "pulumi:environments:org:", delimiter: ":", tenantAudience: true, audiencePrefix: "aws:"},
	// Unlike the first issuer, this one gives a token for any audience.
	// https://www.pulumi.com/docs/esc/guides/configuring-oidc/
	"api.pulumi.com/oidc/v2": {public: true, namespace: "pulumi:org:", delimiter: ":"},
	// https://vercel.com/docs/oidc/reference
	"oidc.vercel.com": {public: true, namespace: "owner:", delimiter: ":", tenantAudience: true, audiencePrefix: "https://vercel.com/"},
	// The audience is the name of the organization. Archived page:
	// https://web.archive.org/web/20260209180800/https://docs.sandboxes.cloud/docs/cloud-resources-setup
	"sandboxes.cloud": {public: true, tenantAudience: true},

	// https://shisho.dev/docs/g/getting-started/integrate-apps/aws/
	"tokens.cloud.shisho.dev": {public: true, unconfirmed: true, namespace: "job:", delimiter: ":"},
	// https://docs.upbound.io/manuals/packages/providers/authentication/
	"proidc.upbound.io": {public: true, unconfirmed: true, namespace: "mcp:", delimiter: "/"},
	// Archived page:
	// https://web.archive.org/web/20250829150814/https://dvc.org/doc/studio/user-guide/openid-connect
	"studio.datachain.ai/api": {public: true, unconfirmed: true, namespace: "credentials:", delimiter: "/"},
	// The subject is the URL of the enterprise, also https://<subdomain>.ghe.com.
	// https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise
	"oidc-configuration.audit-log.githubusercontent.com": {public: true, unconfirmed: true, namespace: "https://github.com/", delimiter: "/"},
	// The former issuer of GitHub Actions. Its metadata now names
	// token.actions.githubusercontent.com as the issuer, so AWS probably accepts no
	// new token for it. That is not documented, so it stays unconfirmed. That its
	// subjects look like those of the new issuer is an assumption.
	// https://vstoken.actions.githubusercontent.com/.well-known/openid-configuration
	"vstoken.actions.githubusercontent.com": {
		public: true, unconfirmed: true, namespace: "repo:", delimiter: "/",
		tenantClaims: []string{"repository", "repository_id", "repository_owner", "repository_owner_id"},
	},
}

// turbonomicHosts serve the issuers of IBM Turbonomic, one per region, and those
// of other OpenShift clusters, which have the same subjects. IBM adds regions, so
// they are not listed one by one. The price is that the start of a namespace name
// counts as open for those clusters too, although only their owner can create one.
// https://www.ibm.com/docs/en/tarm/8.17.x?topic=targets-setting-up-aws-iam-role-saas-deployments
var turbonomicHosts = []string{"oidc.op1.openshiftapps.com/", "rh-oidc.s3.us-east-1.amazonaws.com/"}

const (
	webIdentityAction = "sts:AssumeRoleWithWebIdentity"

	// How sure it is that the outsider is let in. Anything between never and
	// always is unconfirmed, and the solver reports it as speculative.
	trustNever       = 0.0
	trustUnconfirmed = 0.5
	trustAlways      = 1.0
)

func lookupIssuer(name string) tokenIssuer {
	if issuer, ok := publicIssuers[name]; ok {
		return issuer
	}
	if slices.ContainsFunc(turbonomicHosts, func(host string) bool { return strings.HasPrefix(name, host) }) {
		return tokenIssuer{public: true, unconfirmed: true, namespace: "system:serviceaccount:", delimiter: ":"}
	}
	if strings.HasPrefix(name, "oidc.eks.") {
		return tokenIssuer{namespace: "system:serviceaccount:", delimiter: ":"}
	}
	return tokenIssuer{}
}

// CollectWebIdentityTrust returns an outsider for each OIDC issuer that at least
// one role trusts too broadly, and a web_identity_trust fact for each such role.
// A nil providers slice means that the account's providers were not collected.
func CollectWebIdentityTrust(gaad *types.AuthorizationAccountDetails, providers []types.OIDCProvider) ([]Principal, []StructuralFact) {
	var outsiders []Principal
	var facts []StructuralFact
	seen := make(map[string]bool)
	gaad.Roles.Range(func(_ string, role types.RoleDetail) bool {
		for _, providerARN := range webIdentityProviders(role) {
			issuerName, _ := oidcIssuer(providerARN)
			confidence := outsiderTrust(role, providerARN, issuerName, providers)
			if confidence == trustNever {
				continue
			}
			outsiderARN := fmt.Sprintf("arn:aurelian:oidc::%s:web-identity/%s", gaad.AccountID, issuerName)
			if !seen[outsiderARN] {
				seen[outsiderARN] = true
				outsiders = append(outsiders, Principal{ARN: outsiderARN, Account: "external", Type: PrincipalTypeWebIdentity})
			}
			facts = append(facts, StructuralFact{Type: FactWebIdentityTrust, From: outsiderARN, To: role.Arn, Confidence: confidence})
		}
		return true
	})
	return outsiders, facts
}

// webIdentityProviders lists the OIDC providers a role's trust policy names.
func webIdentityProviders(role types.RoleDetail) []string {
	if role.AssumeRolePolicyDocument.Statement == nil {
		return nil
	}
	var providers []string
	seen := make(map[string]bool)
	for _, statement := range *role.AssumeRolePolicyDocument.Statement {
		if statement.Principal == nil || statement.Principal.Federated == nil {
			continue
		}
		for _, provider := range *statement.Principal.Federated {
			if _, ok := oidcIssuer(provider); ok && !seen[provider] {
				seen[provider] = true
				providers = append(providers, provider)
			}
		}
	}
	return providers
}

// oidcIssuer returns the issuer of an IAM OIDC provider: its URL without the scheme.
func oidcIssuer(providerARN string) (string, bool) {
	parsed, err := arn.Parse(providerARN)
	if err != nil {
		return "", false
	}
	return strings.CutPrefix(parsed.Resource, "oidc-provider/")
}

// outsiderTrust reports how sure it is that the role lets an outsider with a
// token from the issuer in.
func outsiderTrust(role types.RoleDetail, providerARN, issuerName string, providers []types.OIDCProvider) float64 {
	issuer := lookupIssuer(issuerName)
	best := trustNever
	limit := trustAlways
	if !issuer.public || issuer.unconfirmed {
		limit = trustUnconfirmed
	}

	// AWS accepts only the audiences registered with the provider.
	var audiences []string
	if providers == nil {
		limit = trustUnconfirmed
	} else {
		i := slices.IndexFunc(providers, func(p types.OIDCProvider) bool { return p.ARN == providerARN })
		if i < 0 {
			return trustNever // the provider was deleted
		}
		audiences = providers[i].ClientIDs
	}
	if audiences == nil {
		limit = trustUnconfirmed
	} else if len(audiences) == 0 {
		return trustNever
	} else if issuer.tenantAudience {
		return trustNever // the provider accepts only the tenants it names
	}

	for _, statement := range *role.AssumeRolePolicyDocument.Statement {
		if !coversWebIdentity(statement, providerARN) {
			continue
		}
		if strings.EqualFold(statement.Effect, "Allow") {
			best = max(best, statementTrust(statement, issuer, issuerName, audiences))
			continue
		}
		if !strings.EqualFold(statement.Effect, "Deny") {
			continue
		}
		switch denyMatches(statement, issuer, issuerName, audiences) {
		case trustAlways:
			return trustNever
		case trustUnconfirmed:
			limit = trustUnconfirmed
		}
	}
	return min(best, limit)
}

func coversWebIdentity(statement types.PolicyStatement, providerARN string) bool {
	if statement.Principal == nil || statement.Principal.Federated == nil {
		return false
	}
	return coversAction(statement, webIdentityAction) &&
		(slices.Contains(*statement.Principal.Federated, providerARN) || slices.Contains(*statement.Principal.Federated, "*"))
}

// statementTrust is how sure it is that an outsider can meet every condition.
func statementTrust(statement types.PolicyStatement, issuer tokenIssuer, issuerName string, audiences []string) float64 {
	result := trustAlways
	forEachCondition(statement, func(operator, key string, values []string) {
		result = min(result, conditionTrust(operator, key, values, issuer, issuerName, audiences))
	})
	return result
}

// denyMatches is how sure it is that a Deny catches the outsider. The outsider
// picks a token to stay clear of it, so it is certain only without conditions,
// or if it denies every tenant except ones the outsider cannot be.
func denyMatches(statement types.PolicyStatement, issuer tokenIssuer, issuerName string, audiences []string) float64 {
	result := trustAlways
	forEachCondition(statement, func(operator, key string, values []string) {
		if names, ok := tenantClaim(key, issuer, issuerName); ok {
			switch operator {
			case "stringnotequals", "stringnotequalsignorecase":
				return
			case "stringnotlike":
				if subjectTrust(values, names) == trustNever {
					return
				}
			}
		}
		result = min(result, trustUnconfirmed, conditionTrust(operator, key, values, issuer, issuerName, audiences))
	})
	return result
}

func forEachCondition(statement types.PolicyStatement, visit func(operator, key string, values []string)) {
	if statement.Condition == nil {
		return
	}
	for operator, conditions := range *statement.Condition {
		operator = strings.ToLower(operator)
		// Every token has exactly one subject and one audience, so these
		// modifiers do not change the outcome for the claims resolved here.
		operator = strings.TrimPrefix(operator, "foranyvalue:")
		operator = strings.TrimPrefix(operator, "forallvalues:")
		operator = strings.TrimSuffix(operator, "ifexists")
		for key, values := range conditions {
			visit(operator, key, values)
		}
	}
}

// conditionTrust is how sure it is that an outsider can meet one condition.
func conditionTrust(operator, key string, values []string, issuer tokenIssuer, issuerName string, audiences []string) float64 {
	if names, ok := tenantClaim(key, issuer, issuerName); ok {
		switch operator {
		case "stringequals", "stringequalsignorecase":
			return trustNever // one exact name, which belongs to someone else
		case "stringlike":
			return subjectTrust(values, names)
		case "stringnotequals", "stringnotequalsignorecase", "stringnotlike":
			if operator == "stringnotlike" && slices.Contains(values, "*") {
				return trustNever
			}
			return trustAlways
		}
		return trustUnconfirmed
	}
	if strings.EqualFold(key, issuerName+":aud") {
		if audiences == nil {
			return trustUnconfirmed
		}
		for _, audience := range audiences {
			var matches, known bool
			switch operator {
			case "stringequals":
				matches, known = slices.Contains(values, audience), true
			case "stringnotequals":
				matches, known = !slices.Contains(values, audience), true
			case "stringlike":
				matches, known = anyPattern(values, audience), true
			case "stringnotlike":
				matches, known = !anyPattern(values, audience), true
			}
			if !known {
				return trustUnconfirmed
			}
			if matches {
				return trustAlways
			}
		}
		return trustNever
	}
	return trustUnconfirmed
}

// subjectTrust is how sure it is that an outsider can get a token whose subject
// matches one of the patterns. Only the text before the first wildcard matters:
// it either leaves the tenant open or names one.
func subjectTrust(patterns []string, issuer tokenIssuer) float64 {
	best := trustNever
	for _, pattern := range patterns {
		wildcard := strings.IndexAny(pattern, "*?")
		if wildcard < 0 {
			continue
		}
		fixed := pattern[:wildcard]
		if strings.HasPrefix(issuer.namespace, fixed) {
			return trustAlways
		}
		tenant, ok := strings.CutPrefix(fixed, issuer.namespace)
		switch {
		case !issuer.public:
			// Part of a name in someone else's system: not the outsider's to pick.
		case !ok:
			best = max(best, trustUnconfirmed) // a customized subject format
		case !strings.Contains(tenant, issuer.delimiter):
			return trustAlways // "repo:acme*" also matches a new owner "acme-x"
		}
	}
	return best
}

// tenantClaim reports whether a condition key is a claim that names the tenant,
// and how such names are built.
func tenantClaim(key string, issuer tokenIssuer, issuerName string) (tokenIssuer, bool) {
	if strings.EqualFold(key, issuerName+":sub") {
		// Without a known format, the subject of a public issuer may name no tenant.
		return issuer, !issuer.public || issuer.namespace != ""
	}
	if issuer.tenantAudience && strings.EqualFold(key, issuerName+":aud") {
		return tokenIssuer{public: issuer.public, namespace: issuer.audiencePrefix, delimiter: "/"}, true
	}
	for _, claim := range issuer.tenantClaims {
		if strings.EqualFold(key, issuerName+":"+claim) {
			return tokenIssuer{public: issuer.public, delimiter: issuer.delimiter}, true
		}
	}
	return tokenIssuer{}, false
}

// anyPattern matches like StringLike, which is case-sensitive, unlike
// iam.MatchesPattern.
func anyPattern(patterns []string, value string) bool {
	for _, pattern := range patterns {
		expr := strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(pattern))
		if matched, err := regexp.MatchString("^(?:"+expr+")$", value); err == nil && matched {
			return true
		}
	}
	return false
}
