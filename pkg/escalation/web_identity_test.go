package escalation

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	webRoleARN = "arn:aws:iam::111111111111:role/Deploy"
	githubARN  = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
	eksARN     = "arn:aws:iam::111111111111:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABC"
	privateARN = "arn:aws:iam::111111111111:oidc-provider/login.example.com"
)

var webProviders = []types.OIDCProvider{
	{ARN: githubARN, ClientIDs: []string{"sts.amazonaws.com"}},
	{ARN: "arn:aws:iam::111111111111:oidc-provider/app.terraform.io", ClientIDs: []string{"aws.workload.identity"}},
	{ARN: eksARN, ClientIDs: []string{"sts.amazonaws.com"}},
	{ARN: privateARN, ClientIDs: []string{"sts.amazonaws.com"}},
}

// webIdentityConfidence returns the confidence of the role's web_identity_trust
// fact, or 0 if there is none. statements is the JSON list of the trust policy.
func webIdentityConfidence(t *testing.T, statements string, providers []types.OIDCProvider) float64 {
	t.Helper()
	var list types.PolicyStatementList
	require.NoError(t, json.Unmarshal([]byte(statements), &list))
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
		Arn: webRoleARN, RoleName: "Deploy", AssumeRolePolicyDocument: types.Policy{Statement: &list},
	}}, nil)
	principals, facts := CollectWebIdentityTrust(gaad, providers)
	require.Equal(t, len(facts), len(principals), "an outsider without a fact is noise")
	if len(facts) == 0 {
		return 0
	}
	require.Len(t, facts, 1)
	assert.Equal(t, FactWebIdentityTrust, facts[0].Type)
	assert.Equal(t, webRoleARN, facts[0].To)
	assert.Equal(t, principals[0].ARN, facts[0].From)
	return facts[0].Confidence
}

func webStatement(effect, providerARN, condition string) string {
	return `{"Effect":"` + effect + `","Principal":{"Federated":"` + providerARN + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + condition + `}`
}

func TestCollectWebIdentityTrust_Conditions(t *testing.T) {
	const gh = "token.actions.githubusercontent.com"
	const eks = "oidc.eks.us-east-1.amazonaws.com/id/ABC"
	for name, tc := range map[string]struct {
		provider, condition string
		want                float64
	}{
		// The subject is not restricted, or its tenant is a wildcard.
		"no condition":                     {githubARN, `{}`, 1},
		"audience only":                    {githubARN, `{"StringEquals":{"` + gh + `:aud":"sts.amazonaws.com"}}`, 1},
		"any subject":                      {githubARN, `{"StringLike":{"` + gh + `:sub":"*"}}`, 1},
		"any repository":                   {githubARN, `{"StringLike":{"` + gh + `:sub":"repo:*"}}`, 1},
		"any owner, fixed repository name": {githubARN, `{"StringLike":{"` + gh + `:sub":"repo:*/infra:*"}}`, 1},
		"owner without a closing slash":    {githubARN, `{"StringLike":{"` + gh + `:sub":"repo:acme*"}}`, 1},
		"one open pattern among several":   {githubARN, `{"StringLike":{"` + gh + `:sub":["repo:acme/app:*","repo:*:ref:refs/heads/main"]}}`, 1},
		"key and operator case":            {githubARN, `{"stringlike":{"Token.Actions.GithubUserContent.com:SUB":"repo:*"}}`, 1},
		"set operator":                     {githubARN, `{"ForAllValues:StringLike":{"` + gh + `:sub":"repo:*"}}`, 1},
		"excluding one tenant":             {githubARN, `{"StringNotLike":{"` + gh + `:sub":"repo:acme/*"}}`, 1},
		"terraform, any organization":      {webProviders[1].ARN, `{"StringLike":{"app.terraform.io:sub":"organization:*:project:*"}}`, 1},

		// The subject names a tenant that is not the outsider.
		"one repository":                        {githubARN, `{"StringLike":{"` + gh + `:sub":"repo:acme/app:*"}}`, 0},
		"one owner":                             {githubARN, `{"StringLike":{"` + gh + `:sub":"repo:acme/*"}}`, 0},
		"exact subject":                         {githubARN, `{"StringEquals":{"` + gh + `:sub":"repo:acme/app:ref:refs/heads/main"}}`, 0},
		"a wildcard is literal in StringEquals": {githubARN, `{"StringEquals":{"` + gh + `:sub":"repo:*"}}`, 0},
		"StringLike without a wildcard":         {githubARN, `{"StringLike":{"` + gh + `:sub":"repo:acme/app:ref:refs/heads/main"}}`, 0},
		"open subject, fixed owner claim":       {githubARN, `{"StringLike":{"` + gh + `:sub":"repo:*"},"StringEquals":{"` + gh + `:repository_owner":"acme"}}`, 0},
		"fixed owner in repository claim":       {githubARN, `{"StringLike":{"` + gh + `:repository":"acme/*"}}`, 0},
		"terraform, one organization":           {webProviders[1].ARN, `{"StringLike":{"app.terraform.io:sub":"organization:acme:*"}}`, 0},

		// AWS rejects a token whose audience the provider or the role does not accept.
		"audience in another case":            {githubARN, `{"StringLike":{"` + gh + `:aud":"STS.*"}}`, 0},
		"audience the provider does not have": {githubARN, `{"StringEquals":{"` + gh + `:aud":"other"}}`, 0},

		// Not decidable from what is collected.
		"unknown key":               {githubARN, `{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`, 0.5},
		"reusable workflow":         {githubARN, `{"StringLike":{"` + gh + `:job_workflow_ref":"acme/ci/*"}}`, 0.5},
		"customized subject format": {githubARN, `{"StringLike":{"` + gh + `:sub":"environment:prod*"}}`, 0.5},

		// Whether an attacker can get a token from a private issuer is unknown.
		"private issuer, any subject":         {privateARN, `{}`, 0.5},
		"private issuer, name prefix":         {privateARN, `{"StringLike":{"login.example.com:sub":"team-*"}}`, 0},
		"cluster, any service account":        {eksARN, `{"StringEquals":{"` + eks + `:aud":"sts.amazonaws.com"}}`, 0.5},
		"cluster, any namespace":              {eksARN, `{"StringLike":{"` + eks + `:sub":"system:serviceaccount:*:app"}}`, 0.5},
		"cluster, one service account":        {eksARN, `{"StringEquals":{"` + eks + `:sub":"system:serviceaccount:default:app"}}`, 0},
		"cluster, any account, one namespace": {eksARN, `{"StringLike":{"` + eks + `:sub":"system:serviceaccount:default:*"}}`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := webIdentityConfidence(t, `[`+webStatement("Allow", tc.provider, tc.condition)+`]`, webProviders)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCollectWebIdentityTrust_Statements(t *testing.T) {
	const sub = "token.actions.githubusercontent.com:sub"
	open := webStatement("Allow", githubARN, `{}`)
	closed := webStatement("Allow", githubARN, `{"StringLike":{"`+sub+`":"repo:acme/*"}}`)
	for name, tc := range map[string]struct {
		statements string
		want       float64
	}{
		"one open statement is enough":  {closed + "," + open, 1},
		"sts:* covers the action":       {`{"Effect":"Allow","Principal":{"Federated":"` + githubARN + `"},"Action":"sts:*"}`, 1},
		"partial action wildcard":       {`{"Effect":"Allow","Principal":{"Federated":"` + githubARN + `"},"Action":"sts:AssumeRole*"}`, 1},
		"action in another case":        {`{"Effect":"Allow","Principal":{"Federated":"` + githubARN + `"},"Action":"STS:assumerolewithwebidentity"}`, 1},
		"deny in another case":          {open + `,{"Effect":"Deny","Principal":"*","Action":"STS:ASSUMEROLE*"}`, 0},
		"another action":                {`{"Effect":"Allow","Principal":{"Federated":"` + githubARN + `"},"Action":"sts:AssumeRole"}`, 0},
		"SAML provider":                 {`{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111111111111:saml-provider/idp"},"Action":"sts:*"}`, 0},
		"unregistered provider":         {webStatement("Allow", "arn:aws:iam::111111111111:oidc-provider/gitlab.com", `{}`), 0},
		"deny everyone":                 {open + `,{"Effect":"Deny","Principal":"*","Action":"*"}`, 0},
		"deny all but one owner":        {open + "," + webStatement("Deny", githubARN, `{"StringNotLike":{"`+sub+`":"repo:acme/*"}}`), 0},
		"deny one owner":                {open + "," + webStatement("Deny", githubARN, `{"StringLike":{"`+sub+`":"repo:acme/*"}}`), 1},
		"deny that cannot be evaluated": {open + "," + webStatement("Deny", githubARN, `{"NotIpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`), 0.5},
		"deny all other actions":        {open + `,{"Effect":"Deny","Principal":"*","NotAction":"sts:AssumeRole"}`, 0},
		"deny leaves out the action":    {open + `,{"Effect":"Deny","Principal":"*","NotAction":["sts:AssumeRole","sts:assumerolewithweb*"]}`, 1},
		"deny all other actions to one": {open + `,{"Effect":"Deny","Principal":{"Federated":"` + eksARN + `"},"NotAction":"sts:AssumeRole"}`, 1},
		"allow all other actions":       {`{"Effect":"Allow","Principal":{"Federated":"` + githubARN + `"},"NotAction":"sts:TagSession"}`, 1},
		"allow leaves out the action":   {`{"Effect":"Allow","Principal":{"Federated":"` + githubARN + `"},"NotAction":"sts:*"}`, 0},
		"deny for another provider":     {open + "," + webStatement("Deny", eksARN, `{}`), 1},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, webIdentityConfidence(t, "["+tc.statements+"]", webProviders))
		})
	}
}

func TestCollectWebIdentityTrust_ProviderEvidence(t *testing.T) {
	statements := `[` + webStatement("Allow", githubARN, `{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}`) + `]`
	assert.Equal(t, 0.5, webIdentityConfidence(t, statements, nil), "providers were not collected")
	assert.Equal(t, 0.0, webIdentityConfidence(t, statements, []types.OIDCProvider{}), "the account has no providers")
	assert.Equal(t, 0.5, webIdentityConfidence(t, statements, []types.OIDCProvider{{ARN: githubARN}}), "audiences could not be read")
	assert.Equal(t, 0.0, webIdentityConfidence(t, statements, []types.OIDCProvider{{ARN: githubARN, ClientIDs: []string{}}}), "no audience is accepted")
}

func TestAssemble_WebIdentityOutsider(t *testing.T) {
	var open types.PolicyStatementList
	require.NoError(t, json.Unmarshal([]byte("["+webStatement("Allow", githubARN, `{}`)+"]"), &open))
	role := func(name string) types.RoleDetail {
		return types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/" + name, RoleName: name, AssumeRolePolicyDocument: types.Policy{Statement: &open}}
	}
	m, err := Assemble(AssembleInput{
		GAAD:          types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{role("A"), role("B")}, nil),
		OIDCProviders: webProviders,
	})
	require.NoError(t, err)

	const outsider = "arn:aurelian:oidc::111111111111:web-identity/token.actions.githubusercontent.com"
	var outsiders []Principal
	for _, p := range m.Principals {
		if p.Type == PrincipalTypeWebIdentity {
			outsiders = append(outsiders, p)
		}
	}
	assert.Equal(t, []Principal{{ARN: outsider, Account: "external", Type: PrincipalTypeWebIdentity}}, outsiders, "one outsider per issuer")
	for _, name := range []string{"A", "B"} {
		assert.Contains(t, m.StructuralFacts, StructuralFact{Type: FactWebIdentityTrust, From: outsider, To: role(name).Arn, Confidence: 1})
	}
}

func TestCollectWebIdentityTrust_SharedIssuers(t *testing.T) {
	for name, tc := range map[string]struct {
		issuer, audience, condition string // no audience: it could not be read
		want                        float64
	}{
		// Every customer gets tokens for the same audience, or picks it.
		"codefresh, audience only":  {"oidc.codefresh.io", "https://g.codefresh.io", `{"StringEquals":{"oidc.codefresh.io:aud":"https://g.codefresh.io"}}`, 1},
		"codefresh, any account":    {"oidc.codefresh.io", "https://g.codefresh.io", `{"StringLike":{"oidc.codefresh.io:sub":"account:*:pipeline:*"}}`, 1},
		"codefresh, one account":    {"oidc.codefresh.io", "https://g.codefresh.io", `{"StringLike":{"oidc.codefresh.io:sub":"account:5f30ebd3:pipeline:*"}}`, 0},
		"scalr, audience only":      {"scalr.io", "deploy", `{"StringEquals":{"scalr.io:aud":"deploy"}}`, 1},
		"scalr, one account":        {"scalr.io", "deploy", `{"StringLike":{"scalr.io:sub":"account:mycorp:environment:*"}}`, 0},
		"scalr, audience not known": {"scalr.io", "", `{}`, 0.5},

		"pulumi v2, audience only": {"api.pulumi.com/oidc/v2", "sts.amazonaws.com", `{}`, 1},
		"pulumi v2, one customer":  {"api.pulumi.com/oidc/v2", "sts.amazonaws.com", `{"StringLike":{"api.pulumi.com/oidc/v2:sub":"pulumi:org:1234:*"}}`, 0},

		// The audience names the customer, and nobody else gets a token for it.
		"pulumi":                                {"api.pulumi.com/oidc", "aws:acme", `{}`, 0},
		"pulumi, audience not known":            {"api.pulumi.com/oidc", "", `{}`, 0.5},
		"pulumi, the role names the customer":   {"api.pulumi.com/oidc", "", `{"StringEquals":{"api.pulumi.com/oidc:aud":"aws:acme"}}`, 0},
		"pulumi, the role names nobody":         {"api.pulumi.com/oidc", "", `{"StringLike":{"api.pulumi.com/oidc:aud":"aws:*"}}`, 0.5},
		"vercel":                                {"oidc.vercel.com", "https://vercel.com/acme", `{"StringEquals":{"oidc.vercel.com:aud":"https://vercel.com/acme"}}`, 0},
		"vercel, audience not known, any owner": {"oidc.vercel.com", "", `{"StringLike":{"oidc.vercel.com:sub":"owner:*:project:site:*"}}`, 0.5},
		"vercel, audience not known, one owner": {"oidc.vercel.com", "", `{"StringLike":{"oidc.vercel.com:sub":"owner:acme:*"}}`, 0},
		"vercel, issuer of one team":            {"oidc.vercel.com/acme", "https://vercel.com/acme", `{}`, 0.5},
	} {
		t.Run(name, func(t *testing.T) {
			provider := types.OIDCProvider{ARN: "arn:aws:iam::111111111111:oidc-provider/" + tc.issuer}
			if tc.audience != "" {
				provider.ClientIDs = []string{tc.audience}
			}
			got := webIdentityConfidence(t, `[`+webStatement("Allow", provider.ARN, tc.condition)+`]`, []types.OIDCProvider{provider})
			assert.Equal(t, tc.want, got)
		})
	}
}
