package escalation

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCollectBuiltinProviderTrust(t *testing.T) {
	const google, facebook, amazon = "accounts.google.com", "graph.facebook.com", "www.amazon.com"
	allow := func(provider, conditions string) string { return webStatement("Allow", provider, "{"+conditions+"}") }
	deny := func(provider, conditions string) string { return webStatement("Deny", provider, "{"+conditions+"}") }
	app := `"StringEquals":{"accounts.google.com:aud":"123.apps"}`
	for name, tc := range map[string]struct {
		provider, statements string
		want                 float64
	}{
		// Anyone can register an app and sign in to it.
		"google, no condition":            {google, allow(google, ``), 1},
		"facebook, no condition":          {facebook, allow(facebook, ``), 1},
		"amazon, no condition":            {amazon, allow(amazon, ``), 1},
		"any app":                         {google, allow(google, `"StringLike":{"accounts.google.com:aud":"*"}`), 1},
		"every app but one":               {google, allow(google, `"StringNotEquals":{"accounts.google.com:aud":"123.apps"}`), 1},
		"every user but one":              {google, allow(google, `"StringNotEquals":{"accounts.google.com:sub":"1"}`), 1},
		"google, only the audience oaud":  {google, allow(google, `"StringEquals":{"accounts.google.com:oaud":"https://api.example.com"}`), 1},
		"google, email only if it exists": {google, allow(google, `"StringEqualsIfExists":{"accounts.google.com:email":"a@example.com"}`), 1},

		// It is not known who can sign in to the app.
		"google, one app":          {google, allow(google, app), 0.5},
		"facebook, one app":        {facebook, allow(facebook, `"StringEquals":{"graph.facebook.com:app_id":"1"}`), 0.5},
		"amazon, one app":          {amazon, allow(amazon, `"StringEquals":{"www.amazon.com:app_id":"1"}`), 0.5},
		"google, one app and oaud": {google, allow(google, `"StringEquals":{"accounts.google.com:aud":"123.apps","accounts.google.com:oaud":"x"}`), 0.5},
		"apps with a prefix":       {google, allow(google, `"StringLike":{"accounts.google.com:aud":"123*"}`), 0.5},
		"users of an email domain": {google, allow(google, `"StringLike":{"accounts.google.com:email":"*@example.com"}`), 0.5},
		"not evaluated":            {google, allow(google, `"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}`), 0.5},

		// The user is someone else.
		"google, one user":                {google, allow(google, `"StringEquals":{"accounts.google.com:aud":"123.apps","accounts.google.com:sub":"1"}`), 0},
		"google, one email":               {google, allow(google, `"StringEquals":{"accounts.google.com:email":"a@example.com"}`), 0},
		"google, one organization":        {google, allow(google, `"StringEquals":{"accounts.google.com:google/organization_number":"1"}`), 0},
		"facebook, one user":              {facebook, allow(facebook, `"StringEquals":{"graph.facebook.com:id":"1"}`), 0},
		"amazon, one user":                {amazon, allow(amazon, `"StringEquals":{"www.amazon.com:user_id":"1"}`), 0},
		"amazon, one subject":             {amazon, allow(amazon, `"StringEquals":{"www.amazon.com:sub":"1"}`), 0},
		"a claim of another provider":     {google, allow(google, `"StringEquals":{"graph.facebook.com:app_id":"1"}`), 0.5},
		"a wildcard is literal in Equals": {google, allow(google, `"StringEquals":{"accounts.google.com:sub":"*"}`), 0},

		"deny everyone":                {google, allow(google, ``) + `,{"Effect":"Deny","Principal":"*","Action":"*"}`, 0},
		"deny all other apps":          {google, allow(google, ``) + "," + deny(google, `"StringNotEquals":{"accounts.google.com:aud":"123.apps"}`), 0.5},
		"deny another app":             {google, allow(google, app) + "," + deny(google, `"StringEquals":{"accounts.google.com:aud":"456.apps"}`), 0.5},
		"deny the only app":            {google, allow(google, app) + "," + deny(google, app), 0},
		"deny one email, if it exists": {google, allow(google, ``) + "," + deny(google, `"StringEqualsIfExists":{"accounts.google.com:email":"a@example.com"}`), 1},
		"deny one oaud":                {google, allow(google, ``) + "," + deny(google, `"StringEquals":{"accounts.google.com:oaud":"x"}`), 1},
		"deny the only oaud":           {google, allow(google, `"StringEquals":{"accounts.google.com:oaud":"x"}`) + "," + deny(google, `"StringEquals":{"accounts.google.com:oaud":"x"}`), 0},
		"allow and deny need a different token": {google, allow(google, `"StringEqualsIfExists":{"accounts.google.com:email":"a@example.com"}`) + "," +
			deny(google, `"StringEqualsIfExists":{"accounts.google.com:email":"b@example.com"}`), 0},
		"deny tokens without one email": {google, allow(google, ``) + "," + deny(google, `"StringNotEquals":{"accounts.google.com:email":"a@example.com"}`), 0},
		"oaud with a pattern":           {google, allow(google, `"StringLike":{"accounts.google.com:oaud":"https://api.example.com/*"}`), 1},
		"deny another provider":         {google, allow(google, ``) + "," + deny(facebook, ``), 1},
		"everyone, no provider named":   {google, `{"Effect":"Allow","Principal":"*","Action":"sts:*"}`, 0},
		"another action":                {google, `{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},"Action":"sts:TagSession"}`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var list types.PolicyStatementList
			require.NoError(t, json.Unmarshal([]byte("["+tc.statements+"]"), &list))
			gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
				Arn: webRoleARN, RoleName: "Deploy", AssumeRolePolicyDocument: types.Policy{Statement: &list},
			}}, nil)
			principals, facts := CollectBuiltinProviderTrust(gaad)
			if tc.want == 0 {
				assert.Empty(t, principals)
				assert.Empty(t, facts)
				return
			}
			outsider := "arn:aurelian:oidc::111111111111:web-identity/" + tc.provider + "/built-in"
			assert.Equal(t, []Principal{{ARN: outsider, Account: "external", Type: PrincipalTypeWebIdentity}}, principals)
			assert.Equal(t, []StructuralFact{{Type: FactWebIdentityTrust, From: outsider, To: webRoleARN, Confidence: tc.want}}, facts)
		})
	}
}

func TestAssemble_BuiltinProviderOutsider(t *testing.T) {
	var list types.PolicyStatementList
	require.NoError(t, json.Unmarshal([]byte("["+webStatement("Allow", "accounts.google.com", `{}`)+"]"), &list))
	m, err := Assemble(AssembleInput{GAAD: types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
		Arn: webRoleARN, RoleName: "Deploy", AssumeRolePolicyDocument: types.Policy{Statement: &list},
	}}, nil)})
	require.NoError(t, err)
	const outsider = "arn:aurelian:oidc::111111111111:web-identity/accounts.google.com/built-in"
	assert.Contains(t, m.Principals, Principal{ARN: outsider, Account: "external", Type: PrincipalTypeWebIdentity})
	assert.Contains(t, m.StructuralFacts, StructuralFact{Type: FactWebIdentityTrust, From: outsider, To: webRoleARN, Confidence: 1})
}

// An account can also register one of these providers in IAM.
func TestAssemble_BuiltinProviderAlsoInIAM(t *testing.T) {
	const registered = "arn:aws:iam::111111111111:oidc-provider/accounts.google.com"
	var list types.PolicyStatementList
	require.NoError(t, json.Unmarshal([]byte("["+webStatement("Allow", "accounts.google.com", `{}`)+","+webStatement("Allow", registered, `{}`)+"]"), &list))
	m, err := Assemble(AssembleInput{
		GAAD: types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
			Arn: webRoleARN, RoleName: "Deploy", AssumeRolePolicyDocument: types.Policy{Statement: &list},
		}}, nil),
		OIDCProviders: []types.OIDCProvider{{ARN: registered, ClientIDs: []string{"app"}}},
	})
	require.NoError(t, err)
	seen := map[string]bool{}
	for _, p := range m.Principals {
		assert.False(t, seen[p.ARN], "duplicate principal %s", p.ARN)
		seen[p.ARN] = true
	}
	assert.Len(t, seen, 3, "the role and two outsiders")
}
