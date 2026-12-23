package escalation

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	samlRoleARN     = "arn:aws:iam::111111111111:role/Staff"
	samlARN         = "arn:aws:iam::111111111111:saml-provider/corp"
	otherSAMLARN    = "arn:aws:iam::111111111111:saml-provider/partner"
	otherAccountARN = "arn:aws:iam::222222222222:saml-provider/corp"
)

func samlStatement(effect, provider, condition string) string {
	return `{"Effect":"` + effect + `","Principal":{"Federated":"` + provider + `"},"Action":"sts:AssumeRoleWithSAML","Condition":` + condition + `}`
}

func samlFacts(t *testing.T, roleARN, roleName, statements string, providers []string) []StructuralFact {
	t.Helper()
	var list types.PolicyStatementList
	require.NoError(t, json.Unmarshal([]byte("["+statements+"]"), &list))
	return CollectSAMLTrust(types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
		Arn: roleARN, RoleName: roleName, AssumeRolePolicyDocument: types.Policy{Statement: &list},
	}}, nil), providers)
}

func TestCollectSAMLTrust_Statements(t *testing.T) {
	open := samlStatement("Allow", samlARN, `{}`)
	for name, tc := range map[string]struct {
		statements string
		want       float64
	}{
		"no condition": {open, 1},
		// The attacker signs the assertion, so they choose every value in it.
		"audience":                {samlStatement("Allow", samlARN, `{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}`), 1},
		"subject and affiliation": {samlStatement("Allow", samlARN, `{"StringLike":{"saml:sub":"admin-*"},"ForAnyValue:StringEquals":{"saml:edupersonaffiliation":["staff"]}}`), 1},
		"excluded subject":        {samlStatement("Allow", samlARN, `{"StringNotEquals":{"saml:sub":"guest"}}`), 1},
		// saml:doc is the account and name of the provider.
		"this provider's name":    {samlStatement("Allow", samlARN, `{"StringEquals":{"saml:doc":"111111111111/corp"}}`), 1},
		"another provider's name": {samlStatement("Allow", samlARN, `{"StringEquals":{"saml:doc":"111111111111/partner"}}`), 0},
		// Not decidable from what is collected.
		"source address":     {samlStatement("Allow", samlARN, `{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`), 0.5},
		"hash of the issuer": {samlStatement("Allow", samlARN, `{"StringEquals":{"saml:namequalifier":"abc"}}`), 0.5},
		"session tag":        {samlStatement("Allow", samlARN, `{"StringEquals":{"aws:RequestTag/team":"a"}}`), 0.5},
		"missing attribute":  {samlStatement("Allow", samlARN, `{"Null":{"saml:sub":"true"}}`), 0.5},
		"nothing matches":    {samlStatement("Allow", samlARN, `{"StringNotLike":{"saml:sub":"*"}}`), 0.5},

		"one open statement is enough": {samlStatement("Allow", samlARN, `{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`) + "," + open, 1},
		"action wildcard and case":     {`{"Effect":"Allow","Principal":{"Federated":"` + samlARN + `"},"Action":["sts:assumerolewith*"]}`, 1},
		"another action":               {`{"Effect":"Allow","Principal":{"Federated":"` + samlARN + `"},"Action":["sts:AssumeRole","sts:TagSession"]}`, 0},
		"OIDC provider":                {`{"Effect":"Allow","Principal":{"Federated":"` + githubARN + `"},"Action":"sts:*"}`, 0},

		// AWS does not say whether "everyone" includes SAML callers.
		"everyone":                       {`{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithSAML","Condition":{"StringEquals":{"saml:doc":"111111111111/corp"}}}`, 0.5},
		"every AWS principal":            {`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:*","Condition":{"StringEquals":{"saml:doc":"111111111111/corp"}}}`, 0.5},
		"everyone and the provider":      {`{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":{"StringEquals":{"saml:doc":"111111111111/corp"}}},` + open, 1},
		"everyone, another action":       {`{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}`, 0},
		"everyone but the provider":      {`{"Effect":"Allow","Principal":"*","Action":"sts:*","Condition":{"StringEquals":{"saml:doc":"111111111111/corp"}}},` + samlStatement("Deny", samlARN, `{}`), 0},
		"deny a list with the provider":  {open + `,{"Effect":"Deny","Principal":{"Federated":["` + otherSAMLARN + `","` + samlARN + `"]},"Action":"sts:*"}`, 0},
		"deny every federated principal": {open + `,{"Effect":"Deny","Principal":{"Federated":"*"},"Action":"sts:*"}`, 0},
		"second deny is decisive":        {open + "," + samlStatement("Deny", samlARN, `{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`) + "," + samlStatement("Deny", samlARN, `{}`), 0},
		"deny needs all its conditions":  {open + "," + samlStatement("Deny", samlARN, `{"StringEquals":{"saml:doc":"111111111111/partner"},"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`), 1},
		"name pattern of the provider":   {samlStatement("Allow", samlARN, `{"ForAnyValue:StringLike":{"SAML:doc":["111111111111/x*","111111111111/co*"]}}`), 1},
		"name comparison without case":   {samlStatement("Allow", samlARN, `{"StringEqualsIgnoreCase":{"saml:doc":"111111111111/CORP"}}`), 1},
		"no name matches without case":   {samlStatement("Allow", samlARN, `{"StringEqualsIgnoreCase":{"saml:doc":"111111111111/partner"}}`), 0},

		"deny the provider":             {open + "," + samlStatement("Deny", samlARN, `{}`), 0},
		"deny everyone":                 {open + `,{"Effect":"Deny","Principal":"*","Action":"sts:*"}`, 0},
		"deny every AWS principal":      {open + `,{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"sts:*"}`, 0},
		"deny another provider":         {open + "," + samlStatement("Deny", otherSAMLARN, `{}`), 1},
		"deny another action":           {open + `,{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}`, 1},
		"deny with a condition":         {open + "," + samlStatement("Deny", samlARN, `{"NotIpAddress":{"aws:SourceIp":"192.0.2.0/24"}}`), 0.5},
		"deny this provider by name":    {open + "," + samlStatement("Deny", samlARN, `{"StringEquals":{"saml:doc":"111111111111/corp"}}`), 0},
		"deny another provider by name": {open + "," + samlStatement("Deny", samlARN, `{"StringEquals":{"saml:doc":"111111111111/partner"}}`), 1},
		"deny all but some principals":  {open + `,{"Effect":"Deny","NotPrincipal":{"AWS":"arn:aws:iam::111111111111:root"},"Action":"sts:*"}`, 0.5},
		"deny all but some actions":     {open + `,{"Effect":"Deny","Principal":"*","NotAction":"sts:AssumeRole"}`, 0},
		"deny all but this action":      {open + `,{"Effect":"Deny","Principal":"*","NotAction":"sts:AssumeRoleWithSAML"}`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			facts := samlFacts(t, samlRoleARN, "Staff", tc.statements, []string{samlARN, otherSAMLARN})
			if tc.want == 0 {
				assert.Empty(t, facts)
				return
			}
			assert.Equal(t, []StructuralFact{{Type: FactSAMLTrust, From: samlARN, To: samlRoleARN, Confidence: tc.want}}, facts)
		})
	}
}

func TestCollectSAMLTrust_Providers(t *testing.T) {
	open := samlStatement("Allow", samlARN, `{}`)
	fact := func(kind StructuralFactType, confidence float64) []StructuralFact {
		return []StructuralFact{{Type: kind, From: samlARN, To: samlRoleARN, Confidence: confidence}}
	}
	assert.Equal(t, fact(FactSAMLTrust, 0.5), samlFacts(t, samlRoleARN, "Staff", open, nil), "providers were not collected")
	assert.Equal(t, fact(FactSAMLTrustMissingProvider, 1), samlFacts(t, samlRoleARN, "Staff", open, []string{otherSAMLARN}), "the provider was deleted")
	assert.Empty(t, samlFacts(t, samlRoleARN, "Staff", samlStatement("Allow", otherAccountARN, `{}`), []string{samlARN}), "the provider must be in the role's account")

	mixed := `{"Effect":"Allow","Principal":{"AWS":"*","Federated":"` + samlARN + `"},"Action":"sts:AssumeRoleWithSAML"}`
	assert.Equal(t, fact(FactSAMLTrust, 1), samlFacts(t, samlRoleARN, "Staff", mixed, []string{samlARN}), "the statement also names the provider")
	assert.Equal(t, fact(FactSAMLTrust, 0.5), samlFacts(t, samlRoleARN, "Staff", mixed, nil), "named, but providers were not collected")
	assert.Empty(t, samlFacts(t, samlRoleARN, "Staff", `{"Effect":"Allow","Principal":"*","Action":"sts:*"}`, nil), "no provider is known")

	both := `{"Effect":"Allow","Principal":{"Federated":["` + samlARN + `","` + otherSAMLARN + `"]},"Action":"sts:AssumeRoleWithSAML"}`
	assert.Len(t, samlFacts(t, samlRoleARN, "Staff", both+","+both, []string{samlARN, otherSAMLARN}), 2, "one fact per provider")
}

// AssumeRoleWithSAML does not work on roles that IAM Identity Center manages.
func TestCollectSAMLTrust_IdentityCenterRoles(t *testing.T) {
	const name = "AWSReservedSSO_AdministratorAccess_0123456789abcdef"
	const provider = "arn:aws:iam::111111111111:saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE"
	open := samlStatement("Allow", provider, `{}`)
	assert.Empty(t, samlFacts(t, "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/"+name, name, open, []string{provider}))

	// AWS does not say whether customers can change or create the provider of
	// Identity Center. Other roles that trust it are therefore not certain.
	fact := StructuralFact{Type: FactSAMLTrust, From: provider, To: samlRoleARN, Confidence: 0.5}
	assert.Equal(t, []StructuralFact{fact}, samlFacts(t, samlRoleARN, "Staff", open, []string{provider}))
	assert.Equal(t, []StructuralFact{fact}, samlFacts(t, samlRoleARN, "Staff", open, nil), "providers were not collected")
	fact.Type = FactSAMLTrustMissingProvider
	assert.Equal(t, []StructuralFact{fact}, samlFacts(t, samlRoleARN, "Staff", open, []string{samlARN}), "the provider was deleted")
}

func TestAssemble_SAMLTrust(t *testing.T) {
	var open types.PolicyStatementList
	require.NoError(t, json.Unmarshal([]byte("["+samlStatement("Allow", samlARN, `{}`)+"]"), &open))
	m, err := Assemble(AssembleInput{
		GAAD: types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
			Arn: samlRoleARN, RoleName: "Staff", AssumeRolePolicyDocument: types.Policy{Statement: &open},
		}}, nil),
		SAMLProviders: []string{samlARN},
	})
	require.NoError(t, err)
	assert.Contains(t, m.StructuralFacts, StructuralFact{Type: FactSAMLTrust, From: samlARN, To: samlRoleARN, Confidence: 1})
}
