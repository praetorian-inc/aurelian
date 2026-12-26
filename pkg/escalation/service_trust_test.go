package escalation

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/aurelian/pkg/types"
)

func TestServiceTrustFacts_NotAction(t *testing.T) {
	const allowLambda = `{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}`
	for name, tt := range map[string]struct {
		statements string
		want       []string
	}{
		"allows AssumeRole":                {`{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"NotAction":"sts:TagSession"}`, []string{"allow lambda.amazonaws.com"}},
		"allows AssumeRole on a condition": {`{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"NotAction":"sts:TagSession","Condition":{"StringEquals":{"aws:SourceAccount":"111111111111"}}}`, []string{"allow lambda.amazonaws.com if aws:SourceAccount"}},
		"leaves AssumeRole out":            {`{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"NotAction":["sts:TagSession","STS:Assume*"]}`, nil},
		"denies AssumeRole":                {allowLambda + `,{"Effect":"Deny","Principal":{"Service":"lambda.amazonaws.com"},"NotAction":"sts:TagSession"}`, []string{"allow lambda.amazonaws.com", "deny lambda.amazonaws.com"}},
		"denies all but AssumeRole":        {allowLambda + `,{"Effect":"Deny","Principal":{"Service":"lambda.amazonaws.com"},"NotAction":"sts:AssumeRole"}`, []string{"allow lambda.amazonaws.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, describeServiceTrust(t, tt.statements))
		})
	}
}

func TestServiceTrustFacts_IdentityPools(t *testing.T) {
	const (
		cognito = "cognito-identity.amazonaws.com"
		google  = "accounts.google.com"
		aud     = cognito + ":aud"
		web     = "sts:AssumeRoleWithWebIdentity"
		onePool = `{"StringEquals":{"cognito-identity.amazonaws.com:aud":"us-east-1:01234567-89ab-cdef-0123-456789abcdef"}}`
		ec2     = `{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}`
	)
	statement := func(effect, principal, action, condition string) string {
		if condition != "" {
			condition = `,"Condition":` + condition
		}
		return `{"Effect":"` + effect + `","Principal":` + principal + `,"Action":"` + action + `"` + condition + `}`
	}
	federated := func(name string) string { return `{"Federated":"` + name + `"}` }
	pool := statement("Allow", federated(cognito), web, onePool)

	for name, tt := range map[string]struct {
		statements string
		want       []string
	}{
		"one pool":                       {pool, []string{"allow " + cognito + " if " + aud}},
		"no condition":                   {statement("Allow", federated(cognito), web, ""), []string{"allow " + cognito}},
		"next to another service":        {ec2 + "," + pool, []string{"allow ec2.amazonaws.com", "allow " + cognito + " if " + aud}},
		"another provider":               {statement("Allow", federated(google), web, ""), nil},
		"another provider and a service": {ec2 + "," + statement("Allow", federated(google), web, ""), []string{"allow ec2.amazonaws.com"}},
		"NotAction":                      {`{"Effect":"Allow","Principal":` + federated(cognito) + `,"NotAction":"sts:TagSession","Condition":` + onePool + `}`, []string{"allow " + cognito + " if " + aud}},

		// A role is given to a pool only by AssumeRoleWithWebIdentity.
		"another action":                  {statement("Allow", federated(cognito), "sts:TagSession", ""), nil},
		"AssumeRole for a pool":           {statement("Allow", federated(cognito), "sts:AssumeRole", ""), nil},
		"pool as a service":               {statement("Allow", `{"Service":"`+cognito+`"}`, web, ""), nil},
		"everyone, AssumeRole":            {statement("Allow", `"*"`, "sts:AssumeRole", ""), []string{"allow *"}},
		"everyone, web identity":          {statement("Allow", `"*"`, web, ""), []string{"allow " + cognito}},
		"everyone, both":                  {statement("Allow", `"*"`, "sts:*", ""), []string{"allow *", "allow " + cognito}},
		"one pool, everyone's AssumeRole": {pool + "," + statement("Allow", `"*"`, "sts:AssumeRole", ""), []string{"allow *", "allow " + cognito + " if " + aud}},

		"deny":                        {pool + "," + statement("Deny", federated(cognito), web, ""), []string{"allow " + cognito + " if " + aud, "deny " + cognito}},
		"deny another pool":           {pool + "," + statement("Deny", federated(cognito), web, onePool), []string{"allow " + cognito + " if " + aud, "deny " + cognito + " if " + aud}},
		"deny everyone, web identity": {ec2 + "," + pool + "," + statement("Deny", `"*"`, web, ""), []string{"allow ec2.amazonaws.com", "allow " + cognito + " if " + aud, "deny " + cognito}},
		"deny everyone, AssumeRole":   {ec2 + "," + pool + "," + statement("Deny", `"*"`, "sts:AssumeRole", ""), []string{"allow ec2.amazonaws.com", "allow " + cognito + " if " + aud}},
		"deny another provider":       {pool + "," + statement("Deny", federated(google), web, ""), []string{"allow " + cognito + " if " + aud}},

		// The name in the fact is always the same, so that one rule covers all partitions.
		"GovCloud West": {statement("Allow", federated("cognito-identity-us-gov.amazonaws.com"), web, onePool), []string{"allow " + cognito + " if " + aud}},
		"GovCloud East": {statement("Allow", federated("cognito-identity.us-gov-east-1.amazonaws.com"), web, onePool), []string{"allow " + cognito + " if " + aud}},
		// Not documented as a principal, see isIdentityPoolService.
		"China":            {statement("Allow", federated("cognito-identity.cn-north-1.amazonaws.com.cn"), web, onePool), []string{"allow " + cognito + " if " + aud}},
		"a user pool":      {statement("Allow", federated("arn:aws:iam::111111111111:oidc-provider/cognito-idp.us-east-1.amazonaws.com/us-east-1_a"), web, ""), nil},
		"a similar domain": {statement("Allow", federated("cognito-identity.amazonaws.com.example.com"), web, ""), nil},
	} {
		t.Run(name, func(t *testing.T) {
			assert.ElementsMatch(t, tt.want, describeServiceTrust(t, tt.statements))
		})
	}
}

// describeServiceTrust returns the facts of a trust policy as text.
func describeServiceTrust(t *testing.T, statements string) []string {
	policy, err := types.NewPolicyFromJSON([]byte(`{"Version":"2012-10-17","Statement":[` + statements + `]}`))
	require.NoError(t, err)
	var got []string
	for _, fact := range serviceTrustFacts(types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/r", AssumeRolePolicyDocument: *policy}) {
		assert.Equal(t, 1.0, fact.Confidence)
		text := map[StructuralFactType]string{FactServiceTrust: "allow ", FactTrustDenied: "deny "}[fact.Type] + fact.To
		for _, condition := range fact.Conditions {
			text += " if " + condition.Key
		}
		got = append(got, text)
	}
	return got
}
