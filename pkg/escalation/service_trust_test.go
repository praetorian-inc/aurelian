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
		confidence float64 // 0: no fact
	}{
		"allows AssumeRole":                {`{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"NotAction":"sts:TagSession"}`, 1},
		"allows AssumeRole on a condition": {`{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"NotAction":"sts:TagSession","Condition":{"StringEquals":{"aws:SourceAccount":"111111111111"}}}`, unconfirmedServiceTrust},
		"leaves AssumeRole out":            {`{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"NotAction":["sts:TagSession","STS:Assume*"]}`, 0},
		"denies AssumeRole":                {allowLambda + `,{"Effect":"Deny","Principal":{"Service":"lambda.amazonaws.com"},"NotAction":"sts:TagSession"}`, 0},
		"denies all but AssumeRole":        {allowLambda + `,{"Effect":"Deny","Principal":{"Service":"lambda.amazonaws.com"},"NotAction":"sts:AssumeRole"}`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			policy, err := types.NewPolicyFromJSON([]byte(`{"Version":"2012-10-17","Statement":[` + tt.statements + `]}`))
			require.NoError(t, err)
			role := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/r", AssumeRolePolicyDocument: *policy}
			var want []StructuralFact
			if tt.confidence > 0 {
				want = []StructuralFact{{Type: FactServiceTrust, From: role.Arn, To: "lambda.amazonaws.com", Confidence: tt.confidence}}
			}
			assert.Equal(t, want, serviceTrustFacts(role))
			assert.Equal(t, tt.confidence, serviceTrustConfidence(role, "lambda.amazonaws.com"))
		})
	}
}

func TestServiceTrustFacts_IdentityPools(t *testing.T) {
	const (
		cognito = "cognito-identity.amazonaws.com"
		google  = "accounts.google.com"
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
		want       map[string]float64
	}{
		"one pool":                       {pool, map[string]float64{cognito: 0.5}},
		"no condition":                   {statement("Allow", federated(cognito), web, ""), map[string]float64{cognito: 1}},
		"next to another service":        {ec2 + "," + pool, map[string]float64{"ec2.amazonaws.com": 1, cognito: 0.5}},
		"another provider":               {statement("Allow", federated(google), web, ""), map[string]float64{}},
		"another provider and a service": {ec2 + "," + statement("Allow", federated(google), web, ""), map[string]float64{"ec2.amazonaws.com": 1}},
		"NotAction":                      {`{"Effect":"Allow","Principal":` + federated(cognito) + `,"NotAction":"sts:TagSession","Condition":` + onePool + `}`, map[string]float64{cognito: 0.5}},

		// A role is given to a pool only by AssumeRoleWithWebIdentity.
		"another action":                  {statement("Allow", federated(cognito), "sts:TagSession", ""), map[string]float64{}},
		"AssumeRole for a pool":           {statement("Allow", federated(cognito), "sts:AssumeRole", ""), map[string]float64{}},
		"pool as a service":               {statement("Allow", `{"Service":"`+cognito+`"}`, web, ""), map[string]float64{}},
		"everyone, AssumeRole":            {statement("Allow", `"*"`, "sts:AssumeRole", ""), map[string]float64{"*": 1}},
		"everyone, web identity":          {statement("Allow", `"*"`, web, ""), map[string]float64{cognito: 1}},
		"everyone, both":                  {statement("Allow", `"*"`, "sts:*", ""), map[string]float64{"*": 1, cognito: 1}},
		"one pool, everyone's AssumeRole": {pool + "," + statement("Allow", `"*"`, "sts:AssumeRole", ""), map[string]float64{"*": 1, cognito: 0.5}},

		"deny":                        {pool + "," + statement("Deny", federated(cognito), web, ""), map[string]float64{}},
		"deny another pool":           {pool + "," + statement("Deny", federated(cognito), web, onePool), map[string]float64{cognito: 0.5}},
		"deny everyone, web identity": {ec2 + "," + pool + "," + statement("Deny", `"*"`, web, ""), map[string]float64{"ec2.amazonaws.com": 1}},
		"deny everyone, AssumeRole":   {ec2 + "," + pool + "," + statement("Deny", `"*"`, "sts:AssumeRole", ""), map[string]float64{cognito: 0.5}},
		"deny another provider":       {pool + "," + statement("Deny", federated(google), web, ""), map[string]float64{cognito: 0.5}},

		// The name in the fact is always the same, so that one rule covers all partitions.
		"GovCloud West": {statement("Allow", federated("cognito-identity-us-gov.amazonaws.com"), web, onePool), map[string]float64{cognito: 0.5}},
		"GovCloud East": {statement("Allow", federated("cognito-identity.us-gov-east-1.amazonaws.com"), web, onePool), map[string]float64{cognito: 0.5}},
		// Not documented as a principal, see isIdentityPoolService.
		"China":            {statement("Allow", federated("cognito-identity.cn-north-1.amazonaws.com.cn"), web, onePool), map[string]float64{cognito: 0.5}},
		"a user pool":      {statement("Allow", federated("arn:aws:iam::111111111111:oidc-provider/cognito-idp.us-east-1.amazonaws.com/us-east-1_a"), web, ""), map[string]float64{}},
		"a similar domain": {statement("Allow", federated("cognito-identity.amazonaws.com.example.com"), web, ""), map[string]float64{}},
	} {
		t.Run(name, func(t *testing.T) {
			policy, err := types.NewPolicyFromJSON([]byte(`{"Version":"2012-10-17","Statement":[` + tt.statements + `]}`))
			require.NoError(t, err)
			got := map[string]float64{}
			for _, fact := range serviceTrustFacts(types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/r", AssumeRolePolicyDocument: *policy}) {
				assert.Equal(t, FactServiceTrust, fact.Type)
				got[fact.To] = fact.Confidence
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
