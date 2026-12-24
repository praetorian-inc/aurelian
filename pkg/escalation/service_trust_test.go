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
