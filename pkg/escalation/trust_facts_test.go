package escalation

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

func TestTrustFacts(t *testing.T) {
	const (
		role     = "arn:aws:iam::111111111111:role/R"
		root     = "arn:aws:iam::222222222222:root"
		user     = "arn:aws:iam::222222222222:user/u"
		provider = "arn:aws:iam::111111111111:saml-provider/P"
	)
	externalID := []Condition{{Key: "sts:ExternalId", Operator: "StringEquals", Values: []string{"x"}}}
	mfa := []Condition{{Key: "aws:MultiFactorAuthPresent", Operator: "Bool", Values: []string{"true"}}}
	fact := func(kind StructuralFactType, to string, conditions []Condition) StructuralFact {
		return StructuralFact{Type: kind, From: role, To: to, Confidence: 1, Conditions: conditions}
	}

	for name, tc := range map[string]struct {
		statements string
		want       []StructuralFact
	}{
		"external ID": {
			`{"Effect": "Allow", "Principal": {"AWS": "` + root + `"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "x"}}}`,
			[]StructuralFact{fact(FactTrustRelationship, root, externalID)}},
		"MFA": {
			`{"Effect": "Allow", "Principal": {"AWS": "` + root + `"}, "Action": "sts:AssumeRole", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}`,
			[]StructuralFact{fact(FactTrustRelationship, root, mfa)}},
		"alternatives stay apart": {
			`{"Effect": "Allow", "Principal": {"AWS": "` + root + `"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "x"}}},
			 {"Effect": "Allow", "Principal": {"AWS": "` + root + `"}, "Action": "sts:AssumeRole"}`,
			[]StructuralFact{fact(FactTrustRelationship, root, externalID), fact(FactTrustRelationship, root, nil)}},
		"empty condition": {
			`{"Effect": "Allow", "Principal": {"AWS": "` + root + `"}, "Action": "sts:AssumeRole", "Condition": {}}`,
			[]StructuralFact{fact(FactTrustRelationship, root, nil)}},
		"deny": {
			`{"Effect": "Allow", "Principal": {"AWS": "` + root + `"}, "Action": "sts:AssumeRole"},
			 {"Effect": "Deny", "Principal": {"AWS": "` + user + `"}, "Action": "sts:*"},
			 {"Effect": "deny", "Principal": "*", "NotAction": "sts:TagSession", "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}`,
			[]StructuralFact{fact(FactTrustRelationship, root, nil), fact(FactTrustDenied, user, nil), fact(FactTrustDenied, "*", mfa)}},
		"deny of something else": {
			`{"Effect": "Deny", "Principal": "*", "Action": "sts:TagSession"},
			 {"Effect": "Deny", "Principal": "*", "NotAction": "sts:AssumeRole"},
			 {"Effect": "Deny", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}`,
			nil},
		"deny with NotPrincipal": {
			`{"Effect": "Deny", "NotPrincipal": {"AWS": "` + user + `"}, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "x"}}}`,
			[]StructuralFact{fact(FactTrustDenied, "*", append([]Condition{{Key: "NotPrincipal", Operator: "Unknown", Values: []string{user}}}, externalID...))}},
		"no AssumeRole": {
			`{"Effect": "Allow", "Principal": {"AWS": "` + root + `"}, "Action": ["sts:TagSession", "sts:AssumeRoleWithSAML"]},
			 {"Effect": "Allow", "Principal": "*", "NotAction": "sts:AssumeRole"}`,
			nil},
		"AssumeRole by pattern or NotAction": {
			`{"Effect": "Allow", "Principal": {"AWS": "` + root + `"}, "Action": "STS:Assume*"},
			 {"Effect": "Allow", "Principal": {"AWS": "` + user + `"}, "NotAction": "sts:TagSession"}`,
			[]StructuralFact{fact(FactTrustRelationship, root, nil), fact(FactTrustRelationship, user, nil)}},
		// Without this fact, the role would seem to have no collected trust policy.
		"identity provider": {
			`{"Effect": "Allow", "Principal": {"Federated": "` + provider + `"}, "Action": "sts:AssumeRoleWithSAML"}`,
			[]StructuralFact{fact(FactTrustRelationship, provider, nil)}},
	} {
		t.Run(name, func(t *testing.T) {
			var policy types.Policy
			require.NoError(t, json.Unmarshal([]byte(`{"Statement": [`+tc.statements+`]}`), &policy))
			gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil,
				[]types.RoleDetail{{Arn: role, RoleName: "R", AssumeRolePolicyDocument: policy}}, nil)
			var got []StructuralFact
			for _, f := range CollectStructuralFacts(gaad, store.NewMap[output.AWSResource]()) {
				if (f.Type == FactTrustRelationship || f.Type == FactTrustDenied) && !strings.HasSuffix(f.To, ".amazonaws.com") {
					got = append(got, f)
				}
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestStructuralFactConditionsInJSON(t *testing.T) {
	plain, err := json.Marshal(StructuralFact{Type: FactTrustRelationship, From: "r", To: "p", Confidence: 1})
	require.NoError(t, err)
	assert.JSONEq(t, `{"type": "trust_relationship", "from": "r", "to": "p", "confidence": 1}`, string(plain))

	conditional, err := json.Marshal(StructuralFact{Type: FactTrustDenied, From: "r", To: "p", Confidence: 1,
		Conditions: []Condition{{Key: "sts:ExternalId", Operator: "StringEquals", Values: []string{"x"}}}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"type": "trust_denied", "from": "r", "to": "p", "confidence": 1,
		"conditions": [{"key": "sts:ExternalId", "operator": "StringEquals", "values": ["x"]}]}`, string(conditional))
}

func TestMergedFactsDoNotShareConditions(t *testing.T) {
	model := &Model{Version: ModelVersion, StructuralFacts: []StructuralFact{{Type: FactTrustRelationship, From: "r", To: "p",
		Conditions: []Condition{{Key: "sts:ExternalId", Operator: "StringEquals", Values: []string{"x"}}}}}}
	for _, models := range [][]*Model{{model}, {model, {Version: ModelVersion}}} {
		merged, err := MergeModels(models)
		require.NoError(t, err)
		merged.StructuralFacts[0].Conditions[0].Values[0] = "changed"
		assert.Equal(t, "x", model.StructuralFacts[0].Conditions[0].Values[0])
	}
}
