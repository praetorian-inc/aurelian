package iam

import (
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrivEscActionName(t *testing.T) {
	for _, action := range privEscActions {
		for _, written := range []string{action, strings.ToLower(action), strings.ToUpper(action)} {
			name, ok := PrivEscActionName(written)
			assert.True(t, ok, written)
			assert.Equal(t, action, name)
		}
	}
	for _, action := range []string{"", "*", "iam:*", "iam:PassRoles", "passrole", "s3:ListAllMyBuckets"} {
		_, ok := PrivEscActionName(action)
		assert.False(t, ok, action)
	}
}

// A role that does not trust the caller cannot be assumed, however the request spells the action.
func TestEvaluate_AssumeRoleInAnyCaseNeedsTrust(t *testing.T) {
	const role, user = "arn:aws:iam::111111111111:role/r", "arn:aws:iam::111111111111:user/u"
	list := func(values ...string) *types.DynaString { d := types.DynaString(values); return &d }
	trust := &types.Policy{Statement: &types.PolicyStatementList{{Effect: "Allow", Action: list("sts:AssumeRole"), Resource: list(role), Principal: &types.Principal{Service: list("lambda.amazonaws.com")}}}}
	evaluator := NewPolicyEvaluator(&PolicyData{ResourcePolicies: map[string]*types.Policy{role: trust}})
	for _, action := range []string{"sts:AssumeRole", "sts:assumerole", "STS:ASSUMEROLE"} {
		result, err := evaluator.Evaluate(&EvaluationRequest{
			Action: action, Resource: role, Context: &RequestContext{PrincipalArn: user},
			IdentityStatements: &types.PolicyStatementList{{Effect: "Allow", Action: list("*"), Resource: list("*")}},
		})
		require.NoError(t, err)
		assert.False(t, result.Allowed, action)
	}
}
