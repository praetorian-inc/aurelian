package iam

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The option changes only the evaluator that asked for it.
func TestKeepUndecidedDenies(t *testing.T) {
	list := func(values ...string) *types.DynaString { d := types.DynaString(values); return &d }
	statements := &types.PolicyStatementList{
		{Effect: "Allow", Action: list("*"), Resource: list("*")},
		{Effect: "Deny", Action: list("*"), Resource: list("*"), Condition: &types.Condition{"StringNotEquals": {"aws:PrincipalOrgID": {"o-1"}}}},
	}
	for _, keep := range []bool{false, true} {
		evaluator := NewPolicyEvaluator(&PolicyData{})
		if keep {
			evaluator.KeepUndecidedDenies()
		}
		const user = "arn:aws:iam::111111111111:user/u"
		context := &RequestContext{PrincipalArn: user}
		require.NoError(t, context.PopulateDefaultRequestConditionKeys(user))
		result, err := evaluator.Evaluate(&EvaluationRequest{Action: "iam:GetUser", Resource: user, Context: context, IdentityStatements: statements})
		require.NoError(t, err)
		assert.Equal(t, keep, result.Allowed)
		assert.Len(t, result.UndecidedDenies, map[bool]int{true: 1}[keep])
	}
}
