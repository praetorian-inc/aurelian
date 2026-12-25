package iam

import (
	"maps"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/types"
)

// KeepUndecidedDenies makes the evaluator tell a Deny that surely applies from one
// whose condition it cannot decide. The latter no longer denies, and its condition is
// in EvaluationResult.UndecidedDenies. Without it, both deny.
func (e *PolicyEvaluator) KeepUndecidedDenies() { e.keepUndecidedDenies = true }

// settleDeny decides a Deny that covers the action and the resource by what is known
// about the request.
func settleDeny(eval *StatementEvaluation, statement *types.PolicyStatement, ctx *RequestContext) {
	if statement.Condition == nil || !eval.MatchedAction || !eval.MatchedResource || !strings.EqualFold(statement.Effect, "Deny") {
		return
	}
	applies, undecided := decideConditions(statement.Condition, ctx)
	eval.ExplicitDeny, eval.ImplicitDeny = applies, !applies
	if undecided {
		condition := make(types.Condition, len(*statement.Condition))
		for operator, keys := range *statement.Condition {
			condition[operator] = maps.Clone(keys)
		}
		eval.UndecidedDeny = &condition
	}
}

// decideConditions reports whether all conditions surely hold, or whether that
// depends on a key that is not known. One that surely fails decides it. A key that is
// not known here may still be in the real request, so Null and the operators with
// IfExists cannot be decided for it either.
func decideConditions(conditions *types.Condition, ctx *RequestContext) (hold, undecided bool) {
	for operator, statement := range *conditions {
		for key, values := range statement {
			known, value := findContextKeyValue(key, ctx)
			if flag, isFlag := value.(*bool); !known || isFlag && flag == nil {
				undecided = true
			} else if !evaluateCondition(operator, key, values, ctx) {
				return false, false
			}
		}
	}
	return !undecided, undecided
}
