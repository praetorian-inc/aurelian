package subprocess

import (
	"fmt"
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/escalation"
)

// newPolicyEvaluator returns an evaluator that does not refuse an action because of a
// Deny that may not apply. The caller gets the condition instead.
func newPolicyEvaluator(data *iam.PolicyData) *iam.PolicyEvaluator {
	evaluator := iam.NewPolicyEvaluator(data)
	evaluator.KeepUndecidedDenies()
	return evaluator
}

// unlessDenied returns what must hold so that no undecided Deny applies, in the form
// that the solver derives itself from a Deny with conditions.
func unlessDenied(result *iam.EvaluationResult) []Condition {
	var needed []Condition
	for _, deny := range result.UndecidedDenies {
		for _, condition := range negated(escalation.ConvertConditions(&deny)) {
			if !slices.ContainsFunc(needed, func(c Condition) bool {
				return c.Key == condition.Key && c.Operator == condition.Operator && slices.Equal(c.Values, condition.Values)
			}) {
				needed = append(needed, condition)
			}
		}
	}
	return needed
}

// negated is the opposite of all conditions together. If it is not a condition itself,
// the result has the operator Unknown and names them.
func negated(conditions []escalation.Condition) []Condition {
	if len(conditions) == 1 {
		if opposite := negate(conditions[0]); opposite != nil {
			return opposite
		}
	}
	var all []string
	for _, c := range conditions {
		all = append(all, fmt.Sprintf("%s %s [%s]", c.Key, c.Operator, strings.Join(c.Values, ", ")))
	}
	return []Condition{{Key: "a Deny that applies only if", Operator: "Unknown", Values: []string{strings.Join(all, " and ")}}}
}

// opposites are the operators that hold exactly if the other one does not. The second
// one also holds if the key is missing.
var opposites = [][2]string{
	{"StringEquals", "StringNotEquals"}, {"StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase"}, {"StringLike", "StringNotLike"},
	{"ArnEquals", "ArnNotEquals"}, {"ArnLike", "ArnNotLike"}, {"IpAddress", "NotIpAddress"},
	{"NumericEquals", "NumericNotEquals"}, {"DateEquals", "DateNotEquals"},
}

// negate returns nil if the opposite is not a condition.
func negate(c escalation.Condition) []Condition {
	operator, ifExists := strings.CutSuffix(strings.ToLower(c.Operator), "ifexists")
	if len(c.Values) == 0 {
		return nil
	}
	if operator == "bool" || operator == "null" {
		value, ok := map[string]string{"true": "false", "false": "true"}[strings.ToLower(c.Values[0])]
		if !ok || len(c.Values) != 1 {
			return nil
		}
		name := "BoolIfExists"
		if operator == "null" {
			name = "Null"
		} else if ifExists {
			name = "Bool"
		}
		return []Condition{{Key: c.Key, Operator: name, Values: []string{value}}}
	}
	for _, pair := range opposites {
		if strings.EqualFold(operator, pair[1]) {
			return []Condition{{Key: c.Key, Operator: pair[0], Values: c.Values}}
		}
		if strings.EqualFold(operator, pair[0]) {
			opposite := Condition{Key: c.Key, Operator: pair[1], Values: c.Values}
			if ifExists {
				return []Condition{{Key: c.Key, Operator: "Null", Values: []string{"false"}}, opposite}
			}
			return []Condition{opposite}
		}
	}
	return nil
}
