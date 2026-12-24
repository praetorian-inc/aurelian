package escalation

import "github.com/praetorian-inc/aurelian/pkg/types"

// ConvertConditions transforms AWS IAM conditions into the form of the solver.
func ConvertConditions(condition *types.Condition) []Condition { return convertConditions(condition) }
