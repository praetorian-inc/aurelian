package escalation

import "github.com/praetorian-inc/aurelian/pkg/types"

// UnreadBoundary returns a condition that nobody can evaluate if the user or role
// has a permissions boundary whose content was not read, and nil otherwise. It is
// the condition that boundaryStatements has.
func UnreadBoundary(gaad *types.AuthorizationAccountDetails, principalARN string) *Condition {
	boundary := gaad.UnreadBoundary(principalARN)
	if boundary == "" {
		return nil
	}
	return &Condition{Key: "content of the permissions boundary", Operator: "Unknown", Values: []string{boundary}}
}
