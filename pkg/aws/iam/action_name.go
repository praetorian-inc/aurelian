package iam

import "strings"

// privEscActionNames maps each action in privEscActions from lower case to the
// spelling of AWS.
var privEscActionNames = func() map[string]string {
	names := make(map[string]string, len(privEscActions))
	for _, action := range privEscActions {
		names[strings.ToLower(action)] = action
	}
	return names
}()

// PrivEscActionName returns the spelling of AWS for an action that matters for
// privilege escalation, and false for any other action. AWS ignores the case of
// actions in policies, but readers of the results look them up by this name.
func PrivEscActionName(action string) (string, bool) {
	name, ok := privEscActionNames[strings.ToLower(action)]
	return name, ok
}
