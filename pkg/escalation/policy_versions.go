package escalation

import (
	"reflect"
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/types"
)

// appendPolicyVersionFacts says whether iam:SetDefaultPolicyVersion can gain
// anything on a customer-managed policy. The negative fact removes attack paths,
// so it needs every version. A policy without an attachment grants nothing and
// gets no negative fact.
func appendPolicyVersionFacts(facts []StructuralFact, gaad *types.AuthorizationAccountDetails) []StructuralFact {
	attached := make(map[string]bool)
	for _, fact := range facts {
		if fact.Type == FactPolicyAttachment {
			attached[fact.From] = true
		}
	}
	gaad.Policies.Range(func(_ string, p types.ManagedPolicyDetail) bool {
		if !isCustomerManagedPolicyARN(p.Arn) {
			return true
		}
		switch {
		case hasInactiveAdminVersion(p):
			facts = append(facts, StructuralFact{Type: FactPolicyHasAdminVersion, From: p.Arn, To: p.Arn, Confidence: 1.0})
		case attached[p.Arn] && noVersionIsWider(p):
			facts = append(facts, StructuralFact{Type: FactPolicyWithoutWiderVersion, From: p.Arn, To: p.Arn, Confidence: 1.0})
		}
		return true
	})
	return facts
}

func hasInactiveAdminVersion(policy types.ManagedPolicyDetail) bool {
	for _, version := range policy.PolicyVersionList {
		if !version.IsDefaultVersion && version.Document.Statement != nil && isAdmin(*version.Document.Statement) {
			return true
		}
	}
	return false
}

// noVersionIsWider reports whether it is certain that no other version grants
// more than the default. It compares whole statements, so it also returns false
// for some versions that are in fact narrower.
func noVersionIsWider(policy types.ManagedPolicyDetail) bool {
	i := slices.IndexFunc(policy.PolicyVersionList, func(v types.PolicyVersion) bool { return v.IsDefaultVersion })
	if i < 0 {
		return false
	}
	current := policy.PolicyVersionList[i].Document
	for _, version := range policy.PolicyVersionList {
		if !version.IsDefaultVersion && !isNoWider(version.Document, current) {
			return false
		}
	}
	return true
}

// isNoWider reports whether every Allow of other is in current and every Deny of
// current is in other. The policy language version changes how variables are read.
func isNoWider(other, current types.Policy) bool {
	if other.Statement == nil || current.Statement == nil || other.Version != current.Version {
		return false
	}
	return containsStatements(*current.Statement, *other.Statement, "Allow") &&
		containsStatements(*other.Statement, *current.Statement, "Deny")
}

// containsStatements reports whether all holds each statement of some that has
// this effect.
func containsStatements(all, some types.PolicyStatementList, effect string) bool {
	for _, statement := range some {
		if strings.EqualFold(statement.Effect, effect) &&
			!slices.ContainsFunc(all, func(s types.PolicyStatement) bool { return sameStatement(s, statement) }) {
			return false
		}
	}
	return true
}

func sameStatement(a, b types.PolicyStatement) bool {
	return reflect.DeepEqual(comparableStatement(a), comparableStatement(b))
}

// comparableStatement drops what does not change the meaning of a statement.
func comparableStatement(s types.PolicyStatement) types.PolicyStatement {
	s.Sid, s.OriginArn = "", ""
	for _, list := range []**types.DynaString{&s.Action, &s.NotAction, &s.Resource, &s.NotResource} {
		if *list != nil {
			sorted := slices.Sorted(slices.Values(**list))
			*list = (*types.DynaString)(&sorted)
		}
	}
	return s
}
