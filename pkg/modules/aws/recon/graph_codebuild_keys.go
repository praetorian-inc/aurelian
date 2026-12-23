package recon

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/escalation"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// codeBuildVariablesSource is the collection_coverage flag, and the source of the
// errors, for the search for access keys in CodeBuild variables.
const codeBuildVariablesSource = "codebuild_environment_variables"

// prefixedNames is the confidence if the variables have a prefix before the names
// that AWS tools read. The project may then use the key for something else.
const prefixedNames = 0.5

// unknownKeyReason starts the error for projects with a key that no path can use. AWS
// does not list the key IDs of the root user, so the scan cannot tell these cases apart.
const unknownKeyReason = "plain text access key of no known IAM user. It may belong to the root user of the account, " +
	"which would give full access, or to another account, or it may be deleted. Check these projects: "

// unreadOwnerReason ends that error if the access keys of some users could not be read.
const unreadOwnerReason = ". The access keys of some users could not be read, so the keys may also belong to them"

// plaintextAccessKeys links each CodeBuild project to the users whose active access
// key it holds in plain text, and records what could not be read or linked.
func (m *AWSGraphModule) plaintextAccessKeys(coverage *escalation.CoverageTracker) []escalation.StructuralFact {
	owners := m.gaadData.AccessKeyOwners
	if m.codeBuildEnumerator == nil || owners == nil {
		return nil
	}
	coverage.MarkCodeBuildEnvironmentVariables()
	unreadUsers := recordUnreadKeys(coverage, m.codeBuildEnumerator.SkippedCalls(), m.gaadData)

	type link struct{ project, user string }
	confidence := map[link]float64{}
	var withUnknownKey []string // projects
	for _, key := range m.codeBuildEnumerator.AccessKeys() {
		user, known := owners[key.KeyID()]
		if !known {
			withUnknownKey = append(withUnknownKey, key.ProjectARN)
		}
		if user == "" { // unknown or inactive
			continue
		}
		value := prefixedNames
		if key.HasStandardNames() {
			value = 1
		}
		found := link{key.ProjectARN, user}
		confidence[found] = max(confidence[found], value)
	}

	if len(withUnknownKey) > 0 {
		slices.Sort(withUnknownKey)
		reason := unknownKeyReason + strings.Join(slices.Compact(withUnknownKey), ", ")
		if unreadUsers > 0 {
			reason += unreadOwnerReason
		}
		coverage.RecordError(codeBuildVariablesSource, reason)
	}

	var facts []escalation.StructuralFact
	for found, value := range confidence {
		facts = append(facts, escalation.StructuralFact{
			Type: escalation.FactCodeBuildPlaintextAccessKey, From: found.project, To: found.user, Confidence: value,
		})
	}
	slices.SortFunc(facts, func(a, b escalation.StructuralFact) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
	})
	return facts
}

// recordUnreadKeys returns the number of users whose access keys were not read.
func recordUnreadKeys(coverage *escalation.CoverageTracker, skipped []enumeration.SkippedOp, gaad *types.AuthorizationAccountDetails) int {
	regions := map[string][]string{}
	for _, op := range skipped {
		// Such a region has no CodeBuild, or the account does not use it.
		if op.ErrorCode == "RegionUnsupported" || op.ErrorCode == "OptInRequired" {
			continue
		}
		call := op.Service + ":" + op.Operation + ": " + op.ErrorCode
		regions[call] = append(regions[call], op.Region)
	}
	for _, call := range slices.Sorted(maps.Keys(regions)) {
		slices.Sort(regions[call])
		coverage.RecordError(codeBuildVariablesSource, call, slices.Compact(regions[call])...)
	}

	unread := 0
	gaad.Users.Range(func(_ string, user types.UserDetail) bool {
		if user.AccessKeyCount == nil {
			unread++
		}
		return true
	})
	if unread > 0 {
		coverage.RecordError(codeBuildVariablesSource, fmt.Sprintf("iam:ListAccessKeys failed for %d of %d users", unread, gaad.Users.Len()))
	}
	return unread
}
