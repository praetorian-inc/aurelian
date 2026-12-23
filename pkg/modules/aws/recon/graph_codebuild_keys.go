package recon

import (
	"cmp"
	"fmt"
	"maps"
	"slices"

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

// plaintextAccessKeys links each CodeBuild project to the users whose active access
// key it holds in plain text, and records what could not be read. Keys of unknown
// users are left out.
func (m *AWSGraphModule) plaintextAccessKeys(coverage *escalation.CoverageTracker) []escalation.StructuralFact {
	owners := m.gaadData.AccessKeyOwners
	if m.codeBuildEnumerator == nil || owners == nil {
		return nil
	}
	coverage.MarkCodeBuildEnvironmentVariables()
	recordUnreadKeys(coverage, m.codeBuildEnumerator.SkippedCalls(), m.gaadData)

	type link struct{ project, user string }
	confidence := map[link]float64{}
	for _, key := range m.codeBuildEnumerator.AccessKeys() {
		user, known := owners[key.KeyID()]
		if !known {
			continue
		}
		value := prefixedNames
		if key.HasStandardNames() {
			value = 1
		}
		found := link{key.ProjectARN, user}
		confidence[found] = max(confidence[found], value)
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

func recordUnreadKeys(coverage *escalation.CoverageTracker, skipped []enumeration.SkippedOp, gaad *types.AuthorizationAccountDetails) {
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
}
