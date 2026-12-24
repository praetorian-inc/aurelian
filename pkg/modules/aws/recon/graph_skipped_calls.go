package recon

import (
	"cmp"
	"maps"
	"slices"

	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/escalation"
)

// notOffered are the errors for a service that does not exist in the region, and
// for a type that Cloud Control does not have or cannot list. No permission
// would change them, so they say nothing about the account.
var notOffered = []string{"RegionUnsupported", "TypeNotFoundException", "UnsupportedActionException"}

// recordSkippedCalls reports the calls that were denied or failed during
// enumeration. Without them, the resources they should have listed look as if
// they did not exist. The regions with the same error share one entry.
func recordSkippedCalls(coverage *escalation.CoverageTracker, ops []enumeration.SkippedOp) {
	type failure struct{ source, err string }
	regions := map[failure][]string{}
	for _, op := range ops {
		if slices.Contains(notOffered, op.ErrorCode) {
			continue
		}
		call := op.Service + ":" + op.Operation
		if call == "ssm:DescribeInstanceInformation" {
			continue // markManagedNodes reports it
		}
		source := op.ResourceType
		if source == "" {
			source = call
		}
		key := failure{source, call + ": " + op.ErrorCode}
		regions[key] = append(regions[key], op.Region)
	}
	byName := func(a, b failure) int {
		return cmp.Or(cmp.Compare(a.source, b.source), cmp.Compare(a.err, b.err))
	}
	for _, key := range slices.SortedFunc(maps.Keys(regions), byName) {
		affected := slices.DeleteFunc(regions[key], func(region string) bool { return region == "" })
		slices.Sort(affected)
		coverage.RecordError(key.source, key.err, slices.Compact(affected)...)
	}
}
