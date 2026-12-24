package escalation

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/aws/smithy-go"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

// unreadPolicyReason is why resource policies could not be read. All resources
// with the same reason share one collection error.
type unreadPolicyReason struct{ source, err string }

type unreadPolicies struct{ resources, regions []string }

// RecordUnreadPolicy records that the resource policy of a resource could not be
// read. Without it, the resource looks as if it had no policy.
func (ct *CoverageTracker) RecordUnreadPolicy(resource output.AWSResource, err error) {
	reason := unreadPolicyReason{cmp.Or(policySources[resource.ResourceType], resource.ResourceType), withoutRequestDetails(err)}
	if ct.unread == nil {
		ct.unread = make(map[unreadPolicyReason]*unreadPolicies)
	}
	if ct.unread[reason] == nil {
		ct.unread[reason] = &unreadPolicies{}
	}
	unread := ct.unread[reason]
	unread.resources = append(unread.resources, cmp.Or(resource.ARN, resource.ResourceID))
	unread.regions = append(unread.regions, resource.Region)
}

func (ct *CoverageTracker) unreadPolicyErrors() []CollectionError {
	var result []CollectionError
	for _, reason := range slices.SortedFunc(maps.Keys(ct.unread), func(a, b unreadPolicyReason) int {
		return cmp.Or(cmp.Compare(a.source, b.source), cmp.Compare(a.err, b.err))
	}) {
		resources := slices.Compact(slices.Sorted(slices.Values(ct.unread[reason].resources)))
		regions := slices.Compact(slices.Sorted(slices.Values(ct.unread[reason].regions)))
		if regions[0] == "" { // one region is not known, and no regions means all of them
			regions = nil
		}
		noun := "resources"
		if len(resources) == 1 {
			noun = "resource"
		}
		result = append(result, CollectionError{
			Source:    reason.source,
			Error:     fmt.Sprintf("%s (%d %s)", reason.err, len(resources), noun),
			Regions:   regions,
			Resources: resources,
		})
	}
	return result
}

// denialReason is the part of an access denied message that says which kind of
// policy denied the call.
var denialReason = regexp.MustCompile(` (because no [a-z -]+ policy allows the \S+ action|with an explicit deny in an? [a-z -]+)`)

// withoutRequestDetails describes an error by the failed step, the error code
// and the kind of policy that denied the call. The full text of an AWS error
// also has the request ID and the resource, so it differs for every resource.
func withoutRequestDetails(err error) string {
	cause := err
	for next := errors.Unwrap(cause); next != nil; next = errors.Unwrap(cause) {
		cause = next
	}
	reason := cause.Error()
	var apiError smithy.APIError
	if errors.As(err, &apiError) {
		cause = apiError
		reason = apiError.ErrorCode() + denialReason.FindString(apiError.ErrorMessage())
	}

	call := cause
	var operation *smithy.OperationError
	if errors.As(err, &operation) {
		call = operation
	}
	return strings.TrimSuffix(err.Error(), call.Error()) + reason
}
