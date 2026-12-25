package escalation

import (
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/types"
)

// AccessKeys counts the access keys of a user.
type AccessKeys struct {
	Active   int `json:"active"`
	Inactive int `json:"inactive"`
}

// PolicyVersionCount is the number of versions of a customer managed policy.
type PolicyVersionCount struct {
	Policy string `json:"policy"`
	Count  int    `json:"count"`
}

func accessKeys(user types.UserDetail) *AccessKeys {
	if user.AccessKeyCount == nil || user.InactiveAccessKeyCount == nil {
		return nil
	}
	return &AccessKeys{Active: *user.AccessKeyCount, Inactive: *user.InactiveAccessKeyCount}
}

// CollectPolicyVersions counts the versions of each customer managed policy. A
// policy whose versions were not all read is left out.
func CollectPolicyVersions(gaad *types.AuthorizationAccountDetails) []PolicyVersionCount {
	var counts []PolicyVersionCount
	gaad.Policies.Range(func(_ string, p types.ManagedPolicyDetail) bool {
		if isCustomerManagedPolicyARN(p.Arn) && len(p.PolicyVersionList) > 0 && !p.OnlyDefaultVersion {
			counts = append(counts, PolicyVersionCount{Policy: p.Arn, Count: len(p.PolicyVersionList)})
		}
		return true
	})
	slices.SortFunc(counts, func(a, b PolicyVersionCount) int { return strings.Compare(a.Policy, b.Policy) })
	return counts
}
