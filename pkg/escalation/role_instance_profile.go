package escalation

import (
	"slices"

	"github.com/praetorian-inc/aurelian/pkg/types"
)

// FactRoleInstanceProfile links a role to an instance profile that contains it,
// whether or not an instance uses the profile.
const FactRoleInstanceProfile StructuralFactType = "role_instance_profile"

func roleInstanceProfileFacts(role types.RoleDetail) []StructuralFact {
	var facts []StructuralFact
	seen := map[string]bool{"": true}
	for _, profile := range role.InstanceProfileList {
		if !seen[profile.Arn] {
			seen[profile.Arn] = true
			facts = append(facts, StructuralFact{Type: FactRoleInstanceProfile, From: role.Arn, To: profile.Arn, Confidence: 1})
		}
	}
	return facts
}

// instanceProfilesReported reports whether every role has a list of instance
// profiles. AWS returns an empty list for a role without one, so a missing list
// means that the input does not say.
func instanceProfilesReported(gaad *types.AuthorizationAccountDetails) bool {
	reported := true
	gaad.Roles.Range(func(_ string, role types.RoleDetail) bool {
		reported = role.InstanceProfileList != nil
		return reported
	})
	return reported
}

// createsEveryRole reports whether the plan has roles and creates all of them. A
// role that exists already can be in an instance profile that the plan leaves out.
func (plan *terraformPlan) createsEveryRole(planned []terraformResource) bool {
	created := map[string]bool{}
	for _, resource := range plan.ResourceChanges {
		created[resource.Address] = slices.Contains(resource.Change.Actions, "create")
	}
	hasRole := false
	for _, resource := range planned {
		if resource.Type != "aws_iam_role" {
			continue
		}
		if !created[resource.Address] {
			return false
		}
		hasRole = true
	}
	return hasRole
}
