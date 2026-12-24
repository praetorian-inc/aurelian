package escalation

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam/orgpolicies"
)

const accountParentsField = "account_parent_ids"

// terraformAccountParents returns the IDs of the organizational units above the
// account and of the root, as the replay output states them, or nil if it does not.
func terraformAccountParents(snapshot *CollectionSnapshot, output any) []string {
	replay, _ := output.(map[string]any)
	stated, ok := replay[accountParentsField]
	if !ok {
		return nil
	}
	list, _ := stated.([]any)
	parents := stringSliceValue(replay, accountParentsField)
	valid := len(parents) > 0 && len(parents) == len(list)
	for i, parent := range parents {
		prefix := "ou-"
		if i == len(parents)-1 {
			prefix = "r-"
		}
		valid = valid && strings.HasPrefix(parent, prefix) && !slices.Contains(parents[:i], parent)
	}
	if !valid {
		appendTerraformUnknown(snapshot, "output."+terraformReplayOutput, accountParentsField, "want the ID of each unit from the account up, and then the ID of the root")
		return nil
	}
	return parents
}

// terraformOrgPolicies returns the SCPs that the plan attaches to the account or
// to a level above it, or nil if there are none. A plan does not show in which
// organizational unit the account is. Without parents, an SCP on a unit thus has
// unread targets. So has one on the root, unless the plan shows that the account
// is a member: such a plan usually runs in the management account, which SCPs
// never limit.
func terraformOrgPolicies(planned, prior []terraformResource, configured map[string]terraformConfigResource, accountID string, parents []string) (*orgpolicies.OrgPolicies, error) {
	member, management := terraformOrgRole(planned, prior, accountID)
	if management && parents != nil {
		return nil, fmt.Errorf("output.%s.%s: SCPs never limit account %s, because it is the management account", terraformReplayOutput, accountParentsField, accountID)
	}
	if management {
		return nil, nil
	}
	// AWS attaches this policy to every target. A plan does not show that.
	fullAccess := orgpolicies.NewDefaultOrgPolicies().SCPs[0]
	policies := map[string]*orgpolicies.PolicyData{*fullAccess.PolicySummary.Id: &fullAccess} // by ID or address
	addresses := make(map[string]string)
	for _, resource := range planned {
		if resource.Type != "aws_organizations_policy" {
			continue
		}
		policy, err := terraformSCP(resource)
		if err != nil {
			return nil, err
		}
		policies[resource.Address] = policy
		addresses[resource.Address] = resource.Address
	}

	used := []*orgpolicies.PolicyData{&fullAccess}
	attached := make(map[string][]string) // target -> policy ARNs
	for _, resource := range planned {
		if resource.Type != "aws_organizations_policy_attachment" {
			continue
		}
		id, ok := resolveTerraformAttribute(resource, configured[resource.Address], "policy_id", ".id", addresses)
		if !ok {
			id = resource.Address
		}
		if _, ok := policies[id]; !ok {
			// The plan does not show the document of this policy.
			policies[id] = &orgpolicies.PolicyData{PolicySummary: orgpolicies.PolicySummaryRef{Arn: &id}, ContentUnread: true}
		}
		policy, target := policies[id], stringValue(resource.Values, "target_id")
		isAccount := len(target) == 12 && strings.Trim(target, "0123456789") == ""
		isParent := slices.Contains(parents, target)
		isElsewhere := parents != nil && !isParent && (strings.HasPrefix(target, "ou-") || strings.HasPrefix(target, "r-"))
		if policy == nil || isElsewhere || (isAccount && target != accountID) {
			continue
		}
		if !slices.Contains(used, policy) {
			used = append(used, policy)
		}
		if isAccount || isParent || (member && strings.HasPrefix(target, "r-")) {
			attached[target] = append(attached[target], *policy.PolicySummary.Arn)
		} else if policy != &fullAccess {
			policy.TargetsUnread = true
		}
	}
	if len(used) == 1 && len(attached) == 0 {
		return nil, nil
	}

	level := func(target string) []string {
		arns := append([]string{*fullAccess.PolicySummary.Arn}, attached[target]...)
		slices.Sort(arns)
		return slices.Compact(arns)
	}
	scps := orgpolicies.OrgPolicyTargetPolicies{DirectPolicies: level(accountID)}
	for _, target := range slices.Sorted(maps.Keys(attached)) {
		if target != accountID {
			scps.ParentPolicies = append(scps.ParentPolicies, orgpolicies.ParentPolicy{ID: target, Policies: level(target)})
		}
	}
	result := &orgpolicies.OrgPolicies{Targets: []orgpolicies.OrgPolicyTarget{{
		ID: accountID, Type: "ACCOUNT", Account: &orgpolicies.Account{ID: accountID}, SCPs: scps,
	}}}
	for _, policy := range used {
		result.SCPs = append(result.SCPs, *policy)
	}
	return result, nil
}

// terraformOrgRole says what the plan shows about the account's place in its
// organization. Both results are false if it shows nothing.
func terraformOrgRole(planned, prior []terraformResource, accountID string) (member, management bool) {
	for i, resource := range slices.Concat(planned, prior) {
		switch resource.Type {
		case "aws_organizations_account":
			member = member || stringValue(resource.Values, "id") == accountID
		case "aws_organizations_organization":
			manager := stringValue(resource.Values, "master_account_id")
			// Only the management account can create an organization.
			if manager == accountID || (manager == "" && i < len(planned)) {
				return false, true
			}
			member = member || manager != ""
		}
	}
	return member, false
}

// terraformSCP reads a planned SCP. It returns nil for another type of policy.
func terraformSCP(resource terraformResource) (*orgpolicies.PolicyData, error) {
	kind, content := stringValue(resource.Values, "type"), stringValue(resource.Values, "content")
	if kind != "" && kind != "SERVICE_CONTROL_POLICY" {
		return nil, nil
	}
	policy := &orgpolicies.PolicyData{
		PolicySummary: orgpolicies.PolicySummaryRef{Arn: &resource.Address}, ContentUnread: kind == "" || content == "",
	}
	if policy.ContentUnread {
		return policy, nil
	}
	if err := json.Unmarshal([]byte(content), &policy.PolicyContent); err != nil {
		return nil, fmt.Errorf("%s.content: %w", resource.Address, err)
	}
	if policy.PolicyContent.Statement == nil {
		return nil, fmt.Errorf("%s.content: the policy has no statement", resource.Address)
	}
	return policy, nil
}
