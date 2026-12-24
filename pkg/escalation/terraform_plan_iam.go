package escalation

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// terraformReplayOutput is the plan output that states account history
// Terraform cannot author, such as non-default managed policy versions. It may
// also state the organizational units above the account (terraformAccountParents).
const terraformReplayOutput = "aurelian_synthetic_snapshot_v1"

// applyTerraformIAMState adds the state that planned IAM resources attach to
// already collected principals. It reports whether the type is one it handles.
func applyTerraformIAMState(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, arns map[string]string, partition string) bool {
	switch resource.Type {
	case "aws_iam_user":
		if boundary, ok := terraformPermissionsBoundary(snapshot, resource, config, arns); ok {
			editUser(snapshot, resource, "name", func(u *types.UserDetail) { u.PermissionsBoundary = boundary })
		}
	case "aws_iam_role":
		if boundary, ok := terraformPermissionsBoundary(snapshot, resource, config, arns); ok {
			editRole(snapshot, resource, "name", func(r *types.RoleDetail) { r.PermissionsBoundary = boundary })
		}
		if blocks, _ := resource.Values["inline_policy"].([]any); len(blocks) > 0 {
			appendTerraformUnknown(snapshot, resource.Address, "inline_policy", "not supported; use aws_iam_role_policy")
		}
		// Terraform omits both an unknown list and an empty one. An expression that
		// refers to something can be unknown.
		attached, planned := resource.Values["managed_policy_arns"].([]any)
		if len(attached) > 0 || (!planned && len(config.Expressions["managed_policy_arns"].References) > 0) {
			appendTerraformUnknown(snapshot, resource.Address, "managed_policy_arns", "not supported; use aws_iam_role_policy_attachment")
		}
	case "aws_iam_user_policy_attachment":
		if policy, ok := terraformManagedPolicy(snapshot, resource, config, "policy_arn", arns); ok {
			editUser(snapshot, resource, "user", func(u *types.UserDetail) {
				u.AttachedManagedPolicies = appendNew(u.AttachedManagedPolicies, policy)
			})
		}
	case "aws_iam_role_policy_attachment":
		if policy, ok := terraformManagedPolicy(snapshot, resource, config, "policy_arn", arns); ok {
			editRole(snapshot, resource, "role", func(r *types.RoleDetail) {
				r.AttachedManagedPolicies = appendNew(r.AttachedManagedPolicies, policy)
			})
		}
	case "aws_iam_group_policy_attachment":
		if policy, ok := terraformManagedPolicy(snapshot, resource, config, "policy_arn", arns); ok {
			editGroup(snapshot, resource, "group", func(g *types.GroupDetail) {
				g.AttachedManagedPolicies = appendNew(g.AttachedManagedPolicies, policy)
			})
		}
	case "aws_iam_user_group_membership":
		addTerraformGroupMember(snapshot, resource, []string{stringValue(resource.Values, "user")}, stringSliceValue(resource.Values, "groups"))
	case "aws_iam_group_membership":
		addTerraformGroupMember(snapshot, resource, stringSliceValue(resource.Values, "users"), []string{stringValue(resource.Values, "group")})
	case "aws_iam_user_login_profile":
		hasLoginProfile := true
		editUser(snapshot, resource, "user", func(u *types.UserDetail) { u.HasLoginProfile = &hasLoginProfile })
	case "aws_iam_openid_connect_provider":
		addTerraformOIDCProvider(snapshot, resource, partition)
	case "aws_iam_saml_provider":
		addTerraformSAMLProvider(snapshot, resource, partition)
	case "aws_iam_instance_profile":
		addTerraformInstanceProfile(snapshot, resource, arns)
	default:
		return false
	}
	return true
}

// terraformManagedPolicy resolves a managed policy reference. The document must
// be part of the plan: without it the principal's permissions are unknown.
func terraformManagedPolicy(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, field string, arns map[string]string) (types.ManagedPolicy, bool) {
	arn, ok := resolveTerraformReference(resource, config, field, arns)
	if !ok {
		appendTerraformUnknown(snapshot, resource.Address, field, "managed policy ARN is unknown after plan")
		return types.ManagedPolicy{}, false
	}
	policy, ok := snapshot.GAAD.Policies.Get(arn)
	if !ok {
		appendTerraformUnknown(snapshot, resource.Address, field, fmt.Sprintf("the plan has no document for managed policy %s", arn))
		return types.ManagedPolicy{}, false
	}
	return types.ManagedPolicy{PolicyName: policy.PolicyName, PolicyArn: arn}, true
}

func terraformPermissionsBoundary(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, arns map[string]string) (types.ManagedPolicy, bool) {
	value, planned := resource.Values["permissions_boundary"]
	_, configured := config.Expressions["permissions_boundary"]
	// Terraform plans an unset boundary as null and omits an unknown one.
	if value == "" || (value == nil && (planned || !configured)) {
		return types.ManagedPolicy{}, false
	}
	return terraformManagedPolicy(snapshot, resource, config, "permissions_boundary", arns)
}

func addTerraformGroupMember(snapshot *CollectionSnapshot, resource terraformResource, users, groups []string) {
	if len(users) == 0 || len(groups) == 0 || slices.Contains(users, "") || slices.Contains(groups, "") {
		appendTerraformUnknown(snapshot, resource.Address, "membership", "users or groups are unknown after plan")
		return
	}
	for _, group := range groups {
		if !editNamed(snapshot.GAAD.Groups, group, groupName, func(*types.GroupDetail) {}) {
			appendTerraformUnknown(snapshot, resource.Address, "group", "the plan has no such group")
			return
		}
	}
	for _, user := range users {
		if !editNamed(snapshot.GAAD.Users, user, userName, func(u *types.UserDetail) { u.GroupList = appendNew(u.GroupList, groups...) }) {
			appendTerraformUnknown(snapshot, resource.Address, "user", "the plan has no such user")
		}
	}
}

func addTerraformOIDCProvider(snapshot *CollectionSnapshot, resource terraformResource, partition string) {
	issuer, clientIDs := stringValue(resource.Values, "url"), stringSliceValue(resource.Values, "client_id_list")
	if issuer == "" || len(clientIDs) == 0 {
		appendTerraformUnknown(snapshot, resource.Address, "url", "issuer URL or audiences are unknown after plan")
		return
	}
	name := strings.TrimSuffix(strings.TrimPrefix(issuer, "https://"), "/")
	snapshot.OIDCProviders = append(snapshot.OIDCProviders, types.OIDCProvider{
		ARN: fmt.Sprintf("arn:%s:iam::%s:oidc-provider/%s", partition, snapshot.GAAD.AccountID, name), ClientIDs: clientIDs,
	})
}

func addTerraformSAMLProvider(snapshot *CollectionSnapshot, resource terraformResource, partition string) {
	name := stringValue(resource.Values, "name")
	if name == "" {
		appendTerraformUnknown(snapshot, resource.Address, "name", "name is unknown after plan")
		return
	}
	snapshot.SAMLProviders = append(snapshot.SAMLProviders, fmt.Sprintf("arn:%s:iam::%s:saml-provider/%s", partition, snapshot.GAAD.AccountID, name))
}

func addTerraformInstanceProfile(snapshot *CollectionSnapshot, resource terraformResource, arns map[string]string) {
	arn, ok := arns[resource.Address]
	if !ok {
		return // the unknown name is already recorded
	}
	editRole(snapshot, resource, "role", func(r *types.RoleDetail) {
		r.InstanceProfileList = append(r.InstanceProfileList, types.InstanceProfile{
			Path: normalizedIAMPath(stringValue(resource.Values, "path")), InstanceProfileName: stringValue(resource.Values, "name"), Arn: arn,
			Roles: []types.InstanceProfileRole{{Path: r.Path, RoleName: r.RoleName, Arn: r.Arn, AssumeRolePolicyDocument: r.AssumeRolePolicyDocument}},
		})
	})
}

// applyTerraformReplayOutput reads the policy versions authored in the replay
// output. A version that is incomplete or contradicts the plan is unknown.
func applyTerraformReplayOutput(snapshot *CollectionSnapshot, value any) {
	const address, field = "output." + terraformReplayOutput, "iam_managed_policy_versions"
	replay, _ := value.(map[string]any)
	if stringValue(replay, "version") != "1" {
		appendTerraformUnknown(snapshot, address, "version", "want version 1 with values known after plan")
		return
	}
	versions, ok := replay[field].([]any)
	if !ok {
		appendTerraformUnknown(snapshot, address, field, "want a list known after plan")
		return
	}
	for i, raw := range versions {
		entry, _ := raw.(map[string]any)
		if err := addTerraformPolicyVersion(snapshot.GAAD, entry); err != nil {
			appendTerraformUnknown(snapshot, address, fmt.Sprintf("%s[%d]", field, i), err.Error())
		}
	}
}

func addTerraformPolicyVersion(gaad *types.AuthorizationAccountDetails, entry map[string]any) error {
	arn, id := stringValue(entry, "policy_arn"), stringValue(entry, "version_id")
	policy, ok := gaad.Policies.Get(arn)
	if !ok {
		return fmt.Errorf("the plan has no managed policy %q", arn)
	}
	if isDefault, known := entry["is_default"].(bool); id == "" || !known || isDefault {
		return fmt.Errorf("want a version_id and is_default = false")
	}
	for _, existing := range policy.PolicyVersionList {
		if existing.VersionId == id {
			return fmt.Errorf("version %s already exists", id)
		}
	}
	var document types.Policy
	if err := json.Unmarshal([]byte(stringValue(entry, "document")), &document); err != nil {
		return fmt.Errorf("document: %w", err)
	}
	policy.PolicyVersionList = append(policy.PolicyVersionList, types.PolicyVersion{VersionId: id, Document: document})
	gaad.Policies.Set(arn, policy)
	return nil
}

// appendNew adds only what the list does not have yet. Two Terraform resources may
// state the same membership or attachment, which exists only once in AWS.
func appendNew[T comparable](list []T, items ...T) []T {
	for _, item := range items {
		if !slices.Contains(list, item) {
			list = append(list, item)
		}
	}
	return list
}

func userName(u types.UserDetail) string   { return u.UserName }
func roleName(r types.RoleDetail) string   { return r.RoleName }
func groupName(g types.GroupDetail) string { return g.GroupName }

// editUser, editRole and editGroup change the principal that the resource names
// in field, or record that its name is unknown or not in the plan.
func editUser(snapshot *CollectionSnapshot, resource terraformResource, field string, edit func(*types.UserDetail)) {
	if !editNamed(snapshot.GAAD.Users, stringValue(resource.Values, field), userName, edit) {
		appendMissingPrincipal(snapshot, resource, field, "user")
	}
}

func editRole(snapshot *CollectionSnapshot, resource terraformResource, field string, edit func(*types.RoleDetail)) {
	if !editNamed(snapshot.GAAD.Roles, stringValue(resource.Values, field), roleName, edit) {
		appendMissingPrincipal(snapshot, resource, field, "role")
	}
}

func editGroup(snapshot *CollectionSnapshot, resource terraformResource, field string, edit func(*types.GroupDetail)) {
	if !editNamed(snapshot.GAAD.Groups, stringValue(resource.Values, field), groupName, edit) {
		appendMissingPrincipal(snapshot, resource, field, "group")
	}
}

func appendMissingPrincipal(snapshot *CollectionSnapshot, resource terraformResource, field, kind string) {
	reason := "the plan has no such " + kind
	if stringValue(resource.Values, field) == "" {
		if field == "name" {
			return // the principal itself: its unknown name is already recorded
		}
		reason = "the name of the " + kind + " is unknown after plan"
	}
	appendTerraformUnknown(snapshot, resource.Address, field, reason)
}

func editNamed[T any](items store.Map[T], name string, nameOf func(T) string, edit func(*T)) bool {
	var key string
	var match T
	items.Range(func(k string, item T) bool {
		if nameOf(item) != name {
			return true
		}
		key, match = k, item
		return false
	})
	if key == "" {
		return false
	}
	edit(&match)
	items.Set(key, match)
	return true
}

func appendTerraformUnknown(snapshot *CollectionSnapshot, address, field, reason string) {
	snapshot.Unknowns = append(snapshot.Unknowns, CollectionUnknown{Address: address, Field: field, Reason: reason, SecurityCritical: true})
}

func isIAMResource(resource terraformResource) bool {
	return strings.HasPrefix(resource.Type, "aws_iam_")
}
