package escalation

import (
	"fmt"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

// terraformDomainIDTag names the SageMaker domain ID to assume in a plan,
// because AWS assigns the real one.
const terraformDomainIDTag = "aurelian:simulated-domain-id"

// appendTerraformSageMakerSpaces reads the planned spaces with the role that
// their code runs as. A private space has the role of its owner's user profile
// or, without one, the default role for users of the domain. Every other space
// is shared and has the domain's default role for spaces. The provider has no
// setting for remote access, so the link to the role is not certain.
func appendTerraformSageMakerSpaces(snapshot *CollectionSnapshot, planned []terraformResource, configured map[string]terraformConfigResource, arns map[string]string, opts TerraformPlanOptions) {
	domainIDs := make(map[string]string) // by address
	domains := make(map[string]terraformResource)
	for _, resource := range planned {
		if resource.Type != "aws_sagemaker_domain" {
			continue
		}
		id := stringValue(resource.Values, "id")
		if id == "" {
			tags, _ := resource.Values["tags"].(map[string]any)
			id = stringValue(tags, terraformDomainIDTag)
		}
		if id != "" {
			domainIDs[resource.Address], domainIDs[resource.Address+".id"] = id, id
			domains[id] = resource
		}
	}
	profiles := make(map[[2]string]terraformResource)
	for _, resource := range planned {
		if resource.Type == "aws_sagemaker_user_profile" {
			if domainID, ok := resolveTerraformReference(resource, configured[resource.Address], "domain_id", domainIDs); ok {
				profiles[[2]string{domainID, stringValue(resource.Values, "user_profile_name")}] = resource
			}
		}
	}

	for _, resource := range planned {
		if resource.Type != "aws_sagemaker_space" {
			continue
		}
		unknown := func(field, reason string) { appendTerraformUnknown(snapshot, resource.Address, field, reason) }
		roleOf := func(owner terraformResource, block string) (string, bool) {
			return resolveTerraformBlockReference(owner, configured[owner.Address], block, "execution_role", arns)
		}
		opts, ok := opts.inRegionOf(snapshot, resource, configured[resource.Address])
		if !ok {
			continue
		}
		name := stringValue(resource.Values, "space_name")
		if name == "" {
			unknown("space_name", "value is unknown after plan")
			continue
		}
		domainID, _ := resolveTerraformReference(resource, configured[resource.Address], "domain_id", domainIDs)
		domain, ok := domains[domainID]
		if !ok {
			unknown("domain_id", "no domain of the plan with a known ID matches; set the "+terraformDomainIDTag+" tag of the domain")
			continue
		}
		sharing, ok := resolveTerraformBlockReference(resource, configured[resource.Address], "space_sharing_settings", "sharing_type", nil)
		if !ok {
			unknown("space_sharing_settings", "value is unknown after plan")
			continue
		}

		var role string
		if sharing == "Private" {
			owner := stringValue(firstBlock(resource.Values, "ownership_settings"), "owner_user_profile_name")
			profile, found := profiles[[2]string{domainID, owner}]
			if !found {
				unknown("ownership_settings", "no user profile of the plan matches")
				continue
			}
			if role, ok = roleOf(profile, "user_settings"); ok && role == "" {
				role, ok = roleOf(domain, "default_user_settings")
			}
		} else {
			role, ok = roleOf(domain, "default_space_settings")
		}
		if !ok {
			unknown("execution_role", "role of the user profile or domain is unknown after plan")
			continue
		}
		snapshot.Resources = append(snapshot.Resources, output.AWSResource{
			ResourceType: "AWS::SageMaker::Space", ResourceID: domainID + "/" + name, AccountRef: opts.AccountID, Region: opts.Region,
			ARN:        fmt.Sprintf("arn:%s:sagemaker:%s:%s:space/%s/%s", opts.Partition, opts.Region, opts.AccountID, domainID, name),
			Properties: map[string]any{"DomainId": domainID, "SpaceName": name, "ExecutionRole": role, "SharingType": sharing},
		})
	}
}

// resolveTerraformBlockReference is resolveTerraformReference for a field of a
// nested block. The value is empty if the block or the field is not set. A plan
// writes an unset value as null and leaves out an unknown one.
func resolveTerraformBlockReference(resource terraformResource, config terraformConfigResource, block, field string, arns map[string]string) (string, bool) {
	expression, configured := config.Expressions[block]
	if _, planned := resource.Values[block]; !planned {
		return "", config.Address != "" && !configured
	}
	values := firstBlock(resource.Values, block)
	if _, planned := values[field]; planned || values == nil {
		return stringValue(values, field), true
	}
	var expressions map[string]terraformExpression
	if len(expression.Blocks) > 0 {
		expressions = expression.Blocks[0]
	}
	return resolveTerraformReference(terraformResource{Values: values}, terraformConfigResource{Expressions: expressions, ModulePath: config.ModulePath}, field, arns)
}
