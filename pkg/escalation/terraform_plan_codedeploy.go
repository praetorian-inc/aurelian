package escalation

import (
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	codedeploytypes "github.com/aws/aws-sdk-go-v2/service/codedeploy/types"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/output"
)

// appendTerraformDeploymentGroup reads a planned CodeDeploy deployment group with
// the planned instances that its tag filters select. Instances that an Auto
// Scaling group will launch are not part of a plan.
func appendTerraformDeploymentGroup(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, planned []terraformResource, opts TerraformPlanOptions) {
	unknown := func(address, field string) {
		appendTerraformUnknown(snapshot, address, field, "value is unknown after plan")
	}
	names := make(map[string]string)
	for _, field := range []string{"app_name", "deployment_group_name"} {
		if names[field] = stringValue(resource.Values, field); names[field] == "" {
			unknown(resource.Address, field)
			return
		}
	}

	group := codedeploytypes.DeploymentGroupInfo{Ec2TagSet: &codedeploytypes.EC2TagSet{}}
	for _, field := range []string{"ec2_tag_filter", "ec2_tag_set"} {
		_, isPlanned := resource.Values[field]
		_, isConfigured := config.Expressions[field]
		if !isPlanned && (isConfigured || config.Address == "") {
			unknown(resource.Address, field)
			return
		}
	}
	filters, ok := terraformTagFilters(resource.Values["ec2_tag_filter"])
	if !ok {
		unknown(resource.Address, "ec2_tag_filter")
		return
	}
	group.Ec2TagFilters = filters
	sets, _ := resource.Values["ec2_tag_set"].([]any)
	for _, item := range sets {
		set, _ := item.(map[string]any)
		filters, ok := terraformTagFilters(set["ec2_tag_filter"])
		if _, isPlanned := set["ec2_tag_filter"]; !ok || !isPlanned {
			unknown(resource.Address, "ec2_tag_set")
			return
		}
		group.Ec2TagSet.Ec2TagSetList = append(group.Ec2TagSet.Ec2TagSetList, filters)
	}

	targets := []string{}
	if len(group.Ec2TagFilters)+len(group.Ec2TagSet.Ec2TagSetList) > 0 {
		for _, instance := range planned {
			tags, _ := instance.Values["tags"].(map[string]any)
			id := stringValue(tags, terraformInstanceIDTag)
			if instance.Type != "aws_instance" || id == "" {
				continue
			}
			// These include the default tags of the provider. The plan leaves them
			// out if one of them is unknown.
			all, isPlanned := instance.Values["tags_all"].(map[string]any)
			if !isPlanned {
				unknown(instance.Address, "tags_all")
				return
			}
			var instanceTags []ec2types.Tag
			for key := range all {
				instanceTags = append(instanceTags, ec2types.Tag{Key: aws.String(key), Value: aws.String(stringValue(all, key))})
			}
			if enumeration.DeploysTo(group, instanceTags) {
				targets = append(targets, fmt.Sprintf("arn:%s:ec2:%s:%s:instance/%s", opts.Partition, opts.Region, opts.AccountID, id))
			}
		}
	}

	name := names["app_name"] + "/" + names["deployment_group_name"]
	snapshot.Resources = append(snapshot.Resources, output.AWSResource{
		ResourceType: "AWS::CodeDeploy::DeploymentGroup", ResourceID: name, AccountRef: opts.AccountID, Region: opts.Region,
		ARN:        fmt.Sprintf("arn:%s:codedeploy:%s:%s:deploymentgroup:%s", opts.Partition, opts.Region, opts.AccountID, name),
		Properties: map[string]any{"TargetInstances": targets},
	})
}

// terraformTagFilters reads planned tag filters. It returns false if a part of
// one is unknown.
func terraformTagFilters(value any) ([]codedeploytypes.EC2TagFilter, bool) {
	var filters []codedeploytypes.EC2TagFilter
	blocks, _ := value.([]any)
	for _, block := range blocks {
		values, _ := block.(map[string]any)
		for _, field := range []string{"key", "type", "value"} {
			if _, isPlanned := values[field]; !isPlanned {
				return nil, false
			}
		}
		filters = append(filters, codedeploytypes.EC2TagFilter{
			Key:   aws.String(stringValue(values, "key")),
			Value: aws.String(stringValue(values, "value")),
			Type:  codedeploytypes.EC2TagFilterType(stringValue(values, "type")),
		})
	}
	return filters, true
}
