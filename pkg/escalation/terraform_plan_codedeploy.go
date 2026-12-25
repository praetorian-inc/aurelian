package escalation

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	codedeploytypes "github.com/aws/aws-sdk-go-v2/service/codedeploy/types"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/output"
)

// appendTerraformDeploymentGroup reads a planned CodeDeploy deployment group with
// the planned instances that its tag filters or its Auto Scaling groups select.
func appendTerraformDeploymentGroup(snapshot *CollectionSnapshot, resource terraformResource, configured map[string]terraformConfigResource, planned []terraformResource, opts TerraformPlanOptions) {
	config := configured[resource.Address]
	unknown := func(address, field string) {
		appendTerraformUnknown(snapshot, address, field, "value is unknown after plan")
	}
	opts, ok := opts.inRegionOf(snapshot, resource, config)
	if !ok {
		return
	}
	names := make(map[string]string)
	for _, field := range []string{"app_name", "deployment_group_name"} {
		if names[field] = stringValue(resource.Values, field); names[field] == "" {
			unknown(resource.Address, field)
			return
		}
	}

	group := codedeploytypes.DeploymentGroupInfo{Ec2TagSet: &codedeploytypes.EC2TagSet{}}
	for _, field := range []string{"ec2_tag_filter", "ec2_tag_set", "autoscaling_groups"} {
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
	autoScalingGroups := stringSliceValue(resource.Values, "autoscaling_groups")
	hasFilters := len(group.Ec2TagFilters)+len(group.Ec2TagSet.Ec2TagSetList) > 0
	if hasFilters || len(autoScalingGroups) > 0 {
		extraTags, ok := plannedEC2Tags(planned, configured, group, unknown)
		if !ok {
			return
		}
		for _, instance := range planned {
			tags, _ := instance.Values["tags"].(map[string]any)
			id := stringValue(tags, terraformInstanceIDTag)
			if instance.Type != "aws_instance" || id == "" || otherRegion(instance, resource) {
				continue
			}
			arn := fmt.Sprintf("arn:%s:ec2:%s:%s:instance/%s", opts.Partition, cmp.Or(stringValue(instance.Values, "region"), opts.Region), opts.AccountID, id)
			if inAutoScalingGroup(instance, autoScalingGroups) {
				targets = append(targets, arn)
				continue
			}
			if !hasFilters {
				continue
			}
			// These include the default tags of the provider. The plan leaves them
			// out if one of them is unknown.
			all, isPlanned := instance.Values["tags_all"].(map[string]any)
			if !isPlanned {
				unknown(instance.Address, "tags_all")
				return
			}
			all = maps.Clone(all)
			maps.Copy(all, extraTags[id])
			maps.Copy(all, extraTags[stringValue(instance.Values, "id")])
			var instanceTags []ec2types.Tag
			for key := range all {
				instanceTags = append(instanceTags, ec2types.Tag{Key: aws.String(key), Value: aws.String(stringValue(all, key))})
			}
			if enumeration.DeploysTo(group, instanceTags) {
				targets = append(targets, arn)
			} else if mayMatchGroupName(instance, slices.Concat(append(group.Ec2TagSet.Ec2TagSetList, group.Ec2TagFilters)...)) {
				unknown(instance.Address, "name")
				return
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

// plannedEC2Tags returns the tags that aws_ec2_tag resources add to instances, by
// instance ID. It returns false after it reported one that may matter to the
// group but is unknown.
func plannedEC2Tags(planned []terraformResource, configured map[string]terraformConfigResource, group codedeploytypes.DeploymentGroupInfo, unknown func(address, field string)) (map[string]map[string]any, bool) {
	ids := make(map[string]string) // by address
	for _, resource := range planned {
		tags, _ := resource.Values["tags"].(map[string]any)
		if id := stringValue(tags, terraformInstanceIDTag); resource.Type == "aws_instance" && id != "" {
			ids[resource.Address], ids[resource.Address+".id"] = id, id
		}
	}
	filters := slices.Concat(append(group.Ec2TagSet.Ec2TagSetList, group.Ec2TagFilters)...)
	result := make(map[string]map[string]any)
	for _, tag := range planned {
		if tag.Type != "aws_ec2_tag" {
			continue
		}
		key := stringValue(tag.Values, "key")
		matters := slices.ContainsFunc(filters, func(f codedeploytypes.EC2TagFilter) bool {
			return key == "" || aws.ToString(f.Key) == "" || aws.ToString(f.Key) == key
		})
		references := configured[tag.Address].Expressions["resource_id"].References
		id, known := resolveTerraformReference(tag, configured[tag.Address], "resource_id", ids)
		if !matters || !known && tagsAnotherResource(references) {
			continue
		}
		value, hasValue := tag.Values["value"]
		switch {
		case !known:
			unknown(tag.Address, "resource_id")
			return nil, false
		case key == "":
			unknown(tag.Address, "key")
			return nil, false
		case !hasValue:
			unknown(tag.Address, "value")
			return nil, false
		}
		if result[id] == nil {
			result[id] = make(map[string]any)
		}
		result[id][key] = value
	}
	return result, true
}

// tagsAnotherResource reports whether the references of a resource ID are all to
// planned resources that are not instances, such as a subnet.
func tagsAnotherResource(references []string) bool {
	return len(references) > 0 && !slices.ContainsFunc(references, func(reference string) bool {
		return !strings.HasPrefix(reference, "aws_") || strings.HasPrefix(reference, "aws_instance.")
	})
}

// otherRegion reports whether two planned resources are surely in different
// regions. Only newer provider versions write the region.
func otherRegion(a, b terraformResource) bool {
	regionA, regionB := stringValue(a.Values, "region"), stringValue(b.Values, "region")
	return regionA != "" && regionB != "" && regionA != regionB
}
