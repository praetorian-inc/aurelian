package escalation

import (
	"maps"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	codedeploytypes "github.com/aws/aws-sdk-go-v2/service/codedeploy/types"
)

// terraformAutoScalingGroupTag is the tag in which AWS writes the name of the
// Auto Scaling group that launched an instance.
const terraformAutoScalingGroupTag = "aws:autoscaling:groupName"

// instancesOfAutoScalingGroups returns one planned instance for each planned Auto
// Scaling group that wants at least one. A plan lists the group but not what it
// will launch. The instance has the role and the tags of the launch template, and
// the tags that the group passes on. The launch templates in the overrides of a
// mixed instances policy, and older versions of a template, are not read.
func instancesOfAutoScalingGroups(snapshot *CollectionSnapshot, planned []terraformResource, configured map[string]terraformConfigResource, arns map[string]string) []terraformResource {
	launched := make(map[string][]terraformResource) // launch templates and configurations by address, name and ID
	addresses := make(map[string]string)             // for references to them
	for _, resource := range planned {
		if resource.Type != "aws_launch_template" && resource.Type != "aws_launch_configuration" {
			continue
		}
		launched[resource.Address] = []terraformResource{resource}
		for _, field := range []string{"name", "id"} {
			addresses[resource.Address], addresses[resource.Address+"."+field] = resource.Address, resource.Address
			if value := stringValue(resource.Values, field); value != "" {
				launched[resource.Type+"/"+value] = append(launched[resource.Type+"/"+value], resource)
			}
		}
	}

	var instances []terraformResource
	for _, group := range planned {
		if group.Type != "aws_autoscaling_group" {
			continue
		}
		config := configured[group.Address]
		wanted, field := wantedInstances(group, config)
		if field != "" {
			appendTerraformUnknown(snapshot, group.Address, field, "value is unknown after plan")
			continue
		}
		if wanted == 0 {
			continue
		}

		passedOn, id, tagsKnown := autoScalingTags(group)
		if id == "" {
			appendTerraformUnknown(snapshot, group.Address, "tag", "instance ID is unknown after plan; set the "+terraformInstanceIDTag+" tag")
			continue
		}
		source, ok := launchSource(group, config, launched, addresses)
		if !ok {
			appendTerraformUnknown(snapshot, group.Address, "launch_template", "not exactly one launch template or configuration of the plan matches")
			continue
		}
		profile, ok := launchedInstanceProfile(source, configured[source.Address], arns)
		if !ok {
			appendTerraformUnknown(snapshot, source.Address, "iam_instance_profile", "instance profile is unknown after plan")
			continue
		}

		all := make(map[string]any)
		specifications, planned := source.Values["tag_specifications"].([]any)
		tagsKnown = tagsKnown && (planned || source.Type == "aws_launch_configuration")
		for _, item := range specifications {
			specification, _ := item.(map[string]any)
			if kind := stringValue(specification, "resource_type"); kind != "instance" && kind != "" {
				continue
			}
			tags, planned := specification["tags"].(map[string]any)
			tagsKnown = tagsKnown && planned
			maps.Copy(all, tags)
		}
		maps.Copy(all, passedOn)
		if name := stringValue(group.Values, "name"); name != "" {
			all[terraformAutoScalingGroupTag] = name
		}

		values := map[string]any{
			"iam_instance_profile": profile,
			"region":               group.Values["region"],
			"tags":                 map[string]any{terraformInstanceIDTag: id, terraformAutoScalingGroupTag: stringValue(group.Values, "name")},
		}
		if tagsKnown {
			values["tags_all"] = all
		}
		instances = append(instances, terraformResource{Address: group.Address, Type: "aws_instance", Values: values})
	}
	return instances
}

// wantedInstances returns how many instances a group starts with: the desired
// capacity, or the minimum size without one. If that is unknown, it returns the
// name of the field.
func wantedInstances(group terraformResource, config terraformConfigResource) (float64, string) {
	if desired, ok := group.Values["desired_capacity"].(float64); ok {
		return desired, ""
	}
	_, planned := group.Values["desired_capacity"]
	if _, set := config.Expressions["desired_capacity"]; !planned && (set || config.Address == "") {
		return 0, "desired_capacity"
	}
	minimum, ok := group.Values["min_size"].(float64)
	if !ok {
		return 0, "min_size"
	}
	return minimum, ""
}

// autoScalingTags returns the tags that a group passes on to its instances and
// the simulated instance ID. known is false if a tag that it may pass on is not
// fully known.
func autoScalingTags(group terraformResource) (passedOn map[string]any, id string, known bool) {
	passedOn, known = make(map[string]any), true
	tags, _ := group.Values["tag"].([]any)
	for _, item := range tags {
		tag, _ := item.(map[string]any)
		key, value := stringValue(tag, "key"), stringValue(tag, "value")
		if key == terraformInstanceIDTag {
			id = value
		}
		propagate, planned := tag["propagate_at_launch"].(bool)
		if planned && !propagate {
			continue
		}
		if _, hasValue := tag["value"]; !planned || !hasValue || key == "" {
			known = false
			continue
		}
		passedOn[key] = value
	}
	return passedOn, id, known
}

// launchSource returns the planned launch template or launch configuration from
// which a group launches its instances.
func launchSource(group terraformResource, config terraformConfigResource, launched map[string][]terraformResource, addresses map[string]string) (terraformResource, bool) {
	for _, candidate := range []struct {
		kind         string
		path, fields []string
	}{
		{"aws_launch_template", []string{"launch_template"}, []string{"name", "id"}},
		{"aws_launch_template", []string{"mixed_instances_policy", "launch_template", "launch_template_specification"}, []string{"launch_template_name", "launch_template_id"}},
		{"aws_launch_configuration", nil, []string{"launch_configuration"}},
	} {
		values, expressions := group.Values, config.Expressions
		for _, block := range candidate.path {
			values = firstBlock(values, block)
			if blocks := expressions[block].Blocks; len(blocks) > 0 {
				expressions = blocks[0]
			} else {
				expressions = nil
			}
		}
		block := terraformConfigResource{Expressions: expressions, ModulePath: config.ModulePath}
		for _, field := range candidate.fields {
			value, ok := resolveTerraformReference(terraformResource{Values: values}, block, field, addresses)
			if !ok {
				continue
			}
			// Two regions can use the same name.
			sources := slices.DeleteFunc(slices.Concat(launched[value], launched[candidate.kind+"/"+value]), func(source terraformResource) bool {
				return source.Type != candidate.kind || otherRegion(source, group)
			})
			if len(sources) == 1 {
				return sources[0], true
			}
		}
	}
	return terraformResource{}, false
}

// launchedInstanceProfile returns the name or ARN of the instance profile in a
// launch template or launch configuration. It is empty if there is none.
func launchedInstanceProfile(source terraformResource, config terraformConfigResource, arns map[string]string) (string, bool) {
	const field = "iam_instance_profile"
	// A plan writes an unset value as null or as an empty list.
	value, planned := source.Values[field]
	if source.Type == "aws_launch_template" {
		if !planned {
			return "", false
		}
		name, nameKnown := resolveTerraformBlockReference(source, config, field, "name", nil)
		if name != "" {
			return name, true
		}
		arn, arnKnown := resolveTerraformBlockReference(source, config, field, "arn", arns)
		return arn, arn != "" || nameKnown && arnKnown
	}
	if planned && value == nil {
		return "", true
	}
	return resolveTerraformReference(source, config, field, arns)
}

// inAutoScalingGroup reports whether one of the named groups launched an instance.
func inAutoScalingGroup(instance terraformResource, groups []string) bool {
	tags, _ := instance.Values["tags"].(map[string]any)
	name := stringValue(tags, terraformAutoScalingGroupTag)
	return name != "" && slices.Contains(groups, name)
}

// mayMatchGroupName reports whether the name of the Auto Scaling group that
// launched an instance is unknown and one of the filters may select it.
func mayMatchGroupName(instance terraformResource, filters []codedeploytypes.EC2TagFilter) bool {
	tags, _ := instance.Values["tags"].(map[string]any)
	name, launched := tags[terraformAutoScalingGroupTag]
	return launched && name == "" && slices.ContainsFunc(filters, func(f codedeploytypes.EC2TagFilter) bool {
		return aws.ToString(f.Key) == "" || aws.ToString(f.Key) == terraformAutoScalingGroupTag
	})
}
