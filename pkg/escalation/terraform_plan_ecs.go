package escalation

import (
	"fmt"
	"slices"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

func appendTerraformECSCluster(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, opts TerraformPlanOptions) {
	opts, ok := opts.inRegionOf(snapshot, resource, config)
	if !ok {
		return
	}
	name := stringValue(resource.Values, "name")
	if name == "" {
		// Without this cluster, the list of clusters would look complete.
		snapshot.Unknowns = append(snapshot.Unknowns, CollectionUnknown{
			Address: resource.Address, Field: "name",
			Reason: "cluster name is unknown after plan", SecurityCritical: true,
		})
		return
	}
	snapshot.Resources = append(snapshot.Resources, output.AWSResource{
		ResourceType: "AWS::ECS::Cluster", ResourceID: name, AccountRef: opts.AccountID, Region: opts.Region,
		ARN: fmt.Sprintf("arn:%s:ecs:%s:%s:cluster/%s", opts.Partition, opts.Region, opts.AccountID, name),
	})
}

// appendTerraformECSTaskDefinitions reads the planned task definitions. AWS
// assigns the revision, so a plan does not state the ARN of a new one. A family
// that the plan creates starts at revision 1. In other cases the revision is
// unknown.
func appendTerraformECSTaskDefinitions(snapshot *CollectionSnapshot, changes []terraformResourceChange, planned []terraformResource, configured map[string]terraformConfigResource, arns map[string]string, opts TerraformPlanOptions) {
	existing := make(map[string]bool)
	for _, change := range changes {
		existing[change.Address] = !slices.Equal(change.Change.Actions, []string{"create"})
	}
	perFamily := make(map[[2]string]int) // by region and family
	for _, resource := range planned {
		if resource.Type == "aws_ecs_task_definition" {
			perFamily[[2]string{stringValue(resource.Values, "region"), stringValue(resource.Values, "family")}]++
		}
	}

	for _, resource := range planned {
		if resource.Type != "aws_ecs_task_definition" {
			continue
		}
		unknown := func(field, reason string) {
			snapshot.Unknowns = append(snapshot.Unknowns, CollectionUnknown{Address: resource.Address, Field: field, Reason: reason, SecurityCritical: true})
		}
		opts, ok := opts.inRegionOf(snapshot, resource, configured[resource.Address])
		if !ok {
			continue
		}
		family := stringValue(resource.Values, "family")
		if family == "" {
			unknown("family", "task definition family is unknown after plan")
			continue
		}
		arn := stringValue(resource.Values, "arn")
		if arn == "" {
			if existing[resource.Address] || perFamily[[2]string{stringValue(resource.Values, "region"), family}] > 1 {
				unknown("arn", "task definition revision is unknown after plan")
				continue
			}
			arn = fmt.Sprintf("arn:%s:ecs:%s:%s:task-definition/%s:1", opts.Partition, opts.Region, opts.AccountID, family)
		}
		// A plan writes an unset role as null and leaves out an unknown one.
		role := stringValue(resource.Values, "task_role_arn")
		if _, known := resource.Values["task_role_arn"]; !known {
			var ok bool
			if role, ok = resolveTerraformReference(resource, configured[resource.Address], "task_role_arn", arns); !ok {
				unknown("task_role_arn", "role value and referenced ARN are unknown after plan")
				continue
			}
		}
		arns[resource.Address] = arn
		snapshot.Resources = append(snapshot.Resources, output.AWSResource{
			ResourceType: "AWS::ECS::TaskDefinition", ResourceID: family, AccountRef: opts.AccountID, Region: opts.Region,
			ARN: arn, Properties: map[string]any{"Family": family, "TaskRoleArn": role},
		})
		snapshot.CollectionCoverage[opts.AccountID].ECSTaskRoles = true
	}
}
