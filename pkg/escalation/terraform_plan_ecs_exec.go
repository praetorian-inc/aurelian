package escalation

import (
	"cmp"
	"fmt"
	"maps"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

// terraformTaskIDTag names, on a service, the ID to assume for one of its tasks,
// because ECS assigns the real one at launch.
const terraformTaskIDTag = "aurelian:simulated-task-id"

// appendTerraformECSExecTasks reads one task of each planned service that
// accepts ECS Exec. A plan does not contain the tasks themselves. It needs the
// task definitions in the snapshot, and their ARNs by address in arns.
func appendTerraformECSExecTasks(snapshot *CollectionSnapshot, planned []terraformResource, configured map[string]terraformConfigResource, arns map[string]string, opts TerraformPlanOptions) {
	clusterARN := func(name, region string) string {
		return fmt.Sprintf("arn:%s:ecs:%s:%s:cluster/%s", opts.Partition, region, opts.AccountID, name)
	}
	// A service can name the same cluster or definition by several attributes.
	arns = maps.Clone(arns)
	for _, resource := range planned {
		var target string
		var attributes []string
		switch name := stringValue(resource.Values, "name"); {
		case resource.Type == "aws_ecs_cluster" && name != "":
			target, attributes = clusterARN(name, cmp.Or(stringValue(resource.Values, "region"), opts.Region)), []string{"id", "name"}
		case resource.Type == "aws_ecs_task_definition" && arns[resource.Address] != "":
			target, attributes = arns[resource.Address], []string{"id", "arn_without_revision", "family", "revision"}
		default:
			continue
		}
		arns[resource.Address] = target
		for _, attribute := range attributes {
			arns[resource.Address+"."+attribute] = target
		}
	}
	taskRoles := make(map[string]string)
	for _, resource := range snapshot.Resources {
		if resource.ResourceType == "AWS::ECS::TaskDefinition" {
			role, _ := extractProperty(resource, "TaskRoleArn")
			taskRoles[resource.ARN] = role
		}
	}

	for _, resource := range planned {
		if resource.Type != "aws_ecs_service" {
			continue
		}
		config, hasConfig := configured[resource.Address]
		opts, ok := opts.inRegionOf(snapshot, resource, config)
		if !ok {
			continue
		}
		unknown := func(field, reason string) { appendTerraformUnknown(snapshot, resource.Address, field, reason) }
		enabled, isSet := resource.Values["enable_execute_command"]
		if !isSet {
			unknown("enable_execute_command", "value is unknown after plan")
			continue
		}
		if enabled != true {
			continue
		}
		if resource.Values["scheduling_strategy"] != "DAEMON" {
			count, isSet := resource.Values["desired_count"]
			if !isSet {
				unknown("desired_count", "value is unknown after plan")
				continue
			}
			if count == nil || count == 0.0 {
				continue
			}
		}
		tags, _ := resource.Values["tags"].(map[string]any)
		id := stringValue(tags, terraformTaskIDTag)
		if id == "" {
			unknown("id", "task ID is unknown after plan; set the "+terraformTaskIDTag+" tag")
			continue
		}

		cluster, ok := resolveTerraformReference(resource, config, "cluster", arns)
		if _, isSet := config.Expressions["cluster"]; !ok && hasConfig && !isSet {
			cluster, ok = "default", true
		}
		if !ok {
			unknown("cluster", "cluster is unknown after plan")
			continue
		}
		if !strings.HasPrefix(cluster, "arn:") {
			cluster = clusterARN(cluster, opts.Region)
		}

		definition, _ := resolveTerraformReference(resource, config, "task_definition", arns)
		definition, ok = plannedTaskDefinition(definition, taskRoles)
		if !ok {
			unknown("task_definition", "no task definition of the plan matches")
			continue
		}
		arn := fmt.Sprintf("arn:%s:ecs:%s:%s:task/%s/%s", opts.Partition, opts.Region, opts.AccountID, cluster[strings.LastIndex(cluster, "/")+1:], id)
		snapshot.Resources = append(snapshot.Resources, output.AWSResource{
			ResourceType: "AWS::ECS::Task", ResourceID: arn, ARN: arn, AccountRef: opts.AccountID, Region: opts.Region,
			Properties: map[string]any{"ClusterArn": cluster, "TaskDefinitionArn": definition, "TaskRoleArn": taskRoles[definition]},
		})
	}
}

// plannedTaskDefinition finds the ARN of a planned task definition by its ARN,
// family and revision, or family. A family alone means its latest revision, so
// it has to have only one.
func plannedTaskDefinition(name string, planned map[string]string) (string, bool) {
	found := ""
	for arn := range planned {
		revision := arn[strings.LastIndex(arn, "/")+1:]
		family, _, _ := strings.Cut(revision, ":")
		if name == arn || name == revision {
			return arn, true
		}
		if name == family || name == strings.TrimSuffix(arn, strings.TrimPrefix(revision, family)) {
			if found != "" {
				return "", false
			}
			found = arn
		}
	}
	return found, found != ""
}
