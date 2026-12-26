package escalation

import (
	"crypto/sha256"
	"fmt"
	"log/slog"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

// AWS assigns the last part of these ARNs. A tag can name the one to assume in a plan.
const (
	terraformStackIDTag     = "aurelian:simulated-stack-id"
	terraformAppRunnerIDTag = "aurelian:simulated-service-id"
)

// plannedService is a resource of a plan with the role that a service runs it with.
type plannedService struct {
	awsType, role        string
	roleField            string // the plan's field for the role
	nameField, arnField  string // the plan's fields for the name and the ARN
	arnService, arnStart string // such as "cloudformation" and "stack/"
	idTag                string // empty if the ARN ends in the name
	properties           map[string]any
}

// appendTerraformStack reads a planned CloudFormation stack with its service role,
// and reports whether nothing about that role is missing.
func appendTerraformStack(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, arns map[string]string, opts TerraformPlanOptions) (complete bool) {
	const field = "iam_role_arn"
	role, ok := terraformServiceRole(resource, config, field, arns)
	if !ok {
		return leaveOutTerraformService(resource, field+" is unknown after plan")
	}
	return appendTerraformService(snapshot, resource, config, opts, plannedService{
		awsType: "AWS::CloudFormation::Stack", role: role, roleField: field, nameField: "name", arnField: "id",
		arnService: "cloudformation", arnStart: "stack/", idTag: terraformStackIDTag,
		// Terraform waits until the stack is complete.
		properties: map[string]any{"StackStatus": "CREATE_COMPLETE", "RoleARN": role},
	})
}

// appendTerraformAppRunnerService reads a planned App Runner service with the role
// of its instances, and reports whether nothing about that role is missing.
func appendTerraformAppRunnerService(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, arns map[string]string, opts TerraformPlanOptions) (complete bool) {
	const block, field = "instance_configuration", "instance_role_arn"
	// The provider computes a block that is not set, so a plan leaves it out, like
	// a dynamic block that is unknown.
	if _, planned := resource.Values[block]; !planned && len(config.Expressions[block].Blocks) == 0 {
		return leaveOutTerraformService(resource, block+" is not set, or it is a dynamic block that is unknown after plan")
	}
	role, ok := resolveTerraformBlockReference(resource, config, block, field, arns)
	if !ok {
		return leaveOutTerraformService(resource, block+"."+field+" is unknown after plan")
	}
	return appendTerraformService(snapshot, resource, config, opts, plannedService{
		awsType: "AWS::AppRunner::Service", role: role, roleField: field, nameField: "service_name", arnField: "arn",
		arnService: "apprunner", arnStart: "service/", idTag: terraformAppRunnerIDTag,
		properties: map[string]any{"InstanceRoleArn": role},
	})
}

// appendTerraformStateMachine reads a planned Step Functions state machine with its
// execution role, and reports whether nothing about that role is missing.
func appendTerraformStateMachine(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, arns map[string]string, opts TerraformPlanOptions) (complete bool) {
	const field = "role_arn"
	role, ok := terraformServiceRole(resource, config, field, arns)
	if !ok {
		return leaveOutTerraformService(resource, field+" is unknown after plan")
	}
	return appendTerraformService(snapshot, resource, config, opts, plannedService{
		awsType: "AWS::StepFunctions::StateMachine", role: role, roleField: field, nameField: "name", arnField: "arn",
		arnService: "states", arnStart: "stateMachine:",
		properties: map[string]any{"RoleArn": role},
	})
}

// appendTerraformService adds the resource. If its name or region is not known, it is
// left out. Without a role it gives no path, so then that is no problem.
func appendTerraformService(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, opts TerraformPlanOptions, service plannedService) (complete bool) {
	name, arn := stringValue(resource.Values, service.nameField), stringValue(resource.Values, service.arnField)
	problem := ""
	switch {
	case config.UnknownRegion:
		problem = "region is unknown after plan"
	case name == "":
		problem = service.nameField + " is unknown after plan"
	}
	if problem != "" {
		return service.role == "" || leaveOutTerraformService(resource, problem)
	}

	opts, _ = opts.inRegionOf(snapshot, resource, config)
	if arn == "" {
		arn = fmt.Sprintf("arn:%s:%s:%s:%s:%s%s", opts.Partition, service.arnService, opts.Region, opts.AccountID, service.arnStart, name)
		if service.idTag != "" {
			tags, _ := resource.Values["tags"].(map[string]any)
			id := stringValue(tags, service.idTag)
			if id == "" {
				id = madeUpTerraformID(resource.Address)
				slog.Warn("AWS assigns the ID of this resource later, so it has a made-up ID. A policy that names a real ID or the start of one does not match it. The tag sets the ID",
					"resource", resource.Address, "arn", arn+"/"+id, "tag", service.idTag)
			}
			arn += "/" + id
		}
	}
	snapshot.Resources = append(snapshot.Resources, output.AWSResource{
		ResourceType: service.awsType, ResourceID: name, ARN: arn,
		AccountRef: opts.AccountID, Region: opts.Region, Properties: service.properties,
	})
	// An expression may swap count.index, and a plan does not show that.
	return config.Instances == nil || !config.Instances.matched[[2]string{resource.Address, service.roleField}].byCount
}

// madeUpTerraformID stands for an ID that AWS assigns after the plan. The full address
// has the modules and the key of the instance, so no two resources share an ID.
func madeUpTerraformID(address string) string {
	return fmt.Sprintf("planned-%x", sha256.Sum256([]byte(address)))[:len("planned-")+16]
}

// leaveOutTerraformService warns that a resource is not in the model. The import
// goes on, because the rest of the plan is still useful.
func leaveOutTerraformService(resource terraformResource, reason string) (complete bool) {
	slog.Warn("a resource of the plan is left out, so paths to its role may be missing", "resource", resource.Address, "reason", reason)
	return false
}

// terraformServiceRole returns the role in a field, which is empty if the plan
// has none. A plan writes an unset role as null and leaves out an unknown one.
func terraformServiceRole(resource terraformResource, config terraformConfigResource, field string, arns map[string]string) (string, bool) {
	if _, planned := resource.Values[field]; planned {
		return stringValue(resource.Values, field), true
	}
	return resolveTerraformReference(resource, config, field, arns)
}
