package escalation

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// TerraformPlanOptions supplies the stable account values that cannot be
// learned from an apply-free plan when provider-computed ARNs are unknown.
type TerraformPlanOptions struct {
	AccountID string
	Region    string
	Partition string
	Attacker  string
}

type terraformPlan struct {
	FormatVersion string                       `json:"format_version"`
	Variables     map[string]terraformVariable `json:"variables"`
	PriorState    struct {                     // includes the data sources that Terraform has read
		Values struct {
			RootModule terraformModule `json:"root_module"`
		} `json:"values"`
	} `json:"prior_state"`
	PlannedValues struct {
		RootModule terraformModule `json:"root_module"`
		Outputs    map[string]struct {
			Value any `json:"value"`
		} `json:"outputs"`
	} `json:"planned_values"`
	ResourceChanges []terraformResourceChange `json:"resource_changes"`
	Configuration   struct {
		RootModule terraformConfigModule `json:"root_module"`

		ProviderConfig map[string]terraformConfigProvider `json:"provider_config"`
	} `json:"configuration"`
}

type terraformResourceChange struct {
	Address string `json:"address"`
	Change  struct {
		Actions []string `json:"actions"`
	} `json:"change"`
}

type terraformVariable struct {
	Value any `json:"value"`
}

type terraformModule struct {
	Resources    []terraformResource `json:"resources"`
	ChildModules []terraformModule   `json:"child_modules"`
}

type terraformResource struct {
	Address string         `json:"address"`
	Type    string         `json:"type"`
	Index   any            `json:"index"` // number or string, with count or for_each
	Values  map[string]any `json:"values"`
}

type terraformConfigModule struct {
	Resources   []terraformConfigResource `json:"resources"`
	ModuleCalls map[string]struct {
		Module      terraformConfigModule          `json:"module"`
		Expressions map[string]terraformExpression `json:"expressions"`
		ForEach     terraformExpression            `json:"for_each_expression"`
	} `json:"module_calls"`
}

type terraformConfigResource struct {
	Address     string                         `json:"address"`
	Expressions map[string]terraformExpression `json:"expressions"`
	ModulePath  string                         `json:"-"`
	ForEach     terraformExpression            `json:"for_each_expression"`
	// UnknownVariables are the variables of the module that depend on a resource.
	UnknownVariables map[string]bool `json:"-"`
	UnknownRegion    bool            `json:"-"`
	ProviderKey      string          `json:"provider_config_key"`
	// RootVariables are the inputs of the plan, for resources of the root module.
	RootVariables map[string]terraformVariable `json:"-"`
	Instances     *terraformInstances          `json:"-"`
}

type terraformExpression struct {
	References    []string                         `json:"references"`
	ConstantValue any                              `json:"constant_value"`
	Blocks        []map[string]terraformExpression `json:"-"`
}

// UnmarshalJSON keeps nested blocks, which Terraform encodes as arrays of
// expression maps, in Blocks. It ignores arrays of another shape.
func (e *terraformExpression) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '[' {
		var blocks []map[string]terraformExpression
		if json.Unmarshal(data, &blocks) == nil {
			e.Blocks = blocks
		}
		return nil
	}
	type plain terraformExpression
	return json.Unmarshal(data, (*plain)(e))
}

type roleResourceMapping struct {
	TerraformType   string
	AWSResourceType string
	NameField       string
	RoleField       string
	RoleProperty    string
	ARNResource     string
	Coverage        func(*CollectionCoverage)
}

// Glue endpoints, Glue jobs and SageMaker notebooks have no coverage flag, so
// their Coverage functions do nothing.
var terraformRoleResources = []roleResourceMapping{
	{"aws_lambda_function", "AWS::Lambda::Function", "function_name", "role", "Role", "function:", func(c *CollectionCoverage) { c.LambdaExecutionRoles = true }},
	{"aws_codebuild_project", "AWS::CodeBuild::Project", "name", "service_role", "ServiceRole", "project/", func(c *CollectionCoverage) { c.CodeBuildServiceRoles = true }},
	{"aws_glue_dev_endpoint", "AWS::Glue::DevEndpoint", "name", "role_arn", "RoleArn", "devEndpoint/", func(c *CollectionCoverage) {}},
	{"aws_glue_job", "AWS::Glue::Job", "name", "role_arn", "Role", "job/", func(c *CollectionCoverage) {}},
	{"aws_sagemaker_notebook_instance", "AWS::SageMaker::NotebookInstance", "name", "role_arn", "RoleArn", "notebook-instance/", func(c *CollectionCoverage) {}},
}

// CollectionSnapshotFromTerraformPlan converts Terraform's machine-readable
// planned values into the same collector-shaped snapshot consumed by Assemble.
// It supports a narrow, explicit resource set, ignores other resource types, and
// records values it cannot resolve instead of inventing AWS state.
func CollectionSnapshotFromTerraformPlan(data []byte, opts TerraformPlanOptions) (*CollectionSnapshot, error) {
	if opts.AccountID == "" || opts.Region == "" {
		return nil, fmt.Errorf("terraform plan snapshot requires account ID and region")
	}
	if opts.Partition == "" {
		opts.Partition = "aws"
	}
	var plan terraformPlan
	if err := json.Unmarshal(data, &plan); err != nil {
		return nil, fmt.Errorf("decode terraform plan: %w", err)
	}
	if plan.FormatVersion == "" {
		return nil, fmt.Errorf("terraform plan is missing format_version")
	}

	planned := flattenTerraformResources(plan.PlannedValues.RootModule)
	instances := newTerraformInstances()
	configured := configurationOfPlannedResources(plan.Configuration.RootModule, planned, plan.providerRegions(planned), plan.Variables, instances)
	gaad := types.NewAuthorizationAccountDetails(opts.AccountID, nil, nil, nil, nil)
	snapshot := &CollectionSnapshot{
		Version:  CollectionSnapshotVersion,
		GAAD:     gaad,
		Attacker: opts.Attacker,
		// The plan is the whole account: no provider is a known answer.
		OIDCProviders: []types.OIDCProvider{},
		CollectionCoverage: map[string]*CollectionCoverage{
			opts.AccountID: {IAMGAAD: true},
		},
	}

	coverage := snapshot.CollectionCoverage[opts.AccountID]
	coverage.RoleInstanceProfiles = plan.createsEveryRole(planned)
	// The plan lists every resource. One that is left out, or whose role is not
	// certain, takes the flag away.
	coverage.CloudFormationStacks, coverage.AppRunnerServices, coverage.StateMachines = true, true, true

	arnsByAddress := make(map[string]string)
	for _, resource := range planned {
		switch resource.Type {
		case "aws_ecs_cluster":
			appendTerraformECSCluster(snapshot, resource, configured[resource.Address], opts)
		case "aws_iam_user":
			name, ok := knownTerraformIAMName(snapshot, resource)
			if !ok {
				continue
			}
			path := normalizedIAMPath(stringValue(resource.Values, "path"))
			arn := terraformIAMARN(opts.Partition, opts.AccountID, "user", path, name)
			arnsByAddress[resource.Address] = arn
			// The plan is the whole account, so a user has no login profile
			// unless a planned resource adds one.
			hasLoginProfile := false
			gaad.Users.Set(arn, types.UserDetail{Arn: arn, UserName: name, Path: path, HasLoginProfile: &hasLoginProfile})
		case "aws_iam_role":
			name, ok := knownTerraformIAMName(snapshot, resource)
			if !ok {
				continue
			}
			path := normalizedIAMPath(stringValue(resource.Values, "path"))
			arn := terraformIAMARN(opts.Partition, opts.AccountID, "role", path, name)
			arnsByAddress[resource.Address] = arn
			role := types.RoleDetail{Arn: arn, RoleName: name, Path: path}
			trust, err := knownTerraformPolicy(snapshot, resource, "assume_role_policy")
			if err != nil {
				return nil, err
			}
			role.AssumeRolePolicyDocument = trust
			gaad.Roles.Set(arn, role)
		case "aws_iam_group":
			name, ok := knownTerraformIAMName(snapshot, resource)
			if !ok {
				continue
			}
			path := normalizedIAMPath(stringValue(resource.Values, "path"))
			arn := terraformIAMARN(opts.Partition, opts.AccountID, "group", path, name)
			arnsByAddress[resource.Address] = arn
			gaad.Groups.Set(arn, types.GroupDetail{Arn: arn, GroupName: name, Path: path})
		case "aws_iam_policy":
			name, ok := knownTerraformIAMName(snapshot, resource)
			if !ok {
				continue
			}
			path := normalizedIAMPath(stringValue(resource.Values, "path"))
			arn := terraformIAMARN(opts.Partition, opts.AccountID, "policy", path, name)
			arnsByAddress[resource.Address] = arn
			policy, err := knownTerraformPolicy(snapshot, resource, "policy")
			if err != nil {
				return nil, err
			}
			gaad.Policies.Set(arn, types.ManagedPolicyDetail{
				PolicyName: name, Arn: arn, DefaultVersionId: "v1", IsAttachable: true,
				PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: policy}},
			})
		case "aws_iam_instance_profile":
			if name, ok := knownTerraformIAMName(snapshot, resource); ok {
				path := normalizedIAMPath(stringValue(resource.Values, "path"))
				arnsByAddress[resource.Address] = terraformIAMARN(opts.Partition, opts.AccountID, "instance-profile", path, name)
			}
		}
	}
	planned = append(planned, instancesOfAutoScalingGroups(snapshot, planned, configured, arnsByAddress)...)

	appendTerraformECSTaskDefinitions(snapshot, plan.ResourceChanges, planned, configured, arnsByAddress, opts)
	appendTerraformECSExecTasks(snapshot, planned, configured, arnsByAddress, opts)
	for _, resource := range planned {
		switch resource.Type {
		case "aws_iam_user_policy":
			if err := appendTerraformInlinePolicy(snapshot, resource, "user"); err != nil {
				return nil, err
			}
		case "aws_codedeploy_deployment_group":
			appendTerraformDeploymentGroup(snapshot, resource, configured, planned, opts)
		case "aws_iam_role_policy":
			if err := appendTerraformInlinePolicy(snapshot, resource, "role"); err != nil {
				return nil, err
			}
		case "aws_bedrockagentcore_code_interpreter":
			appendTerraformCodeInterpreter(snapshot, resource, configured[resource.Address], arnsByAddress, opts)
		case "aws_iam_group_policy":
			if err := appendTerraformInlinePolicy(snapshot, resource, "group"); err != nil {
				return nil, err
			}
		case "aws_apprunner_service":
			if !appendTerraformAppRunnerService(snapshot, resource, configured[resource.Address], arnsByAddress, opts) {
				coverage.AppRunnerServices = false
			}
		case "aws_cloudformation_stack":
			if !appendTerraformStack(snapshot, resource, configured[resource.Address], arnsByAddress, opts) {
				coverage.CloudFormationStacks = false
			}
		case "aws_sfn_state_machine":
			if !appendTerraformStateMachine(snapshot, resource, configured[resource.Address], arnsByAddress, opts) {
				coverage.StateMachines = false
			}
		case "aws_instance":
			appendTerraformInstance(snapshot, resource, configured[resource.Address], opts)
		case "aws_athena_workgroup":
			appendTerraformAthenaWorkgroup(snapshot, resource, configured, arnsByAddress, opts)
		case "aws_iam_group", "aws_iam_policy":
			// Complete after the first pass.
		default:
			if !applyTerraformIAMState(snapshot, resource, configured[resource.Address], arnsByAddress, opts.Partition) && isIAMResource(resource) {
				appendTerraformUnknown(snapshot, resource.Address, "type", "IAM resource type "+resource.Type+" is not supported")
			}
		}
		for _, mapping := range terraformRoleResources {
			if resource.Type != mapping.TerraformType {
				continue
			}
			opts, ok := opts.inRegionOf(snapshot, resource, configured[resource.Address])
			if !ok {
				continue
			}
			name := stringValue(resource.Values, mapping.NameField)
			resourceARN := stringValue(resource.Values, "arn")
			if resourceARN == "" && name != "" {
				service := strings.SplitN(strings.TrimPrefix(mapping.AWSResourceType, "AWS::"), "::", 2)[0]
				service = strings.ToLower(service)
				resourceARN = fmt.Sprintf("arn:%s:%s:%s:%s:%s%s", opts.Partition, service, opts.Region, opts.AccountID, mapping.ARNResource, name)
			}
			if resourceARN == "" {
				snapshot.Unknowns = append(snapshot.Unknowns, CollectionUnknown{Address: resource.Address, Field: "arn", Reason: "resource identity is unknown after plan", SecurityCritical: true})
				continue
			}
			roleARN, ok := resolveTerraformReference(resource, configured[resource.Address], mapping.RoleField, arnsByAddress)
			if !ok {
				snapshot.Unknowns = append(snapshot.Unknowns, CollectionUnknown{Address: resource.Address, Field: mapping.RoleField, Reason: "role value and referenced ARN are unknown after plan", SecurityCritical: true})
				continue
			}
			properties := map[string]any{mapping.RoleProperty: roleARN}
			switch resource.Type {
			case "aws_sagemaker_notebook_instance":
				addNotebookLifecycleConfig(snapshot, resource, configured[resource.Address], properties)
			case "aws_glue_job":
				if active, known := glueJobHasActiveTrigger(planned, resource, name); known {
					properties["HasActiveTrigger"] = active
				}
			}
			snapshot.Resources = append(snapshot.Resources, output.AWSResource{ResourceType: mapping.AWSResourceType, ResourceID: name, ARN: resourceARN, AccountRef: opts.AccountID, Region: opts.Region, Properties: properties})
			mapping.Coverage(snapshot.CollectionCoverage[opts.AccountID])
		}
	}
	addTerraformDelivery(snapshot, planned, configured, opts)

	parents := terraformAccountParents(snapshot, plan.PlannedValues.Outputs[terraformReplayOutput].Value)
	orgPolicies, err := terraformOrgPolicies(planned, flattenTerraformResources(plan.PriorState.Values.RootModule), configured, opts.AccountID, parents)
	if err != nil {
		return nil, err
	}
	snapshot.OrgPolicies = orgPolicies

	if replay, ok := plan.PlannedValues.Outputs[terraformReplayOutput]; ok {
		applyTerraformReplayOutput(snapshot, replay.Value)
	}
	appendTerraformSageMakerSpaces(snapshot, planned, configured, arnsByAddress, opts)

	coverage.SSMManagedInstances = coverage.EC2InstanceProfiles && managedNodesKnown(gaad, snapshot.Resources)
	instances.warnAboutMatches()

	return snapshot, nil
}

// addNotebookLifecycleConfig copies the configuration's name. A plan writes an
// unset name as null and leaves out a name that is unknown until apply.
func addNotebookLifecycleConfig(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, properties map[string]any) {
	const field = "lifecycle_config_name"
	if name := stringValue(resource.Values, field); name != "" {
		properties["NotebookInstanceLifecycleConfigName"] = name
		return
	}
	_, planned := resource.Values[field]
	if _, configured := config.Expressions[field]; configured && !planned {
		appendTerraformUnknown(snapshot, resource.Address, field, "lifecycle configuration is unknown after plan")
	}
}

// glueJobHasActiveTrigger reports whether an activated schedule starts the job.
// The answer is unknown if a trigger that depends on other jobs or on an event
// starts it, or if a trigger may start it but the plan does not say. A plan leaves
// out a value that is unknown until apply.
func glueJobHasActiveTrigger(planned []terraformResource, job terraformResource, name string) (active, known bool) {
	known = true
	for _, trigger := range planned {
		if trigger.Type != "aws_glue_trigger" || otherRegion(trigger, job) {
			continue
		}
		kind, kindKnown := trigger.Values["type"].(string)
		enabled, enabledKnown := trigger.Values["enabled"].(bool)
		// This activates the trigger even if enabled is false.
		start, startKnown := trigger.Values["start_on_creation"]
		started := start == true
		off := enabledKnown && startKnown && !enabled && !started
		if off && kindKnown && kind != "EVENT" || kind == "ON_DEMAND" { // an event trigger may work without a start
			continue
		}
		starts, startsKnown := glueTriggerStartsJob(trigger, name)
		if startsKnown && !starts {
			continue
		}
		if startsKnown && kindKnown && kind == "SCHEDULED" && (enabled || started) {
			return true, true
		}
		known = false
	}
	return false, known
}

func glueTriggerStartsJob(trigger terraformResource, job string) (starts, known bool) {
	actions, known := trigger.Values["actions"].([]any)
	for _, item := range actions {
		action, _ := item.(map[string]any)
		name, planned := action["job_name"]
		if name == job {
			return true, true
		}
		known = known && planned
	}
	return false, known
}

// terraformInstanceIDTag names the instance ID to assume in a plan, because EC2
// assigns the real one at launch.
const terraformInstanceIDTag = "aurelian:simulated-instance-id"

func appendTerraformInstance(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, opts TerraformPlanOptions) {
	opts, ok := opts.inRegionOf(snapshot, resource, config)
	if !ok {
		return
	}
	tags, _ := resource.Values["tags"].(map[string]any)
	id := stringValue(tags, terraformInstanceIDTag)
	if id == "" {
		appendTerraformUnknown(snapshot, resource.Address, "id", "instance ID is unknown after plan; set the "+terraformInstanceIDTag+" tag")
		return
	}
	properties := map[string]any{}
	profile := stringValue(resource.Values, "iam_instance_profile")
	if profile != "" {
		properties["IamInstanceProfile"] = profile
	} else if expression, configured := config.Expressions["iam_instance_profile"]; configured && !knownAtPlan(expression, config.ForEach, config.UnknownVariables) {
		appendTerraformUnknown(snapshot, resource.Address, "iam_instance_profile", "instance profile is unknown after plan")
		return
	}
	snapshot.Resources = append(snapshot.Resources, output.AWSResource{
		ResourceType: "AWS::EC2::Instance", ResourceID: id, AccountRef: opts.AccountID, Region: opts.Region,
		ARN:        fmt.Sprintf("arn:%s:ec2:%s:%s:instance/%s", opts.Partition, opts.Region, opts.AccountID, id),
		Properties: properties,
	})
	snapshot.CollectionCoverage[opts.AccountID].EC2InstanceProfiles = true
}

func flattenTerraformResources(module terraformModule) []terraformResource {
	result := append([]terraformResource(nil), module.Resources...)
	for _, child := range module.ChildModules {
		result = append(result, flattenTerraformResources(child)...)
	}
	return result
}

func flattenTerraformConfigResources(module terraformConfigModule, modulePath string) map[string]terraformConfigResource {
	result := make(map[string]terraformConfigResource)
	for _, resource := range module.Resources {
		resource.ModulePath = modulePath
		result[modulePath+resource.Address] = resource
	}
	for name, call := range module.ModuleCalls {
		childPath := modulePath + "module." + name + "."
		for address, resource := range flattenTerraformConfigResources(call.Module, childPath) {
			result[address] = resource
		}
	}
	return result
}

func appendTerraformInlinePolicy(snapshot *CollectionSnapshot, resource terraformResource, principalType string) error {
	name := stringValue(resource.Values, "name")
	policy, err := knownTerraformPolicy(snapshot, resource, "policy")
	if err != nil {
		return err
	}
	inline := types.InlinePolicy{PolicyName: name, PolicyDocument: policy}
	switch principalType {
	case "user":
		editUser(snapshot, resource, "user", func(u *types.UserDetail) { u.UserPolicyList = append(u.UserPolicyList, inline) })
	case "role":
		editRole(snapshot, resource, "role", func(r *types.RoleDetail) { r.RolePolicyList = append(r.RolePolicyList, inline) })
	case "group":
		editGroup(snapshot, resource, "group", func(g *types.GroupDetail) { g.GroupPolicyList = append(g.GroupPolicyList, inline) })
	}
	return nil
}

// resolveTerraformReference returns the planned value of field, or the ARN of
// the resource it references. An expression with any other reference, such as a
// conditional, stays unresolved.
func resolveTerraformReference(resource terraformResource, config terraformConfigResource, field string, arns map[string]string) (string, bool) {
	return resolveTerraformAttribute(resource, config, field, ".arn", arns)
}

// resolveTerraformAttribute is resolveTerraformReference for references that end
// in attribute. values holds the attribute's value for each resource address.
func resolveTerraformAttribute(resource terraformResource, config terraformConfigResource, field, attribute string, values map[string]string) (string, bool) {
	if value := stringValue(resource.Values, field); value != "" {
		return value, true
	}
	if value, ok := resolveTerraformInstance(resource, config, field, attribute, values); ok {
		return value, true
	}
	resolved, source := "", ""
	references := config.Expressions[field].References
	for _, reference := range references {
		address := config.ModulePath + strings.TrimSuffix(reference, attribute)
		value, ok := values[address]
		if !ok {
			continue
		}
		if resolved != "" && resolved != value {
			return "", false
		}
		resolved, source = value, reference
	}
	// Terraform also lists the parts that a reference goes through, such as
	// aws_iam_role.a for aws_iam_role.a[0].arn. Anything else may be the value.
	for _, reference := range references {
		if _, ok := values[config.ModulePath+strings.TrimSuffix(reference, attribute)]; !ok && !strings.HasPrefix(source, reference+".") && !strings.HasPrefix(source, reference+"[") {
			return "", false
		}
	}
	return resolved, resolved != ""
}

func stringValue(values map[string]any, key string) string {
	value, _ := values[key].(string)
	return value
}

func stringSliceValue(values map[string]any, key string) []string {
	raw, _ := values[key].([]any)
	var result []string
	for _, item := range raw {
		if value, ok := item.(string); ok {
			result = append(result, value)
		}
	}
	return result
}

func normalizedIAMPath(path string) string {
	path = strings.Trim(path, "/")
	if path == "" {
		return "/"
	}
	return "/" + path + "/"
}

func knownTerraformIAMName(snapshot *CollectionSnapshot, resource terraformResource) (string, bool) {
	name := stringValue(resource.Values, "name")
	if name == "" {
		snapshot.Unknowns = append(snapshot.Unknowns, CollectionUnknown{
			Address: resource.Address, Field: "name",
			Reason: "IAM resource name is unknown after plan", SecurityCritical: true,
		})
		return "", false
	}
	return name, true
}

// knownTerraformPolicy decodes a required policy document. Terraform leaves the
// whole document unknown when any part of it is computed, so an absent value is
// recorded as unknown rather than read as an empty policy.
func knownTerraformPolicy(snapshot *CollectionSnapshot, resource terraformResource, field string) (types.Policy, error) {
	var policy types.Policy
	raw := stringValue(resource.Values, field)
	if raw == "" {
		snapshot.Unknowns = append(snapshot.Unknowns, CollectionUnknown{
			Address: resource.Address, Field: field,
			Reason: "policy document is unknown after plan", SecurityCritical: true,
		})
		return policy, nil
	}
	if err := json.Unmarshal([]byte(raw), &policy); err != nil {
		return policy, fmt.Errorf("%s.%s: %w", resource.Address, field, err)
	}
	return policy, nil
}

func terraformIAMARN(partition, account, kind, path, name string) string {
	return fmt.Sprintf("arn:%s:iam::%s:%s%s%s", partition, account, kind, path, name)
}
