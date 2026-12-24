package escalation

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Version 6 of the AWS provider plans the region of each resource. For a region
// that is not known yet it plans the region of the provider, without a hint. Only
// the source that the configuration names has no value then.
func TestTerraformPlanResourceRegion(t *testing.T) {
	const (
		source   = `{"address":"terraform_data.r","type":"terraform_data","values":{"input":"eu-west-1"}}`
		sources  = `{"address":"terraform_data.r[\"a\"]","type":"terraform_data","values":{"input":"eu-west-1"}}`
		vpc      = `{"address":"aws_vpc.v","type":"aws_vpc","values":{"region":"eu-west-1"}}`
		vpcs     = `{"address":"aws_vpc.v[\"a\"]","type":"aws_vpc","values":{"region":"eu-west-1"}}`
		object   = `{"address":"terraform_data.r","type":"terraform_data","values":{"output":{"name":"eu-west-1"}}}`
		data     = `{"address":"data.aws_region.d","type":"aws_region"}`
		provider = `"region":"us-east-1",`
		own      = `"region":"eu-west-1",`
	)
	sibling := func(name, region string) string {
		return `,{"address":"aws_security_group.` + name + `","type":"aws_security_group","values":{"region":"` + region + `"}}`
	}
	for name, tc := range map[string]struct {
		region     string // planned
		expression string // configured
		forEach    string
		source     string // planned resource of the root module
		call       string // region that the module gets, if the resources are in one
		provider   string // configured region of the provider, a constant if empty
		want       string // empty if unknown
	}{
		"older provider":            {want: "us-east-1"},
		"region of the provider":    {region: provider, want: "us-east-1"},
		"provider with an alias":    {region: `"region":"us-west-2",`, want: "us-west-2"},
		"null":                      {region: `"region":null,`, want: "us-east-1"},
		"own region":                {region: own, expression: `"constant_value":"eu-west-1"`, want: "eu-west-1"},
		"variable":                  {region: own, expression: `"references":["var.region"]`, want: "eu-west-1"},
		"local value":               {region: own, expression: `"references":["local.region"]`, want: "eu-west-1"},
		"data source, already read": {region: own, expression: `"references":["data.aws_region.d.region","data.aws_region.d"]`, want: "eu-west-1"},
		"each.key":                  {region: own, expression: `"references":["each.key"]`, forEach: `"constant_value":["eu-west-1"]`, want: "eu-west-1"},
		"region of a VPC":           {region: own, expression: `"references":["aws_vpc.v.region","aws_vpc.v"]`, source: vpc, want: "eu-west-1"},
		"region of a VPC by key":    {region: own, expression: `"references":["aws_vpc.v","each.key"]`, source: vpcs, want: "eu-west-1"},
		"region of each VPC":        {region: own, expression: `"references":["each.value.region","each.value"]`, forEach: `"references":["aws_vpc.v"]`, source: vpcs, want: "eu-west-1"},
		"part of a known value":     {region: own, expression: `"references":["terraform_data.r.output.name","terraform_data.r.output","terraform_data.r"]`, source: object, want: "eu-west-1"},
		"module":                    {region: own, expression: `"references":["var.region"]`, call: `"constant_value":"eu-west-1"`, want: "eu-west-1"},
		"module, region of a VPC":   {region: own, expression: `"references":["var.region"]`, call: `"references":["aws_vpc.v.region","aws_vpc.v"]`, source: vpc, want: "eu-west-1"},

		// The value of the key is known, even if the resource is new.
		"key of a new resource": {region: provider, expression: `"references":["each.key"]`, forEach: `"references":["terraform_data.r"]`, source: sources, want: "us-east-1"},
		// The provider plans its own region for an unknown one, so another region is known.
		"known part of an object":         {region: own, expression: `"references":["each.value.region","each.value"]`, forEach: `"references":["terraform_data.r.output","terraform_data.r"]`, source: source, want: "eu-west-1"},
		"known part of a module variable": {region: own, expression: `"references":["var.region.name","var.region"]`, call: `"references":["terraform_data.r.output","terraform_data.r"]`, source: source, want: "eu-west-1"},
		// A resource without a configured region has the one of the provider.
		"provider region of another resource": {region: own, expression: `"references":["terraform_data.r.output","terraform_data.r"]`, source: source + sibling("a", "us-east-1"), provider: `"references":["var.default"]`, want: "eu-west-1"},

		"unknown, provider from the CLI":         {region: provider, expression: `"references":["terraform_data.r.output","terraform_data.r"]`, source: source, provider: `"references":["var.default"]`},
		"unknown, region of the provider hidden": {region: own, expression: `"references":["terraform_data.r.output","terraform_data.r"]`, source: source, provider: `"references":["local.default"]`},
		// The plan shows only the variable, not what the provider makes of it.
		"unknown, provider from a variable": {region: own, expression: `"references":["terraform_data.r.output","terraform_data.r"]`, source: source, provider: `"references":["var.default"]`},
		"unknown, other resources disagree": {region: own, expression: `"references":["terraform_data.r.output","terraform_data.r"]`, source: source + sibling("a", "us-east-1") + sibling("b", "us-west-2"), provider: `"references":["var.default"]`},
		"unknown":                           {region: provider, expression: `"references":["terraform_data.r.output","terraform_data.r"]`, source: source},
		"unknown, left out":                 {expression: `"references":["local.region"]`},
		"unknown by key":                    {region: provider, expression: `"references":["terraform_data.r","each.key"]`, source: sources},
		"unknown by literal key":            {region: provider, expression: `"references":["terraform_data.r[\"a\"].output","terraform_data.r[\"a\"]","terraform_data.r"]`, source: sources},
		"unknown each.value":                {region: provider, expression: `"references":["each.value.output","each.value"]`, forEach: `"references":["terraform_data.r"]`, source: sources},
		"unknown data source":               {region: provider, expression: `"references":["data.aws_region.d.region","data.aws_region.d"]`, source: data},
		"module, unknown":                   {region: provider, expression: `"references":["var.region"]`, call: `"references":["terraform_data.r.output","terraform_data.r"]`, source: source},
	} {
		t.Run(name, func(t *testing.T) {
			expressions := ""
			if tc.expression != "" {
				expressions = `"region":{` + tc.expression + `}`
			}
			if tc.source != "" {
				tc.source = "," + tc.source
			}
			prefix := ""
			if tc.call != "" {
				prefix = "module.m."
			}
			if tc.provider == "" {
				tc.provider = `"constant_value":"us-east-1"`
			}
			resources := fmt.Sprintf(`{"resources":[
				{"address":"%[1]saws_instance.i","type":"aws_instance","values":{%[2]s"tags":{"aurelian:simulated-instance-id":"i-1"}}},
				{"address":"%[1]saws_glue_dev_endpoint.e","type":"aws_glue_dev_endpoint","values":{%[2]s"name":"e","role_arn":"arn:aws:iam::111111111111:role/r"}}]}`, prefix, tc.region)
			configured := fmt.Sprintf(`{"resources":[
				{"address":"aws_security_group.a","type":"aws_security_group","provider_config_key":"aws"},
				{"address":"aws_security_group.b","type":"aws_security_group","provider_config_key":"aws"},
				{"address":"aws_instance.i","type":"aws_instance","provider_config_key":"aws","expressions":{%[1]s},"for_each_expression":{%[2]s}},
				{"address":"aws_glue_dev_endpoint.e","type":"aws_glue_dev_endpoint","provider_config_key":"aws","expressions":{%[1]s},"for_each_expression":{%[2]s}}]}`, expressions, tc.forEach)
			if tc.call != "" {
				configured = `{"module_calls":{"m":{"expressions":{"region":{` + tc.call + `}},"module":` + configured + `}}}`
			}
			snapshot, err := CollectionSnapshotFromTerraformPlan(fmt.Appendf(nil,
				`{"format_version":"1.2","variables":{"default":{"value":"us-east-1"}},"planned_values":{"root_module":{"resources":[
					{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}}%s],"child_modules":[%s]}},"configuration":{"provider_config":{"aws":{"expressions":{"region":{%s}}}},"root_module":%s}}`, tc.source, resources, tc.provider, configured),
				TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)

			_, err = snapshot.Assemble()
			if tc.want == "" {
				assert.ErrorContains(t, err, prefix+"aws_instance.i.region:")
				require.Len(t, snapshot.Unknowns, 2)
				assert.Equal(t, prefix+"aws_glue_dev_endpoint.e", snapshot.Unknowns[1].Address)
				assert.Equal(t, "region", snapshot.Unknowns[1].Field)
				return
			}
			require.NoError(t, err)
			var arns []string
			for _, resource := range snapshot.Resources {
				arns = append(arns, resource.ARN)
				assert.Equal(t, tc.want, resource.Region)
			}
			assert.ElementsMatch(t, []string{
				"arn:aws:ec2:" + tc.want + ":111111111111:instance/i-1",
				"arn:aws:glue:" + tc.want + ":111111111111:devEndpoint/e",
			}, arns)
		})
	}
}

// Every type with its own reader uses the region that is planned for the resource,
// not the one from the command line.
func TestTerraformPlanRegionOfEachType(t *testing.T) {
	const role = `"arn:aws:iam::111111111111:role/r"`
	plan := func(region, configured string) string {
		return `{"format_version":"1.2","resource_changes":[{"address":"aws_ecs_task_definition.t","change":{"actions":["create"]}}],
		"planned_values":{"root_module":{"resources":[
			{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}},
			{"address":"aws_athena_workgroup.w","type":"aws_athena_workgroup","values":{` + region + `"name":"w","state":"ENABLED","configuration":[{"execution_role":` + role + `,"engine_version":[{"selected_engine_version":"PySpark engine version 3"}]}]}},
			{"address":"aws_bedrockagentcore_code_interpreter.c","type":"aws_bedrockagentcore_code_interpreter","values":{` + region + `"name":"c","code_interpreter_id":"c-1","execution_role_arn":` + role + `}},
			{"address":"aws_ecs_cluster.e","type":"aws_ecs_cluster","values":{` + region + `"name":"e"}},
			{"address":"aws_ecs_task_definition.t","type":"aws_ecs_task_definition","values":{` + region + `"family":"t","task_role_arn":` + role + `}},
			{"address":"aws_instance.i","type":"aws_instance","values":{` + region + `"tags":{"aurelian:simulated-instance-id":"i-1"},"tags_all":{"app":"x"}}},
			{"address":"aws_codedeploy_deployment_group.g","type":"aws_codedeploy_deployment_group","values":{` + region + `"app_name":"a","deployment_group_name":"g","ec2_tag_set":[],"autoscaling_groups":[],"ec2_tag_filter":[{"key":"app","type":"KEY_AND_VALUE","value":"x"}]}},
			{"address":"aws_sagemaker_domain.d","type":"aws_sagemaker_domain","values":{` + region + `"id":"d-1","default_space_settings":[{"execution_role":` + role + `}]}},
			{"address":"aws_sagemaker_space.s","type":"aws_sagemaker_space","values":{` + region + `"domain_id":"d-1","space_name":"s","space_sharing_settings":[{"sharing_type":"Shared"}]}}
		]}},"configuration":{"root_module":{"resources":[` + configured + `]}}}`
	}
	opts := TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"}

	snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(plan(`"region":"eu-west-1",`, "")), opts)
	require.NoError(t, err)
	assert.Empty(t, snapshot.Unknowns)
	var arns []string
	for _, resource := range snapshot.Resources {
		arns = append(arns, resource.ARN)
		assert.Equal(t, "eu-west-1", resource.Region, resource.ARN)
		if resource.ResourceType == "AWS::CodeDeploy::DeploymentGroup" {
			assert.Equal(t, []string{"arn:aws:ec2:eu-west-1:111111111111:instance/i-1"}, resource.Properties["TargetInstances"])
		}
	}
	assert.ElementsMatch(t, []string{
		"arn:aws:athena:eu-west-1:111111111111:workgroup/w",
		"arn:aws:bedrock-agentcore:eu-west-1:111111111111:code-interpreter-custom/c-1",
		"arn:aws:ecs:eu-west-1:111111111111:cluster/e",
		"arn:aws:ecs:eu-west-1:111111111111:task-definition/t:1",
		"arn:aws:ec2:eu-west-1:111111111111:instance/i-1",
		"arn:aws:codedeploy:eu-west-1:111111111111:deploymentgroup:a/g",
		"arn:aws:sagemaker:eu-west-1:111111111111:space/d-1/s",
	}, arns)

	// A region that is configured but not planned is unknown.
	var configured []string
	addresses := []string{"aws_athena_workgroup.w", "aws_bedrockagentcore_code_interpreter.c", "aws_ecs_cluster.e", "aws_ecs_task_definition.t", "aws_instance.i", "aws_codedeploy_deployment_group.g", "aws_sagemaker_space.s"}
	for _, address := range addresses {
		configured = append(configured, `{"address":"`+address+`","expressions":{"region":{"references":["terraform_data.r.output","terraform_data.r"]}}}`)
	}
	snapshot, err = CollectionSnapshotFromTerraformPlan([]byte(plan("", strings.Join(configured, ","))), opts)
	require.NoError(t, err)
	assert.Empty(t, snapshot.Resources)
	var unknown []string
	for _, u := range snapshot.Unknowns {
		assert.Equal(t, "region", u.Field)
		unknown = append(unknown, u.Address)
	}
	assert.ElementsMatch(t, addresses, unknown)
}

// The same family starts at revision 1 in each region.
func TestTerraformPlanTaskDefinitionFamilyInTwoRegions(t *testing.T) {
	snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2","resource_changes":[
		{"address":"aws_ecs_task_definition.a","change":{"actions":["create"]}},
		{"address":"aws_ecs_task_definition.b","change":{"actions":["create"]}}
	],"planned_values":{"root_module":{"resources":[
		{"address":"aws_ecs_task_definition.a","type":"aws_ecs_task_definition","values":{"region":"us-east-1","family":"t","task_role_arn":null}},
		{"address":"aws_ecs_task_definition.b","type":"aws_ecs_task_definition","values":{"region":"eu-west-1","family":"t","task_role_arn":null}}
	]}}}`), TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	assert.Empty(t, snapshot.Unknowns)
	var arns []string
	for _, resource := range snapshot.Resources {
		arns = append(arns, resource.ARN)
	}
	assert.ElementsMatch(t, []string{
		"arn:aws:ecs:us-east-1:111111111111:task-definition/t:1",
		"arn:aws:ecs:eu-west-1:111111111111:task-definition/t:1",
	}, arns)
}

// A trigger starts only the jobs of its own region.
func TestTerraformPlanGlueTriggerRegion(t *testing.T) {
	snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2","planned_values":{"root_module":{"resources":[
		{"address":"aws_glue_job.same","type":"aws_glue_job","values":{"region":"eu-west-1","name":"j","role_arn":"arn:aws:iam::111111111111:role/r"}},
		{"address":"aws_glue_job.other","type":"aws_glue_job","values":{"region":"us-east-1","name":"j","role_arn":"arn:aws:iam::111111111111:role/r"}},
		{"address":"aws_glue_trigger.t","type":"aws_glue_trigger","values":{"region":"eu-west-1","type":"SCHEDULED","enabled":true,"start_on_creation":null,"actions":[{"job_name":"j"}]}}
	]}}}`), TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	active := make(map[string]any)
	for _, resource := range snapshot.Resources {
		active[resource.ARN] = resource.Properties["HasActiveTrigger"]
	}
	assert.Equal(t, map[string]any{
		"arn:aws:glue:eu-west-1:111111111111:job/j": true,
		"arn:aws:glue:us-east-1:111111111111:job/j": false,
	}, active)
}
