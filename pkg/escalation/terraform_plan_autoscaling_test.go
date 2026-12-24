package escalation

import (
	"cmp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The values and the configuration have the shape that Terraform writes for
// groups with a new launch template.
func TestTerraformPlanAutoScalingInstances(t *testing.T) {
	const (
		instanceARN = "arn:aws:ec2:us-east-1:111111111111:instance/i-0123456789abcdef0"
		roleARN     = "arn:aws:iam::111111111111:role/inst"
		idTag       = `{"key":"aurelian:simulated-instance-id","propagate_at_launch":true,"value":"i-0123456789abcdef0"}`
		webTag      = `,{"key":"Role","propagate_at_launch":true,"value":"web"}`
		byID        = `"launch_template":[{"version":"$Latest"}]`
		byIDConfig  = `"launch_template":[{"id":{"references":["aws_launch_template.t.id","aws_launch_template.t"]}}]`
		profile     = `"iam_instance_profile":[{"name":null}]`
		profileARN  = `"iam_instance_profile":[{"arn":{"references":["aws_iam_instance_profile.p.arn","aws_iam_instance_profile.p"]}}]`
		byTag       = `"ec2_tag_filter":[{"key":"Role","type":"KEY_AND_VALUE","value":"web"}],"autoscaling_groups":null`
		byGroup     = `"ec2_tag_filter":[],"autoscaling_groups":["web"]`
	)
	type plan struct {
		size                       string // of the group
		launch, launchConfig       string // what the group launches
		tags                       string // of the group
		template, templateConfig   string
		deployment, deployConfig   string
		instance, role, codeDeploy bool // wanted in the model
		unknown                    string
	}
	for name, tc := range map[string]plan{
		"desired":                  {instance: true, role: true, codeDeploy: true},
		"desired zero":             {size: `"desired_capacity":0,"min_size":0`},
		"minimum":                  {size: `"min_size":1`, instance: true, role: true, codeDeploy: true},
		"minimum zero":             {size: `"min_size":0`},
		"template by name":         {launch: `"launch_template":[{"id":"unknown","name":"lt"}]`, launchConfig: `"launch_template":[{"name":{"constant_value":"lt"}}]`, instance: true, role: true, codeDeploy: true},
		"template by known ID":     {launch: `"launch_template":[{"id":"lt-1","name":null}]`, launchConfig: `"launch_template":[{"id":{"constant_value":"lt-1"}}]`, instance: true, role: true, codeDeploy: true},
		"mixed instances":          {launch: `"mixed_instances_policy":[{"launch_template":[{"launch_template_specification":[{}]}]}]`, launchConfig: `"mixed_instances_policy":[{"launch_template":[{"launch_template_specification":[{"launch_template_id":{"references":["aws_launch_template.t.id","aws_launch_template.t"]}}]}]}]`, instance: true, role: true, codeDeploy: true},
		"launch configuration":     {launch: `"launch_template":[]`, launchConfig: `"launch_configuration":{"references":["aws_launch_configuration.c.name","aws_launch_configuration.c"]}`, instance: true, role: true, codeDeploy: true},
		"profile by name":          {template: `"iam_instance_profile":[{"arn":null,"name":"prof"}]`, templateConfig: `"iam_instance_profile":[{"name":{}}]`, instance: true, role: true, codeDeploy: true},
		"no profile":               {template: `"iam_instance_profile":[]`, templateConfig: `"name":{}`, instance: true, codeDeploy: true},
		"tag of the group":         {deployment: byTag, tags: idTag + webTag, instance: true, role: true, codeDeploy: true},
		"tag not passed on":        {deployment: byTag, tags: idTag + strings.Replace(webTag, "true", "false", 1), instance: true, role: true},
		"tag of the template":      {deployment: byTag, template: profile + `,"tag_specifications":[{"resource_type":"volume","tags":{"Role":"db"}},{"resource_type":"instance","tags":{"Role":"web"}}]`, instance: true, role: true, codeDeploy: true},
		"group overrides template": {deployment: byTag, tags: idTag + webTag, template: profile + `,"tag_specifications":[{"resource_type":"instance","tags":{"Role":"db"}}]`, instance: true, role: true, codeDeploy: true},
		"tag of a volume":          {deployment: byTag, template: profile + `,"tag_specifications":[{"resource_type":"volume","tags":{"Role":"web"}}]`, instance: true, role: true},
		"other group":              {deployment: `"ec2_tag_filter":[],"autoscaling_groups":["db"]`, instance: true, role: true},
		"unknown tag, group match": {tags: idTag + `,{"key":"Role","propagate_at_launch":true}`, instance: true, role: true, codeDeploy: true},

		"unknown size":          {size: `"min_size":0`, launchConfig: byIDConfig + `,"desired_capacity":{"references":["aws_x.y"]}`, unknown: "aws_autoscaling_group.g.desired_capacity:"},
		"unknown minimum":       {size: `"max_size":1`, unknown: "aws_autoscaling_group.g.min_size:"},
		"no instance ID":        {tags: ``, unknown: "aws_autoscaling_group.g.tag:"},
		"template not planned":  {launch: `"launch_template":[{"id":"lt-2","name":null}]`, unknown: "aws_autoscaling_group.g.launch_template:"},
		"unknown template":      {launchConfig: `"launch_template":[{"id":{"references":["local.t"]}}]`, unknown: "aws_autoscaling_group.g.launch_template:"},
		"unknown profile":       {templateConfig: `"iam_instance_profile":[{"arn":{"references":["local.p"]}}]`, unknown: "aws_launch_template.t.iam_instance_profile:"},
		"unknown tag, by tag":   {deployment: byTag, tags: idTag + `,{"key":"Role","propagate_at_launch":true}`, unknown: "aws_autoscaling_group.g.tags_all:"},
		"unknown template tag":  {deployment: byTag, template: profile + `,"tag_specifications":[{"resource_type":"instance"}]`, unknown: "aws_autoscaling_group.g.tags_all:"},
		"unknown template tags": {deployment: byTag, unknown: "aws_autoscaling_group.g.tags_all:"},
		"unknown profile block": {template: `"image_id":"ami-1"`, templateConfig: `"name":{}`, unknown: "aws_launch_template.t.iam_instance_profile:"},
		"unknown groups":        {deployment: `"ec2_tag_filter":[]`, deployConfig: `"autoscaling_groups":{"references":["aws_autoscaling_group.g.name"]}`, unknown: "aws_codedeploy_deployment_group.d.autoscaling_groups:"},
	} {
		t.Run(name, func(t *testing.T) {
			set := func(field *string, value string) {
				if *field == "" {
					*field = value
				}
			}
			set(&tc.size, `"desired_capacity":1,"min_size":0`)
			set(&tc.launch, byID)
			set(&tc.launchConfig, byIDConfig)
			set(&tc.template, profile)
			set(&tc.templateConfig, profileARN)
			set(&tc.deployment, byGroup)
			if name != "no instance ID" {
				set(&tc.tags, idTag)
			}
			if !strings.Contains(tc.template, "tag_specifications") && name != "unknown template tags" {
				tc.template += `,"tag_specifications":[]`
			}
			snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
				"planned_values":{"root_module":{"resources":[
					{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}},
					{"address":"aws_iam_role.r","type":"aws_iam_role","values":{"name":"inst","assume_role_policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Principal\":{\"Service\":\"ec2.amazonaws.com\"}}]}"}},
					{"address":"aws_iam_instance_profile.p","type":"aws_iam_instance_profile","values":{"name":"prof","role":"inst"}},
					{"address":"aws_launch_template.t","type":"aws_launch_template","values":{"name":"lt","id":"lt-1",`+tc.template+`}},
					{"address":"aws_launch_configuration.c","type":"aws_launch_configuration","values":{}},
					{"address":"aws_autoscaling_group.g","type":"aws_autoscaling_group","values":{"name":"web",`+tc.size+","+tc.launch+`,"tag":[`+tc.tags+`]}},
					{"address":"aws_codedeploy_deployment_group.d","type":"aws_codedeploy_deployment_group","values":{"app_name":"shop","deployment_group_name":"prod","ec2_tag_set":[],`+tc.deployment+`}}]}},
				"configuration":{"root_module":{"resources":[
					{"address":"aws_launch_template.t","type":"aws_launch_template","expressions":{`+tc.templateConfig+`}},
					{"address":"aws_launch_configuration.c","type":"aws_launch_configuration","expressions":{"iam_instance_profile":{"references":["aws_iam_instance_profile.p.arn","aws_iam_instance_profile.p"]}}},
					{"address":"aws_autoscaling_group.g","type":"aws_autoscaling_group","expressions":{`+tc.launchConfig+`}},
					{"address":"aws_codedeploy_deployment_group.d","type":"aws_codedeploy_deployment_group","expressions":{`+tc.deployConfig+`}}]}}}`),
				TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			model, err := snapshot.Assemble()
			if tc.unknown != "" {
				require.ErrorContains(t, err, tc.unknown)
				return
			}
			require.NoError(t, err)
			instances := 0
			for _, resource := range snapshot.Resources {
				if resource.ResourceType == "AWS::EC2::Instance" {
					instances++
					assert.Equal(t, instanceARN, resource.ARN)
				}
			}
			assert.Equal(t, tc.instance, instances == 1)
			role, target := false, false
			for _, fact := range model.StructuralFacts {
				role = role || fact.Type == FactInstanceProfile && fact.From == instanceARN && fact.To == roleARN
				target = target || fact.Type == FactCodeDeployTarget && fact.To == instanceARN
			}
			assert.Equal(t, tc.role, role, "role")
			assert.Equal(t, tc.codeDeploy, target, "CodeDeploy target")
		})
	}
}

// Launch templates in different regions can have the same name.
func TestTerraformPlanAutoScalingTemplateRegion(t *testing.T) {
	const (
		east = `"region":"us-east-1",`
		west = `"region":"eu-west-1",`
	)
	for name, tc := range map[string]struct {
		group, first, second string // regions
		want                 string // role, empty if unknown
	}{
		"first template":            {east, east, west, "first"},
		"second template":           {west, east, west, "second"},
		"region of group unknown":   {"", east, west, ""},
		"region of template absent": {east, "", west, "first"},
		"both regions absent":       {east, "", "", ""},
		"other regions":             {`"region":"us-west-2",`, east, west, ""},
	} {
		t.Run(name, func(t *testing.T) {
			template := func(address, region, profile string) string {
				return `{"address":"aws_launch_template.` + address + `","type":"aws_launch_template","values":{` + region + `"name":"app","iam_instance_profile":[{"arn":null,"name":"` + profile + `"}],"tag_specifications":[]}},`
			}
			snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
				"planned_values":{"root_module":{"resources":[`+template("a", tc.first, "first")+template("b", tc.second, "second")+`
					{"address":"aws_autoscaling_group.g","type":"aws_autoscaling_group","values":{`+tc.group+`"name":"web","desired_capacity":1,"launch_template":[{"id":"unknown","name":"app"}],
						"tag":[{"key":"aurelian:simulated-instance-id","propagate_at_launch":true,"value":"i-0123456789abcdef0"}]}}]}},
				"configuration":{"root_module":{"resources":[]}}}`),
				TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			if tc.want == "" {
				require.Len(t, snapshot.Unknowns, 1)
				assert.Equal(t, "launch_template", snapshot.Unknowns[0].Field)
				assert.Empty(t, snapshot.Resources)
				return
			}
			require.Empty(t, snapshot.Unknowns)
			require.Len(t, snapshot.Resources, 1)
			assert.Equal(t, tc.want, snapshot.Resources[0].Properties["IamInstanceProfile"])
		})
	}
}

// AWS adds the name of the group to each instance as a tag, which a CodeDeploy
// filter can name.
func TestTerraformPlanCodeDeployGroupNameTag(t *testing.T) {
	const (
		idTag  = `{"key":"aurelian:simulated-instance-id","propagate_at_launch":true,"value":"i-0123456789abcdef0"},{"key":"Role","propagate_at_launch":true,"value":"web"}`
		byName = `{"key":"aws:autoscaling:groupName","type":"KEY_AND_VALUE","value":"east"}`
		byRole = `{"key":"Role","type":"KEY_AND_VALUE","value":"web"}`
	)
	for name, tc := range map[string]struct {
		group, filters string
		selected       bool
		unknown        bool
		region         string // of the instance, us-east-1 if empty
	}{
		"same name":                      {group: `"name":"east",`, filters: byName, selected: true},
		"region of the instance":         {group: `"name":"east","region":"eu-west-1",`, filters: byName, selected: true, region: "eu-west-1"},
		"other name":                     {group: `"name":"west",`, filters: byName},
		"unknown name":                   {filters: byName, unknown: true},
		"unknown name, by value":         {filters: `{"key":"","type":"VALUE_ONLY","value":"east"}`, unknown: true},
		"unknown name, other tag":        {filters: byRole, selected: true},
		"unknown name, one of two":       {filters: byName + "," + byRole, selected: true},
		"unknown name, other tag absent": {filters: `{"key":"Stage","type":"KEY_ONLY","value":""}`},
	} {
		t.Run(name, func(t *testing.T) {
			snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
				"planned_values":{"root_module":{"resources":[
					{"address":"aws_launch_template.t","type":"aws_launch_template","values":{"name":"lt","iam_instance_profile":[],"tag_specifications":[]}},
					{"address":"aws_autoscaling_group.g","type":"aws_autoscaling_group","values":{`+tc.group+`"desired_capacity":1,"launch_template":[{"id":"unknown","name":"lt"}],"tag":[`+idTag+`]}},
					{"address":"aws_codedeploy_deployment_group.d","type":"aws_codedeploy_deployment_group","values":{"app_name":"shop","deployment_group_name":"prod","ec2_tag_set":[],"autoscaling_groups":null,"ec2_tag_filter":[`+tc.filters+`]}}]}},
				"configuration":{"root_module":{"resources":[]}}}`),
				TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			if tc.unknown {
				require.Len(t, snapshot.Unknowns, 1)
				assert.Equal(t, "aws_autoscaling_group.g", snapshot.Unknowns[0].Address)
				assert.Equal(t, "name", snapshot.Unknowns[0].Field)
				return
			}
			require.Empty(t, snapshot.Unknowns)
			for _, resource := range snapshot.Resources {
				if resource.ResourceType == "AWS::CodeDeploy::DeploymentGroup" {
					want := []string{}
					if tc.selected {
						want = append(want, "arn:aws:ec2:"+cmp.Or(tc.region, "us-east-1")+":111111111111:instance/i-0123456789abcdef0")
					}
					assert.Equal(t, want, resource.Properties["TargetInstances"])
					return
				}
			}
			assert.Fail(t, "no deployment group")
		})
	}
}
