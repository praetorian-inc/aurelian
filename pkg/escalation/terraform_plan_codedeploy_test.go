package escalation

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerraformPlanCodeDeployGroup(t *testing.T) {
	const (
		group      = `"app_name":"shop","deployment_group_name":"prod"`
		noTagSets  = `"ec2_tag_set":[]`
		noFilters  = `"ec2_tag_filter":[]`
		web        = `{"key":"Role","type":"KEY_AND_VALUE","value":"web"}`
		live       = `{"key":"Stage","type":"KEY_ONLY","value":""}`
		tags       = `"tags_all":{"Role":"web"}`
		instanceID = "i-0123456789abcdef0"
	)
	convert := func(t *testing.T, values, expressions, instance string) (*Model, error) {
		t.Helper()
		snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
			"planned_values":{"root_module":{"resources":[
				{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}},
				{"address":"aws_codedeploy_deployment_group.g","type":"aws_codedeploy_deployment_group","values":{`+values+`}},
				{"address":"aws_instance.i","type":"aws_instance","values":{"tags":{"aurelian:simulated-instance-id":"`+instanceID+`"}`+instance+`}}]}},
			"configuration":{"root_module":{"resources":[
				{"address":"aws_codedeploy_deployment_group.g","type":"aws_codedeploy_deployment_group","expressions":{`+expressions+`}}]}}}`),
			TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
		require.NoError(t, err)
		return snapshot.Assemble()
	}

	for name, tc := range map[string]struct {
		values, instance string
		selected         bool
	}{
		"tag filter":            {group + `,"ec2_tag_filter":[` + live + "," + web + "]," + noTagSets, "," + tags, true},
		"other tag value":       {group + `,"ec2_tag_filter":[` + web + "]," + noTagSets, `,"tags_all":{"Role":"db"}`, false},
		"every tag set":         {group + "," + noFilters + `,"ec2_tag_set":[{"ec2_tag_filter":[` + web + `]},{"ec2_tag_filter":[` + live + `]}]`, `,"tags_all":{"Role":"web","Stage":"x"}`, true},
		"only one tag set":      {group + "," + noFilters + `,"ec2_tag_set":[{"ec2_tag_filter":[` + web + `]},{"ec2_tag_filter":[` + live + `]}]`, "," + tags, false},
		"group without a tag":   {group + "," + noFilters + "," + noTagSets, "", false},
		"filter without a type": {group + `,"ec2_tag_filter":[{"key":"Role","type":"","value":"web"}],` + noTagSets, "," + tags, true},
	} {
		t.Run(name, func(t *testing.T) {
			model, err := convert(t, tc.values, "", tc.instance)
			require.NoError(t, err)
			var got []StructuralFact
			for _, fact := range model.StructuralFacts {
				if fact.Type == FactCodeDeployTarget {
					got = append(got, fact)
				}
			}
			var want []StructuralFact
			if tc.selected {
				want = []StructuralFact{{
					Type: FactCodeDeployTarget, Confidence: 0.5, // a plan does not show the agent
					From: "arn:aws:codedeploy:us-east-1:111111111111:deploymentgroup:shop/prod",
					To:   "arn:aws:ec2:us-east-1:111111111111:instance/" + instanceID,
				}}
			}
			assert.Equal(t, want, got)
		})
	}

	const address = "aws_codedeploy_deployment_group.g."
	filter := `"ec2_tag_filter":[` + web + "]," + noTagSets
	for name, tc := range map[string]struct{ values, expressions, instance, want string }{
		"application":       {`"deployment_group_name":"prod",` + filter, "", "," + tags, address + "app_name:"},
		"group name":        {`"app_name":"shop",` + filter, "", "," + tags, address + "deployment_group_name:"},
		"filters":           {group + "," + noTagSets, `"ec2_tag_filter":[{"key":{"constant_value":"Role"}}]`, "," + tags, address + "ec2_tag_filter:"},
		"tag sets":          {group + "," + noFilters, `"ec2_tag_set":[{"ec2_tag_filter":[{"key":{"constant_value":"Role"}}]}]`, "," + tags, address + "ec2_tag_set:"},
		"value of a filter": {group + `,"ec2_tag_filter":[{"key":"Role","type":"KEY_AND_VALUE"}],` + noTagSets, "", "," + tags, address + "ec2_tag_filter:"},
		"filters of a set":  {group + "," + noFilters + `,"ec2_tag_set":[{}]`, "", "," + tags, address + "ec2_tag_set:"},
		"tags":              {group + "," + filter, "", "", "aws_instance.i.tags_all:"},
	} {
		t.Run("unknown "+name, func(t *testing.T) {
			_, err := convert(t, tc.values, tc.expressions, tc.instance)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

// A group deploys only to instances of its own region, and the tags of an
// instance can also come from an aws_ec2_tag.
func TestTerraformPlanCodeDeployRegionAndExtraTags(t *testing.T) {
	const ofInstance = `"references":["aws_instance.i.id","aws_instance.i"]`
	for name, tc := range map[string]struct {
		group, instance string // more values
		tag, tagConfig  string // values of the aws_ec2_tag, and the expression of its resource_id
		selected        bool
		unknown         string
	}{
		"same region":                      {group: `,"region":"us-east-1"`, instance: `"tags_all":{"Role":"web"},"region":"us-east-1"`, selected: true},
		"other region":                     {group: `,"region":"us-east-1"`, instance: `"tags_all":{"Role":"web"},"region":"eu-west-1"`},
		"region of the group unknown":      {instance: `"tags_all":{"Role":"web"},"region":"eu-west-1"`, selected: true},
		"region of the instance unknown":   {group: `,"region":"eu-west-1"`, instance: `"tags_all":{"Role":"web"}`, selected: true},
		"region of the options":            {instance: `"tags_all":{"Role":"web"},"region":"us-east-1"`, selected: true},
		"tag of the instance":              {instance: `"tags_all":{}`, tag: `"key":"Role","value":"web"`, tagConfig: ofInstance, selected: true},
		"other value for the instance":     {instance: `"tags_all":{}`, tag: `"key":"Role","value":"db"`, tagConfig: ofInstance},
		"tag by known ID":                  {instance: `"tags_all":{},"id":"i-0aaaaaaaaaaaaaaaa"`, tag: `"key":"Role","value":"web","resource_id":"i-0aaaaaaaaaaaaaaaa"`, selected: true},
		"tag of another resource":          {instance: `"tags_all":{}`, tag: `"key":"Role","value":"web"`, tagConfig: `"references":["aws_subnet.s.id","aws_subnet.s"]`},
		"tag of an unknown resource":       {instance: `"tags_all":{}`, tag: `"key":"Role","value":"web"`, tagConfig: `"references":["local.id"]`, unknown: "aws_ec2_tag.t.resource_id:"},
		"other tag of an unknown resource": {instance: `"tags_all":{}`, tag: `"key":"Name","value":"web"`, tagConfig: `"references":["local.id"]`},
		"tag value unknown":                {instance: `"tags_all":{}`, tag: `"key":"Role"`, tagConfig: ofInstance, unknown: "aws_ec2_tag.t.value:"},
		"tag key unknown":                  {instance: `"tags_all":{}`, tag: `"value":"web"`, tagConfig: ofInstance, unknown: "aws_ec2_tag.t.key:"},
	} {
		t.Run(name, func(t *testing.T) {
			extra := ""
			if tc.tag != "" {
				extra = `,{"address":"aws_ec2_tag.t","type":"aws_ec2_tag","values":{` + tc.tag + `}}`
			}
			snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
				"planned_values":{"root_module":{"resources":[
					{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}},
					{"address":"aws_codedeploy_deployment_group.g","type":"aws_codedeploy_deployment_group","values":{"app_name":"shop","deployment_group_name":"prod","ec2_tag_set":[],
						"ec2_tag_filter":[{"key":"Role","type":"KEY_AND_VALUE","value":"web"}]`+tc.group+`}},
					{"address":"aws_instance.i","type":"aws_instance","values":{"tags":{"aurelian:simulated-instance-id":"i-0123456789abcdef0"},`+tc.instance+`}}`+extra+`]}},
				"configuration":{"root_module":{"resources":[
					{"address":"aws_codedeploy_deployment_group.g","type":"aws_codedeploy_deployment_group"},
					{"address":"aws_ec2_tag.t","type":"aws_ec2_tag","expressions":{"resource_id":{`+tc.tagConfig+`}}}]}}}`),
				TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			model, err := snapshot.Assemble()
			if tc.unknown != "" {
				require.ErrorContains(t, err, tc.unknown)
				return
			}
			require.NoError(t, err)
			selected := false
			for _, fact := range model.StructuralFacts {
				selected = selected || fact.Type == FactCodeDeployTarget
			}
			assert.Equal(t, tc.selected, selected)
		})
	}
}
