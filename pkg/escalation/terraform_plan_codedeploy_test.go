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
					Type: FactCodeDeployTarget, Confidence: 1,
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
