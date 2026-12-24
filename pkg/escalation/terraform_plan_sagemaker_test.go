package escalation

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTerraformPlanSageMakerSpace(t *testing.T) {
	const (
		role     = "arn:aws:iam::111111111111:role/"
		spaceARN = "arn:aws:sagemaker:us-east-1:111111111111:space/d-abc123/work"
		tag      = `"tags":{"aurelian:simulated-domain-id":"d-abc123"}`
		users    = `"default_user_settings":[{"execution_role":"` + role + `users"}]`
		spaces   = `"default_space_settings":[{"execution_role":"` + role + `spaces"}]`
		name     = `"space_name":"work"`
		inDomain = `"domain_id":{"references":["aws_sagemaker_domain.d.id","aws_sagemaker_domain.d"]}`
		private  = `"space_sharing_settings":[{"sharing_type":"Private"}],"ownership_settings":[{"owner_user_profile_name":"ana"}]`
		shared   = `"space_sharing_settings":[{"sharing_type":"Shared"}],"ownership_settings":[{"owner_user_profile_name":"ana"}]`
		ownRole  = `"user_settings":[{"execution_role":"` + role + `ana"}]`
	)
	type plan struct{ domain, domainRefs, profile, profileRefs, space, spaceRefs string }
	convert := func(t *testing.T, p plan) (*Model, error) {
		t.Helper()
		var roles []string
		for name, service := range map[string]string{"users": "sagemaker", "spaces": "sagemaker", "ana": "sagemaker", "lambda": "lambda"} {
			roles = append(roles, `{"address":"aws_iam_role.`+name+`","type":"aws_iam_role","values":{"name":"`+name+`","assume_role_policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Principal\":{\"Service\":\"`+service+`.amazonaws.com\"}}]}"}}`)
		}
		snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
			"planned_values":{"root_module":{"resources":[`+strings.Join(roles, ",")+`,
				{"address":"aws_sagemaker_space.s","type":"aws_sagemaker_space","values":{`+p.space+`}},
				{"address":"aws_sagemaker_user_profile.ana","type":"aws_sagemaker_user_profile","values":{"user_profile_name":"ana"`+p.profile+`}},
				{"address":"aws_sagemaker_domain.d","type":"aws_sagemaker_domain","values":{`+p.domain+`}}]}},
			"configuration":{"root_module":{"resources":[
				{"address":"aws_sagemaker_space.s","type":"aws_sagemaker_space","expressions":{`+p.spaceRefs+`}},
				{"address":"aws_sagemaker_user_profile.ana","type":"aws_sagemaker_user_profile","expressions":{`+inDomain+p.profileRefs+`}},
				{"address":"aws_sagemaker_domain.d","type":"aws_sagemaker_domain","expressions":{`+p.domainRefs+`}}]}}}`),
			TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
		require.NoError(t, err)
		return snapshot.Assemble()
	}
	domain := tag + "," + users + "," + spaces

	for label, tc := range map[string]struct {
		plan
		wantRole string
	}{
		"private space of a user with a role":    {plan{domain, "", "," + ownRole, "", name + "," + private, inDomain}, "ana"},
		"private space of a user without a role": {plan{domain, "", `,"user_settings":[]`, "", name + "," + private, inDomain}, "users"},
		"shared space":                           {plan{domain, "", "," + ownRole, "", name + "," + shared, inDomain}, "spaces"},
		"space without sharing settings":         {plan{domain, "", "," + ownRole, "", name + `,"space_sharing_settings":[]`, inDomain}, "spaces"},
		"shared space without a default role":    {plan{tag + "," + users + `,"default_space_settings":[]`, "", "," + ownRole, "", name + "," + shared, inDomain}, ""},
		"existing domain":                        {plan{`"id":"d-abc123",` + users + "," + spaces, "", "," + ownRole, "", name + `,"domain_id":"d-abc123",` + shared, ""}, "spaces"},
		"role does not trust SageMaker":          {plan{domain, "", `,"user_settings":[{"execution_role":"` + role + `lambda"}]`, "", name + "," + private, inDomain}, "lambda"},
		"references to roles of the plan": {plan{tag + "," + users + `,"default_space_settings":[{}]`,
			`"default_space_settings":[{"execution_role":{"references":["aws_iam_role.spaces.arn","aws_iam_role.spaces"]}}]`, "," + ownRole, "", name + "," + shared, inDomain}, "spaces"},
	} {
		t.Run(label, func(t *testing.T) {
			model, err := convert(t, tc.plan)
			require.NoError(t, err)
			assert.Equal(t, []Resource{{ARN: spaceARN, Type: ResourceTypeSageMakerSpace, Account: "111111111111"}}, model.Resources)
			var got []StructuralFact
			for _, fact := range model.StructuralFacts {
				if fact.Type == FactSageMakerSpaceRole {
					got = append(got, fact)
				}
			}
			if tc.wantRole == "" {
				assert.Empty(t, got)
			} else {
				confidence := 1.0
				if label == "space without sharing settings" {
					confidence = 0.5
				}
				assert.Equal(t, []StructuralFact{{Type: FactSageMakerSpaceRole, From: spaceARN, To: role + tc.wantRole, Confidence: confidence}}, got)
			}
		})
	}

	for label, tc := range map[string]struct {
		plan
		field string
	}{
		"space name":       {plan{domain, "", "," + ownRole, "", private, inDomain}, "space_name"},
		"domain":           {plan{domain, "", "," + ownRole, "", name + "," + private, `"domain_id":{"references":["var.domain"]}`}, "domain_id"},
		"domain ID":        {plan{users + "," + spaces, "", "," + ownRole, "", name + "," + shared, inDomain}, "domain_id"},
		"sharing settings": {plan{domain, "", "," + ownRole, "", name, inDomain + `,"space_sharing_settings":[{"sharing_type":{"references":["var.type"]}}]`}, "space_sharing_settings"},
		"owner":            {plan{domain, "", "," + ownRole, "", name + `,"space_sharing_settings":[{"sharing_type":"Private"}],"ownership_settings":[{"owner_user_profile_name":"eve"}]`, inDomain}, "ownership_settings"},
		"role of the user": {plan{domain, "", `,"user_settings":[{}]`, `,"user_settings":[{"execution_role":{"references":["var.role"]}}]`, name + "," + private, inDomain}, "execution_role"},
		"default role":     {plan{tag + "," + users + `,"default_space_settings":[{}]`, `"default_space_settings":[{"execution_role":{"references":["var.role"]}}]`, "," + ownRole, "", name + "," + shared, inDomain}, "execution_role"},
	} {
		t.Run("unknown "+label, func(t *testing.T) {
			_, err := convert(t, tc.plan)
			assert.ErrorContains(t, err, "aws_sagemaker_space.s."+tc.field+":")
		})
	}
}
