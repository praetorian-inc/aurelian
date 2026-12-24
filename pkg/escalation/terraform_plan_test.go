package escalation

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTerraformPlanToCollectionSnapshotRecoversRoleReference(t *testing.T) {
	plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address":"aws_iam_role.admin","type":"aws_iam_role","values":{"name":"admin","path":"/","assume_role_policy":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Principal\":{\"Service\":\"lambda.amazonaws.com\"}}]}"}},
    {"address":"aws_lambda_function.processor","type":"aws_lambda_function","values":{"function_name":"processor","role":null}}
  ]}},
  "configuration": {"root_module": {"resources": [
    {"address":"aws_iam_role.admin","type":"aws_iam_role","expressions":{}},
    {"address":"aws_lambda_function.processor","type":"aws_lambda_function","expressions":{"role":{"references":["aws_iam_role.admin.arn"]}}}
  ]}}
}`)

	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{
		AccountID: "111111111111",
		Region:    "us-east-1",
	})
	require.NoError(t, err)
	require.Empty(t, snapshot.Unknowns)
	require.Len(t, snapshot.Resources, 1)
	require.Equal(t, "arn:aws:iam::111111111111:role/admin", snapshot.Resources[0].Properties["Role"])

	model, err := snapshot.Assemble()
	require.NoError(t, err)
	require.Contains(t, model.StructuralFacts, StructuralFact{
		Type:       FactLambdaExecutionRole,
		From:       "arn:aws:lambda:us-east-1:111111111111:function:processor",
		To:         "arn:aws:iam::111111111111:role/admin",
		Confidence: 1.0,
	})
}

func TestTerraformPlanToCollectionSnapshotMarksUnresolvedRoleReferenceCritical(t *testing.T) {
	plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address":"aws_lambda_function.processor","type":"aws_lambda_function","values":{"function_name":"processor","role":null}}
  ]}},
  "configuration": {"root_module": {"resources": [
    {"address":"aws_lambda_function.processor","type":"aws_lambda_function","expressions":{"role":{"references":["module.roles.aws_iam_role.admin.arn"]}}}
  ]}}
}`)

	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{
		AccountID: "111111111111",
		Region:    "us-east-1",
	})
	require.NoError(t, err)
	require.Len(t, snapshot.Unknowns, 1)
	require.True(t, snapshot.Unknowns[0].SecurityCritical)
	_, err = snapshot.Assemble()
	require.ErrorContains(t, err, "role")
}

func TestTerraformPlanToCollectionSnapshotNeverGuessesUnknownIAMNames(t *testing.T) {
	plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address":"aws_iam_user.unknown","type":"aws_iam_user","values":{"name":null,"name_prefix":"user-"}},
    {"address":"aws_iam_role.unknown","type":"aws_iam_role","values":{"name":null,"name_prefix":"role-"}},
    {"address":"aws_iam_group.unknown","type":"aws_iam_group","values":{"name":null,"name_prefix":"group-"}},
    {"address":"aws_iam_policy.unknown","type":"aws_iam_policy","values":{"name":null,"name_prefix":"policy-"}}
  ]}},
  "configuration": {"root_module": {"resources": []}}
}`)

	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	require.Zero(t, snapshot.GAAD.Users.Len())
	require.Zero(t, snapshot.GAAD.Roles.Len())
	require.Zero(t, snapshot.GAAD.Groups.Len())
	require.Zero(t, snapshot.GAAD.Policies.Len())
	require.Len(t, snapshot.Unknowns, 4)
	for _, unknown := range snapshot.Unknowns {
		require.Equal(t, "name", unknown.Field)
		require.True(t, unknown.SecurityCritical)
	}
	_, err = snapshot.Assemble()
	require.ErrorContains(t, err, "name")
}

func TestTerraformPlanReadsTheLifecycleConfigurationOfANotebook(t *testing.T) {
	const setting = `"lifecycle_config_name":`
	for name, tc := range map[string]struct {
		values  string
		config  any
		unknown bool
	}{
		"set":         {values: "," + setting + `"setup"`, config: "setup"},
		"null":        {values: "," + setting + "null"},
		"not planned": {unknown: true},
	} {
		t.Run(name, func(t *testing.T) {
			plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address":"aws_sagemaker_notebook_instance.app","type":"aws_sagemaker_notebook_instance","values":{"name":"app","role_arn":"arn:aws:iam::111111111111:role/service"` + tc.values + `}}
  ]}},
  "configuration": {"root_module": {"resources": [
    {"address":"aws_sagemaker_notebook_instance.app","expressions":{"lifecycle_config_name":{"references":["var.config"]}}}
  ]}}
}`)
			snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			require.Len(t, snapshot.Resources, 1)
			require.Equal(t, tc.config, snapshot.Resources[0].Properties["NotebookInstanceLifecycleConfigName"])
			require.Equal(t, tc.unknown, len(snapshot.Unknowns) == 1)
		})
	}
}

func TestTerraformPlanReadsGlueJobsAndTheTriggersThatStartThem(t *testing.T) {
	const job = `"actions":[{"job_name":"app"}]`
	trigger := func(values string) string {
		return `,{"address":"aws_glue_trigger.t","type":"aws_glue_trigger","values":{` + values + `}}`
	}
	conditional := trigger(`"type":"CONDITIONAL","enabled":true,` + job)
	for name, tc := range map[string]struct {
		triggers string
		active   any // nil if the property is left out
	}{
		"no trigger":             {active: false},
		"scheduled":              {trigger(`"type":"SCHEDULED","enabled":true,` + job), true},
		"disabled":               {trigger(`"type":"SCHEDULED","enabled":false,"start_on_creation":null,` + job), false},
		"started on creation":    {trigger(`"type":"SCHEDULED","enabled":false,"start_on_creation":true,` + job), true},
		"conditional":            {conditional, nil},
		"both":                   {conditional + trigger(`"type":"SCHEDULED","enabled":true,`+job), true},
		"both, scheduled first":  {trigger(`"type":"SCHEDULED","enabled":true,`+job) + conditional, true},
		"on demand":              {trigger(`"type":"ON_DEMAND","enabled":true,` + job), false},
		"event":                  {trigger(`"type":"EVENT","enabled":true,` + job), nil},
		"event, not started":     {trigger(`"type":"EVENT","enabled":false,"start_on_creation":null,` + job), nil},
		"event, another job":     {trigger(`"type":"EVENT","enabled":true,"actions":[{"job_name":"other"}]`), false},
		"another job":            {trigger(`"type":"SCHEDULED","enabled":true,"actions":[{"job_name":"other"}]`), false},
		"a crawler":              {trigger(`"type":"SCHEDULED","enabled":true,"actions":[{"job_name":null,"crawler_name":"c"}]`), false},
		"unknown job":            {trigger(`"type":"SCHEDULED","enabled":true,"actions":[{"crawler_name":null}]`), nil},
		"unknown actions":        {trigger(`"type":"SCHEDULED","enabled":true`), nil},
		"unknown state":          {trigger(`"type":"SCHEDULED",` + job), nil},
		"unknown start":          {trigger(`"type":"SCHEDULED","enabled":false,` + job), nil},
		"unknown type":           {trigger(`"enabled":true,` + job), nil},
		"disabled, unknown type": {trigger(`"enabled":false,"start_on_creation":null,` + job), nil},
		"disabled, unknown job":  {trigger(`"type":"SCHEDULED","enabled":false,"start_on_creation":null`), false},
	} {
		t.Run(name, func(t *testing.T) {
			plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address":"aws_glue_job.app","type":"aws_glue_job","values":{"name":"app","role_arn":"arn:aws:iam::111111111111:role/service"}}` + tc.triggers + `
  ]}},
  "configuration": {"root_module": {"resources": []}}
}`)
			snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			require.Empty(t, snapshot.Unknowns)
			require.Len(t, snapshot.Resources, 1)
			resource := snapshot.Resources[0]
			require.Equal(t, "AWS::Glue::Job", resource.ResourceType)
			require.Equal(t, "arn:aws:glue:us-east-1:111111111111:job/app", resource.ARN)
			require.Equal(t, "arn:aws:iam::111111111111:role/service", resource.Properties["Role"])
			require.Equal(t, tc.active, resource.Properties["HasActiveTrigger"])
		})
	}
}

func TestTerraformPlanToCollectionSnapshotResolvesReferencesInsideChildModule(t *testing.T) {
	plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"child_modules": [{"resources": [
    {"address":"module.workload.aws_iam_role.admin","type":"aws_iam_role","values":{"name":"admin","path":"/","assume_role_policy":"{\"Version\":\"2012-10-17\",\"Statement\":[]}"}},
    {"address":"module.workload.aws_lambda_function.processor","type":"aws_lambda_function","values":{"function_name":"processor","role":null}}
  ]}]}},
  "configuration": {"root_module": {"module_calls": {"workload": {"module": {"resources": [
    {"address":"aws_lambda_function.processor","expressions":{"role":{"references":["aws_iam_role.admin.arn"]}}}
  ]}}}}}
}`)

	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{
		AccountID: "111111111111",
		Region:    "us-east-1",
	})
	require.NoError(t, err)
	require.Empty(t, snapshot.Unknowns)
	require.Equal(t, "arn:aws:iam::111111111111:role/admin", snapshot.Resources[0].Properties["Role"])
}

func TestTerraformPlanToCollectionSnapshotPreservesUnknownBehindInlinePolicy(t *testing.T) {
	plan := []byte(`{
  "format_version":"1.2",
  "planned_values":{"root_module":{"resources":[
    {"address":"aws_iam_role.unknown","type":"aws_iam_role","values":{"name":null,"name_prefix":"generated-"}},
    {"address":"aws_iam_role_policy.downstream","type":"aws_iam_role_policy","values":{"name":"policy","role":"generated-role","policy":"{}"}}
  ]}},
  "configuration":{"root_module":{"resources":[]}}
}`)

	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	require.Len(t, snapshot.Unknowns, 2)
	require.Equal(t, "name", snapshot.Unknowns[0].Field)
	require.Equal(t, "role", snapshot.Unknowns[1].Field)
	require.True(t, snapshot.Unknowns[1].SecurityCritical)
	_, err = snapshot.Assemble()
	require.ErrorContains(t, err, "role")
}

func TestTerraformPlanToCollectionSnapshotMarksUnknownRoleBearingIdentityCritical(t *testing.T) {
	plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address":"aws_lambda_function.unknown","type":"aws_lambda_function","values":{"function_name":null,"role":"arn:aws:iam::111111111111:role/service"}},
    {"address":"aws_codebuild_project.unknown","type":"aws_codebuild_project","values":{"name":null,"service_role":"arn:aws:iam::111111111111:role/service"}},
    {"address":"aws_glue_dev_endpoint.unknown","type":"aws_glue_dev_endpoint","values":{"name":null,"role_arn":"arn:aws:iam::111111111111:role/service"}},
    {"address":"aws_sagemaker_notebook_instance.unknown","type":"aws_sagemaker_notebook_instance","values":{"name":null,"role_arn":"arn:aws:iam::111111111111:role/service"}}
  ]}},
  "configuration": {"root_module": {"resources": []}}
}`)

	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	require.Empty(t, snapshot.Resources)
	require.Len(t, snapshot.Unknowns, 4)
	for _, unknown := range snapshot.Unknowns {
		require.Equal(t, "arn", unknown.Field)
		require.True(t, unknown.SecurityCritical)
	}
}

func TestTerraformPlanToCollectionSnapshotConvertsIAMInlinePolicies(t *testing.T) {
	plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address":"aws_iam_user.attacker","type":"aws_iam_user","values":{"name":"attacker","path":"/"}},
    {"address":"aws_iam_user_policy.lambda_update","type":"aws_iam_user_policy","values":{"name":"lambda-update","user":"attacker","policy":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"lambda:UpdateFunctionCode\",\"Resource\":\"arn:aws:lambda:us-east-1:111111111111:function:processor\"}]}"}}
  ]}},
  "configuration": {"root_module": {"resources": []}}
}`)

	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{
		AccountID: "111111111111",
		Region:    "us-east-1",
	})
	require.NoError(t, err)
	require.Equal(t, 1, snapshot.GAAD.Users.Len())
	user, ok := snapshot.GAAD.Users.Get("arn:aws:iam::111111111111:user/attacker")
	require.True(t, ok)
	require.Len(t, user.UserPolicyList, 1)
	require.Equal(t, "lambda-update", user.UserPolicyList[0].PolicyName)
}

func TestTerraformPlanToCollectionSnapshotMarksUnknownPolicyDocumentsCritical(t *testing.T) {
	const trust = `"assume_role_policy":"{\"Version\":\"2012-10-17\",\"Statement\":[]}"`
	tests := []struct {
		name, resources, field string
	}{
		{"role trust", `{"address":"aws_iam_role.r","type":"aws_iam_role","values":{"name":"r"}}`, "assume_role_policy"},
		{"managed policy", `{"address":"aws_iam_policy.p","type":"aws_iam_policy","values":{"name":"p","policy":null}}`, "policy"},
		{"inline policy", `{"address":"aws_iam_role.r","type":"aws_iam_role","values":{"name":"r",` + trust + `}},
			{"address":"aws_iam_role_policy.p","type":"aws_iam_role_policy","values":{"name":"p","role":"r"}}`, "policy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := []byte(`{"format_version":"1.2","planned_values":{"root_module":{"resources":[` + tt.resources + `]}},"configuration":{"root_module":{}}}`)
			snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			require.Len(t, snapshot.Unknowns, 1)
			require.Equal(t, tt.field, snapshot.Unknowns[0].Field)
			require.True(t, snapshot.Unknowns[0].SecurityCritical)
			_, err = snapshot.Assemble()
			require.ErrorContains(t, err, "policy document is unknown after plan")
		})
	}
}
