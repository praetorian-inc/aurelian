package escalation

import (
	"fmt"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestGAAD() *types.AuthorizationAccountDetails {
	adminStmt := types.PolicyStatementList{
		{
			Effect:   "Allow",
			Action:   &types.DynaString{"*"},
			Resource: &types.DynaString{"*"},
		},
	}
	adminPolicy := types.Policy{Statement: &adminStmt}

	readOnlyStmt := types.PolicyStatementList{
		{
			Effect:   "Allow",
			Action:   &types.DynaString{"s3:Get*", "s3:List*"},
			Resource: &types.DynaString{"arn:aws:s3:::my-bucket/*"},
		},
	}
	readOnlyPolicy := types.Policy{Statement: &readOnlyStmt}

	trustStmt := types.PolicyStatementList{
		{
			Effect: "Allow",
			Principal: &types.Principal{
				AWS:     &types.DynaString{"arn:aws:iam::111111111111:user/Dev"},
				Service: &types.DynaString{"ec2.amazonaws.com"},
			},
			Action:   &types.DynaString{"sts:AssumeRole"},
			Resource: &types.DynaString{"arn:aws:iam::111111111111:role/Admin"},
		},
		{
			Effect:    "Allow",
			Principal: &types.Principal{Service: &types.DynaString{"ec2.amazonaws.com"}},
			Action:    &types.DynaString{"sts:AssumeRole"},
		},
	}
	trustPolicy := types.Policy{Statement: &trustStmt}
	lambdaTrustStmt := types.PolicyStatementList{{
		Effect:    "Allow",
		Principal: &types.Principal{Service: &types.DynaString{"lambda.amazonaws.com"}},
		Action:    &types.DynaString{"sts:AssumeRole"},
	}}
	lambdaTrustPolicy := types.Policy{Statement: &lambdaTrustStmt}

	return types.NewAuthorizationAccountDetails(
		"111111111111",
		[]types.UserDetail{
			{
				Arn:       "arn:aws:iam::111111111111:user/Dev",
				UserName:  "Dev",
				GroupList: []string{"Developers"},
				AttachedManagedPolicies: []types.ManagedPolicy{
					{PolicyName: "ReadOnly", PolicyArn: "arn:aws:iam::111111111111:policy/ReadOnly"},
				},
			},
		},
		[]types.GroupDetail{
			{
				Arn:       "arn:aws:iam::111111111111:group/Developers",
				GroupName: "Developers",
			},
			{
				Arn:       "arn:aws:iam::111111111111:group/Admin",
				GroupName: "Admin",
				AttachedManagedPolicies: []types.ManagedPolicy{
					{PolicyName: "AdministratorAccess", PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess"},
				},
			},
		},
		[]types.RoleDetail{
			{
				Arn:      "arn:aws:iam::111111111111:role/Admin",
				RoleName: "Admin",
				RolePolicyList: []types.InlinePolicy{
					{PolicyName: "AdminAccess", PolicyDocument: adminPolicy},
				},
				AssumeRolePolicyDocument: trustPolicy,
				InstanceProfileList: []types.InstanceProfile{
					{
						Arn:                 "arn:aws:iam::111111111111:instance-profile/AdminIP",
						InstanceProfileName: "AdminIP",
						Roles: []types.InstanceProfileRole{
							{Arn: "arn:aws:iam::111111111111:role/Admin", RoleName: "Admin"},
						},
					},
				},
			},
			{
				Arn:                      "arn:aws:iam::111111111111:role/LambdaRole",
				RoleName:                 "LambdaRole",
				AssumeRolePolicyDocument: lambdaTrustPolicy,
			},
		},
		[]types.ManagedPolicyDetail{
			{
				Arn:        "arn:aws:iam::111111111111:policy/ReadOnly",
				PolicyName: "ReadOnly",
				PolicyVersionList: []types.PolicyVersion{
					{VersionId: "v1", IsDefaultVersion: true, Document: readOnlyPolicy},
				},
			},
			{
				Arn:        "arn:aws:iam::aws:policy/AdministratorAccess",
				PolicyName: "AdministratorAccess",
				PolicyVersionList: []types.PolicyVersion{
					{VersionId: "v1", IsDefaultVersion: true, Document: adminPolicy},
				},
			},
		},
	)
}

func newTestResources() store.Map[output.AWSResource] {
	m := store.NewMap[output.AWSResource]()
	m.Set("arn:aws:lambda:us-east-1:111111111111:function:MyFunc", output.AWSResource{
		ResourceType: "AWS::Lambda::Function",
		ARN:          "arn:aws:lambda:us-east-1:111111111111:function:MyFunc",
		AccountRef:   "111111111111",
		Properties:   map[string]any{"Role": "arn:aws:iam::111111111111:role/LambdaRole"},
	})
	m.Set("arn:aws:ec2:us-east-1:111111111111:instance/i-1234", output.AWSResource{
		ResourceType: "AWS::EC2::Instance",
		ARN:          "arn:aws:ec2:us-east-1:111111111111:instance/i-1234",
		AccountRef:   "111111111111",
		Properties:   map[string]any{"IamInstanceProfile": "arn:aws:iam::111111111111:instance-profile/AdminIP"},
	})
	m.Set("arn:aws:s3:::my-bucket", output.AWSResource{
		ResourceType: "AWS::S3::Bucket",
		ARN:          "arn:aws:s3:::my-bucket",
		AccountRef:   "111111111111",
		ResourcePolicy: &types.Policy{
			Statement: &types.PolicyStatementList{
				{Effect: "Allow", Action: &types.DynaString{"s3:GetObject"}, Resource: &types.DynaString{"arn:aws:s3:::my-bucket/*"}},
			},
		},
	})
	// IAM resources should be skipped (no solver type mapping)
	m.Set("arn:aws:iam::111111111111:role/SomeRole", output.AWSResource{
		ResourceType: "AWS::IAM::Role",
		ARN:          "arn:aws:iam::111111111111:role/SomeRole",
		AccountRef:   "111111111111",
	})
	return m
}

// ---------------------------------------------------------------------------
// Principals (A.2)
// ---------------------------------------------------------------------------

func TestCollectPrincipals(t *testing.T) {
	gaad := newTestGAAD()
	principals := CollectPrincipals(gaad)

	require.GreaterOrEqual(t, len(principals), 4) // 1 user + 2 roles + 2 groups

	byARN := make(map[string]Principal)
	for _, p := range principals {
		byARN[p.ARN] = p
	}

	// Admin role should be is_admin=true
	admin, ok := byARN["arn:aws:iam::111111111111:role/Admin"]
	require.True(t, ok)
	assert.Equal(t, PrincipalTypeRole, admin.Type)
	assert.True(t, admin.IsAdmin)
	assert.Equal(t, "111111111111", admin.Account)

	// Dev user should be is_admin=false (only has read-only)
	dev, ok := byARN["arn:aws:iam::111111111111:user/Dev"]
	require.True(t, ok)
	assert.Equal(t, PrincipalTypeUser, dev.Type)
	assert.False(t, dev.IsAdmin)

	// Developers group: no policies → is_admin=false
	devGroup, ok := byARN["arn:aws:iam::111111111111:group/Developers"]
	require.True(t, ok)
	assert.Equal(t, PrincipalTypeGroup, devGroup.Type)
	assert.False(t, devGroup.IsAdmin)

	// Admin group: attached AdministratorAccess → is_admin=true
	adminGroup, ok := byARN["arn:aws:iam::111111111111:group/Admin"]
	require.True(t, ok)
	assert.Equal(t, PrincipalTypeGroup, adminGroup.Type)
	assert.True(t, adminGroup.IsAdmin, "group with AdministratorAccess should be is_admin=true")
}

func TestIsAdmin_WithDeny(t *testing.T) {
	stmts := []types.PolicyStatement{
		{Effect: "Allow", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}},
		{Effect: "Deny", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}},
	}
	assert.False(t, isAdmin(stmts), "should not be admin with Deny *:* on *")
}

func TestIsAdmin_WithCondition(t *testing.T) {
	cond := types.Condition{"StringEquals": types.ConditionStatement{"aws:RequestedRegion": types.DynaString{"us-east-1"}}}
	stmts := []types.PolicyStatement{
		{Effect: "Allow", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}, Condition: &cond},
	}
	assert.False(t, isAdmin(stmts), "should not be admin with conditions")
}

func TestIsAdmin_True(t *testing.T) {
	stmts := []types.PolicyStatement{
		{Effect: "Allow", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}},
	}
	assert.True(t, isAdmin(stmts))
}

// ---------------------------------------------------------------------------
// Resources (A.3)
// ---------------------------------------------------------------------------

func TestCollectResources(t *testing.T) {
	resources := newTestResources()
	result := CollectResources(resources)

	// Should include Lambda, EC2, S3 but NOT IAM::Role
	byARN := make(map[string]Resource)
	for _, r := range result {
		byARN[r.ARN] = r
	}

	assert.Contains(t, byARN, "arn:aws:lambda:us-east-1:111111111111:function:MyFunc")
	assert.Equal(t, ResourceTypeLambdaFunction, byARN["arn:aws:lambda:us-east-1:111111111111:function:MyFunc"].Type)

	assert.Contains(t, byARN, "arn:aws:ec2:us-east-1:111111111111:instance/i-1234")
	assert.Equal(t, ResourceTypeEC2Instance, byARN["arn:aws:ec2:us-east-1:111111111111:instance/i-1234"].Type)

	assert.Contains(t, byARN, "arn:aws:s3:::my-bucket")
	assert.Equal(t, ResourceTypeS3Bucket, byARN["arn:aws:s3:::my-bucket"].Type)

	assert.NotContains(t, byARN, "arn:aws:iam::111111111111:role/SomeRole")
}

// ---------------------------------------------------------------------------
// Structural Facts (A.4)
// ---------------------------------------------------------------------------

func TestCollectStructuralFacts(t *testing.T) {
	gaad := newTestGAAD()
	resources := newTestResources()
	facts := CollectStructuralFacts(gaad, resources)

	types := make(map[StructuralFactType][]StructuralFact)
	for _, f := range facts {
		types[f.Type] = append(types[f.Type], f)
	}

	// Group membership: Dev -> Developers group
	require.Contains(t, types, FactGroupMembership)
	assert.Len(t, types[FactGroupMembership], 1)
	assert.Equal(t, "arn:aws:iam::111111111111:user/Dev", types[FactGroupMembership][0].From)
	assert.Equal(t, "arn:aws:iam::111111111111:group/Developers", types[FactGroupMembership][0].To)

	// Trust relationship: Admin role trusted by Dev user
	require.Contains(t, types, FactTrustRelationship)
	found := false
	for _, f := range types[FactTrustRelationship] {
		if f.From == "arn:aws:iam::111111111111:role/Admin" && f.To == "arn:aws:iam::111111111111:user/Dev" {
			found = true
		}
	}
	assert.True(t, found, "should find trust relationship from Admin role to Dev user")

	// Instance profile: EC2 instance → Admin role (resolved through instance profile)
	require.Contains(t, types, FactInstanceProfile)
	found = false
	for _, f := range types[FactInstanceProfile] {
		if f.From == "arn:aws:ec2:us-east-1:111111111111:instance/i-1234" &&
			f.To == "arn:aws:iam::111111111111:role/Admin" {
			found = true
		}
	}
	assert.True(t, found, "should find instance_profile from EC2 instance to role")

	// Lambda execution role: MyFunc -> LambdaRole
	require.Contains(t, types, FactLambdaExecutionRole)
	found = false
	for _, f := range types[FactLambdaExecutionRole] {
		if f.From == "arn:aws:lambda:us-east-1:111111111111:function:MyFunc" &&
			f.To == "arn:aws:iam::111111111111:role/LambdaRole" {
			found = true
		}
	}
	assert.True(t, found, "should find lambda execution role from MyFunc to LambdaRole")
}

func TestCollectStructuralFacts_CustomerManagedPolicyAttachment(t *testing.T) {
	gaad := newTestGAAD()
	facts := CollectStructuralFacts(gaad, store.NewMap[output.AWSResource]())

	found := false
	for _, f := range facts {
		if f.Type == FactPolicyAttachment &&
			f.From == "arn:aws:iam::111111111111:policy/ReadOnly" &&
			f.To == "arn:aws:iam::111111111111:user/Dev" {
			found = true
			break
		}
	}
	assert.True(t, found, "customer-managed ReadOnly attachment on Dev should emit policy_attachment from policy ARN to user ARN")
}

func TestCollectStructuralFacts_AWSManagedPolicyAttachmentNotEmitted(t *testing.T) {
	gaad := newTestGAAD()
	facts := CollectStructuralFacts(gaad, store.NewMap[output.AWSResource]())

	awsManaged := "arn:aws:iam::aws:policy/AdministratorAccess"
	adminGroup := "arn:aws:iam::111111111111:group/Admin"
	for _, f := range facts {
		if f.Type != FactPolicyAttachment {
			continue
		}
		assert.NotEqual(t, awsManaged, f.From, "AWS-managed AdministratorAccess must not be emitted as policy_attachment From")
		assert.NotEqual(t, awsManaged, f.To, "AWS-managed AdministratorAccess must not be emitted as policy_attachment To")
		assert.False(t, f.From == awsManaged && f.To == adminGroup,
			"AWS-managed AdministratorAccess on Admin group must not be emitted")
	}
}

func TestCollectStructuralFacts_EmptyPolicyArnSkipped(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111",
		[]types.UserDetail{
			{
				Arn:      "arn:aws:iam::111111111111:user/NoArn",
				UserName: "NoArn",
				AttachedManagedPolicies: []types.ManagedPolicy{
					{PolicyName: "Orphan", PolicyArn: ""},
				},
			},
		}, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()

	facts := CollectStructuralFacts(gaad, resources)
	for _, f := range facts {
		if f.Type == FactPolicyAttachment {
			assert.NotEmpty(t, f.From, "empty PolicyArn must not emit policy_attachment")
			assert.NotEqual(t, "arn:aws:iam::111111111111:user/NoArn", f.To,
				"principal with empty PolicyArn should not receive a policy_attachment")
		}
	}
}

// ---------------------------------------------------------------------------
// Coverage Tracker (A.6)
// ---------------------------------------------------------------------------

func TestCoverageTracker(t *testing.T) {
	ct := NewCoverageTracker()
	ct.MarkIAMGAAD()
	// Mark attempted types — even if zero results, they should be true.
	ct.MarkAttempted("AWS::Lambda::Function")
	ct.MarkAttempted("AWS::EC2::Instance")
	ct.MarkAttempted("AWS::S3::Bucket")

	cov := ct.Build()
	assert.True(t, cov.IAMGAAD)
	assert.True(t, cov.LambdaExecutionRoles)
	assert.True(t, cov.LambdaResourcePolicies)
	assert.True(t, cov.EC2InstanceProfiles)
	assert.True(t, cov.S3BucketPolicies)
	assert.False(t, cov.ECSTaskRoles)
	assert.False(t, cov.CodeBuildServiceRoles)
	assert.False(t, cov.SQSQueuePolicies)
}

func TestCoverageTracker_Errors(t *testing.T) {
	ct := NewCoverageTracker()
	ct.MarkAttempted("AWS::EC2::Instance")
	ct.RecordError("ec2", "AccessDenied", "us-east-1", "us-west-2")

	cov := ct.Build()
	assert.True(t, cov.EC2InstanceProfiles, "should be true even with errors — we attempted")

	errs := ct.Errors()
	require.Len(t, errs, 1)
	assert.Equal(t, "ec2", errs[0].Source)
	assert.Equal(t, "AccessDenied", errs[0].Error)
	assert.Equal(t, []string{"us-east-1", "us-west-2"}, errs[0].Regions)
}

// ---------------------------------------------------------------------------
// Resource Policies
// ---------------------------------------------------------------------------

func TestCollectResourcePolicies(t *testing.T) {
	resources := newTestResources()
	policies := CollectResourcePolicies(resources)

	// Only the S3 bucket has a resource policy
	require.Len(t, policies, 1)
	assert.Equal(t, "arn:aws:s3:::my-bucket", policies[0].Resource)
}

// ---------------------------------------------------------------------------
// Edge cases
// ---------------------------------------------------------------------------

func TestIsAdmin_IAMStarPlusStsAssumeRole(t *testing.T) {
	stmts := []types.PolicyStatement{
		{Effect: "Allow", Action: &types.DynaString{"iam:*"}, Resource: &types.DynaString{"*"}},
		{Effect: "Allow", Action: &types.DynaString{"sts:AssumeRole"}, Resource: &types.DynaString{"*"}},
	}
	assert.True(t, isAdmin(stmts), "iam:* + sts:AssumeRole on * should be admin")
}

func TestIsAdmin_IAMStarOnly(t *testing.T) {
	stmts := []types.PolicyStatement{
		{Effect: "Allow", Action: &types.DynaString{"iam:*"}, Resource: &types.DynaString{"*"}},
	}
	assert.False(t, isAdmin(stmts), "iam:* alone without sts:AssumeRole should not be admin")
}

func TestIsAdmin_WildcardActionCoversIAMAndSTS(t *testing.T) {
	// A single * action covers both iam:* and sts:AssumeRole
	stmts := []types.PolicyStatement{
		{Effect: "Allow", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}},
	}
	assert.True(t, isAdmin(stmts))
}

func TestIsAdmin_RestrictedResource(t *testing.T) {
	stmts := []types.PolicyStatement{
		{Effect: "Allow", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"arn:aws:s3:::bucket"}},
	}
	assert.False(t, isAdmin(stmts), "should not be admin with restricted resource")
}

func TestCollectPrincipals_EmptyGAAD(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	principals := CollectPrincipals(gaad)
	assert.Empty(t, principals, "empty GAAD should produce no principals")
}

func TestCollectStructuralFacts_EmptyInputs(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()
	facts := CollectStructuralFacts(gaad, resources)
	assert.Empty(t, facts)
}

// The status from Systems Manager wins over what the role allows. The permissions
// of the role decide only if nobody asked Systems Manager.
func TestCollectStructuralFacts_ManagedInstance(t *testing.T) {
	const roleARN = "arn:aws:iam::111111111111:role/R"
	const profileARN = "arn:aws:iam::111111111111:instance-profile/P"
	const instanceARN = "arn:aws:ec2:us-east-1:111111111111:instance/i-1"
	policy := func(action, service string, condition *types.Condition) types.Policy {
		statement := types.PolicyStatement{Effect: "Allow", Action: &types.DynaString{action}, Condition: condition}
		if service == "" {
			statement.Resource = &types.DynaString{"*"}
		} else {
			statement.Principal = &types.Principal{Service: &types.DynaString{service}}
		}
		return types.Policy{Statement: &types.PolicyStatementList{statement}}
	}
	condition := &types.Condition{"StringEquals": types.ConditionStatement{"aws:SourceAccount": types.DynaString{"111111111111"}}}

	for name, tc := range map[string]struct {
		status  any // nil: nobody asked Systems Manager
		action  string
		service string
		trust   *types.Condition
		want    float64 // 0: no fact
	}{
		"online":                         {"Online", "ssm*:*", "ec2.amazonaws.com", nil, 1},
		"online without SSM permissions": {"Online", "s3:*", "ec2.amazonaws.com", nil, 1},
		"online under a trust condition": {"Online", "ssm*:*", "ec2.amazonaws.com", condition, 1},
		"online with an untrusted role":  {"Online", "ssm*:*", "lambda.amazonaws.com", nil, 1},
		"connection lost":                {"ConnectionLost", "ssm*:*", "ec2.amazonaws.com", nil, 0.5},
		"inactive":                       {"Inactive", "ssm*:*", "ec2.amazonaws.com", nil, 0},
		"not managed":                    {"", "ssm*:*", "ec2.amazonaws.com", nil, 0},
		"not known":                      {"Unknown", "ssm*:*", "ec2.amazonaws.com", nil, 0},
		"not asked":                      {nil, "ssm*:*", "ec2.amazonaws.com", nil, 1},
		"not asked, no SSM permissions":  {nil, "s3:*", "ec2.amazonaws.com", nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
				Arn: roleARN, RoleName: "R", AssumeRolePolicyDocument: policy("sts:AssumeRole", tc.service, tc.trust),
				RolePolicyList: []types.InlinePolicy{{PolicyName: "p", PolicyDocument: policy(tc.action, "", nil)}},
				InstanceProfileList: []types.InstanceProfile{{
					Arn: profileARN, InstanceProfileName: "P", Roles: []types.InstanceProfileRole{{Arn: roleARN}},
				}},
			}}, nil)
			properties := map[string]any{"IamInstanceProfile": profileARN}
			if tc.status != nil {
				properties["SSMPingStatus"] = tc.status
			}
			resources := store.NewMap[output.AWSResource]()
			resources.Set(instanceARN, output.AWSResource{ResourceType: "AWS::EC2::Instance", ARN: instanceARN, Properties: properties})

			var got []StructuralFact
			for _, fact := range CollectStructuralFacts(gaad, resources) {
				if fact.Type == FactSSMManagedInstance {
					got = append(got, fact)
				}
			}
			var want []StructuralFact
			if tc.want > 0 {
				want = []StructuralFact{{Type: FactSSMManagedInstance, From: instanceARN, To: roleARN, Confidence: tc.want}}
			}
			assert.Equal(t, want, got)
		})
	}
}

func TestCollectStructuralFacts_ProfileNameIndexDoesNotAliasARNIndex(t *testing.T) {
	roleA := "arn:aws:iam::111111111111:role/A"
	roleB := "arn:aws:iam::111111111111:role/B"
	profileARN := "arn:aws:iam::111111111111:instance-profile/shared"
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
		Arn: roleA,
		InstanceProfileList: []types.InstanceProfile{
			{Arn: profileARN, InstanceProfileName: "first-name", Roles: []types.InstanceProfileRole{{Arn: roleA}}},
			{Arn: profileARN, InstanceProfileName: "second-name", Roles: []types.InstanceProfileRole{{Arn: roleB}}},
		},
	}, {Arn: roleB}}, nil)
	resources := store.NewMap[output.AWSResource]()
	resources.Set("instance", output.AWSResource{
		ResourceType: "AWS::EC2::Instance",
		ARN:          "arn:aws:ec2:us-east-1:111111111111:instance/i-1",
		Properties:   map[string]any{"IamInstanceProfile": "first-name"},
	})

	var targets []string
	for _, fact := range CollectStructuralFacts(gaad, resources) {
		if fact.Type == FactInstanceProfile {
			targets = append(targets, fact.To)
		}
	}
	assert.ElementsMatch(t, []string{roleA, roleB}, targets)
}

func TestCollectResources_ExistingComputeTypes(t *testing.T) {
	for resourceType, want := range map[string]ResourceType{
		"AWS::Athena::WorkGroup":                 "athena_workgroup",
		"AWS::SageMaker::Space":                  "sagemaker_space",
		"AWS::Glue::Job":                         "glue_job",
		"AWS::AppRunner::Service":                "apprunner_service",
		"AWS::Batch::JobDefinition":              "batch_job_definition",
		"AWS::Batch::JobQueue":                   "batch_job_queue",
		"AWS::BedrockAgentCore::CodeInterpreter": "bedrock_agentcore_code_interpreter_custom",
		"AWS::BedrockAgentCore::Runtime":         "bedrock_agentcore_runtime",
		"AWS::BedrockAgentCore::RuntimeEndpoint": "bedrock_agentcore_runtime_endpoint",
		"AWS::CloudFormation::Stack":             "cloudformation_stack",
		"AWS::EC2::LaunchTemplate":               "ec2_launch_template",
		"AWS::ECS::Task":                         "ecs_exec_task",
		"AWS::ECS::TaskDefinition":               "ecs_task",
		"AWS::Glue::DevEndpoint":                 "glue_devendpoint",
		"AWS::SageMaker::NotebookInstance":       "sagemaker_notebook_instance",
		"AWS::DynamoDB::Table":                   "dynamodb_table",
		"AWS::StepFunctions::StateMachine":       "states_statemachine",
	} {
		resources := store.NewMap[output.AWSResource]()
		resources.Set("r", output.AWSResource{ResourceType: resourceType, ARN: "r", AccountRef: "111111111111"})
		assert.Equal(t, []Resource{{ARN: "r", Type: want, Account: "111111111111"}}, CollectResources(resources), resourceType)
	}
}

func TestCollectResources_EmptyResources(t *testing.T) {
	resources := store.NewMap[output.AWSResource]()
	result := CollectResources(resources)
	assert.Empty(t, result)
}

func TestCollectStructuralFacts_ECSTaskCluster(t *testing.T) {
	resources := store.NewMap[output.AWSResource]()
	resources.Set("from", output.AWSResource{ResourceType: "AWS::ECS::Task", ARN: "from", Properties: map[string]any{"ClusterArn": "to"}})
	resources.Set("unknown", output.AWSResource{ResourceType: "AWS::ECS::Task", ARN: "unknown"})
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	assert.Equal(t, []StructuralFact{{Type: "ecs_task_cluster", From: "from", To: "to", Confidence: 1.0}}, CollectStructuralFacts(gaad, resources))
}

func TestCollectStructuralFacts_ECSTaskRole(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()
	resources.Set("arn:aws:ecs:us-east-1:111111111111:task-definition/myapp:1", output.AWSResource{
		ResourceType: "AWS::ECS::TaskDefinition",
		ARN:          "arn:aws:ecs:us-east-1:111111111111:task-definition/myapp:1",
		AccountRef:   "111111111111",
		Properties:   map[string]any{"TaskRoleArn": "arn:aws:iam::111111111111:role/ECSRole"},
	})

	facts := CollectStructuralFacts(gaad, resources)
	found := false
	for _, f := range facts {
		if f.Type == FactECSTaskRole && f.To == "arn:aws:iam::111111111111:role/ECSRole" {
			found = true
		}
	}
	assert.True(t, found, "should find ECS task role fact")
}

func TestCollectStructuralFacts_LambdaWithNoRoleProperty(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()
	resources.Set("arn:aws:lambda:us-east-1:111111111111:function:NoRole", output.AWSResource{
		ResourceType: "AWS::Lambda::Function",
		ARN:          "arn:aws:lambda:us-east-1:111111111111:function:NoRole",
		AccountRef:   "111111111111",
		// No Properties → no execution role fact
	})

	facts := CollectStructuralFacts(gaad, resources)
	for _, f := range facts {
		assert.NotEqual(t, FactLambdaExecutionRole, f.Type, "should not create fact for Lambda without Role property")
	}
}

func TestCollectStructuralFacts_LambdaServiceTrust(t *testing.T) {
	roleARN := "arn:aws:iam::111111111111:role/RuntimeRole"
	functionARN := "arn:aws:lambda:us-east-1:111111111111:function:RuntimeFunction"
	resources := store.NewMap[output.AWSResource]()
	resources.Set(functionARN, output.AWSResource{
		ResourceType: "AWS::Lambda::Function", ARN: functionARN,
		AccountRef: "111111111111", Properties: map[string]any{"Role": roleARN},
	})

	trustStatement := func(effect string, services ...string) types.PolicyStatement {
		servicePrincipals := types.DynaString(services)
		return types.PolicyStatement{
			Effect: effect, Principal: &types.Principal{Service: &servicePrincipals},
			Action: &types.DynaString{"sts:AssumeRole"},
		}
	}
	awsTrustStatement := func(effect string, principals ...string) types.PolicyStatement {
		awsPrincipals := types.DynaString(principals)
		return types.PolicyStatement{
			Effect: effect, Principal: &types.Principal{AWS: &awsPrincipals},
			Action: &types.DynaString{"sts:AssumeRole"},
		}
	}
	gaadWithTrust := func(effect string, services ...string) *types.AuthorizationAccountDetails {
		trustStatements := types.PolicyStatementList{trustStatement(effect, services...)}
		return types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
			Arn: roleARN, RoleName: "RuntimeRole",
			AssumeRolePolicyDocument: types.Policy{Statement: &trustStatements},
		}}, nil)
	}
	gaadWithStatements := func(statements ...types.PolicyStatement) *types.AuthorizationAccountDetails {
		trustStatements := types.PolicyStatementList(statements)
		return types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
			Arn: roleARN, RoleName: "RuntimeRole",
			AssumeRolePolicyDocument: types.Policy{Statement: &trustStatements},
		}}, nil)
	}
	conditionalTrustStatement := func(effect string) types.PolicyStatement {
		statement := trustStatement(effect, "lambda.amazonaws.com")
		condition := types.Condition{
			"ArnLike": types.ConditionStatement{"aws:SourceArn": types.DynaString{functionARN}},
		}
		statement.Condition = &condition
		return statement
	}

	for name, gaad := range map[string]*types.AuthorizationAccountDetails{
		"incompatible service": gaadWithTrust("Allow", "ec2.amazonaws.com"),
		"denied Lambda":        gaadWithTrust("Deny", "lambda.amazonaws.com"),
		"explicit deny overrides allow": gaadWithStatements(
			trustStatement("Allow", "lambda.amazonaws.com"),
			trustStatement("Deny", "lambda.amazonaws.com"),
		),
		"AWS principal wildcard is not service trust": gaadWithStatements(
			awsTrustStatement("Allow", "*"),
		),
	} {
		facts := CollectStructuralFacts(gaad, resources)
		for _, fact := range facts {
			assert.NotEqual(t, FactLambdaExecutionRole, fact.Type, name)
		}
	}

	for name, tc := range map[string]struct {
		gaad       *types.AuthorizationAccountDetails
		confidence float64
	}{
		"other services and principals do not matter": {gaadWithStatements(
			trustStatement("Allow", "ec2.amazonaws.com", "LaMbDa.AmAzOnAwS.CoM"),
			awsTrustStatement("Deny", "*"),
		), 1.0},
		"conditional allow is unconfirmed": {gaadWithStatements(conditionalTrustStatement("Allow")), 0.5},
		"conditional deny is unconfirmed": {gaadWithStatements(
			trustStatement("Allow", "lambda.amazonaws.com"),
			conditionalTrustStatement("Deny"),
		), 0.5},
		"role that was not collected is unconfirmed": {types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil), 0.5},
	} {
		assert.Contains(t, CollectStructuralFacts(tc.gaad, resources),
			StructuralFact{Type: FactLambdaExecutionRole, From: functionARN, To: roleARN, Confidence: tc.confidence}, name)
	}
}

// The role of a resource counts only as far as the role trusts the service that
// runs the resource, and agrees with the role's service_trust fact.
func TestCollectStructuralFacts_RuntimeRoleFollowsServiceTrust(t *testing.T) {
	const roleARN = "arn:aws:iam::111111111111:role/R"
	const profileARN = "arn:aws:iam::111111111111:instance-profile/P"
	const resourceARN = "arn:aws:service:us-east-1:111111111111:resource/r"
	condition := &types.Condition{"StringEquals": types.ConditionStatement{"aws:SourceAccount": types.DynaString{"111111111111"}}}
	statement := func(effect string, condition *types.Condition, action string, services ...string) types.PolicyStatement {
		principals := types.DynaString(services)
		return types.PolicyStatement{
			Effect: effect, Condition: condition, Principal: &types.Principal{Service: &principals},
			Action: &types.DynaString{action},
		}
	}
	const assume = "sts:AssumeRole"

	for _, runtime := range []struct {
		resourceType, property string
		value                  any
		service                string
		fact                   StructuralFactType
	}{
		{"AWS::Batch::JobDefinition", "ContainerRoleArns", []string{roleARN}, "ecs-tasks.amazonaws.com", "batch_job_role"},
		{"AWS::ECS::Task", "TaskRoleArn", roleARN, "ecs-tasks.amazonaws.com", "ecs_exec_task_role"},
		{"AWS::Lambda::Function", "Role", roleARN, "lambda.amazonaws.com", FactLambdaExecutionRole},
		{"AWS::BedrockAgentCore::Runtime", "RoleArn", roleARN, "bedrock-agentcore.amazonaws.com", "bedrock_runtime_role"},
		{"AWS::CodeBuild::Project", "ServiceRole", roleARN, "codebuild.amazonaws.com", FactCodeBuildServiceRole},
		{"AWS::AppRunner::Service", "InstanceRoleArn", roleARN, "tasks.apprunner.amazonaws.com", "apprunner_service_role"},
		{"AWS::EC2::Instance", "IamInstanceProfile", profileARN, "ec2.amazonaws.com", FactInstanceProfile},
		{"AWS::StepFunctions::StateMachine", "RoleArn", roleARN, "states.amazonaws.com", "stepfunctions_state_machine_role"},
		{"AWS::ECS::TaskDefinition", "TaskRoleArn", roleARN, "ecs-tasks.amazonaws.com", FactECSTaskRole},
		{"AWS::Athena::WorkGroup", "ExecutionRole", roleARN, "athena.amazonaws.com", FactAthenaWorkgroupRole},
		{"AWS::SageMaker::Space", "ExecutionRole", roleARN, "sagemaker.amazonaws.com", FactSageMakerSpaceRole},
		{"AWS::SageMaker::Space", "ExecutionRoleArn", roleARN, "sagemaker.amazonaws.com", FactSageMakerSpaceRole},
		{"AWS::SageMaker::NotebookInstance", "RoleArn", roleARN, "sagemaker.amazonaws.com", FactSageMakerNotebookRole},
		{"AWS::EC2::LaunchTemplate", "GroupLatestInstanceProfile", profileARN, "ec2.amazonaws.com", "launch_template_latest_role"},
		{"AWS::EC2::LaunchTemplate", "GroupDefaultInstanceProfile", profileARN, "ec2.amazonaws.com", "launch_template_default_role"},
		{"AWS::Glue::DevEndpoint", "RoleArn", roleARN, "glue.amazonaws.com", FactGlueEndpointRole},
		{"AWS::Glue::Job", "Role", roleARN, "glue.amazonaws.com", FactGlueJobRole},
		{"AWS::Glue::Job", "Role", "R", "glue.amazonaws.com", FactGlueJobRole}, // AWS accepts a role name too
		{"AWS::BedrockAgentCore::CodeInterpreter", "ExecutionRoleArn", roleARN, "bedrock-agentcore.amazonaws.com", FactBedrockInterpreterRole},
	} {
		for name, tc := range map[string]struct {
			statements types.PolicyStatementList
			want       float64 // 0: no fact
		}{
			"trusted":                      {types.PolicyStatementList{statement("Allow", nil, assume, runtime.service)}, 1.0},
			"trusted by action pattern":    {types.PolicyStatementList{statement("Allow", nil, "sts:Assume*", runtime.service)}, 1.0},
			"trusted under its China name": {types.PolicyStatementList{statement("Allow", nil, assume, runtime.service+".cn")}, 1.0},
			"trusted under a condition":    {types.PolicyStatementList{statement("Allow", condition, assume, runtime.service)}, 0.5},
			"only another service":         {types.PolicyStatementList{statement("Allow", nil, assume, "events.amazonaws.com")}, 0},
			"denied":                       {types.PolicyStatementList{statement("Allow", nil, assume, runtime.service), statement("Deny", nil, assume, runtime.service)}, 0},
			"denied with every service":    {types.PolicyStatementList{statement("Allow", nil, assume, runtime.service), statement("Deny", nil, assume, "*")}, 0},
			"denied under a condition":     {types.PolicyStatementList{statement("Allow", nil, assume, runtime.service), statement("Deny", condition, assume, "*")}, 0.5},
		} {
			t.Run(runtime.resourceType+"/"+runtime.property+"="+fmt.Sprint(runtime.value)+"/"+name, func(t *testing.T) {
				gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
					Arn: roleARN, RoleName: "R", AssumeRolePolicyDocument: types.Policy{Statement: &tc.statements},
					InstanceProfileList: []types.InstanceProfile{{
						Arn: profileARN, InstanceProfileName: "P", Roles: []types.InstanceProfileRole{{Arn: roleARN}},
					}},
				}}, nil)
				resources := store.NewMap[output.AWSResource]()
				resources.Set(resourceARN, output.AWSResource{
					ResourceType: runtime.resourceType, ARN: resourceARN,
					Properties: map[string]any{runtime.property: runtime.value, "SharingType": "Private", "RemoteAccess": "ENABLED", "Running": true},
				})

				var role, trust float64
				for _, fact := range CollectStructuralFacts(gaad, resources) {
					switch {
					case fact.Type == runtime.fact && fact.From == resourceARN && fact.To == roleARN:
						role = fact.Confidence
					case fact.Type == FactServiceTrust && fact.From == roleARN && fact.To == runtime.service:
						trust = fact.Confidence
					}
				}
				assert.Equal(t, tc.want, role, "role fact")
				assert.Equal(t, tc.want, trust, "service_trust fact")
			})
		}
	}
}

func TestCollectStructuralFacts_GlueJobRoleNameThatWasNotCollected(t *testing.T) {
	resources := store.NewMap[output.AWSResource]()
	resources.Set("job", output.AWSResource{
		ResourceType: "AWS::Glue::Job", ARN: "arn:aws:glue:us-east-1:111111111111:job/j",
		Properties: map[string]any{"Role": "Missing"},
	})
	assert.Empty(t, CollectStructuralFacts(types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil), resources),
		"a bare name is not the ARN of a role")
}

// Only a Spark session runs code as the role of its workgroup. A SQL workgroup
// uses the role for Identity Center users instead.
func TestCollectStructuralFacts_AthenaEngine(t *testing.T) {
	const with, without = FactAthenaWithSparkConnect, FactAthenaWithoutSparkConnect
	for engine, want := range map[string][]StructuralFactType{
		"PySpark engine version 3":   {FactAthenaWorkgroupRole, without},
		"Apache Spark version 3.4":   {FactAthenaWorkgroupRole, without},
		"Apache Spark version 3.5":   {FactAthenaWorkgroupRole, with},
		"Apache Spark version 3.5.6": {FactAthenaWorkgroupRole, with},
		"Apache Spark version 3.10":  {FactAthenaWorkgroupRole, with},
		"Apache Spark version 4.0":   {FactAthenaWorkgroupRole, with},
		"Apache Spark version 4":     {FactAthenaWorkgroupRole},
		"PySpark engine version 4":   {FactAthenaWorkgroupRole},
		"":                           {FactAthenaWorkgroupRole},
		"Athena engine version 3":    nil,
		"AUTO":                       nil,
	} {
		resources := store.NewMap[output.AWSResource]()
		resources.Set("wg", output.AWSResource{
			ResourceType: "AWS::Athena::WorkGroup",
			ARN:          "wg",
			Properties:   map[string]any{"ExecutionRole": "arn:aws:iam::111111111111:role/R", "EngineVersion": engine},
		})
		var got []StructuralFactType
		for _, fact := range CollectStructuralFacts(types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil), resources) {
			got = append(got, fact.Type)
			if fact.Type != FactAthenaWorkgroupRole {
				assert.Equal(t, StructuralFact{Type: fact.Type, From: "wg", To: "wg", Confidence: 1}, fact, engine)
			}
		}
		assert.ElementsMatch(t, want, got, engine)
	}
}

func TestCollectStructuralFacts_AthenaWorkGroupRole(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()
	wgARN := "arn:aws:athena:us-east-1:111111111111:workgroup/analytics"
	roleARN := "arn:aws:iam::111111111111:role/AthenaWGRole"
	resources.Set(wgARN, output.AWSResource{
		ResourceType: "AWS::Athena::WorkGroup",
		ARN:          wgARN,
		AccountRef:   "111111111111",
		// Top-level Properties.ExecutionRole — same extractProperty shape as
		// Lambda Role / ECS TaskRoleArn. Nested WorkGroupConfiguration.ExecutionRole
		// is not required by this test.
		Properties: map[string]any{"ExecutionRole": roleARN},
	})

	facts := CollectStructuralFacts(gaad, resources)
	found := false
	for _, f := range facts {
		if f.Type == StructuralFactType("athena_workgroup_role") &&
			f.From == wgARN &&
			f.To == roleARN {
			found = true
		}
	}
	assert.True(t, found, "should find athena_workgroup_role from workgroup ARN to role ARN")
}

func TestCollectStructuralFacts_SageMakerSpaceRole(t *testing.T) {
	spaceARN := "arn:aws:sagemaker:us-east-1:111111111111:space/domain/research"
	roleARN := "arn:aws:iam::111111111111:role/SpaceRole"

	for _, tc := range []struct {
		name string
		key  string
	}{
		{name: "ExecutionRole", key: "ExecutionRole"},
		{name: "ExecutionRoleArn", key: "ExecutionRoleArn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
			resources := store.NewMap[output.AWSResource]()
			resources.Set(spaceARN, output.AWSResource{
				ResourceType: "AWS::SageMaker::Space",
				ARN:          spaceARN,
				AccountRef:   "111111111111",
				Properties:   map[string]any{tc.key: roleARN},
			})

			facts := CollectStructuralFacts(gaad, resources)
			found := false
			for _, f := range facts {
				if f.Type == StructuralFactType("sagemaker_space_role") &&
					f.From == spaceARN &&
					f.To == roleARN {
					found = true
				}
			}
			assert.True(t, found, "should find sagemaker_space_role from space ARN to role ARN")
		})
	}
}

func TestCollectStructuralFacts_WorkGroupAndSpaceWithoutRole(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()
	resources.Set("arn:aws:athena:us-east-1:111111111111:workgroup/empty", output.AWSResource{
		ResourceType: "AWS::Athena::WorkGroup",
		ARN:          "arn:aws:athena:us-east-1:111111111111:workgroup/empty",
		AccountRef:   "111111111111",
		Properties:   map[string]any{"ExecutionRole": ""},
	})
	resources.Set("arn:aws:athena:us-east-1:111111111111:workgroup/missing", output.AWSResource{
		ResourceType: "AWS::Athena::WorkGroup",
		ARN:          "arn:aws:athena:us-east-1:111111111111:workgroup/missing",
		AccountRef:   "111111111111",
	})
	resources.Set("arn:aws:sagemaker:us-east-1:111111111111:space/domain/empty", output.AWSResource{
		ResourceType: "AWS::SageMaker::Space",
		ARN:          "arn:aws:sagemaker:us-east-1:111111111111:space/domain/empty",
		AccountRef:   "111111111111",
		Properties:   map[string]any{"ExecutionRole": "", "ExecutionRoleArn": ""},
	})
	resources.Set("arn:aws:sagemaker:us-east-1:111111111111:space/domain/missing", output.AWSResource{
		ResourceType: "AWS::SageMaker::Space",
		ARN:          "arn:aws:sagemaker:us-east-1:111111111111:space/domain/missing",
		AccountRef:   "111111111111",
	})

	facts := CollectStructuralFacts(gaad, resources)
	for _, f := range facts {
		assert.NotEqual(t, StructuralFactType("athena_workgroup_role"), f.Type,
			"should not create athena_workgroup_role for WorkGroup with empty/missing ExecutionRole")
		assert.NotEqual(t, StructuralFactType("sagemaker_space_role"), f.Type,
			"should not create sagemaker_space_role for Space with empty/missing role property")
	}
}

func TestIsAdminGroup_AttachedManagedPolicy(t *testing.T) {
	adminStmt := types.PolicyStatementList{
		{Effect: "Allow", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}},
	}
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil,
		[]types.ManagedPolicyDetail{
			{
				Arn:        "arn:aws:iam::aws:policy/AdministratorAccess",
				PolicyName: "AdministratorAccess",
				PolicyVersionList: []types.PolicyVersion{
					{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: &adminStmt}},
				},
			},
		})

	group := types.GroupDetail{
		Arn:       "arn:aws:iam::111111111111:group/Admin",
		GroupName: "Admin",
		AttachedManagedPolicies: []types.ManagedPolicy{
			{PolicyName: "AdministratorAccess", PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess"},
		},
	}
	assert.True(t, isAdminGroup(group, gaad), "group attaching AdministratorAccess should be admin")
}

func TestIsAdminGroup_InlinePolicy(t *testing.T) {
	adminStmt := types.PolicyStatementList{
		{Effect: "Allow", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}},
	}
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)

	group := types.GroupDetail{
		Arn:       "arn:aws:iam::111111111111:group/InlineAdmin",
		GroupName: "InlineAdmin",
		GroupPolicyList: []types.InlinePolicy{
			{PolicyName: "FullAccess", PolicyDocument: types.Policy{Statement: &adminStmt}},
		},
	}
	assert.True(t, isAdminGroup(group, gaad), "group with inline *:* policy should be admin")
}

func TestIsAdminGroup_NonAdmin(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)

	group := types.GroupDetail{
		Arn:       "arn:aws:iam::111111111111:group/ReadOnly",
		GroupName: "ReadOnly",
		GroupPolicyList: []types.InlinePolicy{
			{PolicyName: "ReadOnly", PolicyDocument: types.Policy{Statement: &types.PolicyStatementList{
				{Effect: "Allow", Action: &types.DynaString{"s3:Get*"}, Resource: &types.DynaString{"*"}},
			}}},
		},
	}
	assert.False(t, isAdminGroup(group, gaad), "group with limited permissions should not be admin")
}

func TestIsAdminGroup_NoPolicies(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)

	group := types.GroupDetail{
		Arn:       "arn:aws:iam::111111111111:group/Empty",
		GroupName: "Empty",
	}
	assert.False(t, isAdminGroup(group, gaad), "group with no policies should not be admin")
}

func TestCollectStructuralFacts_CrossAccountTrust(t *testing.T) {
	trustStmt := types.PolicyStatementList{
		{
			Effect: "Allow",
			Principal: &types.Principal{
				AWS: &types.DynaString{"arn:aws:iam::222222222222:role/CrossAccountRole"},
			},
			Action:   &types.DynaString{"sts:AssumeRole"},
			Resource: &types.DynaString{"arn:aws:iam::111111111111:role/TrustedRole"},
		},
	}

	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil,
		[]types.RoleDetail{
			{
				Arn:                      "arn:aws:iam::111111111111:role/TrustedRole",
				RoleName:                 "TrustedRole",
				AssumeRolePolicyDocument: types.Policy{Statement: &trustStmt},
			},
		}, nil)
	resources := store.NewMap[output.AWSResource]()

	facts := CollectStructuralFacts(gaad, resources)
	found := false
	for _, f := range facts {
		if f.Type == FactTrustRelationship &&
			f.From == "arn:aws:iam::111111111111:role/TrustedRole" &&
			f.To == "arn:aws:iam::222222222222:role/CrossAccountRole" {
			found = true
		}
	}
	assert.True(t, found, "should create cross-account trust relationship fact")
}

func TestCollectStructuralFacts_AccountRootTrust(t *testing.T) {
	trustStmt := types.PolicyStatementList{
		{
			Effect: "Allow",
			Principal: &types.Principal{
				AWS: &types.DynaString{"arn:aws:iam::222222222222:root"},
			},
			Action:   &types.DynaString{"sts:AssumeRole"},
			Resource: &types.DynaString{"arn:aws:iam::111111111111:role/TrustedRole"},
		},
	}

	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil,
		[]types.RoleDetail{
			{
				Arn:                      "arn:aws:iam::111111111111:role/TrustedRole",
				RoleName:                 "TrustedRole",
				AssumeRolePolicyDocument: types.Policy{Statement: &trustStmt},
			},
		}, nil)
	resources := store.NewMap[output.AWSResource]()

	facts := CollectStructuralFacts(gaad, resources)
	found := false
	for _, f := range facts {
		if f.Type == FactTrustRelationship &&
			f.From == "arn:aws:iam::111111111111:role/TrustedRole" &&
			f.To == "arn:aws:iam::222222222222:root" {
			found = true
		}
	}
	assert.True(t, found, "should create trust_relationship fact for account root principal")
}

func TestCollectStructuralFacts_CloudFormationStackRole(t *testing.T) {
	const roleARN = "arn:aws:iam::111111111111:role/R"
	want := []StructuralFact{{Type: "cloudformation_stack_role", From: "stack", To: roleARN, Confidence: 1.0}}
	for _, tc := range []struct {
		status, role, service string
		want                  []StructuralFact
	}{
		{"CREATE_COMPLETE", roleARN, "cloudformation.amazonaws.com", want},
		{"UPDATE_ROLLBACK_COMPLETE", roleARN, "cloudformation.amazonaws.com", want},
		// AWS lets an update resume a failed create or update.
		{"CREATE_FAILED", roleARN, "cloudformation.amazonaws.com", want},
		{"UPDATE_FAILED", roleARN, "cloudformation.amazonaws.com", want},
		{"UPDATE_ROLLBACK_FAILED", roleARN, "cloudformation.amazonaws.com", nil},
		{"ROLLBACK_COMPLETE", roleARN, "cloudformation.amazonaws.com", nil},
		{"REVIEW_IN_PROGRESS", roleARN, "cloudformation.amazonaws.com", nil},
		{"UPDATE_IN_PROGRESS", roleARN, "cloudformation.amazonaws.com", nil},
		{"CREATE_COMPLETE", "", "cloudformation.amazonaws.com", nil},
		{"CREATE_COMPLETE", roleARN, "lambda.amazonaws.com", nil},
	} {
		gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
			Arn: roleARN, RoleName: "R",
			AssumeRolePolicyDocument: types.Policy{Statement: &types.PolicyStatementList{{
				Effect: "Allow", Action: &types.DynaString{"sts:AssumeRole"}, Principal: &types.Principal{Service: &types.DynaString{tc.service}},
			}}},
		}}, nil)
		resources := store.NewMap[output.AWSResource]()
		resources.Set("stack", output.AWSResource{
			ResourceType: "AWS::CloudFormation::Stack", ARN: "stack",
			Properties: map[string]any{"RoleARN": tc.role, "StackStatus": tc.status},
		})
		var got []StructuralFact
		for _, fact := range CollectStructuralFacts(gaad, resources) {
			if fact.From == "stack" {
				got = append(got, fact)
			}
		}
		assert.Equal(t, tc.want, got, "%+v", tc)
	}
}

func TestCollectStructuralFacts_ServicePrincipalSkipped(t *testing.T) {
	trustStmt := types.PolicyStatementList{
		{
			Effect: "Allow",
			Principal: &types.Principal{
				Service: &types.DynaString{"lambda.amazonaws.com"},
			},
			Action:   &types.DynaString{"sts:AssumeRole"},
			Resource: &types.DynaString{"arn:aws:iam::111111111111:role/LambdaExecRole"},
		},
	}

	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil,
		[]types.RoleDetail{
			{
				Arn:                      "arn:aws:iam::111111111111:role/LambdaExecRole",
				RoleName:                 "LambdaExecRole",
				AssumeRolePolicyDocument: types.Policy{Statement: &trustStmt},
			},
		}, nil)
	resources := store.NewMap[output.AWSResource]()

	facts := CollectStructuralFacts(gaad, resources)
	for _, f := range facts {
		if f.Type == FactTrustRelationship && f.From == "arn:aws:iam::111111111111:role/LambdaExecRole" {
			t.Errorf("service principals should not produce trust_relationship facts, got To=%q", f.To)
		}
	}
}

func TestCollectStructuralFacts_WildcardTrustPrincipalEmitted(t *testing.T) {
	// A role with "Principal": "*" trusts anyone — the collector must emit
	// a trust_relationship fact with To="*" so the solver can match it at
	// full confidence instead of relying on the speculative fallback.
	trustStmt := types.PolicyStatementList{
		{
			Effect: "Allow",
			Principal: &types.Principal{
				AWS: &types.DynaString{"*"},
			},
			Action:   &types.DynaString{"sts:AssumeRole"},
			Resource: &types.DynaString{"arn:aws:iam::111111111111:role/OpenRole"},
		},
	}

	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil,
		[]types.RoleDetail{
			{
				Arn:                      "arn:aws:iam::111111111111:role/OpenRole",
				RoleName:                 "OpenRole",
				AssumeRolePolicyDocument: types.Policy{Statement: &trustStmt},
			},
		}, nil)
	resources := store.NewMap[output.AWSResource]()

	facts := CollectStructuralFacts(gaad, resources)
	var count int
	for _, f := range facts {
		if f.Type == FactTrustRelationship && f.From == "arn:aws:iam::111111111111:role/OpenRole" && f.To == "*" {
			count++
		}
	}
	assert.Equal(t, 1, count, "wildcard trust principal '*' should produce exactly 1 trust_relationship fact, not duplicates")
}

func TestCollectStructuralFacts_MultiplePrincipalsInOneTrustStatement(t *testing.T) {
	trustStmt := types.PolicyStatementList{
		{
			Effect: "Allow",
			Principal: &types.Principal{
				AWS: &types.DynaString{
					"arn:aws:iam::222222222222:role/RoleA",
					"arn:aws:iam::333333333333:role/RoleB",
				},
			},
			Action:   &types.DynaString{"sts:AssumeRole"},
			Resource: &types.DynaString{"arn:aws:iam::111111111111:role/TrustedRole"},
		},
	}

	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil,
		[]types.RoleDetail{
			{
				Arn:                      "arn:aws:iam::111111111111:role/TrustedRole",
				RoleName:                 "TrustedRole",
				AssumeRolePolicyDocument: types.Policy{Statement: &trustStmt},
			},
		}, nil)
	resources := store.NewMap[output.AWSResource]()

	facts := CollectStructuralFacts(gaad, resources)
	trustFacts := map[string]bool{}
	for _, f := range facts {
		if f.Type == FactTrustRelationship && f.From == "arn:aws:iam::111111111111:role/TrustedRole" {
			trustFacts[f.To] = true
		}
	}
	assert.True(t, trustFacts["arn:aws:iam::222222222222:role/RoleA"], "should emit trust fact for RoleA")
	assert.True(t, trustFacts["arn:aws:iam::333333333333:role/RoleB"], "should emit trust fact for RoleB")
	assert.Len(t, trustFacts, 2, "should produce exactly 2 trust facts from one multi-principal statement")
}

func TestCollectStructuralFacts_DenyTrustStatementSkipped(t *testing.T) {
	trustStmt := types.PolicyStatementList{
		{
			Effect: "Deny",
			Principal: &types.Principal{
				AWS: &types.DynaString{"arn:aws:iam::222222222222:role/DeniedRole"},
			},
			Action:   &types.DynaString{"sts:AssumeRole"},
			Resource: &types.DynaString{"arn:aws:iam::111111111111:role/ProtectedRole"},
		},
	}

	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil,
		[]types.RoleDetail{
			{
				Arn:                      "arn:aws:iam::111111111111:role/ProtectedRole",
				RoleName:                 "ProtectedRole",
				AssumeRolePolicyDocument: types.Policy{Statement: &trustStmt},
			},
		}, nil)
	resources := store.NewMap[output.AWSResource]()

	facts := CollectStructuralFacts(gaad, resources)
	for _, f := range facts {
		if f.Type == FactTrustRelationship && f.From == "arn:aws:iam::111111111111:role/ProtectedRole" {
			t.Errorf("Deny trust statement should not produce trust_relationship fact, got To=%q", f.To)
		}
	}
}

func TestCollectStructuralFacts_GlueDevEndpointRole(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()
	endpointARN := "arn:aws:glue:us-east-1:111111111111:devEndpoint/my-endpoint"
	roleARN := "arn:aws:iam::111111111111:role/GlueDevRole"
	resources.Set(endpointARN, output.AWSResource{
		ResourceType: "AWS::Glue::DevEndpoint",
		ARN:          endpointARN,
		AccountRef:   "111111111111",
		Properties:   map[string]any{"RoleArn": roleARN},
	})

	facts := CollectStructuralFacts(gaad, resources)
	found := false
	for _, f := range facts {
		if f.Type == StructuralFactType("glue_endpoint_role") &&
			f.From == endpointARN &&
			f.To == roleARN {
			found = true
		}
	}
	assert.True(t, found, "should find glue_endpoint_role from dev endpoint ARN to role ARN")
}

func TestCollectStructuralFacts_NotebookLifecycleConfig(t *testing.T) {
	const account = "arn:aws-us-gov:sagemaker:us-gov-west-1:111111111111:"
	for name, want := range map[string][]StructuralFact{
		"setup": {{
			Type: "sagemaker_notebook_lifecycle_config", Confidence: 1.0,
			From: account + "notebook-instance/nb",
			To:   account + "notebook-instance-lifecycle-config/setup",
		}},
		"": nil,
	} {
		resources := store.NewMap[output.AWSResource]()
		resources.Set("nb", output.AWSResource{
			ResourceType: "AWS::SageMaker::NotebookInstance",
			ARN:          account + "notebook-instance/nb",
			Properties:   map[string]any{"NotebookInstanceLifecycleConfigName": name},
		})
		gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
		assert.Equal(t, want, CollectStructuralFacts(gaad, resources), name)
	}
}

func TestCollectStructuralFacts_SageMakerNotebookRole(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()
	notebookARN := "arn:aws:sagemaker:us-east-1:111111111111:notebook-instance/my-notebook"
	roleARN := "arn:aws:iam::111111111111:role/SageMakerNotebookRole"
	resources.Set(notebookARN, output.AWSResource{
		ResourceType: "AWS::SageMaker::NotebookInstance",
		ARN:          notebookARN,
		AccountRef:   "111111111111",
		Properties:   map[string]any{"RoleArn": roleARN},
	})

	facts := CollectStructuralFacts(gaad, resources)
	found := false
	for _, f := range facts {
		if f.Type == StructuralFactType("sagemaker_notebook_role") &&
			f.From == notebookARN &&
			f.To == roleARN {
			found = true
		}
	}
	assert.True(t, found, "should find sagemaker_notebook_role from notebook ARN to role ARN")
}

func TestCollectStructuralFacts_BedrockInterpreterRole(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()
	interpreterARN := "arn:aws:bedrock-agentcore:us-east-1:111111111111:code-interpreter-custom/my-interpreter"
	roleARN := "arn:aws:iam::111111111111:role/BedrockInterpreterRole"
	resources.Set(interpreterARN, output.AWSResource{
		ResourceType: "AWS::BedrockAgentCore::CodeInterpreter",
		ARN:          interpreterARN,
		AccountRef:   "111111111111",
		Properties:   map[string]any{"ExecutionRoleArn": roleARN},
	})

	facts := CollectStructuralFacts(gaad, resources)
	found := false
	for _, f := range facts {
		if f.Type == StructuralFactType("bedrock_interpreter_role") &&
			f.From == interpreterARN &&
			f.To == roleARN {
			found = true
		}
	}
	assert.True(t, found, "should find bedrock_interpreter_role from interpreter ARN to role ARN")
}

// A runtime that takes JWTs refuses IAM requests, and AWS refuses all requests
// to a runtime without MMDSv2.
func TestCollectStructuralFacts_BedrockRuntimeMustAcceptIAMRequests(t *testing.T) {
	for _, tc := range []struct {
		inboundAuth string
		mmdsv2      any
		want        int
	}{
		{"IAM", true, 1},
		{"", nil, 1}, // not collected
		{"JWT", true, 0},
		{"IAM", false, 0},
	} {
		resources := store.NewMap[output.AWSResource]()
		resources.Set("rt", output.AWSResource{
			ResourceType: "AWS::BedrockAgentCore::Runtime",
			ARN:          "rt",
			Properties:   map[string]any{"RoleArn": "arn:aws:iam::111111111111:role/R", "InboundAuth": tc.inboundAuth, "RequireMMDSV2": tc.mmdsv2},
		})
		gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
		assert.Len(t, CollectStructuralFacts(gaad, resources), tc.want, "%+v", tc)
	}
}

func TestCollectStructuralFacts_BedrockRuntimeEndpoint(t *testing.T) {
	resources := store.NewMap[output.AWSResource]()
	resources.Set("from", output.AWSResource{ResourceType: "AWS::BedrockAgentCore::RuntimeEndpoint", ARN: "from", Properties: map[string]any{"AgentRuntimeArn": "to"}})
	resources.Set("unknown", output.AWSResource{ResourceType: "AWS::BedrockAgentCore::RuntimeEndpoint", ARN: "unknown"})
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	assert.Equal(t, []StructuralFact{{Type: "bedrock_runtime_endpoint", From: "to", To: "from", Confidence: 1.0}}, CollectStructuralFacts(gaad, resources))
}

func TestCollectStructuralFacts_GlueNotebookBedrockWithoutRole(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()
	resources.Set("arn:aws:glue:us-east-1:111111111111:devEndpoint/empty", output.AWSResource{
		ResourceType: "AWS::Glue::DevEndpoint",
		ARN:          "arn:aws:glue:us-east-1:111111111111:devEndpoint/empty",
		AccountRef:   "111111111111",
		Properties:   map[string]any{"RoleArn": ""},
	})
	resources.Set("arn:aws:glue:us-east-1:111111111111:devEndpoint/missing", output.AWSResource{
		ResourceType: "AWS::Glue::DevEndpoint",
		ARN:          "arn:aws:glue:us-east-1:111111111111:devEndpoint/missing",
		AccountRef:   "111111111111",
	})
	resources.Set("arn:aws:sagemaker:us-east-1:111111111111:notebook-instance/empty", output.AWSResource{
		ResourceType: "AWS::SageMaker::NotebookInstance",
		ARN:          "arn:aws:sagemaker:us-east-1:111111111111:notebook-instance/empty",
		AccountRef:   "111111111111",
		Properties:   map[string]any{"RoleArn": ""},
	})
	resources.Set("arn:aws:sagemaker:us-east-1:111111111111:notebook-instance/missing", output.AWSResource{
		ResourceType: "AWS::SageMaker::NotebookInstance",
		ARN:          "arn:aws:sagemaker:us-east-1:111111111111:notebook-instance/missing",
		AccountRef:   "111111111111",
	})
	resources.Set("arn:aws:bedrock-agentcore:us-east-1:111111111111:code-interpreter-custom/empty", output.AWSResource{
		ResourceType: "AWS::BedrockAgentCore::CodeInterpreter",
		ARN:          "arn:aws:bedrock-agentcore:us-east-1:111111111111:code-interpreter-custom/empty",
		AccountRef:   "111111111111",
		Properties:   map[string]any{"ExecutionRoleArn": ""},
	})
	resources.Set("arn:aws:bedrock-agentcore:us-east-1:111111111111:code-interpreter-custom/missing", output.AWSResource{
		ResourceType: "AWS::BedrockAgentCore::CodeInterpreter",
		ARN:          "arn:aws:bedrock-agentcore:us-east-1:111111111111:code-interpreter-custom/missing",
		AccountRef:   "111111111111",
	})

	facts := CollectStructuralFacts(gaad, resources)
	for _, f := range facts {
		assert.NotEqual(t, StructuralFactType("glue_endpoint_role"), f.Type,
			"should not create glue_endpoint_role for DevEndpoint with empty/missing RoleArn")
		assert.NotEqual(t, StructuralFactType("sagemaker_notebook_role"), f.Type,
			"should not create sagemaker_notebook_role for NotebookInstance with empty/missing RoleArn")
		assert.NotEqual(t, StructuralFactType("bedrock_interpreter_role"), f.Type,
			"should not create bedrock_interpreter_role for CodeInterpreter with empty/missing ExecutionRoleArn")
	}
}

func TestCollectStructuralFacts_WildcardTrustPrincipal(t *testing.T) {
	// A role with "Principal": "*" in its trust policy should produce a
	// trust_relationship fact with To="*", not be silently dropped.
	wildcardTrustStmt := types.PolicyStatementList{
		{
			Effect: "Allow",
			Principal: &types.Principal{
				AWS: &types.DynaString{"*"},
			},
			Action:   &types.DynaString{"sts:AssumeRole"},
			Resource: &types.DynaString{"*"},
		},
	}
	wildcardTrustPolicy := types.Policy{Statement: &wildcardTrustStmt}

	gaad := types.NewAuthorizationAccountDetails(
		"111111111111",
		nil, nil,
		[]types.RoleDetail{
			{
				Arn:                      "arn:aws:iam::111111111111:role/OpenRole",
				RoleName:                 "OpenRole",
				AssumeRolePolicyDocument: wildcardTrustPolicy,
			},
		},
		nil,
	)

	facts := CollectStructuralFacts(gaad, newTestResources())

	var count int
	for _, f := range facts {
		if f.Type == FactTrustRelationship && f.From == "arn:aws:iam::111111111111:role/OpenRole" && f.To == "*" {
			count++
		}
	}
	assert.Equal(t, 1, count, "wildcard trust principal '*' should produce exactly 1 trust_relationship fact, not duplicates")
}

func TestCollectStructuralFacts_ServiceTrust(t *testing.T) {
	const roleARN = "arn:aws:iam::111111111111:role/R"
	condition := &types.Condition{"StringEquals": types.ConditionStatement{"aws:SourceAccount": types.DynaString{"111111111111"}}}
	statement := func(effect string, condition *types.Condition, services ...string) types.PolicyStatement {
		principals := types.DynaString(services)
		return types.PolicyStatement{
			Effect: effect, Condition: condition, Principal: &types.Principal{Service: &principals},
			Action: &types.DynaString{"sts:AssumeRole"},
		}
	}
	fact := func(service string, confidence float64) StructuralFact {
		return StructuralFact{Type: FactServiceTrust, From: roleARN, To: service, Confidence: confidence}
	}
	for name, tc := range map[string]struct {
		statements types.PolicyStatementList
		want       []StructuralFact
	}{
		"every service, once, in lower case": {
			types.PolicyStatementList{statement("Allow", nil, "Lambda.amazonaws.com", "ec2.amazonaws.com"), statement("Allow", nil, "lambda.amazonaws.com")},
			[]StructuralFact{fact("lambda.amazonaws.com", 1.0), fact("ec2.amazonaws.com", 1.0)},
		},
		"conditional allow is unconfirmed": {
			types.PolicyStatementList{statement("Allow", condition, "lambda.amazonaws.com")},
			[]StructuralFact{fact("lambda.amazonaws.com", 0.5)},
		},
		"unconditional allow wins over a conditional one": {
			types.PolicyStatementList{statement("Allow", condition, "lambda.amazonaws.com"), statement("Allow", nil, "lambda.amazonaws.com")},
			[]StructuralFact{fact("lambda.amazonaws.com", 1.0)},
		},
		"conditional deny is unconfirmed": {
			types.PolicyStatementList{statement("Allow", nil, "lambda.amazonaws.com"), statement("Deny", condition, "lambda.amazonaws.com")},
			[]StructuralFact{fact("lambda.amazonaws.com", 0.5)},
		},
		"deny removes only its service": {
			types.PolicyStatementList{statement("Allow", nil, "lambda.amazonaws.com", "ec2.amazonaws.com"), statement("Deny", nil, "lambda.amazonaws.com")},
			[]StructuralFact{fact("ec2.amazonaws.com", 1.0)},
		},
	} {
		t.Run(name, func(t *testing.T) {
			gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
				Arn: roleARN, RoleName: "R", AssumeRolePolicyDocument: types.Policy{Statement: &tc.statements},
			}}, nil)
			assert.Equal(t, tc.want, CollectStructuralFacts(gaad, store.NewMap[output.AWSResource]()))
		})
	}
}

func TestCollectStructuralFacts_LoginProfileState(t *testing.T) {
	const prefix = "arn:aws:iam::111111111111:user/"
	yes, no := true, false
	gaad := types.NewAuthorizationAccountDetails("111111111111", []types.UserDetail{
		{Arn: prefix + "with", UserName: "with", HasLoginProfile: &yes},
		{Arn: prefix + "without", UserName: "without", HasLoginProfile: &no},
		{Arn: prefix + "unknown", UserName: "unknown"}, // the lookup failed
	}, nil, nil, nil)

	assert.ElementsMatch(t, []StructuralFact{
		{Type: FactUserWithLoginProfile, From: prefix + "with", To: prefix + "with", Confidence: 1.0},
		{Type: FactUserWithoutLoginProfile, From: prefix + "without", To: prefix + "without", Confidence: 1.0},
	}, CollectStructuralFacts(gaad, store.NewMap[output.AWSResource]()))
}

func TestCollectStructuralFacts_CodeDeployTargets(t *testing.T) {
	for _, tc := range []struct {
		instances  any // a replayed snapshot holds []any, a live scan []string
		deployed   any
		confidence float64
	}{
		{[]string{"i-1", "i-2"}, true, 1},
		{[]any{"i-1", "i-2"}, true, 1},
		{[]string{"i-1", "i-2"}, false, 0.5}, // the agent may be missing
		{[]string{"i-1", "i-2"}, nil, 0.5},
	} {
		resources := store.NewMap[output.AWSResource]()
		resources.Set("group", output.AWSResource{
			ResourceType: "AWS::CodeDeploy::DeploymentGroup",
			ARN:          "group",
			Properties:   map[string]any{"TargetInstances": tc.instances, "HasSuccessfulDeployment": tc.deployed, "TargetInstancesNotRunning": []any{"i-3"}},
		})
		gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
		assert.Equal(t, []StructuralFact{
			{Type: "codedeploy_deployment_target", From: "group", To: "i-1", Confidence: tc.confidence},
			{Type: "codedeploy_deployment_target", From: "group", To: "i-2", Confidence: tc.confidence},
			{Type: "codedeploy_deployment_target", From: "group", To: "i-3", Confidence: 0.5}, // only if it is started
		}, CollectStructuralFacts(gaad, resources))
	}
}

func TestCollectStructuralFacts_GlueJobTriggers(t *testing.T) {
	for _, tc := range []struct {
		active any
		want   []StructuralFact
	}{
		{true, []StructuralFact{{Type: "glue_job_with_active_trigger", From: "job", To: "job", Confidence: 1.0}}},
		{false, []StructuralFact{{Type: "glue_job_without_active_trigger", From: "job", To: "job", Confidence: 1.0}}},
		{nil, nil}, // the triggers could not be listed
	} {
		resources := store.NewMap[output.AWSResource]()
		resources.Set("job", output.AWSResource{ResourceType: "AWS::Glue::Job", ARN: "job", Properties: map[string]any{"HasActiveTrigger": tc.active}})
		gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
		assert.Equal(t, tc.want, CollectStructuralFacts(gaad, resources))
	}
}
