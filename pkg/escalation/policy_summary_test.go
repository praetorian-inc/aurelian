package escalation

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam/orgpolicies"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCollectPolicySummary_UserWithManagedAndInline(t *testing.T) {
	gaad := newTestGAAD()
	resources := store.NewMap[output.AWSResource]()

	entries := CollectPolicySummary(PolicySummaryInput{GAAD: gaad, Resources: resources})

	byPrincipal := make(map[string]PolicySummaryEntry)
	for _, e := range entries {
		byPrincipal[e.Principal] = e
	}

	// Dev user should have statements from managed policy (ReadOnly)
	dev, ok := byPrincipal["arn:aws:iam::111111111111:user/Dev"]
	require.True(t, ok)
	require.NotEmpty(t, dev.EffectiveStatements)

	// Check that s3:Get* and s3:List* are present from the managed policy
	actions := make(map[string]bool)
	for _, s := range dev.EffectiveStatements {
		actions[s.Action] = true
	}
	assert.True(t, actions["s3:Get*"], "should have s3:Get*")
	assert.True(t, actions["s3:List*"], "should have s3:List*")
}

func TestCollectPolicySummary_RoleWithInlineAdmin(t *testing.T) {
	gaad := newTestGAAD()
	resources := store.NewMap[output.AWSResource]()

	entries := CollectPolicySummary(PolicySummaryInput{GAAD: gaad, Resources: resources})

	byPrincipal := make(map[string]PolicySummaryEntry)
	for _, e := range entries {
		byPrincipal[e.Principal] = e
	}

	// Admin role should have * : *
	admin, ok := byPrincipal["arn:aws:iam::111111111111:role/Admin"]
	require.True(t, ok)
	require.NotEmpty(t, admin.EffectiveStatements)

	found := false
	for _, s := range admin.EffectiveStatements {
		if s.Effect == "Allow" && s.Action == "*" && s.Resource == "*" {
			found = true
			assert.Contains(t, s.Source, "inline:Admin/AdminAccess")
		}
	}
	assert.True(t, found, "admin role should have Allow *:*")
}

// The entries of a NotAction belong together: separate statements would each
// cover the actions that another entry excludes.
func TestFlattenStatements_NotAction(t *testing.T) {
	for _, effect := range []string{"Allow", "Deny"} {
		result := flattenStatements(&types.PolicyStatementList{{
			Effect:    effect,
			NotAction: &types.DynaString{"iam:*", "organizations:*"},
			Resource:  &types.DynaString{"a", "b"},
		}}, "test")
		assert.Equal(t, []PolicyStatement{
			{Effect: effect, Action: "*", NotActions: []string{"iam:*", "organizations:*"}, Resource: "a", Source: "test"},
			{Effect: effect, Action: "*", NotActions: []string{"iam:*", "organizations:*"}, Resource: "b", Source: "test"},
		}, result)
	}
}

func TestIndexResourcePolicyGrants_NotAction(t *testing.T) {
	const user = "arn:aws:iam::111111111111:user/dev"
	resources := store.NewMap[output.AWSResource]()
	resources.Set("queue", output.AWSResource{ARN: "queue", ResourcePolicy: &types.Policy{Statement: &types.PolicyStatementList{{
		Effect:    "Allow",
		Principal: &types.Principal{AWS: &types.DynaString{user}},
		NotAction: &types.DynaString{"sqs:DeleteQueue", "sqs:SetQueueAttributes"},
		Resource:  &types.DynaString{"queue"},
	}}}})
	assert.Equal(t, map[string][]PolicyStatement{user: {{
		Effect: "Allow", Action: "*", NotActions: []string{"sqs:DeleteQueue", "sqs:SetQueueAttributes"},
		Resource: "queue", Source: "resource_policy:queue",
	}}}, indexResourcePolicyGrants(resources))
}

func TestFlattenStatements_NotResource_DenyDropped(t *testing.T) {
	// Deny+NotResource is dropped entirely because the solver cannot model
	// inverse resource matching. Replacing with "*" would over-deny and create
	// false negatives. Dropping the deny under-denies, which is conservative-safe.
	stmts := types.PolicyStatementList{
		{
			Effect:      "Deny",
			Action:      &types.DynaString{"s3:*"},
			NotResource: &types.DynaString{"arn:aws:s3:::my-bucket"},
		},
	}

	result := flattenStatements(&stmts, "test")
	require.Len(t, result, 0, "Deny+NotResource should be dropped entirely")
}

func TestFlattenStatements_NotResource_Allow(t *testing.T) {
	// Allow+NotResource should also be treated as wildcard resource.
	stmts := types.PolicyStatementList{
		{
			Effect:      "Allow",
			Action:      &types.DynaString{"iam:PassRole"},
			NotResource: &types.DynaString{"arn:aws:iam::111111111111:role/restricted"},
		},
	}

	result := flattenStatements(&stmts, "test")
	require.Len(t, result, 1)
	assert.Equal(t, "*", result[0].Resource, "Allow+NotResource should be treated as wildcard")
	assert.Equal(t, "Allow", result[0].Effect)
}

func TestFlattenStatements_NotResource_DenyMultipleDropped(t *testing.T) {
	// Deny with multiple NotResource entries should also be dropped.
	stmts := types.PolicyStatementList{
		{
			Effect:      "Deny",
			Action:      &types.DynaString{"s3:DeleteObject"},
			NotResource: &types.DynaString{"arn:aws:s3:::bucket-a/*", "arn:aws:s3:::bucket-b/*"},
		},
	}

	result := flattenStatements(&stmts, "test")
	require.Len(t, result, 0, "Deny+NotResource should be dropped entirely")
}

func TestCollectPolicySummary_IdentityDenyWithNotResource(t *testing.T) {
	// The Deny leaves the approved role usable, so it must not become a Deny on "*".
	allow := types.PolicyStatement{Effect: "Allow", Action: &types.DynaString{"iam:PassRole"}, Resource: &types.DynaString{"*"}}
	deny := types.PolicyStatement{Effect: "Deny", Action: &types.DynaString{"iam:PassRole"}, NotResource: &types.DynaString{"arn:aws:iam::111111111111:role/approved"}}
	policies := []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: &types.PolicyStatementList{allow, deny}}}}
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)

	for kind, stmts := range map[string][]PolicyStatement{
		"user":  collectUserEffectiveStatements(types.UserDetail{UserName: "dev", UserPolicyList: policies}, gaad, nil),
		"role":  collectRoleEffectiveStatements(types.RoleDetail{RoleName: "dev", RolePolicyList: policies}, gaad),
		"group": collectGroupEffectiveStatements(types.GroupDetail{GroupName: "dev", GroupPolicyList: policies}, gaad),
	} {
		if assert.Len(t, stmts, 1, kind) {
			assert.Equal(t, "Allow", stmts[0].Effect, kind)
		}
	}
}

func TestFlattenStatements_MultipleActionsAndResources(t *testing.T) {
	stmts := types.PolicyStatementList{
		{
			Effect:   "Allow",
			Action:   &types.DynaString{"s3:GetObject", "s3:PutObject"},
			Resource: &types.DynaString{"arn:aws:s3:::bucket-a/*", "arn:aws:s3:::bucket-b/*"},
		},
	}

	result := flattenStatements(&stmts, "test")
	// 2 actions × 2 resources = 4 statements
	assert.Len(t, result, 4)
}

func TestConvertConditions(t *testing.T) {
	cond := &types.Condition{
		"StringEquals": types.ConditionStatement{
			"aws:RequestedRegion": types.DynaString{"us-east-1", "us-west-2"},
		},
		"IpAddress": types.ConditionStatement{
			"aws:SourceIp": types.DynaString{"10.0.0.0/8"},
		},
	}

	result := convertConditions(cond)
	require.Len(t, result, 2)

	byOp := make(map[string]Condition)
	for _, c := range result {
		byOp[c.Operator] = c
	}

	assert.Equal(t, "aws:RequestedRegion", byOp["StringEquals"].Key)
	assert.Equal(t, []string{"us-east-1", "us-west-2"}, byOp["StringEquals"].Values)
	assert.Equal(t, "aws:SourceIp", byOp["IpAddress"].Key)
}

func TestConvertConditions_DeterministicOperatorKeyOrder(t *testing.T) {
	cond := &types.Condition{
		"StringEquals": types.ConditionStatement{
			"aws:SourceVpc":       types.DynaString{"vpc-2"},
			"aws:RequestedRegion": types.DynaString{"us-east-1"},
		},
		"IpAddress": types.ConditionStatement{
			"aws:SourceIp": types.DynaString{"10.0.0.0/8"},
		},
	}
	want := []string{"IpAddress/aws:SourceIp", "StringEquals/aws:RequestedRegion", "StringEquals/aws:SourceVpc"}
	for i := 0; i < 50; i++ {
		var got []string
		for _, condition := range convertConditions(cond) {
			got = append(got, condition.Operator+"/"+condition.Key)
		}
		assert.Equal(t, want, got)
	}
}

func TestConvertConditions_Nil(t *testing.T) {
	result := convertConditions(nil)
	assert.Nil(t, result)
}

func TestCollectPolicySummary_PrincipalWithNoPolicies(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111",
		[]types.UserDetail{
			{Arn: "arn:aws:iam::111111111111:user/NoPolicies", UserName: "NoPolicies"},
		}, nil, nil, nil)
	resources := store.NewMap[output.AWSResource]()

	entries := CollectPolicySummary(PolicySummaryInput{GAAD: gaad, Resources: resources})
	// Principal with no policies should still get an entry (explicit coverage)
	require.Len(t, entries, 1)
	assert.Equal(t, "arn:aws:iam::111111111111:user/NoPolicies", entries[0].Principal)
	assert.Empty(t, entries[0].EffectiveStatements)

	// Spec requires [] not null in JSON
	data, err := json.Marshal(entries[0])
	require.NoError(t, err)
	assert.Contains(t, string(data), `"effective_statements":[]`,
		"empty statements must serialize as [] not null")
}

func TestCollectPolicySummary_ResourcePolicyGrants(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111",
		nil, nil,
		[]types.RoleDetail{
			{Arn: "arn:aws:iam::111111111111:role/S3Consumer", RoleName: "S3Consumer"},
		}, nil)

	resources := store.NewMap[output.AWSResource]()
	resources.Set("arn:aws:s3:::shared-bucket", output.AWSResource{
		ResourceType: "AWS::S3::Bucket",
		ARN:          "arn:aws:s3:::shared-bucket",
		AccountRef:   "111111111111",
		ResourcePolicy: &types.Policy{
			Statement: &types.PolicyStatementList{
				{
					Effect: "Allow",
					Principal: &types.Principal{
						AWS: &types.DynaString{"arn:aws:iam::111111111111:role/S3Consumer"},
					},
					Action:   &types.DynaString{"s3:GetObject"},
					Resource: &types.DynaString{"arn:aws:s3:::shared-bucket/*"},
				},
			},
		},
	})

	entries := CollectPolicySummary(PolicySummaryInput{GAAD: gaad, Resources: resources})

	byPrincipal := make(map[string]PolicySummaryEntry)
	for _, e := range entries {
		byPrincipal[e.Principal] = e
	}

	// S3Consumer role should get the resource-policy grant even though it has no identity policies
	consumer, ok := byPrincipal["arn:aws:iam::111111111111:role/S3Consumer"]
	require.True(t, ok, "S3Consumer should appear in policy summary from resource policy")

	found := false
	for _, s := range consumer.EffectiveStatements {
		if s.Action == "s3:GetObject" && s.Source == "resource_policy:arn:aws:s3:::shared-bucket" {
			found = true
		}
	}
	assert.True(t, found, "should include s3:GetObject from resource policy")
}

func TestCollectPolicySummary_GroupWithPolicies(t *testing.T) {
	adminStmt := types.PolicyStatementList{
		{Effect: "Allow", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}},
	}
	adminPolicy := types.Policy{Statement: &adminStmt}

	gaad := types.NewAuthorizationAccountDetails("111111111111",
		nil, // no users
		[]types.GroupDetail{
			{
				Arn:       "arn:aws:iam::111111111111:group/Admins",
				GroupName: "Admins",
				AttachedManagedPolicies: []types.ManagedPolicy{
					{PolicyName: "Admin", PolicyArn: "arn:aws:iam::aws:policy/AdministratorAccess"},
				},
			},
		},
		nil, // no roles
		[]types.ManagedPolicyDetail{
			{
				Arn:        "arn:aws:iam::aws:policy/AdministratorAccess",
				PolicyName: "AdministratorAccess",
				PolicyVersionList: []types.PolicyVersion{
					{VersionId: "v1", IsDefaultVersion: true, Document: adminPolicy},
				},
			},
		},
	)
	resources := store.NewMap[output.AWSResource]()

	entries := CollectPolicySummary(PolicySummaryInput{GAAD: gaad, Resources: resources})

	require.Len(t, entries, 1)
	assert.Equal(t, "arn:aws:iam::111111111111:group/Admins", entries[0].Principal)
	require.NotEmpty(t, entries[0].EffectiveStatements)

	found := false
	for _, s := range entries[0].EffectiveStatements {
		if s.Effect == "Allow" && s.Action == "*" && s.Resource == "*" {
			found = true
		}
	}
	assert.True(t, found, "group should have Allow *:* from managed policy")
}

func TestOriginToSource_Labels(t *testing.T) {
	// Build a GAAD with a user in a group, both having inline + managed policies.
	groupInlineStmt := types.PolicyStatementList{
		{Effect: "Allow", Action: &types.DynaString{"ec2:Describe*"}, Resource: &types.DynaString{"*"}},
	}
	userInlineStmt := types.PolicyStatementList{
		{Effect: "Deny", Action: &types.DynaString{"iam:*"}, Resource: &types.DynaString{"*"}},
	}
	roleInlineStmt := types.PolicyStatementList{
		{Effect: "Allow", Action: &types.DynaString{"logs:PutLogEvents"}, Resource: &types.DynaString{"*"}},
	}
	managedStmt := types.PolicyStatementList{
		{Effect: "Allow", Action: &types.DynaString{"s3:GetObject"}, Resource: &types.DynaString{"*"}},
	}
	managedArn := "arn:aws:iam::111111111111:policy/ReadOnly"

	gaad := types.NewAuthorizationAccountDetails("111111111111",
		[]types.UserDetail{{
			Arn:      "arn:aws:iam::111111111111:user/alice",
			UserName: "alice",
			UserPolicyList: []types.InlinePolicy{
				{PolicyName: "user-pol", PolicyDocument: types.Policy{Statement: &userInlineStmt}},
			},
			AttachedManagedPolicies: []types.ManagedPolicy{
				{PolicyName: "ReadOnly", PolicyArn: managedArn},
			},
			GroupList: []string{"devs"},
		}},
		[]types.GroupDetail{{
			Arn:       "arn:aws:iam::111111111111:group/devs",
			GroupName: "devs",
			GroupPolicyList: []types.InlinePolicy{
				{PolicyName: "grp-pol", PolicyDocument: types.Policy{Statement: &groupInlineStmt}},
			},
			AttachedManagedPolicies: []types.ManagedPolicy{
				{PolicyName: "ReadOnly", PolicyArn: managedArn},
			},
		}},
		[]types.RoleDetail{{
			Arn:      "arn:aws:iam::111111111111:role/lambda",
			RoleName: "lambda",
			RolePolicyList: []types.InlinePolicy{
				{PolicyName: "role-pol", PolicyDocument: types.Policy{Statement: &roleInlineStmt}},
			},
			AttachedManagedPolicies: []types.ManagedPolicy{
				{PolicyName: "ReadOnly", PolicyArn: managedArn},
			},
		}},
		[]types.ManagedPolicyDetail{{
			Arn:        managedArn,
			PolicyName: "ReadOnly",
			PolicyVersionList: []types.PolicyVersion{
				{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: &managedStmt}},
			},
		}},
	)
	resources := store.NewMap[output.AWSResource]()
	entries := CollectPolicySummary(PolicySummaryInput{GAAD: gaad, Resources: resources})

	byPrincipal := make(map[string]PolicySummaryEntry)
	for _, e := range entries {
		byPrincipal[e.Principal] = e
	}

	sources := func(e PolicySummaryEntry) map[string]bool {
		m := make(map[string]bool)
		for _, s := range e.EffectiveStatements {
			m[s.Source] = true
		}
		return m
	}

	// User: inline → inline:<user>/<pol>, managed → managed:<arn>,
	//        group inline → group-inline:<group>/<pol>, group managed → managed:<arn>
	userEntry := byPrincipal["arn:aws:iam::111111111111:user/alice"]
	userSources := sources(userEntry)
	assert.True(t, userSources["inline:alice/user-pol"], "user inline source")
	assert.True(t, userSources["managed:"+managedArn], "user managed source")
	assert.True(t, userSources["group-inline:devs/grp-pol"],
		"group inline policies reached via user walk use group-inline: prefix")

	// Role: inline → inline:<role>/<pol>, managed → managed:<arn>
	roleEntry := byPrincipal["arn:aws:iam::111111111111:role/lambda"]
	roleSources := sources(roleEntry)
	assert.True(t, roleSources["inline:lambda/role-pol"], "role inline source")
	assert.True(t, roleSources["managed:"+managedArn], "role managed source")

	// Group: inline → group-inline:<group>/<pol>, managed → managed:<arn>
	groupEntry := byPrincipal["arn:aws:iam::111111111111:group/devs"]
	groupSources := sources(groupEntry)
	assert.True(t, groupSources["group-inline:devs/grp-pol"], "group inline source")
	assert.True(t, groupSources["managed:"+managedArn], "group managed source")
}

func TestCollectPolicySummary_SCPIntegration(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("111111111111",
		nil,
		nil,
		[]types.RoleDetail{
			{Arn: "arn:aws:iam::111111111111:role/TestRole", RoleName: "TestRole"},
		},
		nil,
	)

	// Create org policies with an SCP.
	scpStmt := types.PolicyStatementList{
		{Effect: "Deny", Action: &types.DynaString{"s3:DeleteBucket"}, Resource: &types.DynaString{"*"}},
	}
	scpArn := "arn:aws:organizations::111111111111:policy/scp-deny-delete"
	op := &orgpolicies.OrgPolicies{
		SCPs: []orgpolicies.PolicyData{{
			PolicySummary: orgpolicies.PolicySummaryRef{Arn: &scpArn},
			PolicyContent: types.Policy{Statement: &scpStmt},
		}},
		Targets: []orgpolicies.OrgPolicyTarget{{
			Account: &orgpolicies.Account{ID: "111111111111"},
			SCPs:    orgpolicies.OrgPolicyTargetPolicies{DirectPolicies: []string{scpArn}},
		}},
	}
	resources := store.NewMap[output.AWSResource]()

	entries := CollectPolicySummary(PolicySummaryInput{
		GAAD:        gaad,
		OrgPolicies: op,
		Resources:   resources,
	})

	require.Len(t, entries, 1)
	found := false
	for _, s := range entries[0].EffectiveStatements {
		if s.Effect == "Deny" && s.Action == "s3:DeleteBucket" && s.Source == "scp:111111111111" {
			found = true
		}
	}
	assert.True(t, found, "should include SCP deny statement with its level as source")
}

// AWS requires an Allow at every level of the organization, so each level keeps
// its own source.
func TestCollectPolicySummary_SCPLevels(t *testing.T) {
	const account, roleARN = "111111111111", "arn:aws:iam::111111111111:role/R"
	policy := func(name string, targets []string, statements ...types.PolicyStatement) orgpolicies.PolicyData {
		policyARN := "arn:aws:organizations::222222222222:policy/" + name
		list := types.PolicyStatementList(statements)
		data := orgpolicies.PolicyData{
			PolicySummary: orgpolicies.PolicySummaryRef{Arn: &policyARN},
			PolicyContent: types.Policy{Statement: &list},
		}
		for _, id := range targets {
			data.Targets = append(data.Targets, orgpolicies.PolicyTarget{TargetID: id})
		}
		return data
	}
	statement := func(effect, action string) types.PolicyStatement {
		return types.PolicyStatement{Effect: effect, Action: &types.DynaString{action}, Resource: &types.DynaString{"*"}}
	}
	hierarchy := &orgpolicies.OrgUnit{ID: "r-root", Children: []orgpolicies.OrgUnit{
		{ID: "ou-none", Children: []orgpolicies.OrgUnit{
			{ID: "ou-s3", Accounts: []orgpolicies.Account{{ID: account}}},
			{ID: "ou-other"},
		}},
	}}
	entries := CollectPolicySummary(PolicySummaryInput{
		GAAD: types.NewAuthorizationAccountDetails(account, nil, nil, []types.RoleDetail{{Arn: roleARN, RoleName: "R"}}, nil),
		OrgPolicies: orgpolicies.BuildOrgPoliciesFromHierarchy(hierarchy, []orgpolicies.PolicyData{
			policy("full", []string{"r-root", account}, statement("Allow", "*")),
			policy("s3", []string{"ou-s3"}, statement("Allow", "s3:*")),
			policy("deny", []string{"ou-s3"}, statement("Deny", "s3:DeleteBucket")),
			policy("other", []string{"ou-other"}, statement("Deny", "*")),
		}, nil),
		Resources: store.NewMap[output.AWSResource](),
	})

	require.Len(t, entries, 1)
	assert.Equal(t, []PolicyStatement{
		{Effect: "Allow", Action: "*", Resource: "*", Source: "scp:111111111111"},
		{Effect: "Allow", Action: "*", Resource: "*", Source: "scp:r-root"},
		{Effect: "Allow", Action: "s3:*", Resource: "*", Source: "scp:ou-s3"},
		{Effect: "Deny", Action: "s3:DeleteBucket", Resource: "*", Source: "scp:ou-s3"},
	}, entries[0].EffectiveStatements)
}

// A level with an SCP that could not be read keeps its Denies, but must not rule
// anything out by a missing Allow. The solver requires an Allow in every source
// that starts with "scp:".
func TestCollectPolicySummary_SCPsDoNotApplyToServiceLinkedRoles(t *testing.T) {
	const (
		account    = "111111111111"
		linkedRole = "arn:aws:iam::111111111111:role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS"
		// Customers can create roles under service-role/, so SCPs do apply to them.
		serviceRole = "arn:aws:iam::111111111111:role/service-role/R"
	)
	scpARN := "arn:aws:organizations::222222222222:policy/deny"
	deny := types.PolicyStatementList{{Effect: "Deny", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}}}
	grant := []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: &types.PolicyStatementList{
		{Effect: "Allow", Action: &types.DynaString{"ec2:*"}, Resource: &types.DynaString{"*"}},
	}}}}
	entries := CollectPolicySummary(PolicySummaryInput{
		GAAD: types.NewAuthorizationAccountDetails(account, nil, nil, []types.RoleDetail{
			{Arn: linkedRole, RoleName: "AWSServiceRoleForECS", RolePolicyList: grant},
			{Arn: serviceRole, RoleName: "R"},
		}, nil),
		OrgPolicies: orgpolicies.BuildOrgPoliciesFromHierarchy(
			&orgpolicies.OrgUnit{ID: "r-1", Accounts: []orgpolicies.Account{{ID: account}}},
			[]orgpolicies.PolicyData{{
				PolicySummary: orgpolicies.PolicySummaryRef{Arn: &scpARN}, PolicyContent: types.Policy{Statement: &deny},
				Targets: []orgpolicies.PolicyTarget{{TargetID: "r-1"}},
			}}, nil),
		Resources: store.NewMap[output.AWSResource](),
	})

	got := map[string][]PolicyStatement{}
	for _, entry := range entries {
		got[entry.Principal] = entry.EffectiveStatements
	}
	assert.Equal(t, map[string][]PolicyStatement{
		linkedRole:  {{Effect: "Allow", Action: "ec2:*", Resource: "*", Source: "inline:AWSServiceRoleForECS/p"}},
		serviceRole: {{Effect: "Deny", Action: "*", Resource: "*", Source: "scp:r-1"}},
	}, got)
}

func TestAssemble_UnreadSCPLevel(t *testing.T) {
	const account = "111111111111"
	full, s3, unread := "arn:full", "arn:s3", "arn:unread"
	allow := types.PolicyStatementList{{Effect: "Allow", Action: &types.DynaString{"*"}, Resource: &types.DynaString{"*"}}}
	narrow := types.PolicyStatementList{
		{Effect: "Allow", Action: &types.DynaString{"s3:*"}, Resource: &types.DynaString{"*"}},
		{Effect: "Deny", Action: &types.DynaString{"s3:DeleteBucket"}, Resource: &types.DynaString{"*"}},
	}
	policy := func(arn *string, target string, statements *types.PolicyStatementList) orgpolicies.PolicyData {
		return orgpolicies.PolicyData{
			PolicySummary: orgpolicies.PolicySummaryRef{Arn: arn}, PolicyContent: types.Policy{Statement: statements},
			Targets: []orgpolicies.PolicyTarget{{TargetID: target}}, ContentUnread: statements == nil,
		}
	}
	policies := orgpolicies.BuildOrgPoliciesFromHierarchy(
		&orgpolicies.OrgUnit{ID: "r-1", Accounts: []orgpolicies.Account{{ID: account}}},
		[]orgpolicies.PolicyData{policy(&full, account, &allow), policy(&s3, "r-1", &narrow), policy(&unread, "r-1", nil)}, nil)
	assemble := func() []PolicyStatement {
		m, err := Assemble(AssembleInput{
			GAAD:        types.NewAuthorizationAccountDetails(account, nil, nil, []types.RoleDetail{{Arn: "arn:aws:iam::111111111111:role/R", RoleName: "R"}}, nil),
			OrgPolicies: policies, Resources: store.NewMap[output.AWSResource](),
		})
		require.NoError(t, err)
		return m.PermissionSource.Entries[0].EffectiveStatements
	}

	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(previous)

	assert.Equal(t, []PolicyStatement{
		{Effect: "Allow", Action: "*", Resource: "*", Source: "scp:" + account},
		{Effect: "Deny", Action: "s3:DeleteBucket", Resource: "*", Source: "unread_scp:r-1"},
	}, assemble())
	assert.Contains(t, log.String(), "level=r-1 unread=[arn:unread]")

	policies.ManagementAccountID = account
	log.Reset()
	assert.Empty(t, assemble(), "SCPs never apply to the management account")
	assert.Empty(t, log.String())
}

func TestCollectPolicySummary_TrustPolicyGrants(t *testing.T) {
	const (
		account = "arn:aws:iam::111111111111:"
		user    = account + "user/dev"
		caller  = account + "role/caller"
		target  = account + "role/target"
	)
	statement := func(effect, action, principal string, condition *types.Condition) types.PolicyStatement {
		return types.PolicyStatement{
			Effect: effect, Action: &types.DynaString{action}, Condition: condition,
			Principal: &types.Principal{AWS: &types.DynaString{principal}},
		}
	}
	mfa := &types.Condition{"Bool": {"aws:MultiFactorAuthPresent": {"true"}}}
	allow := statement("Allow", "sts:AssumeRole", user, nil)
	tests := []struct {
		name, principal string
		trust           types.PolicyStatementList
		granted         bool
		conditions      []Condition
	}{
		{"names the user", user, types.PolicyStatementList{allow}, true, nil},
		{"names a role", caller, types.PolicyStatementList{statement("Allow", "sts:*", caller, nil)}, true, nil},
		{"action pattern", user, types.PolicyStatementList{statement("Allow", "sts:Assume*", user, nil)}, true, nil},
		{"denied by an action pattern", user, types.PolicyStatementList{allow, statement("Deny", "sts:Assume*", user, nil)}, false, nil},
		{"condition is kept", user, types.PolicyStatementList{statement("Allow", "sts:AssumeRole", user, mfa)}, true,
			[]Condition{{Key: "aws:MultiFactorAuthPresent", Operator: "Bool", Values: []string{"true"}}}},
		{"names another user", user, types.PolicyStatementList{statement("Allow", "sts:AssumeRole", account+"user/other", nil)}, false, nil},
		{"trusts the account", user, types.PolicyStatementList{statement("Allow", "sts:AssumeRole", account+"root", nil)}, false, nil},
		{"trusts everyone", user, types.PolicyStatementList{statement("Allow", "sts:AssumeRole", "*", nil)}, false, nil},
		{"other action", user, types.PolicyStatementList{statement("Allow", "sts:TagSession", user, nil)}, false, nil},
		{"user is denied", user, types.PolicyStatementList{allow, statement("Deny", "sts:AssumeRole", user, nil)}, false, nil},
		{"account is denied", user, types.PolicyStatementList{allow, statement("Deny", "sts:*", "111111111111", nil)}, false, nil},
		{"everyone is denied", user, types.PolicyStatementList{allow, statement("Deny", "*", "*", nil)}, false, nil},
		{"denied under a condition", user, types.PolicyStatementList{allow, statement("Deny", "sts:AssumeRole", user, mfa)}, true, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gaad := types.NewAuthorizationAccountDetails("111111111111",
				[]types.UserDetail{{Arn: user, UserName: "dev"}}, nil,
				[]types.RoleDetail{
					{Arn: caller, RoleName: "caller"},
					{Arn: target, RoleName: "target", AssumeRolePolicyDocument: types.Policy{Statement: &tt.trust}},
				}, nil)
			want := map[string][]PolicyStatement{user: {}, caller: {}, target: {}}
			if tt.granted {
				want[tt.principal] = []PolicyStatement{{
					Effect: "Allow", Action: "sts:AssumeRole", Resource: target,
					Source: "resource_policy:" + target, Conditions: tt.conditions,
				}}
			}
			got := map[string][]PolicyStatement{}
			for _, e := range CollectPolicySummary(PolicySummaryInput{GAAD: gaad, Resources: store.NewMap[output.AWSResource]()}) {
				got[e.Principal] = e.EffectiveStatements
			}
			assert.Equal(t, want, got)
		})
	}

	t.Run("another account needs its own policy", func(t *testing.T) {
		gaad := types.NewAuthorizationAccountDetails("222222222222",
			[]types.UserDetail{{Arn: user, UserName: "dev"}}, nil,
			[]types.RoleDetail{{Arn: "arn:aws:iam::222222222222:role/target", RoleName: "target",
				AssumeRolePolicyDocument: types.Policy{Statement: &types.PolicyStatementList{allow}}}}, nil)
		for _, e := range CollectPolicySummary(PolicySummaryInput{GAAD: gaad, Resources: store.NewMap[output.AWSResource]()}) {
			assert.Empty(t, e.EffectiveStatements, e.Principal)
		}
	})
}
