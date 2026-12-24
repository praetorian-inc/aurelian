package escalation

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/require"
)

const (
	planAccount    = "arn:aws:iam::111111111111:"
	planAttacker   = planAccount + "user/attacker"
	planEmptyDoc   = `{"Statement":[]}`
	planAdminDoc   = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	planReadDoc    = `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
	planEC2Trust   = `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"ec2.amazonaws.com"}}]}`
	unknownPlanned = "\x00unknown"
)

// planResource is one planned resource. A value of unknownPlanned is left out
// of the planned values, as Terraform does; refs is its configuration.
type planResource struct {
	address string
	values  map[string]any
	refs    map[string][]string
}

func snapshotFromPlan(t *testing.T, outputs map[string]any, resources ...planResource) *CollectionSnapshot {
	t.Helper()
	var planned, configured []map[string]any
	for _, r := range resources {
		values := map[string]any{}
		for key, value := range r.values {
			if value != unknownPlanned {
				values[key] = value
			}
		}
		expressions := map[string]any{}
		for field, references := range r.refs {
			expressions[field] = map[string]any{"references": references}
		}
		resourceType, _, _ := strings.Cut(r.address, ".")
		planned = append(planned, map[string]any{"address": r.address, "type": resourceType, "values": values})
		configured = append(configured, map[string]any{"address": r.address, "expressions": expressions})
	}
	data, err := json.Marshal(map[string]any{
		"format_version": "1.2",
		"planned_values": map[string]any{"root_module": map[string]any{"resources": planned}, "outputs": outputs},
		"configuration":  map[string]any{"root_module": map[string]any{"resources": configured}},
	})
	require.NoError(t, err)
	snapshot, err := CollectionSnapshotFromTerraformPlan(data, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	return snapshot
}

func planUser(name string) planResource {
	return planResource{address: "aws_iam_user." + name, values: map[string]any{"name": name}}
}

func planPolicy(name, document string) planResource {
	return planResource{address: "aws_iam_policy." + name, values: map[string]any{"name": name, "policy": document}}
}

func requireUnknown(t *testing.T, snapshot *CollectionSnapshot, field string) {
	t.Helper()
	require.Len(t, snapshot.Unknowns, 1)
	require.Equal(t, field, snapshot.Unknowns[0].Field)
	_, err := snapshot.Assemble()
	require.ErrorContains(t, err, "security-critical")
}

func TestTerraformPlanAttachesManagedPolicies(t *testing.T) {
	policyRef := map[string][]string{"policy_arn": {"aws_iam_policy.shared.arn", "aws_iam_policy.shared"}}
	snapshot := snapshotFromPlan(t, nil,
		planUser("attacker"), planPolicy("shared", planReadDoc),
		planResource{address: "aws_iam_role.worker", values: map[string]any{"name": "worker", "assume_role_policy": planEmptyDoc}},
		planResource{address: "aws_iam_group.team", values: map[string]any{"name": "team"}},
		planResource{address: "aws_iam_user_policy_attachment.a", values: map[string]any{"user": "attacker"}, refs: policyRef},
		planResource{address: "aws_iam_role_policy_attachment.a", values: map[string]any{"role": "worker"}, refs: policyRef},
		planResource{address: "aws_iam_group_policy_attachment.a", values: map[string]any{"group": "team"}, refs: policyRef},
	)
	require.Empty(t, snapshot.Unknowns)

	want := []types.ManagedPolicy{{PolicyName: "shared", PolicyArn: planAccount + "policy/shared"}}
	user, _ := snapshot.GAAD.Users.Get(planAttacker)
	require.Equal(t, want, user.AttachedManagedPolicies)
	role, _ := snapshot.GAAD.Roles.Get(planAccount + "role/worker")
	require.Equal(t, want, role.AttachedManagedPolicies)
	group, _ := snapshot.GAAD.Groups.Get(planAccount + "group/team")
	require.Equal(t, want, group.AttachedManagedPolicies)
}

// Two Terraform resources may state what exists only once in AWS.
func TestTerraformPlanStatesMembershipsAndAttachmentsOnce(t *testing.T) {
	policy := planAccount + "policy/shared"
	resources := []planResource{
		planUser("attacker"), planPolicy("shared", planReadDoc),
		{address: "aws_iam_role.worker", values: map[string]any{"name": "worker", "assume_role_policy": planEmptyDoc}},
		{address: "aws_iam_group.team", values: map[string]any{"name": "team"}},
		{address: "aws_iam_group.other", values: map[string]any{"name": "other"}},
		{address: "aws_iam_user_group_membership.m", values: map[string]any{"user": "attacker", "groups": []string{"team", "other"}}},
		{address: "aws_iam_group_membership.m", values: map[string]any{"group": "team", "users": []string{"attacker"}}},
	}
	for _, name := range []string{"a", "b"} {
		resources = append(resources,
			planResource{address: "aws_iam_user_policy_attachment." + name, values: map[string]any{"user": "attacker", "policy_arn": policy}},
			planResource{address: "aws_iam_role_policy_attachment." + name, values: map[string]any{"role": "worker", "policy_arn": policy}},
			planResource{address: "aws_iam_group_policy_attachment." + name, values: map[string]any{"group": "team", "policy_arn": policy}},
		)
	}
	snapshot := snapshotFromPlan(t, nil, resources...)
	require.Empty(t, snapshot.Unknowns)

	want := []types.ManagedPolicy{{PolicyName: "shared", PolicyArn: policy}}
	user, _ := snapshot.GAAD.Users.Get(planAttacker)
	require.Equal(t, want, user.AttachedManagedPolicies)
	require.Equal(t, []string{"team", "other"}, user.GroupList)
	role, _ := snapshot.GAAD.Roles.Get(planAccount + "role/worker")
	require.Equal(t, want, role.AttachedManagedPolicies)
	group, _ := snapshot.GAAD.Groups.Get(planAccount + "group/team")
	require.Equal(t, want, group.AttachedManagedPolicies)
}

func TestTerraformPlanRecordsUnresolvedIAMState(t *testing.T) {
	tests := []struct {
		name, field string
		resource    planResource
	}{
		{"attachment ARN is unknown", "policy_arn", planResource{address: "aws_iam_user_policy_attachment.a", values: map[string]any{"user": "attacker"}}},
		{"attached document is not in the plan", "policy_arn", planResource{address: "aws_iam_user_policy_attachment.a",
			values: map[string]any{"user": "attacker", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}}},
		{"conditional reference has two results", "policy_arn", planResource{address: "aws_iam_user_policy_attachment.a", values: map[string]any{"user": "attacker"},
			refs: map[string][]string{"policy_arn": {"var.admin", "aws_iam_policy.one.arn", "aws_iam_policy.two.arn"}}}},
		{"conditional reference may come from a variable", "policy_arn", planResource{address: "aws_iam_user_policy_attachment.a", values: map[string]any{"user": "attacker"},
			refs: map[string][]string{"policy_arn": {"var.managed", "var.policy_arn", "aws_iam_policy.one.arn", "aws_iam_policy.one"}}}},
		{"attachment user is not in the plan", "user", planResource{address: "aws_iam_user_policy_attachment.a",
			values: map[string]any{"user": "other", "policy_arn": planAccount + "policy/one"}}},
		{"boundary is unknown", "permissions_boundary", planResource{address: "aws_iam_user.bounded", values: map[string]any{"name": "bounded"},
			refs: map[string][]string{"permissions_boundary": {"var.boundary"}}}},
		{"group is not in the plan", "group", planResource{address: "aws_iam_user_group_membership.m",
			values: map[string]any{"user": "attacker", "groups": []string{"other"}}}},
		{"membership is unknown", "membership", planResource{address: "aws_iam_group_membership.m", values: map[string]any{"group": "team"}}},
		{"login profile user is not in the plan", "user", planResource{address: "aws_iam_user_login_profile.p", values: map[string]any{"user": "other"}}},
		{"instance profile role is unknown", "role", planResource{address: "aws_iam_instance_profile.p", values: map[string]any{"name": "p"}}},
		{"role has inline policy blocks", "inline_policy", planResource{address: "aws_iam_role.r",
			values: map[string]any{"name": "r", "assume_role_policy": planEmptyDoc, "inline_policy": []any{map[string]any{"name": "x"}}}}},
		{"role has managed policies", "managed_policy_arns", planResource{address: "aws_iam_role.r",
			values: map[string]any{"name": "r", "assume_role_policy": planEmptyDoc, "managed_policy_arns": []string{planAccount + "policy/two"}}}},
		{"role has managed policies that are unknown", "managed_policy_arns", planResource{address: "aws_iam_role.r",
			values: map[string]any{"name": "r", "assume_role_policy": planEmptyDoc},
			refs:   map[string][]string{"managed_policy_arns": {"aws_iam_policy.two.arn", "aws_iam_policy.two"}}}},
		{"user of a membership is unknown", "membership", planResource{address: "aws_iam_user_group_membership.m", values: map[string]any{"groups": []string{"team"}}}},
		{"group of a membership is unknown", "membership", planResource{address: "aws_iam_group_membership.m", values: map[string]any{"users": []string{"attacker"}}}},
		{"IAM type is not supported", "type", planResource{address: "aws_iam_policy_attachment.a", values: map[string]any{"name": "a"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requireUnknown(t, snapshotFromPlan(t, nil, planUser("attacker"), planPolicy("one", planReadDoc), planPolicy("two", planAdminDoc), tt.resource), tt.field)
		})
	}
}

func TestTerraformPlanAcceptsRolesWithoutManagedPolicies(t *testing.T) {
	// Terraform omits the list if it is not set, null or empty, and may plan an empty one.
	for name, role := range map[string]planResource{
		"omitted": {refs: map[string][]string{"managed_policy_arns": nil}},
		"not set": {},
		"empty":   {values: map[string]any{"managed_policy_arns": []string{}}, refs: map[string][]string{"managed_policy_arns": {"var.policies"}}},
	} {
		t.Run(name, func(t *testing.T) {
			values := map[string]any{"name": "r", "assume_role_policy": planEmptyDoc}
			maps.Copy(values, role.values)
			require.Empty(t, snapshotFromPlan(t, nil, planResource{address: "aws_iam_role.r", values: values, refs: role.refs}).Unknowns)
		})
	}
}

func TestTerraformPlanRecordsAnUnknownNameOnce(t *testing.T) {
	for _, resourceType := range []string{"aws_iam_user", "aws_iam_role"} {
		requireUnknown(t, snapshotFromPlan(t, nil, planPolicy("one", planReadDoc), planResource{address: resourceType + ".x",
			values: map[string]any{"name": unknownPlanned, "assume_role_policy": planEmptyDoc, "permissions_boundary": planAccount + "policy/one"}}), "name")
	}
}

func TestTerraformPlanTellsUnknownFromMissingPrincipals(t *testing.T) {
	for field, resourceType := range map[string]string{"user": "aws_iam_user_policy_attachment", "role": "aws_iam_role_policy_attachment", "group": "aws_iam_group_policy_attachment"} {
		for value, reason := range map[string]string{"other": "the plan has no such " + field, unknownPlanned: "the name of the " + field + " is unknown after plan"} {
			snapshot := snapshotFromPlan(t, nil, planPolicy("one", planReadDoc),
				planResource{address: resourceType + ".a", values: map[string]any{field: value, "policy_arn": planAccount + "policy/one"}})
			require.Len(t, snapshot.Unknowns, 1)
			require.Equal(t, reason, snapshot.Unknowns[0].Reason)
		}
	}
}

func TestTerraformPlanAddsGroupMembers(t *testing.T) {
	for _, membership := range []planResource{
		{address: "aws_iam_user_group_membership.m", values: map[string]any{"user": "attacker", "groups": []string{"team"}}},
		{address: "aws_iam_group_membership.m", values: map[string]any{"group": "team", "users": []string{"attacker"}}},
	} {
		t.Run(membership.address, func(t *testing.T) {
			model, err := snapshotFromPlan(t, nil, planUser("attacker"),
				planResource{address: "aws_iam_group.team", values: map[string]any{"name": "team"}}, membership).Assemble()
			require.NoError(t, err)
			require.Contains(t, model.StructuralFacts, StructuralFact{Type: FactGroupMembership, From: planAttacker, To: planAccount + "group/team", Confidence: 1})
		})
	}
}

func TestTerraformPlanLoginProfileState(t *testing.T) {
	snapshot := snapshotFromPlan(t, nil, planUser("attacker"), planUser("console"),
		planResource{address: "aws_iam_user_login_profile.p", values: map[string]any{"user": "console"}})
	require.Empty(t, snapshot.Unknowns)
	for name, want := range map[string]bool{"attacker": false, "console": true} {
		user, _ := snapshot.GAAD.Users.Get(planAccount + "user/" + name)
		require.NotNil(t, user.HasLoginProfile, name)
		require.Equal(t, want, *user.HasLoginProfile, name)
	}
}

func TestTerraformPlanPermissionsBoundary(t *testing.T) {
	bounded := func(document string) *CollectionSnapshot {
		boundaryRef := map[string][]string{"permissions_boundary": {"aws_iam_policy.limit.arn"}}
		return snapshotFromPlan(t, nil, planPolicy("limit", document),
			planResource{address: "aws_iam_user.attacker", values: map[string]any{"name": "attacker"}, refs: boundaryRef},
			planResource{address: "aws_iam_user_policy.p", values: map[string]any{"name": "p", "user": "attacker", "policy": planAdminDoc}},
			planResource{address: "aws_iam_role.worker", values: map[string]any{"name": "worker", "assume_role_policy": planEmptyDoc}, refs: boundaryRef},
			planResource{address: "aws_iam_user.free", values: map[string]any{"name": "free", "permissions_boundary": nil}},
		)
	}
	snapshot := bounded(planReadDoc)
	require.Empty(t, snapshot.Unknowns)
	role, _ := snapshot.GAAD.Roles.Get(planAccount + "role/worker")
	require.Equal(t, planAccount+"policy/limit", role.PermissionsBoundary.PolicyArn)
	free, _ := snapshot.GAAD.Users.Get(planAccount + "user/free")
	require.Empty(t, free.PermissionsBoundary.PolicyArn)

	isAdminIn := func(snapshot *CollectionSnapshot) bool {
		model, err := snapshot.Assemble()
		require.NoError(t, err)
		for _, principal := range model.Principals {
			if principal.ARN == planAttacker {
				return principal.IsAdmin
			}
		}
		t.Fatal("attacker is missing")
		return false
	}
	require.False(t, isAdminIn(snapshot), "a boundary that allows only reads leaves no administrator")
	require.True(t, isAdminIn(bounded(planAdminDoc)))
}

func TestTerraformPlanReplaysPolicyVersions(t *testing.T) {
	replay := func(entry map[string]any) *CollectionSnapshot {
		return snapshotFromPlan(t, map[string]any{terraformReplayOutput: map[string]any{"value": map[string]any{
			"version": "1", "iam_managed_policy_versions": []any{entry},
		}}}, planUser("attacker"), planPolicy("shared", planReadDoc))
	}
	policyARN := planAccount + "policy/shared"
	fact := StructuralFact{Type: FactPolicyHasAdminVersion, From: policyARN, To: policyARN, Confidence: 1}

	model, err := replay(map[string]any{"policy_arn": policyARN, "version_id": "v2", "is_default": false, "document": planAdminDoc}).Assemble()
	require.NoError(t, err)
	require.Contains(t, model.StructuralFacts, fact)
	model, err = replay(map[string]any{"policy_arn": policyARN, "version_id": "v2", "is_default": false, "document": planReadDoc}).Assemble()
	require.NoError(t, err)
	require.NotContains(t, model.StructuralFacts, fact)

	for name, entry := range map[string]map[string]any{
		"policy is not in the plan": {"policy_arn": planAccount + "policy/other", "version_id": "v2", "is_default": false, "document": planAdminDoc},
		"version exists":            {"policy_arn": policyARN, "version_id": "v1", "is_default": false, "document": planAdminDoc},
		"version is the default":    {"policy_arn": policyARN, "version_id": "v2", "is_default": true, "document": planAdminDoc},
		"document is unknown":       {"policy_arn": policyARN, "version_id": "v2", "is_default": false},
	} {
		t.Run(name, func(t *testing.T) { requireUnknown(t, replay(entry), "iam_managed_policy_versions[0]") })
	}
	t.Run("value is unknown", func(t *testing.T) {
		requireUnknown(t, snapshotFromPlan(t, map[string]any{terraformReplayOutput: map[string]any{}}, planUser("attacker")), "version")
	})
}

func TestTerraformPlanInstanceProfile(t *testing.T) {
	snapshot := snapshotFromPlan(t, nil,
		planResource{address: "aws_iam_role.node", values: map[string]any{"name": "node", "assume_role_policy": planEC2Trust}},
		planResource{address: "aws_iam_instance_profile.node", values: map[string]any{"name": "node-profile", "role": "node"}},
	)
	require.Empty(t, snapshot.Unknowns)
	role, _ := snapshot.GAAD.Roles.Get(planAccount + "role/node")
	require.Len(t, role.InstanceProfileList, 1)
	require.Equal(t, planAccount+"instance-profile/node-profile", role.InstanceProfileList[0].Arn)
	require.Equal(t, role.Arn, role.InstanceProfileList[0].Roles[0].Arn)
}

func TestTerraformPlanManagedNode(t *testing.T) {
	const agent = `"ssm:UpdateInstanceInformation","ssmmessages:Create*","ssmmessages:Open*"`
	allow := func(actions string) string {
		return `{"Effect":"Allow","Action":[` + actions + `],"Resource":"*"}`
	}
	tests := []struct {
		name, statements, boundary string
		managed                    bool
		trust                      string
		confidence                 float64
	}{
		{"agent permissions", allow(agent), "", true, planEC2Trust, 1},
		{"role does not trust EC2", allow(agent), "", false, strings.Replace(planEC2Trust, "ec2.", "lambda.", 1), 0},
		{"trust names every service", allow(agent), "", true, strings.Replace(planEC2Trust, "ec2.amazonaws.com", "*", 1), 1},
		{"trust is conditional", allow(agent), "", true, strings.Replace(planEC2Trust, `"Effect"`, `"Condition":{"StringEquals":{"aws:SourceAccount":"111111111111"}},"Effect"`, 1), 0.5},
		{"administrator", allow(`"*"`), "", true, planEC2Trust, 1},
		{"one permission is missing", allow(`"ssm:UpdateInstanceInformation","ssmmessages:Create*"`), "", false, planEC2Trust, 1},
		{"one permission is denied", allow(agent) + `,{"Effect":"Deny","Action":"ssmmessages:*","Resource":"*"}`, "", false, planEC2Trust, 1},
		{"permissions are conditional", `{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}`, "", false, planEC2Trust, 1},
		{"boundary leaves them out", allow(agent), planReadDoc, false, planEC2Trust, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			role := planResource{address: "aws_iam_role.node", values: map[string]any{"name": "node", "assume_role_policy": tt.trust}}
			resources := []planResource{
				planResource{address: "aws_iam_role_policy.p", values: map[string]any{"name": "p", "role": "node", "policy": `{"Statement":[` + tt.statements + `]}`}},
				planResource{address: "aws_iam_instance_profile.node", values: map[string]any{"name": "node-profile", "role": "node"}},
				planResource{address: "aws_instance.node", values: map[string]any{"iam_instance_profile": "node-profile", "tags": map[string]any{terraformInstanceIDTag: "i-0123456789abcdef0"}}},
			}
			if tt.boundary != "" {
				role.values["permissions_boundary"] = planAccount + "policy/limit"
				resources = append(resources, planPolicy("limit", tt.boundary))
			}
			model, err := snapshotFromPlan(t, nil, append(resources, role)...).Assemble()
			require.NoError(t, err)
			instance, roleARN := "arn:aws:ec2:us-east-1:111111111111:instance/i-0123456789abcdef0", planAccount+"role/node"
			profile := StructuralFact{Type: FactInstanceProfile, From: instance, To: roleARN, Confidence: tt.confidence}
			if tt.confidence > 0 {
				require.Contains(t, model.StructuralFacts, profile)
			} else {
				for _, fact := range model.StructuralFacts {
					require.NotEqual(t, FactInstanceProfile, fact.Type)
				}
			}
			managed := StructuralFact{Type: FactSSMManagedInstance, From: instance, To: roleARN, Confidence: tt.confidence}
			if tt.managed {
				require.Contains(t, model.StructuralFacts, managed)
			} else {
				require.NotContains(t, model.StructuralFacts, managed)
			}
		})
	}
}

// Without the fact, the flag says that a node is not managed. So it must not be
// set if the plan does not show whether the role can register the node.
func TestTerraformPlanManagedNodesCoverage(t *testing.T) {
	const agent = `"ssm:UpdateInstanceInformation","ssmmessages:*"`
	const condition = `"Condition":{"Bool":{"aws:SecureTransport":"true"}},`
	allow := `{"Effect":"Allow","Action":[` + agent + `],"Resource":"*"}`
	for name, tc := range map[string]struct {
		statements, boundary, profile string
		managed, known                bool
	}{
		"allowed":                     {statements: allow, managed: true, known: true},
		"allowed by NotAction":        {statements: `{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}`, managed: true, known: true},
		"nothing allowed":             {statements: `{"Effect":"Allow","Action":"s3:*","Resource":"*"}`, known: true},
		"one action not allowed":      {statements: `{"Effect":"Allow",` + condition + `"Action":"ssmmessages:*","Resource":"*"}`, known: true},
		"denied":                      {statements: allow + `,{"Effect":"Deny","Action":"ssmmessages:*","Resource":"*"}`, known: true},
		"denied by NotAction":         {statements: allow + `,{"Effect":"Deny","NotAction":"s3:*","Resource":"*"}`, known: true},
		"boundary leaves them out":    {statements: allow, boundary: planReadDoc, known: true},
		"allowed under a condition":   {statements: `{"Effect":"Allow",` + condition + `"Action":[` + agent + `],"Resource":"*"}`},
		"denied under a condition":    {statements: allow + `,{"Effect":"Deny",` + condition + `"Action":"ssm:*","Resource":"*"}`},
		"allowed on another resource": {statements: `{"Effect":"Allow","Action":[` + agent + `],"Resource":"arn:aws:ec2:*:*:instance/*"}`},
		"profile is not in the plan":  {statements: allow, profile: "other-profile"},
	} {
		t.Run(name, func(t *testing.T) {
			role := planResource{address: "aws_iam_role.node", values: map[string]any{"name": "node", "assume_role_policy": planEC2Trust}}
			profile := tc.profile
			if profile == "" {
				profile = "node-profile"
			}
			resources := []planResource{
				{address: "aws_iam_role_policy.p", values: map[string]any{"name": "p", "role": "node", "policy": `{"Statement":[` + tc.statements + `]}`}},
				{address: "aws_iam_instance_profile.node", values: map[string]any{"name": "node-profile", "role": "node"}},
				{address: "aws_instance.node", values: map[string]any{"iam_instance_profile": profile, "tags": map[string]any{terraformInstanceIDTag: "i-0123456789abcdef0"}}},
				{address: "aws_instance.plain", values: map[string]any{"tags": map[string]any{terraformInstanceIDTag: "i-0123456789abcdef1"}}},
			}
			if tc.boundary != "" {
				role.values["permissions_boundary"] = planAccount + "policy/limit"
				resources = append(resources, planPolicy("limit", tc.boundary))
			}
			model, err := snapshotFromPlan(t, nil, append(resources, role)...).Assemble()
			require.NoError(t, err)
			managed := false
			for _, fact := range model.StructuralFacts {
				managed = managed || fact.Type == FactSSMManagedInstance
			}
			require.Equal(t, tc.managed, managed, "fact")
			require.Equal(t, tc.known, model.CollectionCoverage["111111111111"].SSMManagedInstances, "flag")
		})
	}
}

func TestTerraformPlanRecordsUnknownInstance(t *testing.T) {
	requireUnknown(t, snapshotFromPlan(t, nil, planResource{address: "aws_instance.node"}), "id")
	requireUnknown(t, snapshotFromPlan(t, nil, planResource{
		address: "aws_instance.node", values: map[string]any{"tags": map[string]any{terraformInstanceIDTag: "i-0123456789abcdef0"}},
		refs: map[string][]string{"iam_instance_profile": {"aws_iam_instance_profile.node.id", "aws_iam_instance_profile.node"}},
	}), "iam_instance_profile")
}

func TestTerraformPlanWebIdentityTrust(t *testing.T) {
	const issuer = "token.actions.githubusercontent.com"
	outsider := "arn:aurelian:oidc::111111111111:web-identity/" + issuer
	trust := func(subject string) string {
		return `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRoleWithWebIdentity","Principal":{"Federated":"` + planAccount + `oidc-provider/` + issuer +
			`"},"Condition":{"StringLike":{"` + issuer + `:sub":"` + subject + `"}}}]}`
	}
	provider := planResource{address: "aws_iam_openid_connect_provider.github", values: map[string]any{"url": "https://" + issuer, "client_id_list": []string{"sts.amazonaws.com"}}}
	role := func(subject string) planResource {
		return planResource{address: "aws_iam_role.deploy", values: map[string]any{"name": "deploy", "assume_role_policy": trust(subject)}}
	}
	fact := StructuralFact{Type: FactWebIdentityTrust, From: outsider, To: planAccount + "role/deploy", Confidence: 1}

	model, err := snapshotFromPlan(t, nil, provider, role("repo:*")).Assemble()
	require.NoError(t, err)
	require.Contains(t, model.StructuralFacts, fact)
	model, err = snapshotFromPlan(t, nil, provider, role("repo:example/*")).Assemble()
	require.NoError(t, err)
	require.NotContains(t, model.StructuralFacts, fact)
	model, err = snapshotFromPlan(t, nil, role("repo:*")).Assemble()
	require.NoError(t, err)
	for _, f := range model.StructuralFacts {
		require.NotEqual(t, FactWebIdentityTrust, f.Type, "the plan has no such provider")
	}

	delete(provider.values, "client_id_list")
	requireUnknown(t, snapshotFromPlan(t, nil, provider, role("repo:*")), "url")
}

func TestTerraformPlanToleratesNestedExpressions(t *testing.T) {
	plan := []byte(`{"format_version":"1.2","planned_values":{"root_module":{"resources":[
    {"address":"aws_codebuild_project.build","type":"aws_codebuild_project","values":{"name":"build","service_role":"arn:aws:iam::111111111111:role/service"}}
  ]}},"configuration":{"root_module":{"resources":[
    {"address":"aws_codebuild_project.build","expressions":{"source":[{"type":{"constant_value":"NO_SOURCE"}}]}}
  ]}}}`)
	snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	require.Len(t, snapshot.Resources, 1)
}

func TestCollectStructuralFactsInactiveAdminPolicyVersion(t *testing.T) {
	var admin types.Policy
	require.NoError(t, json.Unmarshal([]byte(planAdminDoc), &admin))
	versions := []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true}, {VersionId: "v2", Document: admin}}
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, []types.ManagedPolicyDetail{
		{Arn: planAccount + "policy/shared", PolicyVersionList: versions},
		{Arn: "arn:aws:iam::aws:policy/AWSOwned", PolicyVersionList: versions},
		{Arn: planAccount + "policy/active", PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: admin}}},
	})
	require.Equal(t, []StructuralFact{
		{Type: FactPolicyHasAdminVersion, From: planAccount + "policy/shared", To: planAccount + "policy/shared", Confidence: 1},
	}, CollectStructuralFacts(gaad, store.NewMap[output.AWSResource]()))
}
