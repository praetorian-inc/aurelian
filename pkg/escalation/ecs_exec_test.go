package escalation

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam/orgpolicies"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssemble_ECSExecNeedsSessionManager(t *testing.T) {
	const (
		account  = "111111111111"
		taskARN  = "arn:aws:ecs:eu-west-1:111111111111:task/web/a"
		roleARN  = "arn:aws:iam::111111111111:role/Task"
		policy   = "arn:aws:iam::111111111111:policy/P"
		trust    = `[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}]`
		everyone = `{"Effect":"Allow","Action":"*","Resource":"*"}`
		messages = `{"Effect":"Allow","Action":["ssmmessages:CreateControlChannel","ssmmessages:CreateDataChannel","ssmmessages:OpenControlChannel","ssmmessages:OpenDataChannel"],"Resource":"*"}`
		denyOne  = `{"Effect":"Deny","Action":"ssmmessages:OpenDataChannel","Resource":"*"`
	)
	list := func(statements string) *types.PolicyStatementList {
		var l types.PolicyStatementList
		require.NoError(t, json.Unmarshal([]byte("["+statements+"]"), &l))
		return &l
	}
	regionDeny := func(region string) string {
		return `,{"Effect":"Deny","NotAction":"iam:*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":"` + region + `"}}}`
	}
	tests := map[string]struct {
		status   any    // of the ECS Exec agent
		inline   string // statements of the task role
		managed  string // statements of an attached policy
		boundary string
		scp      string
		unread   bool // the attached policy, boundary or SCP exists but was not read
		noSCPs   bool // the account is in an organization that has no SCPs
		want     float64
	}{
		"agent runs, role allows it": {status: "RUNNING", inline: messages, want: 1},
		"wildcard action":            {status: "RUNNING", inline: `{"Effect":"Allow","Action":"SSMMessages:*","Resource":"*"}`, want: 1},
		"allowed by NotAction":       {status: "RUNNING", inline: `{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}`, want: 1},
		"attached policy":            {status: "RUNNING", managed: messages, want: 1},

		"agent stopped":        {status: "STOPPED", inline: messages, want: 0},
		"agent starting":       {status: "PENDING", inline: messages, want: 0.5},
		"agent status missing": {inline: messages, want: 0.5},

		"no policy":             {status: "RUNNING", want: 0},
		"one action missing":    {status: "RUNNING", inline: `{"Effect":"Allow","Action":["ssmmessages:Create*","ssmmessages:OpenControlChannel"],"Resource":"*"}`, want: 0},
		"one action denied":     {status: "RUNNING", inline: messages + "," + denyOne + "}", want: 0},
		"denied by NotAction":   {status: "RUNNING", inline: messages + `,{"Effect":"Deny","NotAction":"s3:*","Resource":"*"}`, want: 0},
		"other action denied":   {status: "RUNNING", inline: messages + `,{"Effect":"Deny","Action":"s3:*","Resource":"*"}`, want: 1},
		"allow with condition":  {status: "RUNNING", inline: `{"Effect":"Allow","Action":"ssmmessages:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}`, want: 0.5},
		"deny with condition":   {status: "RUNNING", inline: messages + "," + denyOne + `,"Condition":{"StringEquals":{"aws:SourceVpc":"vpc-1"}}}`, want: 0.5},
		"allow on a resource":   {status: "RUNNING", inline: `{"Effect":"Allow","Action":"ssmmessages:*","Resource":"arn:aws:ssm:*:*:session/*"}`, want: 0.5},
		"deny with NotResource": {status: "RUNNING", inline: messages + `,{"Effect":"Deny","Action":"ssmmessages:*","NotResource":"arn:aws:s3:::b"}`, want: 0.5},
		"deny other regions":    {status: "RUNNING", inline: messages + regionDeny("eu-west-1"), want: 1},
		"deny this region":      {status: "RUNNING", inline: messages + regionDeny("us-east-1"), want: 0},
		"policy not read":       {status: "RUNNING", managed: messages, unread: true, want: 0.5},

		"boundary allows it":       {status: "RUNNING", inline: everyone, boundary: messages, want: 1},
		"boundary leaves it out":   {status: "RUNNING", inline: messages, boundary: `{"Effect":"Allow","Action":"s3:*","Resource":"*"}`, want: 0},
		"boundary not read":        {status: "RUNNING", inline: messages, boundary: messages, unread: true, want: 0.5},
		"boundary gives no rights": {status: "RUNNING", boundary: messages, want: 0},

		"SCP allows it":     {status: "RUNNING", inline: messages, scp: everyone, want: 1},
		"SCP denies one":    {status: "RUNNING", inline: messages, scp: everyone + "," + denyOne + "}", want: 0},
		"SCP leaves it out": {status: "RUNNING", inline: messages, scp: `{"Effect":"Allow","Action":"s3:*","Resource":"*"}`, want: 0},
		"SCP denies region": {status: "RUNNING", inline: messages, scp: everyone + regionDeny("us-east-1"), want: 0},
		"SCPs turned off":   {status: "RUNNING", inline: messages, noSCPs: true, want: 1},
		"SCP not read":      {status: "RUNNING", inline: messages, scp: everyone, unread: true, want: 0.5},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var trustList types.PolicyStatementList
			require.NoError(t, json.Unmarshal([]byte(trust), &trustList))
			role := types.RoleDetail{Arn: roleARN, RoleName: "Task", AssumeRolePolicyDocument: types.Policy{Statement: &trustList}}
			if tc.inline != "" {
				role.RolePolicyList = []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: list(tc.inline)}}}
			}
			document := tc.managed
			if tc.managed != "" {
				role.AttachedManagedPolicies = []types.ManagedPolicy{{PolicyArn: policy}}
			}
			if tc.boundary != "" {
				document = tc.boundary
				role.PermissionsBoundary = types.ManagedPolicy{PolicyArn: policy}
			}
			var policies []types.ManagedPolicyDetail
			if document != "" && !tc.unread {
				policies = []types.ManagedPolicyDetail{{Arn: policy, PolicyVersionList: []types.PolicyVersion{{IsDefaultVersion: true, Document: types.Policy{Statement: list(document)}}}}}
			}
			var org *orgpolicies.OrgPolicies
			if tc.scp != "" {
				scpARN := "arn:aws:organizations::222222222222:policy/p"
				org = &orgpolicies.OrgPolicies{
					SCPs: []orgpolicies.PolicyData{{
						PolicySummary: orgpolicies.PolicySummaryRef{Arn: &scpARN},
						PolicyContent: types.Policy{Statement: list(tc.scp)},
						ContentUnread: tc.unread,
					}},
					Targets: []orgpolicies.OrgPolicyTarget{{
						Account: &orgpolicies.Account{ID: account},
						SCPs:    orgpolicies.OrgPolicyTargetPolicies{DirectPolicies: []string{scpARN}},
					}},
				}
			}
			if tc.noSCPs {
				org = &orgpolicies.OrgPolicies{Targets: []orgpolicies.OrgPolicyTarget{{
					Account: &orgpolicies.Account{ID: account},
					SCPs:    orgpolicies.OrgPolicyTargetPolicies{ParentPolicies: []orgpolicies.ParentPolicy{{ID: "r-root"}}},
				}}}
			}
			resources := store.NewMap[output.AWSResource]()
			properties := map[string]any{"TaskRoleArn": roleARN}
			if tc.status != nil {
				properties["ExecAgentStatus"] = tc.status
			}
			resources.Set(taskARN, output.AWSResource{ResourceType: "AWS::ECS::Task", ARN: taskARN, Region: "eu-west-1", Properties: properties})

			m, err := Assemble(AssembleInput{
				GAAD:        types.NewAuthorizationAccountDetails(account, nil, nil, []types.RoleDetail{role}, policies),
				OrgPolicies: org, Resources: resources,
			})
			require.NoError(t, err)
			got := 0.0
			for _, f := range m.StructuralFacts {
				if f.Type == FactECSExecTaskRole {
					assert.Equal(t, taskARN, f.From)
					assert.Equal(t, roleARN, f.To)
					got = f.Confidence
				}
			}
			assert.Equal(t, tc.want, got)
			trusted := false
			for _, f := range m.StructuralFacts {
				trusted = trusted || f.Type == FactServiceTrust
			}
			assert.True(t, trusted, "other facts stay")
		})
	}
}

// A role of an account that was not collected cannot be checked.
func TestAssemble_ECSExecUnknownRole(t *testing.T) {
	const taskARN = "arn:aws:ecs:eu-west-1:111111111111:task/web/a"
	resources := store.NewMap[output.AWSResource]()
	resources.Set(taskARN, output.AWSResource{ResourceType: "AWS::ECS::Task", ARN: taskARN, Region: "eu-west-1", Properties: map[string]any{
		"TaskRoleArn": "arn:aws:iam::222222222222:role/Gone", "ExecAgentStatus": "RUNNING",
	}})
	m, err := Assemble(AssembleInput{GAAD: newTestGAAD(), Resources: resources})
	require.NoError(t, err)
	assert.Contains(t, m.StructuralFacts, StructuralFact{Type: FactECSExecTaskRole, From: taskARN, To: "arn:aws:iam::222222222222:role/Gone", Confidence: 0.5})
}
