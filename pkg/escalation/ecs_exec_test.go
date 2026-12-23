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

// Containers on EC2 can also get the role of their instance from its metadata
// service. ECS Exec itself uses that role only if the task has none.
func TestAssemble_ECSExecInstanceRole(t *testing.T) {
	const (
		account     = "111111111111"
		taskARN     = "arn:aws:ecs:eu-west-1:111111111111:task/web/a"
		instanceARN = "arn:aws:ec2:eu-west-1:111111111111:instance/i-1"
		profileARN  = "arn:aws:iam::111111111111:instance-profile/P"
		taskRole    = "arn:aws:iam::111111111111:role/Task"
		hostRole    = "arn:aws:iam::111111111111:role/Host"
	)
	type props = map[string]any
	const missing = "<missing>"
	tests := map[string]struct {
		task         props // changes to a task in host mode, without a task role
		instance     props // changes to an instance with the metadata service on
		hostDenied   bool  // the instance role may not use Session Manager
		hostNoTrust  bool  // the instance role does not trust EC2
		taskDenied   bool  // the task role may not use Session Manager
		taskNoTrust  bool  // the task role does not trust ECS
		wantInstance float64
		wantTask     float64
	}{
		"host network":             {wantInstance: 1},
		"bridge network":           {task: props{"NetworkMode": "bridge"}, wantInstance: 0.5},
		"awsvpc network":           {task: props{"NetworkMode": "awsvpc"}, wantInstance: 0.5},
		"no network":               {task: props{"NetworkMode": "none"}},
		"network mode not known":   {task: props{"NetworkMode": missing}, wantInstance: 0.5},
		"managed instance":         {task: props{"LaunchType": "MANAGED_INSTANCES"}, wantInstance: 0.5},
		"agent status not known":   {task: props{"ExecAgentStatus": missing}, wantInstance: 0.5},
		"agent stopped":            {task: props{"ExecAgentStatus": "STOPPED"}},
		"on Fargate":               {task: props{"InstanceId": missing}},
		"instance not collected":   {task: props{"InstanceId": "i-2"}},
		"instance has no role":     {instance: props{"IamInstanceProfile": missing}},
		"EC2 not trusted":          {hostNoTrust: true},
		"instance role not enough": {hostDenied: true},

		"metadata service off":       {instance: props{"MetadataHttpEndpoint": "disabled"}},
		"metadata service not known": {instance: props{"MetadataHttpEndpoint": missing}, wantInstance: 0.5},
		"bridge, one hop, IMDSv2":    {task: props{"NetworkMode": "bridge"}, instance: props{"MetadataHttpTokens": "required", "MetadataHopLimit": 1}},
		"bridge, one hop, from JSON": {task: props{"NetworkMode": "bridge"}, instance: props{"MetadataHttpTokens": "required", "MetadataHopLimit": 1.0}},
		"bridge, two hops, IMDSv2":   {task: props{"NetworkMode": "bridge"}, instance: props{"MetadataHttpTokens": "required"}, wantInstance: 0.5},
		"bridge, one hop, IMDSv1":    {task: props{"NetworkMode": "bridge"}, instance: props{"MetadataHopLimit": 1}, wantInstance: 0.5},
		"awsvpc, one hop, IMDSv2":    {task: props{"NetworkMode": "awsvpc"}, instance: props{"MetadataHttpTokens": "required", "MetadataHopLimit": 1}, wantInstance: 0.5},
		"host, one hop, IMDSv2":      {instance: props{"MetadataHttpTokens": "required", "MetadataHopLimit": 1}, wantInstance: 1},

		"with a task role":            {task: props{"TaskRoleArn": taskRole}, hostDenied: true, wantInstance: 1, wantTask: 1},
		"task role not enough":        {task: props{"TaskRoleArn": taskRole}, taskDenied: true},
		"task role not trusted":       {task: props{"TaskRoleArn": taskRole}, taskNoTrust: true},
		"task role not collected":     {task: props{"TaskRoleArn": taskRole + "Gone"}, wantInstance: 0.5},
		"task role not read":          {task: props{"TaskRoleUnread": true}, wantInstance: 0.5},
		"task role not read, no host": {task: props{"TaskRoleUnread": true}, hostDenied: true, wantInstance: 0.5},
		"same role for both":          {task: props{"TaskRoleArn": hostRole}, wantInstance: 1},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			role := func(arn, name string, services string, denied bool) types.RoleDetail {
				var trust, allow types.PolicyStatementList
				require.NoError(t, json.Unmarshal([]byte(`[{"Effect":"Allow","Principal":{"Service":[`+services+`]},"Action":"sts:AssumeRole"}]`), &trust))
				require.NoError(t, json.Unmarshal([]byte(`[{"Effect":"Allow","Action":"ssmmessages:*","Resource":"*"}]`), &allow))
				r := types.RoleDetail{Arn: arn, RoleName: name, AssumeRolePolicyDocument: types.Policy{Statement: &trust}}
				if !denied {
					r.RolePolicyList = []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: &allow}}}
				}
				return r
			}
			hostServices, taskServices := `"ec2.amazonaws.com","ecs-tasks.amazonaws.com"`, `"ecs-tasks.amazonaws.com"`
			if tc.hostNoTrust {
				hostServices = `"lambda.amazonaws.com"`
			}
			if tc.taskNoTrust {
				taskServices = `"lambda.amazonaws.com"`
			}
			host := role(hostRole, "Host", hostServices, tc.hostDenied)
			host.InstanceProfileList = []types.InstanceProfile{{Arn: profileARN, InstanceProfileName: "P", Roles: []types.InstanceProfileRole{{Arn: hostRole}}}}

			resources := store.NewMap[output.AWSResource]()
			add := func(kind, arn string, properties, changes props) {
				for key, value := range changes {
					if value == missing {
						delete(properties, key)
					} else {
						properties[key] = value
					}
				}
				resources.Set(arn, output.AWSResource{ResourceType: kind, ARN: arn, Region: "eu-west-1", Properties: properties})
			}
			add("AWS::ECS::Task", taskARN, props{"ExecAgentStatus": "RUNNING", "LaunchType": "EC2", "NetworkMode": "host", "InstanceId": "i-1"}, tc.task)
			add("AWS::EC2::Instance", instanceARN, props{
				"InstanceId": "i-1", "IamInstanceProfile": profileARN,
				"MetadataHttpEndpoint": "enabled", "MetadataHttpTokens": "optional", "MetadataHopLimit": 2,
			}, tc.instance)

			m, err := Assemble(AssembleInput{
				GAAD: types.NewAuthorizationAccountDetails(account, nil, nil, []types.RoleDetail{
					host, role(taskRole, "Task", taskServices, tc.taskDenied),
				}, nil),
				Resources: resources,
			})
			require.NoError(t, err)
			got := map[string]float64{}
			for _, f := range m.StructuralFacts {
				if f.Type == FactECSExecTaskRole {
					assert.Equal(t, taskARN, f.From)
					assert.NotContains(t, got, f.To, "one fact per role")
					got[f.To] = f.Confidence
				}
			}
			assert.Equal(t, tc.wantInstance, got[hostRole], "instance role")
			assert.Equal(t, tc.wantTask, got[taskRole], "task role")
		})
	}
}
