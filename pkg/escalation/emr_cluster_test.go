package escalation

import (
	"maps"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
)

func TestCollectStructuralFacts_EMRCluster(t *testing.T) {
	const (
		cluster  = "arn:aws:elasticmapreduce:us-east-1:111111111111:cluster/j-1"
		role     = "arn:aws:iam::111111111111:role/"
		profile  = "arn:aws:iam::111111111111:instance-profile/EMR_EC2"
		runs     = FactEMRClusterRunsSteps
		rejects  = FactEMRClusterRejectsSteps
		noAnswer = StructuralFactType("")
	)
	for name, tc := range map[string]struct {
		properties map[string]any
		role       string
		confidence float64
		steps      StructuralFactType
	}{
		"waiting":                    {map[string]any{}, "Node", 1, runs},
		"starting":                   {map[string]any{"State": "STARTING"}, "Node", 1, runs},
		"profile by ARN":             {map[string]any{"IamInstanceProfile": profile}, "Node", 1, runs},
		"terminating":                {map[string]any{"State": "TERMINATING"}, "Node", 1, rejects},
		"terminated with errors":     {map[string]any{"State": "TERMINATED_WITH_ERRORS"}, "Node", 1, rejects},
		"unknown state":              {map[string]any{"State": ""}, "Node", 1, noAnswer},
		"requires an execution role": {map[string]any{"ExecutionRoleRequired": true}, "Node", 1, rejects},
		"default role, required":     {map[string]any{"ExecutionRoleRequired": true, "DefaultExecutionRole": role + "Default"}, "Default", 0.5, rejects},
		"default role":               {map[string]any{"DefaultExecutionRole": role + "Default", "IdentityCenter": true, "IdentityCenterRole": role + "IDC"}, "Default", 0.5, noAnswer},
		"Identity Center":            {map[string]any{"IdentityCenter": true, "IdentityCenterRole": role + "IDC"}, "IDC", 0.5, noAnswer},
		"Identity Center, no role":   {map[string]any{"IdentityCenter": true}, "Node", 1, noAnswer},
		"configuration not read":     {map[string]any{"SecurityConfigurationRead": false}, "Node", 1, noAnswer},
		"terminating, not read":      {map[string]any{"State": "TERMINATING", "SecurityConfigurationRead": false}, "Node", 1, rejects},
		"cluster not described":      {map[string]any{"IamInstanceProfile": "", "SecurityConfigurationRead": false}, "", 0, noAnswer},
		"profile not in the account": {map[string]any{"IamInstanceProfile": "Gone"}, "", 0, runs},
	} {
		wantRoles := map[string]float64{}
		if tc.role != "" {
			wantRoles[tc.role] = tc.confidence
		}
		if name == "Identity Center" { // AWS documents its role only for some callers
			wantRoles["Node"] = 0.5
		}
		t.Run(name, func(t *testing.T) {
			service, assume := types.DynaString{"ec2.amazonaws.com"}, types.DynaString{"sts:AssumeRole"}
			gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
				Arn: role + "Node", RoleName: "Node", AssumeRolePolicyDocument: types.Policy{Statement: &types.PolicyStatementList{{
					Effect: "Allow", Action: &assume, Principal: &types.Principal{Service: &service},
				}}},
				InstanceProfileList: []types.InstanceProfile{{Arn: profile, InstanceProfileName: "EMR_EC2", Roles: []types.InstanceProfileRole{{Arn: role + "Node"}}}},
			}}, nil)
			properties := map[string]any{"State": "WAITING", "IamInstanceProfile": "EMR_EC2", "SecurityConfigurationRead": true}
			maps.Copy(properties, tc.properties)
			resources := store.NewMap[output.AWSResource]()
			resources.Set(cluster, output.AWSResource{ResourceType: "AWS::EMR::Cluster", ARN: cluster, AccountRef: "111111111111", Properties: properties})

			var got, want []StructuralFact
			for _, fact := range CollectStructuralFacts(gaad, resources) {
				if fact.From == cluster {
					got = append(got, fact)
				}
			}
			for name, confidence := range wantRoles {
				want = append(want, StructuralFact{Type: FactEMRStepRole, From: cluster, To: role + name, Confidence: confidence})
			}
			if tc.steps != noAnswer {
				want = append(want, StructuralFact{Type: tc.steps, From: cluster, To: cluster, Confidence: 1})
			}
			assert.ElementsMatch(t, want, got)
			assert.Equal(t, ResourceType("elasticmapreduce_cluster"), awsResourceTypeToSolver["AWS::EMR::Cluster"])
		})
	}
}
