package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
)

func TestCollectStructuralFacts_SageMakerSpaceConfidence(t *testing.T) {
	const roleARN = "arn:aws:iam::111111111111:role/R"
	for name, tc := range map[string]struct {
		sharing, remoteAccess, trusted string
		running                        any
		want                           float64 // 0: no fact
	}{
		"private, remote access on": {"Private", "ENABLED", "sagemaker.amazonaws.com", true, 1},
		"shared, remote access on":  {"Shared", "ENABLED", "sagemaker.amazonaws.com", true, 1},
		"stopped":                   {"Private", "ENABLED", "sagemaker.amazonaws.com", false, 0.5},
		"apps not read":             {"Private", "ENABLED", "sagemaker.amazonaws.com", nil, 0.5},
		"no sharing settings":       {"", "ENABLED", "sagemaker.amazonaws.com", true, 0.5},
		"remote access off":         {"Private", "DISABLED", "sagemaker.amazonaws.com", true, 0.5},
		"remote access not set":     {"Private", "", "sagemaker.amazonaws.com", true, 0.5},
		"role of another service":   {"Private", "", "lambda.amazonaws.com", true, 0},
	} {
		t.Run(name, func(t *testing.T) {
			service, assume := types.DynaString{tc.trusted}, types.DynaString{"sts:AssumeRole"}
			gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
				Arn: roleARN, RoleName: "R", AssumeRolePolicyDocument: types.Policy{Statement: &types.PolicyStatementList{{
					Effect: "Allow", Action: &assume, Principal: &types.Principal{Service: &service},
				}}},
			}}, nil)
			resources := store.NewMap[output.AWSResource]()
			resources.Set("space", output.AWSResource{
				ResourceType: "AWS::SageMaker::Space", ARN: "space",
				Properties: map[string]any{"ExecutionRole": roleARN, "SharingType": tc.sharing, "RemoteAccess": tc.remoteAccess, "Running": tc.running},
			})
			got := 0.0
			for _, fact := range CollectStructuralFacts(gaad, resources) {
				if fact.Type == FactSageMakerSpaceRole {
					got = fact.Confidence
				}
			}
			assert.Equal(t, tc.want, got)
		})
	}
}
