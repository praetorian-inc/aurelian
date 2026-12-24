package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
)

func TestCollectStructuralFacts_SageMakerSpaceState(t *testing.T) {
	const roleARN = "arn:aws:iam::111111111111:role/R"
	for name, tc := range map[string]struct {
		sharing, remoteAccess string
		running               any
		confidence            float64 // of the role
		want                  []StructuralFactType
	}{
		"running, remote access on":  {"Private", "ENABLED", true, 1, []StructuralFactType{"sagemaker_space_remote_access_on", "sagemaker_space_running"}},
		"stopped, remote access on":  {"Private", "ENABLED", false, 1, []StructuralFactType{"sagemaker_space_remote_access_on", "sagemaker_space_stopped"}},
		"running, remote access off": {"Shared", "DISABLED", true, 1, []StructuralFactType{"sagemaker_space_remote_access_off", "sagemaker_space_running"}},
		"stopped, remote access off": {"Shared", "DISABLED", false, 1, []StructuralFactType{"sagemaker_space_remote_access_off", "sagemaker_space_stopped"}},
		"apps not read":              {"Private", "ENABLED", nil, 1, []StructuralFactType{"sagemaker_space_remote_access_on"}},
		"remote access not returned": {"Private", "", true, 1, []StructuralFactType{"sagemaker_space_running"}},
		"nothing returned":           {"", "", nil, 0.5, nil},
	} {
		t.Run(name, func(t *testing.T) {
			resources := store.NewMap[output.AWSResource]()
			resources.Set("space", output.AWSResource{
				ResourceType: "AWS::SageMaker::Space", ARN: "space",
				Properties: map[string]any{"ExecutionRole": roleARN, "SharingType": tc.sharing, "RemoteAccess": tc.remoteAccess, "Running": tc.running},
			})
			want := []StructuralFact{{Type: FactSageMakerSpaceRole, From: "space", To: roleARN, Confidence: tc.confidence}}
			for _, kind := range tc.want {
				want = append(want, StructuralFact{Type: kind, From: "space", To: "space", Confidence: 1})
			}
			assert.Equal(t, want, CollectStructuralFacts(types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil), resources))
		})
	}
}
