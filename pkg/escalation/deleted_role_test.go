package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
)

func TestCollectStructuralFacts_DeletedRole(t *testing.T) {
	const definition = "arn:aws:ecs:us-east-1:111111111111:task-definition/app:1"
	kept := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/Kept", RoleName: "Kept"}
	known := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)
	known.Roles.Set(kept.Arn, kept)
	unread := types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil)

	for name, tc := range map[string]struct {
		gaad *types.AuthorizationAccountDetails
		role string
		want bool
	}{
		"deleted role":            {known, "arn:aws:iam::111111111111:role/Deleted", false},
		"role of another account": {known, "arn:aws:iam::222222222222:role/Other", true},
		"no roles read":           {unread, "arn:aws:iam::111111111111:role/Unknown", true},
	} {
		t.Run(name, func(t *testing.T) {
			resources := store.NewMap[output.AWSResource]()
			resources.Set(definition, output.AWSResource{ResourceType: "AWS::ECS::TaskDefinition", ARN: definition, AccountRef: "111111111111", Properties: map[string]any{"TaskRoleArn": tc.role}})
			var want []StructuralFact
			if tc.want {
				want = []StructuralFact{{Type: FactECSTaskRole, From: definition, To: tc.role, Confidence: unconfirmedServiceTrust}}
			}
			assert.Equal(t, want, CollectStructuralFacts(tc.gaad, resources))
		})
	}
}
