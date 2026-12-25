package escalation

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func roleInstanceProfiles(model *Model) []StructuralFact {
	var facts []StructuralFact
	for _, fact := range model.StructuralFacts {
		if fact.Type == "role_instance_profile" {
			facts = append(facts, fact)
		}
	}
	return facts
}

func TestAssembleRoleInstanceProfiles(t *testing.T) {
	const account = "arn:aws:iam::111111111111:"
	profile := func(name string) types.InstanceProfile {
		return types.InstanceProfile{Arn: account + "instance-profile/" + name, InstanceProfileName: name}
	}
	withProfiles := types.RoleDetail{Arn: account + "role/A", RoleName: "A", InstanceProfileList: []types.InstanceProfile{profile("one"), profile("two"), profile("one")}}
	facts := []StructuralFact{
		{Type: "role_instance_profile", From: withProfiles.Arn, To: account + "instance-profile/one", Confidence: 1},
		{Type: "role_instance_profile", From: withProfiles.Arn, To: account + "instance-profile/two", Confidence: 1},
	}
	for name, tc := range map[string]struct {
		other    []types.InstanceProfile
		reported bool
	}{
		"other role has none":        {other: []types.InstanceProfile{}, reported: true},
		"input leaves out the field": {other: nil},
	} {
		t.Run(name, func(t *testing.T) {
			other := types.RoleDetail{Arn: account + "role/B", RoleName: "B", InstanceProfileList: tc.other}
			coverage := NewCoverageTracker()
			coverage.MarkIAMGAAD()
			model, err := Assemble(AssembleInput{
				GAAD:     types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{withProfiles, other}, nil),
				Coverage: coverage,
			})
			require.NoError(t, err)
			assert.Equal(t, facts, roleInstanceProfiles(model))
			assert.Equal(t, tc.reported, model.CollectionCoverage["111111111111"].RoleInstanceProfiles)
		})
	}
}

// Only a role that the plan creates cannot be in a profile outside the plan.
func TestTerraformPlanRoleInstanceProfiles(t *testing.T) {
	const account = "arn:aws:iam::111111111111:"
	for name, tc := range map[string]struct {
		used, unused []string // planned actions for each role; nil: not listed
		reported     bool
	}{
		"both created":       {used: []string{"create"}, unused: []string{"create"}, reported: true},
		"one replaced":       {used: []string{"create"}, unused: []string{"delete", "create"}, reported: true},
		"one exists already": {used: []string{"create"}, unused: []string{"no-op"}},
		"one is updated":     {used: []string{"update"}, unused: []string{"create"}},
		"no change listed":   {used: []string{"create"}},
	} {
		t.Run(name, func(t *testing.T) {
			var planned, changes []map[string]any
			for role, actions := range map[string][]string{"used": tc.used, "unused": tc.unused} {
				address := "module.roles.aws_iam_role." + role
				planned = append(planned, map[string]any{"address": address, "type": "aws_iam_role", "values": map[string]any{"name": role, "assume_role_policy": planEC2Trust}})
				if actions != nil {
					changes = append(changes, map[string]any{"address": address, "change": map[string]any{"actions": actions}})
				}
			}
			plan, err := json.Marshal(map[string]any{
				"format_version": "1.2", "resource_changes": changes,
				"planned_values": map[string]any{"root_module": map[string]any{
					"resources":     []map[string]any{{"address": "aws_iam_instance_profile.p", "type": "aws_iam_instance_profile", "values": map[string]any{"name": "p", "role": "used"}}},
					"child_modules": []map[string]any{{"resources": planned}},
				}},
			})
			require.NoError(t, err)
			snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			model, err := snapshot.Assemble()
			require.NoError(t, err)
			assert.Equal(t, []StructuralFact{{Type: "role_instance_profile", From: account + "role/used", To: account + "instance-profile/p", Confidence: 1}}, roleInstanceProfiles(model))
			assert.Equal(t, tc.reported, model.CollectionCoverage["111111111111"].RoleInstanceProfiles)
		})
	}
}
