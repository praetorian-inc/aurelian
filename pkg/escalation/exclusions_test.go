package escalation

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeModelsKeepsExclusions(t *testing.T) {
	statement := func(notAction, notResource string) PolicyStatement {
		return PolicyStatement{Effect: "Allow", Action: "*", NotActions: []string{notAction}, Resource: "*", NotResources: []string{notResource}, Source: "inline:u/p"}
	}
	a, b := statement("iam:*", "x"), statement("s3:*", "y")
	assert.True(t, statementsEqual([]PolicyStatement{a, b}, []PolicyStatement{b, a}), "the order does not matter")
	assert.False(t, statementsEqual([]PolicyStatement{a}, []PolicyStatement{statement("iam:*", "z")}))
	assert.False(t, statementsEqual([]PolicyStatement{a}, []PolicyStatement{statement("sts:*", "x")}))

	m := &Model{Version: ModelVersion, PermissionSource: PermissionSource{Type: PermSourcePolicySummary, Entries: []PolicySummaryEntry{{Principal: "p", EffectiveStatements: []PolicyStatement{a}}}}}
	for _, models := range [][]*Model{{m}, {m, m}} {
		merged, err := MergeModels(models)
		require.NoError(t, err)
		got := merged.PermissionSource.Entries[0].EffectiveStatements[0]
		require.Equal(t, a, got)
		got.NotActions[0], got.NotResources[0] = "changed", "changed"
		assert.Equal(t, statement("iam:*", "x"), m.PermissionSource.Entries[0].EffectiveStatements[0])
	}
}
