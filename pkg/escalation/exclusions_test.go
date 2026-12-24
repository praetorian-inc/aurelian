package escalation

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeModelsKeepsNotActions(t *testing.T) {
	statement := func(notAction string) PolicyStatement {
		return PolicyStatement{Effect: "Allow", Action: "*", NotActions: []string{notAction}, Resource: "*", Source: "inline:u/p"}
	}
	a, b := statement("iam:*"), statement("s3:*")
	assert.True(t, statementsEqual([]PolicyStatement{a, b}, []PolicyStatement{b, a}), "the order does not matter")
	assert.False(t, statementsEqual([]PolicyStatement{a}, []PolicyStatement{b}))

	m := &Model{Version: ModelVersion, PermissionSource: PermissionSource{Type: PermSourcePolicySummary, Entries: []PolicySummaryEntry{{Principal: "p", EffectiveStatements: []PolicyStatement{a}}}}}
	for _, models := range [][]*Model{{m}, {m, m}} {
		merged, err := MergeModels(models)
		require.NoError(t, err)
		got := merged.PermissionSource.Entries[0].EffectiveStatements[0]
		require.Equal(t, a, got)
		got.NotActions[0] = "changed"
		assert.Equal(t, statement("iam:*"), m.PermissionSource.Entries[0].EffectiveStatements[0])
	}
}
