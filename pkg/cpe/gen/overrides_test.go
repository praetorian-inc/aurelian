package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOverrides_EveryEntryCarriesAReason(t *testing.T) {
	ov, err := loadOverrides()
	require.NoError(t, err)
	require.NotEmpty(t, ov.Deny)
	for _, o := range ov.Deny {
		assert.NotEmpty(t, o.Product, "%+v", o)
		assert.NotEmpty(t, o.Vendor, "%+v", o)
		assert.NotEmpty(t, o.Reason, "entry %s/%s has no reason", o.Product, o.Vendor)
	}
}

func TestApplyOverrides_DropsTheNamedPair(t *testing.T) {
	table := Table{"go": {"golang": {}, "ecies": {}}}
	dropped, unmatched := applyOverrides(table, Overrides{
		Deny: []Override{{Product: "go", Vendor: "ecies", Reason: "x"}}})
	assert.Equal(t, 1, dropped)
	assert.Empty(t, unmatched)
	assert.Equal(t, []string{"golang"}, keys(table["go"]))
}

// Review Focus 3: an entry that matches nothing must be reported, not silent,
// or the file accretes dead entries nobody can tell from live ones.
func TestApplyOverrides_ReportsEntriesThatMatchNothing(t *testing.T) {
	table := Table{"go": {"golang": {}}}
	dropped, unmatched := applyOverrides(table, Overrides{
		Deny: []Override{{Product: "go", Vendor: "gone", Reason: "x"}}})
	assert.Equal(t, 0, dropped)
	assert.Equal(t, []string{"go/gone"}, unmatched)
}

// Dropping every vendor would leave an empty product key that resolves to
// nothing but still costs a table entry.
func TestApplyOverrides_RemovesTheProductWhenNoVendorSurvives(t *testing.T) {
	table := Table{"x": {"only": {}}}
	applyOverrides(table, Overrides{Deny: []Override{{Product: "x", Vendor: "only", Reason: "x"}}})
	assert.NotContains(t, keys(table), "x")
}
