package enrichers_test

import (
	"context"
	"slices"
	"testing"

	_ "github.com/praetorian-inc/aurelian/pkg/modules/gcp/enrichers" // register enrichers
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/software"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func cpesOf(r output.GCPResource) []string {
	out := make([]string, 0, len(r.Technologies))
	for _, tech := range r.Technologies {
		out = append(out, tech.CPE)
	}
	slices.Sort(out)
	return out
}

func runEnrichers(t *testing.T, r *output.GCPResource) {
	t.Helper()
	enrichers := plugin.GetGCPEnrichers(r.ResourceType)
	require.NotEmpty(t, enrichers, "no enricher registered for %s", r.ResourceType)
	for _, enrich := range enrichers {
		require.NoError(t, enrich(plugin.GCPEnricherConfig{Context: context.Background()}, r))
	}
}

func TestGCPTechnologyEnricherPopulatesTechnologies(t *testing.T) {
	r := output.NewGCPResource("proj", "sqladmin.googleapis.com/Instance", "inst")
	r.Properties = map[string]any{"databaseVersion": "POSTGRES_15"}

	runEnrichers(t, &r)

	require.NotEmpty(t, r.Technologies)
	assert.Contains(t, cpesOf(r), "cpe:2.3:a:postgresql:postgresql:15:*:*:*:*:*:*:*")
	for _, tech := range r.Technologies {
		// Guard drops a Technology whose key does not match this, silently.
		assert.Regexp(t, `^cpe:2\.3(:[^:]+){11}$`, tech.CPE)
		assert.Equal(t, "cloudsql-database-version", tech.Source)
		assert.Contains(t, tech.Evidence, "POSTGRES_15")
	}
}

// Every type with a decoder must have an enricher registered for it, or the
// decoder is dead code that reads as coverage.
func TestGCPTechnologyEnricherIsRegisteredForEveryDecodedType(t *testing.T) {
	registered := software.RegisteredGCPTypes()
	require.NotEmpty(t, registered)
	for _, rt := range registered {
		assert.NotEmpty(t, plugin.GetGCPEnrichers(rt),
			"%q has a decoder but no enricher registered for it", rt)
	}
}

// Review Focus 5: the pipeline can run an enricher more than once over the
// same resource, and appending would double every CPE guard derives from it.
func TestGCPTechnologyEnricherIsIdempotent(t *testing.T) {
	r := output.NewGCPResource("proj", "sqladmin.googleapis.com/Instance", "inst")
	r.Properties = map[string]any{"databaseVersion": "POSTGRES_15"}

	runEnrichers(t, &r)
	first := cpesOf(r)
	runEnrichers(t, &r)

	assert.Equal(t, first, cpesOf(r), "a second run changed the emitted set")
	assert.Equal(t, len(slices.Compact(slices.Clone(first))), len(r.Technologies),
		"duplicate CPEs on the resource")
}

// Review Focus 5: an empty result must leave the field nil, or omitempty lets
// an empty array into the JSON and asserts "this resource runs no software".
func TestGCPTechnologyEnricherLeavesNilOnNoMatch(t *testing.T) {
	r := output.NewGCPResource("proj", "sqladmin.googleapis.com/Instance", "inst")
	r.Properties = map[string]any{"databaseVersion": "ORACLE_19"}

	runEnrichers(t, &r)

	assert.Nil(t, r.Technologies)
}

// The enricher must reach the network for nothing: Detect is pure, and a
// per-resource API call on list-all's hot path is what the design forbids.
// A nil ClientOptions and a nil Context would fail any client construction.
func TestGCPTechnologyEnricherMakesNoAPICall(t *testing.T) {
	r := output.NewGCPResource("proj", "container.googleapis.com/Cluster", "c")
	r.Properties = map[string]any{"currentMasterVersion": "1.30.8-gke.1051000"}

	for _, enrich := range plugin.GetGCPEnrichers(r.ResourceType) {
		require.NoError(t, enrich(plugin.GCPEnricherConfig{}, &r))
	}
	assert.NotEmpty(t, r.Technologies)
}
