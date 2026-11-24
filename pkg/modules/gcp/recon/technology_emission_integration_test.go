//go:build integration

package recon_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/model"
	_ "github.com/praetorian-inc/aurelian/pkg/modules/gcp/enrichers" // register enrichers
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/test/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGCPTechnologyEmission runs the real list-all module against the live
// fixture and asserts the CPEs emitted for each resource equal the hand-written
// Terraform literals. The expectations are never computed from software.Detect;
// that would compare the system to itself.
//
// GKE and App Engine decoders are covered by unit tests only: no GKE cluster is
// deployed because of its standing cost, and the Cloud SQL and Cloud Functions
// cases already prove the enricher wiring.
func TestGCPTechnologyEmission(t *testing.T) {
	fixture := testutil.NewGCPFixture(t, "gcp/recon/list")
	fixture.Setup()

	mod, ok := plugin.Get(plugin.PlatformGCP, plugin.CategoryRecon, "list-all")
	require.True(t, ok, "gcp list-all module not registered")

	cfg := plugin.Config{
		Args: map[string]any{
			"project-id":    []string{fixture.Output("project_id")},
			"resource-type": []string{"all"},
		},
		Context: context.Background(),
	}

	p1 := pipeline.From(cfg)
	p2 := pipeline.New[model.AurelianModel]()
	pipeline.Pipe(p1, mod.Run, p2)

	var resources []output.GCPResource
	for m := range p2.Range() {
		if r, ok := m.(output.GCPResource); ok {
			resources = append(resources, r)
		}
	}
	require.NoError(t, p2.Wait())
	require.NotEmpty(t, resources)

	cases := []struct {
		name         string
		resourceType string
		idOutput     string
		expectOutput string
		why          string
	}{
		{"Cloud SQL/POSTGRES_15", "sqladmin.googleapis.com/Instance", "sql_instance_name", "expected_sql_cpes",
			"databaseVersion POSTGRES_15 yields two live vendors at major-only version 15"},
		{"Cloud Functions/python312", "cloudfunctions.googleapis.com/Function", "function_name", "expected_function_cpes",
			"runtime python312 yields three live vendors at version 3.12"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name := fixture.Output(tc.idOutput)
			expected := fixture.OutputList(tc.expectOutput)
			require.NotEmpty(t, expected, "fixture must declare %s", tc.expectOutput)

			var found []output.GCPResource
			for _, r := range resources {
				if r.ResourceType == tc.resourceType && containsName(r, name) {
					found = append(found, r)
				}
			}
			require.Len(t, found, 1, "fixture resource %q not found exactly once among %s results", name, tc.resourceType)

			got := make([]string, 0, len(found[0].Technologies))
			for _, tech := range found[0].Technologies {
				got = append(got, tech.CPE)
				assert.NotEmpty(t, tech.Source, "technology %s has no Source", tech.CPE)
				assert.NotEmpty(t, tech.Evidence, "technology %s has no Evidence", tech.CPE)
				assert.Regexp(t, `^cpe:2\.3(:[^:]+){11}$`, tech.CPE)
			}
			slices.Sort(got)
			assert.ElementsMatch(t, expected, got, "%s emitted the wrong CPE set — %s", name, tc.why)
		})
	}

	t.Run("every emitted CPE satisfies guard's Technology key regex", func(t *testing.T) {
		checked := 0
		for _, r := range resources {
			for _, tech := range r.Technologies {
				checked++
				assert.Regexp(t, `^cpe:2\.3(:[^:]+){11}$`, tech.CPE,
					"resource %s emitted a CPE guard would reject", r.ResourceID)
				assert.NotEmpty(t, tech.Source, "technology on %s has no Source", r.ResourceID)
				assert.NotEmpty(t, tech.Evidence, "technology on %s has no Evidence", r.ResourceID)
			}
		}
		require.NotZero(t, checked, "no CPEs were emitted at all; the check is vacuous")
		t.Logf("checked %d emitted technologies", checked)
	})

	t.Run("every emitted CPE carries the observed version verbatim", func(t *testing.T) {
		checked := 0
		for _, r := range resources {
			for _, tech := range r.Technologies {
				parts := strings.Split(tech.CPE, ":")
				require.Greater(t, len(parts), 5, "malformed CPE %q", tech.CPE)
				checked++
				// GCP spells versions without dots (python312, MYSQL_8_0), so the
				// decoder legitimately inserts them. Compare with separators
				// removed on both sides: digits may be re-punctuated, never
				// changed, dropped or invented.
				assert.Contains(t, stripSeparators(tech.Evidence), stripSeparators(parts[5]),
					"resource %s emitted version %q which does not appear in its own evidence %q — the observed version was rewritten",
					r.ResourceID, parts[5], tech.Evidence)
			}
		}
		require.NotZero(t, checked, "no CPEs were emitted at all; the check is vacuous")
		t.Logf("checked %d emitted technologies", checked)
	})
}

func stripSeparators(s string) string {
	return strings.NewReplacer(".", "", "_", "", "-", "").Replace(s)
}
