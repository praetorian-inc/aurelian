//go:build integration

package recon

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/test/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAzureTechnologyEmission runs the real list-all module against a live
// subscription and asserts the exact CPE set emitted for each fixture
// resource. Expected sets are hand-written HCL literals in outputs.tf, never
// computed from software.Detect, which would compare the code to itself.
//
// The web app case also answers whether ARG's list-all projection carries
// properties.siteConfig for microsoft.web/sites: an empty CPE set there means
// it does not.
func TestAzureTechnologyEmission(t *testing.T) {
	fixture := testutil.NewAzureFixture(t, "azure/recon/technology-emission")
	fixture.Setup()

	mod, ok := plugin.Get(plugin.PlatformAzure, plugin.CategoryRecon, "list-all")
	require.True(t, ok, "azure list-all module not registered")

	// ARG ingests new resources with a lag of minutes, so a scan started right
	// after apply can miss them. Rescan until both fixture resources appear.
	wantIDs := []string{fixture.Output("webapp_id"), fixture.Output("postgres_server_id")}
	var results []model.AurelianModel
	deadline := time.Now().Add(10 * time.Minute)
	for {
		var err error
		results, err = testutil.RunAndCollect(t, mod, plugin.Config{
			Args: map[string]any{
				"subscription-ids": []string{fixture.Output("subscription_id")},
			},
			Context: context.Background(),
		})
		require.NoError(t, err)

		missing := 0
		for _, id := range wantIDs {
			if r := findAzureResource(t, results, id); r == nil {
				missing++
			}
		}
		if missing == 0 || time.Now().After(deadline) {
			break
		}
		t.Logf("%d fixture resource(s) not yet in ARG; rescanning in 30s", missing)
		time.Sleep(30 * time.Second)
	}

	cases := []struct {
		name, idOutput, expectOutput, why string
	}{
		{"web app/linuxFxVersion", "webapp_id", "expected_webapp_cpes",
			"PYTHON|3.11 is read from the nested properties.siteConfig.linuxFxVersion"},
		{"postgres flexible server/version", "postgres_server_id", "expected_postgres_cpes",
			"flat properties.version=16 resolves to every live postgresql vendor"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := fixture.Output(tc.idOutput)
			res := findAzureResource(t, results, id)
			require.NotNil(t, res, "fixture resource %q not found among %d results", id, len(results))

			props, _ := json.Marshal(res.Properties)
			t.Logf("%s Properties: %s", id, props)

			assert.ElementsMatch(t, fixture.OutputList(tc.expectOutput), azureCPEsOf(*res),
				"%s emitted the wrong CPE set — %s", id, tc.why)
		})
	}

	t.Run("every emitted CPE is well formed and carries its observed version", func(t *testing.T) {
		checked := 0
		for _, r := range results {
			res, ok := r.(output.AzureResource)
			if !ok {
				continue
			}
			for _, tech := range res.Technologies {
				checked++
				assert.Regexp(t, `^cpe:2\.3(:[^:]+){11}$`, tech.CPE, "resource %s", res.ResourceID)
				assert.NotEmpty(t, tech.Source, "technology on %s has no Source", res.ResourceID)
				parts := strings.Split(tech.CPE, ":")
				require.Greater(t, len(parts), 5)
				assert.Contains(t, tech.Evidence, parts[5],
					"resource %s: version %q absent from evidence %q", res.ResourceID, parts[5], tech.Evidence)
			}
		}
		require.NotZero(t, checked, "no CPEs emitted at all; the check is vacuous")
	})
}

// findAzureResource matches by exact resource ID, case-insensitively: Azure IDs
// are exact but ARG lowercases parts of them. Fails if more than one matches.
func findAzureResource(t *testing.T, results []model.AurelianModel, id string) *output.AzureResource {
	t.Helper()
	var found []output.AzureResource
	for _, r := range results {
		if res, ok := r.(output.AzureResource); ok && strings.EqualFold(res.ResourceID, id) {
			found = append(found, res)
		}
	}
	switch len(found) {
	case 0:
		return nil
	case 1:
		return &found[0]
	default:
		t.Fatalf("%q matched %d resources; expected exactly one", id, len(found))
		return nil
	}
}

func azureCPEsOf(r output.AzureResource) []string {
	out := make([]string, 0, len(r.Technologies))
	for _, tech := range r.Technologies {
		out = append(out, tech.CPE)
	}
	slices.Sort(out)
	return out
}
