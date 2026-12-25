//go:build integration

package recon

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/test/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// findSecretsRegion is the only region the find-secrets fixture provisions
// into, so every test against that fixture scans exactly this one.
const findSecretsRegion = "us-east-2"

// findSecretsFixture provisions the shared find-secrets fixture.
//
// Log events expire under the fixture's 1-day retention, so the stream is
// re-injected on every call: without it the CloudWatch Logs assertions fail on
// a long-lived fixture for reasons that have nothing to do with the code under
// test. Callers that never read logs pay one PutLogEvents for the consistency.
func findSecretsFixture(t *testing.T) testutil.Fixture {
	t.Helper()

	fixture := testutil.NewAWSFixture(t, "aws/recon/find-secrets")
	fixture.Setup()

	testutil.EnsureLogEvent(t, findSecretsRegion,
		fixture.Output("log_group_name"),
		fixture.Output("log_stream_name"),
		fixture.Output("log_event_message"),
	)

	return fixture
}

// findSecretsModule returns the registered find-secrets module.
func findSecretsModule(t *testing.T) plugin.Module {
	t.Helper()

	mod, ok := plugin.Get(plugin.PlatformAWS, plugin.CategoryRecon, "find-secrets")
	require.True(t, ok, "find-secrets module not registered in plugin system")
	return mod
}

// freshTitusDB returns a db-path pointing at a per-test temporary directory.
//
// Titus dedupes against its own database, so two runs sharing one DB can
// suppress each other's findings and turn an ordering change into a flake.
func freshTitusDB(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "titus.db")
}

// risksFrom filters the risk models out of a run's results.
func risksFrom(results []model.AurelianModel) []output.AurelianRisk {
	var risks []output.AurelianRisk
	for _, m := range results {
		switch r := m.(type) {
		case output.AurelianRisk:
			risks = append(risks, r)
		case *output.AurelianRisk:
			risks = append(risks, *r)
		}
	}
	return risks
}

// assertRiskShape asserts the invariants every find-secrets risk must hold
// regardless of how the module was invoked, so a caller-shape test can reuse
// them without restating them.
func assertRiskShape(t *testing.T, risks []output.AurelianRisk) {
	t.Helper()

	validSeverities := map[output.RiskSeverity]bool{
		output.RiskSeverityLow:      true,
		output.RiskSeverityMedium:   true,
		output.RiskSeverityHigh:     true,
		output.RiskSeverityCritical: true,
	}

	for _, risk := range risks {
		assert.True(t, strings.HasPrefix(risk.Name, "aws-secret-"),
			"risk name %q should start with aws-secret-", risk.Name)
		assert.True(t, validSeverities[risk.Severity],
			"unexpected severity %q for risk %s", risk.Severity, risk.Name)
		assert.NotEmpty(t, risk.Context,
			"risk context should not be empty for %s", risk.ImpactedResourceID)
	}
}

// hasRiskForIdentifier reports whether any risk references the given resource
// identifier, either exactly or as a substring of a longer ARN.
func hasRiskForIdentifier(risks []output.AurelianRisk, identifier string) bool {
	for _, risk := range risks {
		if risk.ImpactedResourceID == identifier ||
			strings.Contains(risk.ImpactedResourceID, identifier) {
			return true
		}
	}
	return false
}
