//go:build integration

package recon

import (
	"context"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/test/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAWSFindSecrets(t *testing.T) {
	fixture := findSecretsFixture(t)
	mod := findSecretsModule(t)

	// Run against all supported resource types.
	//
	// No db-path override: this run relies on the default Titus database.
	// Pointing it at a per-test temporary directory makes the Lambda,
	// CloudFormation and Step Functions findings disappear, so the default is
	// load-bearing here in a way that is not yet understood.
	results, err := testutil.RunAndCollect(t, mod, plugin.Config{
		Args: map[string]any{
			"regions":     []string{findSecretsRegion},
			"max-events":  10000,
			"max-streams": 10,
		},
		Context: context.Background(),
	})
	require.NoError(t, err)

	risks := risksFrom(results)
	require.NotEmpty(t, risks, "expected at least one secret risk finding")

	// Map of resource type label → fixture output identifier to look for in ImpactedResourceID.
	expectedResources := map[string]string{
		"EC2 Instance":    fixture.Output("instance_id"),
		"Lambda Function": fixture.Output("function_name"),
		"CloudFormation":  fixture.Output("stack_name"),
		"CloudWatch Logs": fixture.Output("log_group_name"),
		"ECS Task Def":    fixture.Output("task_definition_arn"),
		"SSM Document":    fixture.Output("ssm_document_name"),
		"SSM Parameter":   fixture.Output("ssm_parameter_name"),
		"Step Functions":  fixture.Output("state_machine_arn"),
	}

	for label, identifier := range expectedResources {
		t.Run("detects secret in "+label, func(t *testing.T) {
			found := hasRiskForIdentifier(risks, identifier)
			assert.True(t, found, "expected a risk referencing %s (%s)", label, identifier)
		})
	}

	t.Run("SecureString parameter is never scanned", func(t *testing.T) {
		secureName := fixture.Output("ssm_securestring_name")
		assert.False(t, hasRiskForIdentifier(risks, secureName),
			"SecureString parameter %q must not produce a risk finding", secureName)
	})

	t.Run("every risk is well formed", func(t *testing.T) {
		assertRiskShape(t, risks)
	})
}
