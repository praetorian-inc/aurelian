package escalation

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCoverageTracker_TableAndSecretPolicies(t *testing.T) {
	ct := NewCoverageTracker()
	for _, resourceType := range []string{"AWS::DynamoDB::Table", "AWS::SecretsManager::Secret"} {
		ct.MarkAttempted(resourceType)
		ct.RecordUnreadPolicy(output.AWSResource{ResourceType: resourceType, ARN: "arn:x"}, errors.New("denied"))
	}

	data, err := json.Marshal(ct.Build())
	require.NoError(t, err)
	assert.JSONEq(t, `{"dynamodb_table_policies": true, "secretsmanager_secret_policies": true}`, string(data))
	require.Len(t, ct.Errors(), 2)
	assert.Equal(t, "dynamodb_table_policies", ct.Errors()[0].Source)
	assert.Equal(t, "secretsmanager_secret_policies", ct.Errors()[1].Source)
}
