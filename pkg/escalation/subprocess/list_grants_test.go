package subprocess

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A Deny that is limited must not look like a Deny of everything.
func TestListGrants_KeepsTheLimitsOfStatements(t *testing.T) {
	var policy types.Policy
	require.NoError(t, json.Unmarshal([]byte(`{"Statement": [
		{"Effect": "Allow", "NotAction": ["iam:*", "sts:*"], "Resource": "*"},
		{"Effect": "Deny", "NotAction": ["ec2:RunInstances", "iam:PassRole"], "Resource": "*"},
		{"Effect": "Deny", "Action": "ec2:*", "Resource": "*", "Condition": {"Bool": {"aws:ViaAWSService": "true"}}},
		{"Effect": "Deny", "Action": "ec2:*", "NotResource": "arn:aws:ec2:us-east-1:*:*"}]}`), &policy))
	user := types.UserDetail{Arn: "arn:aws:iam::111111111111:user/u", UserName: "u", UserPolicyList: []types.InlinePolicy{{PolicyName: "p", PolicyDocument: policy}}}
	none := types.UserDetail{Arn: "arn:aws:iam::111111111111:user/none", UserName: "none"}

	response, err := NewEvaluator(types.NewAuthorizationAccountDetails("111111111111", []types.UserDetail{user, none}, nil, nil, nil), nil, nil).ListGrants()
	require.NoError(t, err)
	statements := map[string]string{}
	for _, entry := range response.Entries {
		data, err := json.Marshal(entry.EffectiveStatements)
		require.NoError(t, err)
		statements[entry.Principal] = string(data)
	}
	assert.JSONEq(t, `[
		{"effect": "Allow", "action": "*", "not_actions": ["iam:*", "sts:*"], "resource": "*"},
		{"effect": "Deny", "action": "*", "not_actions": ["ec2:RunInstances", "iam:PassRole"], "resource": "*"},
		{"effect": "Deny", "action": "ec2:*", "resource": "*", "conditions": [{"key": "aws:ViaAWSService", "operator": "Bool", "values": ["true"]}]},
		{"effect": "Deny", "action": "ec2:*", "resource": "*", "not_resources": ["arn:aws:ec2:us-east-1:*:*"]}]`, statements[user.Arn])
	assert.Equal(t, "[]", statements[none.Arn], "a list, not null")
}
