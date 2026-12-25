package escalation

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A number that was not read is missing, and zero is a number.
func TestAccessKeysAndPolicyVersions(t *testing.T) {
	const prefix = "arn:aws:iam::111111111111:"
	count := func(n int) *int { return &n }
	versions := func(n int) []types.PolicyVersion { return make([]types.PolicyVersion, n) }
	details := types.NewAuthorizationAccountDetails("111111111111",
		[]types.UserDetail{
			{Arn: prefix + "user/none", AccessKeyCount: count(0), InactiveAccessKeyCount: count(0)},
			{Arn: prefix + "user/two", AccessKeyCount: count(1), InactiveAccessKeyCount: count(1)},
			{Arn: prefix + "user/unread"},
			{Arn: prefix + "user/old-file", AccessKeyCount: count(1)},
		}, nil, []types.RoleDetail{{Arn: prefix + "role/r"}},
		[]types.ManagedPolicyDetail{
			{Arn: prefix + "policy/full", PolicyVersionList: versions(5)}, {Arn: prefix + "policy/app", PolicyVersionList: versions(1)},
			{Arn: prefix + "policy/unread"}, {Arn: prefix + "policy/partly", PolicyVersionList: versions(1), OnlyDefaultVersion: true},
			{Arn: "arn:aws:iam::aws:policy/ReadOnlyAccess", PolicyVersionList: versions(1)},
		})
	m, err := Assemble(AssembleInput{GAAD: details, Resources: store.NewMap[output.AWSResource]()})
	require.NoError(t, err)
	merged, err := MergeModels([]*Model{m, m})
	require.NoError(t, err)
	for _, model := range []*Model{m, merged} {
		keys := map[string]string{}
		for _, p := range model.Principals {
			data, err := json.Marshal(p.AccessKeys)
			require.NoError(t, err)
			keys[p.ARN[len(prefix):]] = string(data)
		}
		assert.Equal(t, map[string]string{"user/none": `{"active":0,"inactive":0}`, "user/two": `{"active":1,"inactive":1}`, "user/unread": "null", "user/old-file": "null", "role/r": "null"}, keys)
		data, err := json.Marshal(model.PolicyVersions)
		require.NoError(t, err)
		assert.JSONEq(t, `[{"policy": "`+prefix+`policy/app", "count": 1}, {"policy": "`+prefix+`policy/full", "count": 5}]`, string(data))
	}
}

func TestTerraformPlanAccessKeys(t *testing.T) {
	user := func(name string) planResource {
		return planResource{address: "aws_iam_user." + name, values: map[string]any{"name": name}}
	}
	key := func(address, status string) planResource {
		return planResource{address: "aws_iam_access_key." + address, values: map[string]any{"user": "u", "status": status}}
	}
	m, err := snapshotFromPlan(t, nil, user("u"), user("none"), key("a", "Active"), key("b", "Inactive")).Assemble()
	require.NoError(t, err)
	got := map[string]AccessKeys{}
	for _, p := range m.Principals {
		require.NotNil(t, p.AccessKeys)
		got[p.ARN] = *p.AccessKeys
	}
	assert.Equal(t, map[string]AccessKeys{"arn:aws:iam::111111111111:user/u": {Active: 1, Inactive: 1}, "arn:aws:iam::111111111111:user/none": {}}, got)
}
