package escalation

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestCollectionSnapshotKeepsUnreadIdentityPools(t *testing.T) {
	// The role accepts every pool of its own account.
	var statements types.PolicyStatementList
	require.NoError(t, json.Unmarshal([]byte("["+webStatement("Allow", cognitoIssuer, `{}`)+"]"), &statements))
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
		Arn: "arn:aws:iam::111111111111:role/app", RoleName: "app",
		AssumeRolePolicyDocument: types.Policy{Statement: &statements},
	}}, nil)

	for name, tc := range map[string]struct {
		read, older bool // older: written before snapshots had the field
		want        []float64
	}{
		"pools read":                 {read: true},
		"some pools not read":        {want: []float64{0.5}},
		"snapshot without the field": {read: true, older: true, want: []float64{0.5}},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(CollectionSnapshot{Version: CollectionSnapshotVersion, GAAD: gaad, IdentityPoolsRead: tc.read})
			require.NoError(t, err)
			if tc.older {
				var fields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(data, &fields))
				require.Contains(t, fields, "identity_pools_read")
				delete(fields, "identity_pools_read")
				data, err = json.Marshal(fields)
				require.NoError(t, err)
			}
			snapshot, err := LoadCollectionSnapshot(data)
			require.NoError(t, err)
			model, err := snapshot.Assemble()
			require.NoError(t, err)

			require.Equal(t, tc.want, webTrustConfidences(model))
		})
	}
}

// A role in a plan can accept a pool that exists outside of the plan.
func TestTerraformPlanRoleAcceptsPoolOutsideThePlan(t *testing.T) {
	const pool = `{"address":"aws_cognito_identity_pool.p","type":"aws_cognito_identity_pool","values":{"identity_pool_name":"p"}}`
	const named = `{"StringEquals":{"cognito-identity.amazonaws.com:aud":"us-east-1:11111111-2222-3333-4444-555555555555"}}`
	for name, tc := range map[string]struct {
		trust string
		pools string
		want  []float64
	}{
		"every pool of the account":                 {trust: webStatement("Allow", cognitoIssuer, `{}`), want: []float64{0.5}},
		"every pool of the account, one is planned": {trust: webStatement("Allow", cognitoIssuer, `{}`), pools: "," + pool, want: []float64{0.5}},
		"one pool outside of the plan":              {trust: webStatement("Allow", cognitoIssuer, named), want: []float64{0.5}},
		"no pool":                                   {trust: `{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"ec2.amazonaws.com"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			trust, err := json.Marshal(`{"Statement":[` + tc.trust + `]}`)
			require.NoError(t, err)
			snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2","planned_values":{"root_module":{"resources":[
				{"address":"aws_iam_role.r","type":"aws_iam_role","values":{"name":"r","assume_role_policy":`+string(trust)+`}}`+tc.pools+`]}}}`),
				TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			model, err := snapshot.Assemble()
			require.NoError(t, err)
			require.Equal(t, tc.want, webTrustConfidences(model))
		})
	}
}

func webTrustConfidences(model *Model) []float64 {
	var confidences []float64
	for _, fact := range model.StructuralFacts {
		if fact.Type == FactWebIdentityTrust {
			confidences = append(confidences, fact.Confidence)
		}
	}
	return confidences
}
