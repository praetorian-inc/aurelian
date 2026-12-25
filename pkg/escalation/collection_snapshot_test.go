package escalation

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestCollectionSnapshotAssembleUsesProductionAssembly(t *testing.T) {
	lambdaTrust := types.Policy{Statement: &types.PolicyStatementList{{
		Effect: "Allow", Action: &types.DynaString{"sts:AssumeRole"},
		Principal: &types.Principal{Service: &types.DynaString{"lambda.amazonaws.com"}},
	}}}
	gaad := types.NewAuthorizationAccountDetails(
		"111111111111",
		[]types.UserDetail{{Arn: "arn:aws:iam::111111111111:user/developer", UserName: "developer"}},
		nil,
		[]types.RoleDetail{{Arn: "arn:aws:iam::111111111111:role/admin", RoleName: "admin", AssumeRolePolicyDocument: lambdaTrust}},
		nil,
	)
	snapshot := CollectionSnapshot{
		Version: CollectionSnapshotVersion,
		GAAD:    gaad,
		Resources: []output.AWSResource{{
			ResourceType: "AWS::Lambda::Function",
			ResourceID:   "function:processor",
			ARN:          "arn:aws:lambda:us-east-1:111111111111:function:processor",
			AccountRef:   "111111111111",
			Region:       "us-east-1",
			Properties: map[string]any{
				"Role": "arn:aws:iam::111111111111:role/admin",
			},
		}},
		Attacker: "arn:aws:iam::111111111111:user/developer",
		CollectionCoverage: map[string]*CollectionCoverage{
			"111111111111": {IAMGAAD: true, LambdaExecutionRoles: true},
		},
	}

	data, err := json.Marshal(snapshot)
	require.NoError(t, err)

	loaded, err := LoadCollectionSnapshot(data)
	require.NoError(t, err)
	model, err := loaded.Assemble()
	require.NoError(t, err)

	require.Equal(t, ModelVersion, model.Version)
	require.Equal(t, snapshot.Attacker, model.Goal.Attacker)
	require.Len(t, model.Principals, 2)
	require.NotEmpty(t, model.StructuralFacts, "the snapshot must cross the production structural-fact collector")
	require.Equal(t, snapshot.CollectionCoverage, model.CollectionCoverage)
}

func TestCollectionSnapshotRejectsEverySecurityCriticalUnknown(t *testing.T) {
	fields := []string{"arn", "principal", "policy", "trust", "role_association", "account", "region"}
	for _, field := range fields {
		t.Run(field, func(t *testing.T) {
			snapshot := CollectionSnapshot{
				Version: CollectionSnapshotVersion,
				GAAD: types.NewAuthorizationAccountDetails(
					"111111111111",
					[]types.UserDetail{{Arn: "arn:aws:iam::111111111111:user/developer", UserName: "developer"}},
					nil, nil, nil,
				),
				Unknowns: []CollectionUnknown{{
					Address:          "aws_lambda_function.processor",
					Field:            field,
					Reason:           "value is unknown after plan",
					SecurityCritical: true,
				}},
			}

			_, err := snapshot.Assemble()
			require.ErrorContains(t, err, field)
		})
	}
}

func TestCollectionSnapshotRejectsDuplicateResourceIdentity(t *testing.T) {
	snapshot := CollectionSnapshot{
		Version: CollectionSnapshotVersion,
		GAAD: types.NewAuthorizationAccountDetails(
			"111111111111",
			[]types.UserDetail{{Arn: "arn:aws:iam::111111111111:user/developer", UserName: "developer"}},
			nil, nil, nil,
		),
		Resources: []output.AWSResource{
			{ResourceType: "AWS::Lambda::Function", ResourceID: "first", ARN: "arn:aws:lambda:us-east-1:111111111111:function:duplicate", AccountRef: "111111111111"},
			{ResourceType: "AWS::Lambda::Function", ResourceID: "second", ARN: "arn:aws:lambda:us-east-1:111111111111:function:duplicate", AccountRef: "111111111111"},
		},
	}

	_, err := snapshot.Assemble()
	require.ErrorContains(t, err, "duplicate resource identity")
}

func TestCollectionSnapshotRejectsMissingARNForEveryModeledResourceClass(t *testing.T) {
	for resourceType := range awsResourceTypeToSolver {
		t.Run(resourceType, func(t *testing.T) {
			snapshot := CollectionSnapshot{
				Version: CollectionSnapshotVersion,
				GAAD: types.NewAuthorizationAccountDetails(
					"111111111111", []types.UserDetail{{Arn: "attacker", UserName: "attacker"}}, nil, nil, nil,
				),
				Resources: []output.AWSResource{{
					ResourceType: resourceType,
					ResourceID:   "terraform-resource-name",
					AccountRef:   "111111111111",
				}},
			}

			_, err := snapshot.Assemble()
			require.ErrorContains(t, err, "requires arn")
		})
	}
}

func TestCollectionSnapshotRejectsUnsupportedVersion(t *testing.T) {
	snapshot := CollectionSnapshot{Version: "collection-snapshot-v2"}
	_, err := snapshot.Assemble()
	require.ErrorContains(t, err, "unsupported collection snapshot version")
}

func TestCollectionSnapshotKeepsOIDCProviders(t *testing.T) {
	var statements types.PolicyStatementList
	require.NoError(t, json.Unmarshal([]byte("["+webStatement("Allow", githubARN, `{}`)+"]"), &statements))
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
		Arn: "arn:aws:iam::111111111111:role/deploy", RoleName: "deploy",
		AssumeRolePolicyDocument: types.Policy{Statement: &statements},
	}}, nil)
	trust := func(m *Model) []StructuralFact {
		var facts []StructuralFact
		for _, fact := range m.StructuralFacts {
			if fact.Type == FactWebIdentityTrust {
				facts = append(facts, fact)
			}
		}
		return facts
	}

	for name, tc := range map[string]struct {
		providers []types.OIDCProvider
		older     bool // written before snapshots had providers
		want      []float64
	}{
		"audience known":             {providers: []types.OIDCProvider{{ARN: githubARN, ClientIDs: []string{"sts.amazonaws.com"}}}, want: []float64{1}},
		"audiences not read":         {providers: []types.OIDCProvider{{ARN: githubARN}}, want: []float64{0.5}},
		"no audience accepted":       {providers: []types.OIDCProvider{{ARN: githubARN, ClientIDs: []string{}}}},
		"account without providers":  {providers: []types.OIDCProvider{}},
		"providers not collected":    {want: []float64{0.5}},
		"snapshot without the field": {older: true, want: []float64{0.5}},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(CollectionSnapshot{Version: CollectionSnapshotVersion, GAAD: gaad, OIDCProviders: tc.providers})
			require.NoError(t, err)
			if tc.older {
				var fields map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(data, &fields))
				require.Contains(t, fields, "oidc_providers")
				delete(fields, "oidc_providers")
				data, err = json.Marshal(fields)
				require.NoError(t, err)
			}

			snapshot, err := LoadCollectionSnapshot(data)
			require.NoError(t, err)
			replayed, err := snapshot.Assemble()
			require.NoError(t, err)
			live, err := Assemble(AssembleInput{GAAD: gaad, OIDCProviders: tc.providers})
			require.NoError(t, err)

			var confidences []float64
			for _, fact := range trust(replayed) {
				confidences = append(confidences, fact.Confidence)
			}
			require.Equal(t, tc.want, confidences)
			require.Equal(t, trust(live), trust(replayed), "a replay gives the same facts as the live input")
		})
	}
}
