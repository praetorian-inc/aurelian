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

func samlRole(t *testing.T, name, statements string) types.RoleDetail {
	var policy types.Policy
	require.NoError(t, json.Unmarshal([]byte(`{"Statement": [`+statements+`]}`), &policy))
	return types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/" + name, RoleName: name, AssumeRolePolicyDocument: policy}
}

func TestSAMLLoginFacts(t *testing.T) {
	const (
		corp    = "arn:aws:iam::111111111111:saml-provider/corp"
		foreign = "arn:aws:iam::222222222222:saml-provider/other"
		aud     = `"Condition": {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}}`
	)
	audience := Condition{Key: "SAML:aud", Operator: "StringEquals", Values: []string{"https://signin.aws.amazon.com/saml"}}
	except := func(names ...string) Condition {
		return Condition{Key: "NotPrincipal", Operator: "Unknown", Values: names}
	}

	for name, tc := range map[string]struct {
		role, statements string
		want             []StructuralFact // From is left out
	}{
		"console login": {"Staff", `{"Effect": "Allow", "Principal": {"Federated": "` + corp + `"}, "Action": "sts:AssumeRoleWithSAML", ` + aud + `}`,
			[]StructuralFact{{Type: "saml_login_allowed", To: corp, Conditions: []Condition{audience}}}},
		"each statement and provider": {"Staff", `{"Effect": "Allow", "Principal": {"Federated": ["` + foreign + `", "` + corp + `"]}, "Action": ["sts:TagSession", "sts:assumerolewithsaml"]},
			{"Effect": "Deny", "Principal": {"Federated": "` + corp + `"}, "Action": "sts:*", ` + aud + `}`,
			[]StructuralFact{{Type: "saml_login_allowed", To: corp}, {Type: "saml_login_allowed", To: foreign}, {Type: "saml_login_denied", To: corp, Conditions: []Condition{audience}}}},
		"everyone": {"Staff", `{"Effect": "Allow", "Principal": "*", "NotAction": "sts:AssumeRole"}, {"Effect": "Allow", "Principal": {"Federated": "*"}, "Action": "*"}`,
			[]StructuralFact{{Type: "saml_login_allowed", To: "*"}, {Type: "saml_login_allowed", To: "*"}}},
		"not principal": {"Staff", `{"Effect": "Deny", "NotPrincipal": {"Federated": "` + corp + `"}, "Action": "sts:AssumeRoleWithSAML", ` + aud + `},
			{"Effect": "Allow", "NotPrincipal": {"Federated": "` + foreign + `"}, "Action": "sts:AssumeRoleWithSAML"}`,
			[]StructuralFact{{Type: "saml_login_denied", To: "*", Conditions: []Condition{except(corp), audience}}, {Type: "saml_login_allowed", To: "*", Conditions: []Condition{except(foreign)}}}},
		"role of IAM Identity Center": {"AWSReservedSSO_Admin_0123456789abcdef", `{"Effect": "Allow", "Principal": {"Federated": "` + corp + `"}, "Action": "sts:AssumeRoleWithSAML"}`,
			[]StructuralFact{{Type: "saml_login_allowed", To: corp}}},
		"other actions and principals": {"Staff", `{"Effect": "Allow", "Principal": {"Federated": "` + corp + `"}, "Action": "sts:AssumeRole"},
			{"Effect": "Allow", "Principal": "*", "NotAction": "sts:AssumeRoleWith*"},
			{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:root", "Service": "ec2.amazonaws.com", "Federated": "accounts.google.com"}, "Action": "sts:*"}`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			role := samlRole(t, tc.role, tc.statements)
			for i := range tc.want {
				tc.want[i].From, tc.want[i].Confidence = role.Arn, 1
			}
			var got []StructuralFact
			details := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{role}, nil)
			for _, fact := range CollectStructuralFacts(details, store.NewMap[output.AWSResource]()) {
				if fact.Type == FactSAMLLoginAllowed || fact.Type == FactSAMLLoginDenied {
					got = append(got, fact)
				}
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// No list means that the providers were not read. An empty one means that there are none.
func TestIdentitySources(t *testing.T) {
	model := func(account string, providers []string) *Model {
		details := types.NewAuthorizationAccountDetails(account, nil, nil, []types.RoleDetail{{Arn: "arn:aws:iam::" + account + ":role/r", RoleName: "r"}}, nil)
		snapshot := &CollectionSnapshot{Version: CollectionSnapshotVersion, GAAD: details, SAMLProviders: providers}
		data, err := json.Marshal(snapshot)
		require.NoError(t, err)
		loaded, err := LoadCollectionSnapshot(data)
		require.NoError(t, err)
		m, err := loaded.Assemble()
		require.NoError(t, err)
		return m
	}
	unread, none, two := model("111111111111", nil), model("222222222222", []string{}), model("333333333333", []string{"a", "b"})
	assert.Nil(t, unread.IdentitySources)

	merged, err := MergeModels([]*Model{unread, none, two, two})
	require.NoError(t, err)
	data, err := json.Marshal(merged.IdentitySources)
	require.NoError(t, err)
	assert.JSONEq(t, `[{"account": "222222222222", "saml_providers": []}, {"account": "333333333333", "saml_providers": ["a", "b"]}]`, string(data))

	merged.IdentitySources[1].SAMLProviders[0] = "changed"
	alone, err := MergeModels([]*Model{none})
	require.NoError(t, err)
	assert.Equal(t, none.IdentitySources, alone.IdentitySources)
	assert.Equal(t, "a", two.IdentitySources[0].SAMLProviders[0])
}

func TestTerraformPlanSAMLProviders(t *testing.T) {
	snapshot := snapshotFromPlan(t, nil, planResource{address: "aws_iam_saml_provider.p", values: map[string]any{"name": "corp"}})
	require.Empty(t, snapshot.Unknowns)
	assert.Equal(t, []string{"arn:aws:iam::111111111111:saml-provider/corp"}, snapshot.SAMLProviders)
	assert.NotNil(t, snapshotFromPlan(t, nil).SAMLProviders, "a plan without providers has none")
	requireUnknown(t, snapshotFromPlan(t, nil, planResource{address: "aws_iam_saml_provider.p", values: map[string]any{}}), "name")
}
