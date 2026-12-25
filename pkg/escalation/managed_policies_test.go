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

const policyPrefix = "arn:aws:iam::111111111111:policy/"

func document(t *testing.T, statements string) types.Policy {
	var policy types.Policy
	require.NoError(t, json.Unmarshal([]byte(`{"Statement": [`+statements+`]}`), &policy))
	return policy
}

// managedPolicyModel has customer policies with these statements by name, and a
// user with one inline policy.
func managedPolicyModel(t *testing.T, inline string, policies map[string]string) *Model {
	var details []types.ManagedPolicyDetail
	for name, statements := range policies {
		details = append(details, types.ManagedPolicyDetail{Arn: policyPrefix + name, PolicyName: name, PolicyVersionList: []types.PolicyVersion{
			{VersionId: "v1", Document: document(t, `{"Effect": "Allow", "Action": "old:*", "Resource": "*"}`)},
			{VersionId: "v2", IsDefaultVersion: true, Document: document(t, statements)}}})
	}
	details = append(details, types.ManagedPolicyDetail{Arn: policyPrefix + "team/unread", PolicyName: "unread"})
	user := types.UserDetail{Arn: "arn:aws:iam::111111111111:user/u", UserName: "u", UserPolicyList: []types.InlinePolicy{{PolicyName: "p", PolicyDocument: document(t, inline)}}}
	m, err := Assemble(AssembleInput{GAAD: types.NewAuthorizationAccountDetails("111111111111", []types.UserDetail{user}, nil, nil, details), Resources: store.NewMap[output.AWSResource]()})
	require.NoError(t, err)
	return m
}

func attachIf(operator, key, values string) string {
	return `{"Effect": "Allow", "Action": "iam:AttachUserPolicy", "Resource": "*", "Condition": {"` + operator + `": {"` + key + `": ` + values + `}}}`
}

func TestManagedPoliciesThatConditionsName(t *testing.T) {
	const allow = `{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}`
	policies := map[string]string{"admin": `{"Effect": "Allow", "Action": "*", "Resource": "*"}`, "team/a": allow, "team/b": allow, "other": allow}
	for name, tc := range map[string]struct {
		inline string
		want   []string
	}{
		"in full":           {attachIf("ArnEquals", "iam:PolicyARN", `["`+policyPrefix+`admin", "`+policyPrefix+`other"]`), []string{"admin", "other"}},
		"key in other case": {attachIf("StringEquals", "IAM:policyarn", `"`+policyPrefix+`admin"`), []string{"admin"}},
		"boundary":          {attachIf("StringEquals", "iam:PermissionsBoundary", `"`+policyPrefix+`other"`), []string{"other"}},
		"pattern":           {attachIf("ArnLike", "iam:PolicyARN", `"arn:aws:iam::*:policy/team/*"`), []string{"team/a", "team/b"}},
		"variable":          {attachIf("ArnLike", "iam:PolicyARN", `"arn:aws:iam::${aws:PrincipalAccount}:policy/admin"`), []string{"admin"}},
		"negative operator": {attachIf("ArnNotEquals", "iam:PolicyARN", `"`+policyPrefix+`admin"`), []string{"admin"}},
		"not in account":    {attachIf("ArnEquals", "iam:PolicyARN", `"arn:aws:iam::aws:policy/ReadOnlyAccess"`), nil},
		"another key":       {attachIf("StringEquals", "aws:PrincipalArn", `"`+policyPrefix+`admin"`), nil},
		"no condition":      {allow, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, policy := range managedPolicyModel(t, tc.inline, policies).ManagedPolicies {
				got = append(got, policy.ARN[len(policyPrefix):])
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// A condition in a managed policy counts too, also in one that nobody has.
func TestManagedPolicyNamedByManagedPolicy(t *testing.T) {
	m := managedPolicyModel(t, `{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}`, map[string]string{
		"delegate": attachIf("ArnEquals", "iam:PolicyARN", `"`+policyPrefix+`named"`), "named": `{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}`})
	require.Len(t, m.ManagedPolicies, 1)
	assert.Equal(t, policyPrefix+"named", m.ManagedPolicies[0].ARN)
}

func TestManagedPolicyContent(t *testing.T) {
	mfa := `"Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}`
	m := managedPolicyModel(t, attachIf("ArnEquals", "iam:PolicyARN", `"`+policyPrefix+`p"`), map[string]string{"p": `
		{"Effect": "Allow", "Action": ["iam:*", "s3:*"], "Resource": ["a", "b"], ` + mfa + `},
		{"Effect": "Allow", "NotAction": "iam:*", "NotResource": ["c", "d"], ` + mfa + `},
		{"Effect": "Deny", "Action": "iam:*", "NotResource": "e"}`})
	data, err := json.Marshal(m.ManagedPolicies)
	require.NoError(t, err)
	const isMFA = `{"key": "aws:MultiFactorAuthPresent", "operator": "Bool", "values": ["true"]}`
	assert.JSONEq(t, `[{"arn": "`+policyPrefix+`p", "statements": [
		{"effect": "Allow", "action": "iam:*", "resource": "a", "conditions": [`+isMFA+`]},
		{"effect": "Allow", "action": "iam:*", "resource": "b", "conditions": [`+isMFA+`]},
		{"effect": "Allow", "action": "s3:*", "resource": "a", "conditions": [`+isMFA+`]},
		{"effect": "Allow", "action": "s3:*", "resource": "b", "conditions": [`+isMFA+`]},
		{"effect": "Allow", "action": "*", "not_actions": ["iam:*"], "resource": "*", "conditions": [`+isMFA+`, {"key": "NotResource", "operator": "Unknown", "values": ["c", "d"]}]},
		{"effect": "Deny", "action": "iam:*", "resource": "*"}]}]`, string(data))

	merged, err := MergeModels([]*Model{m, m})
	require.NoError(t, err)
	assert.Equal(t, m.ManagedPolicies, merged.ManagedPolicies)
	merged.ManagedPolicies[0].Statements[0].Conditions[0].Values[0] = "changed"
	assert.Equal(t, "true", m.ManagedPolicies[0].Statements[0].Conditions[0].Values[0])
}
