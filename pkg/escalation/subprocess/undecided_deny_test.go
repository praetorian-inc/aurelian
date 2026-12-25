package subprocess

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam/orgpolicies"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// userWithDeny may do everything, except what a Deny on everything with this condition takes away.
func userWithDeny(t *testing.T, condition string) (*types.AuthorizationAccountDetails, string) {
	const user = "arn:aws:iam::111111111111:user/u"
	statements := `{"Effect": "Allow", "Action": "*", "Resource": "*"}`
	if condition != "" {
		statements += `, {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": ` + condition + `}`
	}
	return types.NewAuthorizationAccountDetails("111111111111", []types.UserDetail{{Arn: user, UserName: "u",
		UserPolicyList: []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: statementsOf(t, statements)}}}}}, nil, nil, nil), user
}

func TestUndecidedDeny(t *testing.T) {
	const unknown = "a Deny that applies only if"
	for name, tc := range map[string]struct {
		condition string
		want      []Condition
		denied    bool
	}{
		"outside the organization":        {`{"StringNotEquals": {"aws:PrincipalOrgID": "o-1"}}`, []Condition{{"aws:PrincipalOrgID", "StringEquals", []string{"o-1"}}}, false},
		"outside a VPC endpoint, if any":  {`{"StringNotEqualsIfExists": {"aws:SourceVpce": ["a", "b"]}}`, []Condition{{"aws:SourceVpce", "StringEquals", []string{"a", "b"}}}, false},
		"in a VPC endpoint, if any":       {`{"StringEqualsIfExists": {"aws:SourceVpce": "a"}}`, []Condition{{"aws:SourceVpce", "Null", []string{"false"}}, {"aws:SourceVpce", "StringNotEquals", []string{"a"}}}, false},
		"other address":                   {`{"NotIpAddress": {"aws:SourceIp": "192.0.2.0/24"}}`, []Condition{{"aws:SourceIp", "IpAddress", []string{"192.0.2.0/24"}}}, false},
		"through a service":               {`{"Bool": {"aws:ViaAWSService": "true"}}`, []Condition{{"aws:ViaAWSService", "BoolIfExists", []string{"false"}}}, false},
		"without MFA":                     {`{"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}`, []Condition{{"aws:MultiFactorAuthPresent", "Bool", []string{"true"}}}, false},
		"a key that nobody knows":         {`{"StringEquals": {"custom:key": "x"}}`, []Condition{{"custom:key", "StringNotEquals", []string{"x"}}}, false},
		"unless a key is sent":            {`{"Null": {"aws:SourceVpce": "true"}}`, []Condition{{"aws:SourceVpce", "Null", []string{"false"}}}, false},
		"set operator":                    {`{"ForAnyValue:StringEquals": {"aws:TagKeys": "x"}}`, []Condition{{unknown, "Unknown", []string{"aws:TagKeys ForAnyValue:StringEquals [x]"}}}, false},
		"two keys, one known to hold":     {`{"StringNotEquals": {"aws:PrincipalOrgID": "o-1", "aws:PrincipalAccount": "222222222222"}}`, []Condition{{unknown, "Unknown", []string{"aws:PrincipalAccount StringNotEquals [222222222222] and aws:PrincipalOrgID StringNotEquals [o-1]"}}}, false},
		"two keys, one known not to hold": {`{"StringNotEquals": {"aws:PrincipalOrgID": "o-1", "aws:PrincipalAccount": "111111111111"}}`, nil, false},
		"surely applies":                  {`{"StringEquals": {"aws:PrincipalAccount": "111111111111"}}`, nil, true},
		"surely applies, no key missing":  {`{"Bool": {"aws:SecureTransport": "true"}}`, nil, true},
		"surely does not apply":           {`{"StringNotEquals": {"aws:PrincipalAccount": "111111111111"}}`, nil, false},
		"empty condition":                 {`{}`, nil, true},
		"no Deny":                         {"", nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			details, user := userWithDeny(t, tc.condition)
			evaluator := NewEvaluator(details, nil, nil)
			got, err := evaluator.CheckSpecific(user, "iam:AttachUserPolicy", user)
			require.NoError(t, err)
			grants, err := evaluator.WhoCan("iam:AttachUserPolicy", []string{user})
			require.NoError(t, err)
			if tc.denied {
				assert.Equal(t, "denied", got.Result)
				assert.Empty(t, grants)
				return
			}
			assert.Equal(t, "allowed", got.Result)
			assert.Equal(t, tc.want, got.Conditions)
			require.Len(t, grants, 1)
			assert.ElementsMatch(t, tc.want, grants[0].Conditions)
		})
	}
}

// Service control policies often have such a Deny. The same one at two levels counts once.
func TestUndecidedDeny_ServiceControlPolicy(t *testing.T) {
	details, user := userWithDeny(t, "")
	var policies orgpolicies.OrgPolicies
	require.NoError(t, json.Unmarshal([]byte(`{
		"scps": [
			{"policySummary": {"Arn": "arn:full"}, "policyContent": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}},
			{"policySummary": {"Arn": "arn:perimeter"}, "policyContent": {"Statement": [{"Effect": "Deny", "Action": "iam:*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:SourceVpc": "vpc-1"}}}]}}],
		"targets": [{"id": "111111111111", "type": "ACCOUNT", "account": {"id": "111111111111"},
			"scps": {"direct": ["arn:full", "arn:perimeter"], "parents": [{"id": "r-1", "policies": ["arn:full", "arn:perimeter"]}]}}]}`), &policies))
	got, err := NewEvaluator(details, &policies, nil).CheckSpecific(user, "iam:AttachUserPolicy", user)
	require.NoError(t, err)
	assert.Equal(t, &CheckResponse{Result: "allowed", Conditions: []Condition{{"aws:SourceVpc", "StringEquals", []string{"vpc-1"}}}}, got)
}

func statementsOf(t *testing.T, statements string) *types.PolicyStatementList {
	var policy types.Policy
	require.NoError(t, json.Unmarshal([]byte(`{"Statement": [`+statements+`]}`), &policy))
	return policy.Statement
}
