package gaad

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam/orgpolicies"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// AWS ignores the case of actions in policies. The results always have its own spelling.
func TestAnalyze_ActionsInAnyCase(t *testing.T) {
	const (
		prefix   = "arn:aws:iam::111111111111:"
		function = "arn:aws:lambda:us-east-1:111111111111:function:f"
	)
	for _, tc := range []struct{ passRole, assumeRole, addPermission string }{
		{"iam:PassRole", "sts:AssumeRole", "lambda:AddPermission"},
		{"iam:passrole", "sts:assumerole", "lambda:addpermission"},
		{"iam:Passrole", "sts:assumeRole", "lambda:addPermission"},
		{"IAM:PassRole", "STS:AssumeRole", "Lambda:AddPermission"},
		{"IAM:PASSROLE", "STS:ASSUMEROLE", "LAMBDA:ADDPERMISSION"},
	} {
		t.Run(tc.passRole, func(t *testing.T) {
			allow := func(principal *types.Principal, actions ...string) *types.PolicyStatementList {
				list := types.DynaString(actions)
				return &types.PolicyStatementList{{Effect: "Allow", Action: &list, Resource: &types.DynaString{"*"}, Principal: principal}}
			}
			trust := types.PolicyStatementList{{Effect: "Allow", Action: &types.DynaString{tc.assumeRole}, Principal: &types.Principal{AWS: &types.DynaString{prefix + "root"}}}}
			details := types.NewAuthorizationAccountDetails("111111111111",
				[]types.UserDetail{{Arn: prefix + "user/u", UserName: "u", UserPolicyList: []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: allow(nil, tc.passRole, tc.assumeRole)}}}}}, nil,
				[]types.RoleDetail{{Arn: prefix + "role/r", RoleName: "r", AssumeRolePolicyDocument: types.Policy{Statement: &trust}}}, nil)
			resources := store.NewMap[output.AWSResource]()
			resources.Set(function, output.AWSResource{ResourceType: "AWS::Lambda::Function", ARN: function, Region: "us-east-1", AccountRef: "111111111111",
				ResourcePolicy: &types.Policy{Statement: allow(&types.Principal{Service: &types.DynaString{"events.amazonaws.com"}}, tc.addPermission)}})

			results, err := NewGaadAnalyzer().Analyze(details, orgpolicies.NewDefaultOrgPolicies(), resources)
			require.NoError(t, err)
			for _, key := range []string{
				prefix + "user/u|iam:PassRole|" + prefix + "role/r",
				prefix + "user/u|sts:AssumeRole|" + prefix + "role/r",
				"arn:aws:events:*:*:*|lambda:AddPermission|" + function,
			} {
				_, found := results.Get(key)
				assert.True(t, found, key)
			}
		})
	}
}
