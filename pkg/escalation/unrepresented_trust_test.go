package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
)

func TestCollectStructuralFacts_UnrepresentedTrust(t *testing.T) {
	const roleARN = "arn:aws:iam::111111111111:role/R"
	list := func(values ...string) *types.DynaString { d := types.DynaString(values); return &d }
	condition := &types.Condition{"StringEquals": types.ConditionStatement{"aws:SourceAccount": types.DynaString{"111111111111"}}}
	assume := list("sts:AssumeRole")

	for name, tc := range map[string]struct {
		statement types.PolicyStatement
		want      map[string]bool // whether the fact has the condition
	}{
		"not principal":                {types.PolicyStatement{Effect: "Allow", NotPrincipal: &types.Principal{AWS: list("arn:aws:iam::111111111111:user/u")}, Action: assume}, map[string]bool{"NotPrincipal": false}},
		"with a condition":             {types.PolicyStatement{Effect: "Allow", NotPrincipal: &types.Principal{AWS: list("arn:aws:iam::111111111111:user/u")}, Action: assume, Condition: condition}, map[string]bool{"NotPrincipal": true}},
		"federated by name":            {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{Federated: list("accounts.google.com", "arn:aws:iam::111111111111:saml-provider/P")}, Action: list("sts:AssumeRoleWithWebIdentity")}, map[string]bool{}},
		"federated, every action":      {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{Federated: list("accounts.google.com")}, Action: list("sts:*")}, map[string]bool{}},
		"identity pools":               {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{Federated: list("cognito-identity.amazonaws.com")}, Action: list("sts:AssumeRoleWithWebIdentity"), Condition: condition}, map[string]bool{}},
		"same name, but no provider":   {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{AWS: list("accounts.google.com")}, Action: assume}, map[string]bool{"accounts.google.com": false}},
		"account ID":                   {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{AWS: list("222222222222")}, Action: assume}, map[string]bool{"222222222222": false}},
		"service, cannot assume":       {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{Service: list("pods.eks.amazonaws.com")}, Action: list("sts:TagSession")}, map[string]bool{}},
		"not principal, cannot assume": {types.PolicyStatement{Effect: "Allow", NotPrincipal: &types.Principal{AWS: list("arn:aws:iam::111111111111:user/u")}, Action: list("sts:TagSession", "sts:SetSourceIdentity")}, map[string]bool{}},
		"action pattern":               {types.PolicyStatement{Effect: "Allow", NotPrincipal: &types.Principal{AWS: list("arn:aws:iam::111111111111:user/u")}, Action: list("sts:tagsession", "STS:Assume*")}, map[string]bool{"NotPrincipal": false}},
		"with SAML":                    {types.PolicyStatement{Effect: "Allow", NotPrincipal: &types.Principal{AWS: list("arn:aws:iam::111111111111:user/u")}, Action: list("sts:AssumeRoleWithSAML")}, map[string]bool{"NotPrincipal": false}},
		"not action":                   {types.PolicyStatement{Effect: "Allow", NotPrincipal: &types.Principal{AWS: list("arn:aws:iam::111111111111:user/u")}, NotAction: list("sts:TagSession")}, map[string]bool{"NotPrincipal": false}},
		"not action, cannot assume":    {types.PolicyStatement{Effect: "Allow", NotPrincipal: &types.Principal{AWS: list("arn:aws:iam::111111111111:user/u")}, NotAction: list("sts:Assume*")}, map[string]bool{}},
		"service by not action":        {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{Service: list("ec2.amazonaws.com")}, NotAction: list("sts:TagSession")}, map[string]bool{}},
		"service":                      {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{Service: list("ec2.amazonaws.com")}, Action: assume}, map[string]bool{}},
		"everyone":                     {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{AWS: list("*")}, Action: assume}, map[string]bool{}},
		"deleted principals":           {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{AWS: list("AIDAEXAMPLE", "AROAEXAMPLE")}, Action: assume}, map[string]bool{}},
		"deny":                         {types.PolicyStatement{Effect: "Deny", NotPrincipal: &types.Principal{AWS: list("arn:aws:iam::111111111111:user/u")}, Action: assume}, map[string]bool{}},
	} {
		t.Run(name, func(t *testing.T) {
			gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
				Arn: roleARN, RoleName: "R", AssumeRolePolicyDocument: types.Policy{Statement: &types.PolicyStatementList{tc.statement}},
			}}, nil)
			got := map[string]bool{}
			for _, fact := range CollectStructuralFacts(gaad, store.NewMap[output.AWSResource]()) {
				if fact.Type == "unrepresented_trust" {
					assert.Equal(t, roleARN, fact.From)
					assert.Equal(t, 1.0, fact.Confidence)
					got[fact.To] = len(fact.Conditions) > 0
				}
			}
			assert.Equal(t, tc.want, got)
		})
	}
}
