package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		"federated by name":            {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{Federated: list("accounts.google.com", "arn:aws:iam::111111111111:saml-provider/P")}, Action: list("sts:AssumeRoleWithWebIdentity")}, map[string]bool{"accounts.google.com": false}},
		"federated, every action":      {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{Federated: list("accounts.google.com")}, Action: list("sts:*")}, map[string]bool{"accounts.google.com": false}},
		"federated, with a condition":  {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{Federated: list("graph.facebook.com")}, Action: list("sts:AssumeRoleWithWebIdentity"), Condition: condition}, map[string]bool{"graph.facebook.com": true}},
		"federated, wrong action":      {types.PolicyStatement{Effect: "Allow", Principal: &types.Principal{Federated: list("accounts.google.com", "cognito-identity.amazonaws.com")}, Action: assume}, map[string]bool{}},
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

// A role whose trust policy was read must not look like one whose policy was not:
// each principal that it trusts has a fact, in live accounts and in Terraform plans.
func TestTrustFacts_WebIdentityProviders(t *testing.T) {
	const (
		oidc    = planAccount + "oidc-provider/token.actions.githubusercontent.com"
		service = `{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}`
	)
	web := func(provider string) string {
		return `{"Effect":"Allow","Principal":{"Federated":"` + provider + `"},"Action":"sts:AssumeRoleWithWebIdentity"}`
	}
	for name, tc := range map[string]struct {
		statements string // "" if the policy was not read
		want       map[string]StructuralFactType
	}{
		"Google":               {web("accounts.google.com"), map[string]StructuralFactType{"accounts.google.com": FactUnrepresentedTrust}},
		"Amazon":               {web("www.amazon.com"), map[string]StructuralFactType{"www.amazon.com": FactUnrepresentedTrust}},
		"OIDC provider":        {web(oidc), map[string]StructuralFactType{oidc: FactTrustRelationship}},
		"Cognito":              {web("cognito-identity.amazonaws.com"), map[string]StructuralFactType{identityPoolService: FactServiceTrust}},
		"Cognito in GovCloud":  {web("cognito-identity-us-gov.amazonaws.com"), map[string]StructuralFactType{identityPoolService: FactServiceTrust}},
		"Google and a service": {web("accounts.google.com") + "," + service, map[string]StructuralFactType{"accounts.google.com": FactUnrepresentedTrust, "ec2.amazonaws.com": FactServiceTrust}},
		"Google, Cognito, provider": {`{"Effect":"Allow","Principal":{"Federated":["accounts.google.com","cognito-identity.amazonaws.com","` + oidc + `"]},"Action":"sts:AssumeRoleWithWebIdentity"}`,
			map[string]StructuralFactType{"accounts.google.com": FactUnrepresentedTrust, identityPoolService: FactServiceTrust, oidc: FactTrustRelationship}},
		"not read": {"", map[string]StructuralFactType{}},
	} {
		t.Run(name, func(t *testing.T) {
			role := types.RoleDetail{Arn: planAccount + "role/r", RoleName: "r"}
			values := map[string]any{"name": "r"}
			if tc.statements != "" {
				text := `{"Version":"2012-10-17","Statement":[` + tc.statements + `]}`
				policy, err := types.NewPolicyFromJSON([]byte(text))
				require.NoError(t, err)
				role.AssumeRolePolicyDocument = *policy
				values["assume_role_policy"] = text
			}
			facts := map[string][]StructuralFact{
				"live": CollectStructuralFacts(types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{role}, nil), store.NewMap[output.AWSResource]()),
			}
			plan, err := snapshotFromPlan(t, nil, planResource{address: "aws_iam_role.r", values: values}).Assemble()
			if tc.statements == "" {
				require.ErrorContains(t, err, "assume_role_policy", "a plan without the policy gives no model")
			} else {
				require.NoError(t, err)
				facts["plan"] = plan.StructuralFacts
			}
			for source, facts := range facts {
				got := map[string]StructuralFactType{}
				for _, fact := range facts {
					switch fact.Type {
					case FactServiceTrust, FactTrustRelationship, FactUnrepresentedTrust:
						assert.Equal(t, role.Arn, fact.From)
						assert.NotContains(t, got, fact.To, "one fact per principal")
						got[fact.To] = fact.Type
					}
				}
				assert.Equal(t, tc.want, got, source)
			}
		})
	}
}
