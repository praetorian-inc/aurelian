package escalation

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/aurelian/pkg/types"
)

func roleTrusting(t *testing.T, arn, statements string) types.RoleDetail {
	t.Helper()
	var policy types.Policy
	require.NoError(t, json.Unmarshal([]byte(`{"Version": "2012-10-17", "Statement": `+statements+`}`), &policy))
	return types.RoleDetail{Arn: arn, RoleName: "target", AssumeRolePolicyDocument: policy}
}

func assembledTrusts(t *testing.T, role types.RoleDetail) []string {
	t.Helper()
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{role}, nil)
	model, err := Assemble(AssembleInput{GAAD: gaad})
	require.NoError(t, err)
	var trusted []string
	for _, fact := range model.StructuralFacts {
		if fact.Type == FactTrustRelationship {
			trusted = append(trusted, fact.To)
		}
	}
	return trusted
}

func TestABareAccountIDInATrustPolicyIsTheAccountRoot(t *testing.T) {
	for name, tc := range map[string]struct {
		role, principal string
		want            []string
	}{
		"other account":                {"arn:aws:iam::111111111111:role/target", `{"AWS": "222222222222"}`, []string{"arn:aws:iam::222222222222:root"}},
		"partition of the role":        {"arn:aws-cn:iam::111111111111:role/target", `{"AWS": "222222222222"}`, []string{"arn:aws-cn:iam::222222222222:root"}},
		"both forms are one principal": {"arn:aws:iam::111111111111:role/target", `{"AWS": ["222222222222", "arn:aws:iam::222222222222:root"]}`, []string{"arn:aws:iam::222222222222:root"}},
		"other principals stay": {"arn:aws:iam::111111111111:role/target", `{"AWS": ["222222222222", "arn:aws:iam::333333333333:user/a", "*"]}`,
			[]string{"arn:aws:iam::222222222222:root", "arn:aws:iam::333333333333:user/a", "*"}},
		"not an account ID":    {"arn:aws:iam::111111111111:role/target", `{"AWS": ["22222222222", "2222222222222", "22222222222a", "AIDAEXAMPLE1"]}`, nil},
		"not an AWS principal": {"arn:aws:iam::111111111111:role/target", `{"Federated": "222222222222"}`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			role := roleTrusting(t, tc.role, `[{"Effect": "Allow", "Principal": `+tc.principal+`, "Action": "sts:AssumeRole"}]`)
			assert.Equal(t, tc.want, assembledTrusts(t, role))
		})
	}
}

func TestAccountIDsAreExpandedInEveryKindOfStatement(t *testing.T) {
	const input = `[
		{"Effect": "Deny", "Principal": {"AWS": "222222222222"}, "Action": "sts:AssumeRole"},
		{"Effect": "Allow", "NotPrincipal": {"AWS": ["333333333333"]}, "Action": "sts:AssumeRole"},
		{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]`
	role := roleTrusting(t, "arn:aws:iam::111111111111:role/target", input)
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{role}, nil)

	expanded, _ := withAccountRoots(gaad).Roles.Get(role.Arn)
	statements := *expanded.AssumeRolePolicyDocument.Statement
	assert.Equal(t, types.DynaString{"arn:aws:iam::222222222222:root"}, *statements[0].Principal.AWS)
	assert.Equal(t, types.DynaString{"arn:aws:iam::333333333333:root"}, *statements[1].NotPrincipal.AWS)
	assert.Equal(t, types.DynaString{"lambda.amazonaws.com"}, *statements[2].Principal.Service)

	// The collected data is also written out, so it must stay as AWS returned it.
	original, _ := gaad.Roles.Get(role.Arn)
	assert.Equal(t, roleTrusting(t, role.Arn, input), original)
}
