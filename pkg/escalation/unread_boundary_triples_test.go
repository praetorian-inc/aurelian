package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssemble_UnreadBoundaryInEvaluatedTriples(t *testing.T) {
	const unread = "arn:aws:iam::111111111111:policy/unread"
	limited := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/limited", RoleName: "limited", PermissionsBoundary: types.ManagedPolicy{PolicyArn: unread}}
	free := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/free", RoleName: "free"}
	// No permission was found for these two.
	silentRole := types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/silent", RoleName: "silent", PermissionsBoundary: limited.PermissionsBoundary}
	silentUser := types.UserDetail{Arn: "arn:aws:iam::111111111111:user/silent", UserName: "silent", PermissionsBoundary: limited.PermissionsBoundary}
	details := types.NewAuthorizationAccountDetails("111111111111", []types.UserDetail{silentUser, {Arn: "arn:aws:iam::111111111111:user/free", UserName: "free"}}, nil, []types.RoleDetail{limited, free, silentRole}, nil)
	condition := boundaryStatements(types.NewAuthorizationAccountDetails("111111111111", nil, nil, nil, nil), limited.PermissionsBoundary)[0].Conditions
	require.NotEmpty(t, condition)
	silent := []EvaluatedTriple{
		{Principal: silentRole.Arn, Action: "*", Target: "*", Allowed: false, Conditions: condition},
		{Principal: silentUser.Arn, Action: "*", Target: "*", Allowed: false, Conditions: condition},
	}
	relationships := store.NewMap[output.AWSIAMRelationship]()
	for _, role := range []types.RoleDetail{limited, free} {
		relationships.Set(role.Arn, output.AWSIAMRelationship{
			Principal: output.AWSIAMResource{AWSResource: output.AWSResource{ARN: role.Arn}}, Action: "iam:PassRole", Resource: output.AWSResource{ARN: free.Arn}})
	}

	m, err := Assemble(AssembleInput{
		GAAD:      details,
		Resources: store.NewMap[output.AWSResource](), Relationships: relationships, PermissionFormat: "evaluated_triples",
	})
	require.NoError(t, err)

	assert.ElementsMatch(t, append(silent,
		EvaluatedTriple{Principal: limited.Arn, Action: "iam:PassRole", Target: free.Arn, Allowed: true, Conditions: condition},
		EvaluatedTriple{Principal: free.Arn, Action: "iam:PassRole", Target: free.Arn, Allowed: true},
	), m.PermissionSource.Triples)
	assert.Len(t, m.CollectionErrors, 1)

	none := collectEvaluatedTriples(store.NewMap[output.AWSIAMRelationship](), details)
	assert.Subset(t, none, silent)
	assert.Len(t, none, 3, "also for the role with a permission above")
}
