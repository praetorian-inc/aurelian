package gaad

import (
	"encoding/json"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const boundaryARN = "arn:aws:iam::111111111111:policy/boundary"

// AWS names the ARN of a permissions boundary differently from that of an attached policy.
func TestConvertKeepsPermissionsBoundary(t *testing.T) {
	boundary := &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: aws.String(boundaryARN), PermissionsBoundaryType: iamtypes.PermissionsBoundaryAttachmentTypePolicy}
	attached := []iamtypes.AttachedPolicy{{PolicyArn: aws.String("arn:aws:iam::aws:policy/ReadOnlyAccess"), PolicyName: aws.String("ReadOnlyAccess")}}
	wantAttached := []types.ManagedPolicy{{PolicyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess", PolicyName: "ReadOnlyAccess"}}

	role, err := convertOne[iamtypes.RoleDetail, types.RoleDetail](iamtypes.RoleDetail{PermissionsBoundary: boundary, AttachedManagedPolicies: attached})
	require.NoError(t, err)
	assert.Equal(t, boundaryARN, role.PermissionsBoundary.PolicyArn)
	assert.Equal(t, wantAttached, role.AttachedManagedPolicies)

	user, err := convertOne[iamtypes.UserDetail, types.UserDetail](iamtypes.UserDetail{PermissionsBoundary: boundary, AttachedManagedPolicies: attached})
	require.NoError(t, err)
	assert.Equal(t, boundaryARN, user.PermissionsBoundary.PolicyArn)
	assert.Equal(t, wantAttached, user.AttachedManagedPolicies)

	none, err := convertOne[iamtypes.RoleDetail, types.RoleDetail](iamtypes.RoleDetail{})
	require.NoError(t, err)
	assert.Empty(t, none.PermissionsBoundary)
}

func TestFilesKeepPermissionsBoundary(t *testing.T) {
	var details types.AuthorizationAccountDetails
	require.NoError(t, json.Unmarshal([]byte(`{"RoleDetailList": [{"Arn": "r", "PermissionsBoundary": {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": "`+boundaryARN+`"}}]}`), &details))
	role, _ := details.Roles.Get("r")
	assert.Equal(t, boundaryARN, role.PermissionsBoundary.PolicyArn, "file of AWS")

	data, err := json.Marshal(&details)
	require.NoError(t, err)
	var again types.AuthorizationAccountDetails
	require.NoError(t, json.Unmarshal(data, &again))
	role, _ = again.Roles.Get("r")
	assert.Equal(t, boundaryARN, role.PermissionsBoundary.PolicyArn, "file of Aurelian")
}
