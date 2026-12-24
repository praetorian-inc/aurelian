package escalation

import (
	"regexp"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

var accountID = regexp.MustCompile(`^[0-9]{12}$`)

// withAccountRoots returns a copy of gaad in which every trust policy names an
// account by its root ARN. AWS also accepts the bare account ID and treats both
// the same. The original stays as it was collected.
func withAccountRoots(gaad *types.AuthorizationAccountDetails) *types.AuthorizationAccountDetails {
	var roles []types.RoleDetail
	gaad.Roles.Range(func(_ string, role types.RoleDetail) bool {
		roleARN, err := arn.Parse(role.Arn)
		if statements := role.AssumeRolePolicyDocument.Statement; err == nil && statements != nil {
			expanded := make(types.PolicyStatementList, len(*statements))
			for i, statement := range *statements {
				statement.Principal = expandAccounts(statement.Principal, roleARN.Partition)
				statement.NotPrincipal = expandAccounts(statement.NotPrincipal, roleARN.Partition)
				expanded[i] = statement
			}
			role.AssumeRolePolicyDocument.Statement = &expanded
		}
		roles = append(roles, role)
		return true
	})
	out := *gaad
	out.Roles = types.NewAuthorizationAccountDetails(gaad.AccountID, nil, nil, roles, nil).Roles
	return &out
}

func expandAccounts(principal *types.Principal, partition string) *types.Principal {
	if principal == nil || principal.AWS == nil {
		return principal
	}
	names := make(types.DynaString, len(*principal.AWS))
	for i, name := range *principal.AWS {
		if accountID.MatchString(name) {
			name = "arn:" + partition + ":iam::" + name + ":root"
		}
		names[i] = name
	}
	out := *principal
	out.AWS = &names
	return &out
}
