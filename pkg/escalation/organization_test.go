package escalation

import (
	"encoding/json"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/aurelian/pkg/aws/organization"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

func organizationFacts(org *organization.Context, resources ...output.AWSResource) []string {
	collected := store.NewMap[output.AWSResource]()
	for _, r := range resources {
		collected.Set(r.ARN, r)
	}
	var out []string
	for _, f := range CollectOrganizationFacts(org, "aws", collected) {
		short := func(arn string) string {
			if len(arn) == len("arn:aws:iam::111111111111:root") {
				return arn[13:16]
			}
			return arn
		}
		out = append(out, string(f.Type)+" "+short(f.From)+">"+short(f.To))
	}
	return out
}

func TestCollectOrganizationFacts(t *testing.T) {
	const m, d, o = "111111111111", "222222222222", "333333333333"
	tests := []struct {
		name string
		org  *organization.Context
		want []string
	}{
		{"nothing known", nil, nil},
		{"everything known", &organization.Context{
			AccountID: m, ManagementAccountID: m, ActiveAccountIDs: []string{m, d, o},
			StackSetsAdministratorIDs: []string{d}, StackSetsAdministratorsListed: true, StackSetsTrustedAccess: aws.Bool(true),
		}, []string{
			"organization_management_account 111>111",
			"organization_management_account 222>111", "stacksets_delegated_administrator 222>222",
			"organization_management_account 333>111", "stacksets_not_delegated_administrator 333>333",
			"stacksets_trusted_access_on 111>111",
		}},
		{"an ordinary member does not know whether it is delegated", &organization.Context{AccountID: o, ManagementAccountID: m},
			[]string{"organization_management_account 111>111", "organization_management_account 333>111"}},
		{"a delegate that cannot list says nothing about others", &organization.Context{
			AccountID: d, ManagementAccountID: m, ActiveAccountIDs: []string{m, d, o},
			StackSetsAdministratorIDs: []string{d}, StackSetsTrustedAccess: aws.Bool(false),
		}, []string{
			"organization_management_account 111>111",
			"organization_management_account 222>111", "stacksets_delegated_administrator 222>222",
			"organization_management_account 333>111", "stacksets_trusted_access_off 111>111",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assert.Equal(t, tt.want, organizationFacts(tt.org)) })
	}
}

func TestStackSetDeploymentFacts(t *testing.T) {
	stackSet := func(name, model string, accounts any) output.AWSResource {
		return output.AWSResource{ResourceType: "AWS::CloudFormation::StackSet", ARN: name, AccountRef: "111111111111",
			Properties: map[string]any{"PermissionModel": model, "StackInstanceAccounts": accounts}}
	}
	assert.Equal(t, []string{"stackset_deployed_to live>222"},
		organizationFacts(nil, stackSet("live", "SERVICE_MANAGED", []string{"222222222222"})))
	assert.Equal(t, []string{"stackset_deployed_to replayed>222"},
		organizationFacts(nil, stackSet("replayed", "SERVICE_MANAGED", []any{"222222222222"})))
	assert.Empty(t, organizationFacts(nil, stackSet("self", "SELF_MANAGED", []string{"222222222222"})))
	assert.Empty(t, organizationFacts(nil, stackSet("empty", "SERVICE_MANAGED", nil)))
}

// A snapshot carries the organization to the model, with the partition of the
// collected principals.
func TestSnapshotOrganization(t *testing.T) {
	gaad := types.NewAuthorizationAccountDetails("222222222222",
		[]types.UserDetail{{Arn: "arn:aws-us-gov:iam::222222222222:user/dev", UserName: "dev"}}, nil, nil, nil)
	data, err := json.Marshal(CollectionSnapshot{Version: CollectionSnapshotVersion, GAAD: gaad,
		Organization: &organization.Context{AccountID: "222222222222", ManagementAccountID: "111111111111"},
		Resources: []output.AWSResource{{ResourceType: "AWS::CloudFormation::StackSet", AccountRef: "111111111111",
			ARN: "arn:aws-us-gov:cloudformation:us-gov-west-1:111111111111:stackset/base:id"}},
	})
	require.NoError(t, err)
	snapshot, err := LoadCollectionSnapshot(data)
	require.NoError(t, err)
	m, err := snapshot.Assemble()
	require.NoError(t, err)
	assert.Contains(t, m.StructuralFacts, StructuralFact{Type: FactOrganizationManagementAccount,
		From: "arn:aws-us-gov:iam::222222222222:root", To: "arn:aws-us-gov:iam::111111111111:root", Confidence: 1})
	assert.Equal(t, []Resource{{ARN: "arn:aws-us-gov:cloudformation:us-gov-west-1:111111111111:stackset/base:id",
		Type: ResourceTypeCloudFormationStackSet, Account: "111111111111"}}, m.Resources)
}
