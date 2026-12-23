package escalation

import (
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/praetorian-inc/aurelian/pkg/aws/organization"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
)

// CollectOrganizationFacts tells the solver who can deploy service-managed
// StackSets and where they are deployed. It emits nothing for what is unknown.
func CollectOrganizationFacts(org *organization.Context, partition string, resources store.Map[output.AWSResource]) []StructuralFact {
	root := func(accountID string) string { return fmt.Sprintf("arn:%s:iam::%s:root", partition, accountID) }
	fact := func(kind StructuralFactType, from, to string) StructuralFact {
		return StructuralFact{Type: kind, From: from, To: to, Confidence: 1.0}
	}

	var facts []StructuralFact
	if org != nil && org.ManagementAccountID != "" {
		management := root(org.ManagementAccountID)
		known := slices.Concat([]string{org.AccountID, org.ManagementAccountID}, org.StackSetsAdministratorIDs, org.ActiveAccountIDs)
		slices.Sort(known)
		for _, accountID := range slices.Compact(known) {
			account := root(accountID)
			facts = append(facts, fact(FactOrganizationManagementAccount, account, management))
			switch {
			case org.IsStackSetsAdministrator(accountID):
				facts = append(facts, fact(FactStackSetsDelegatedAdministrator, account, account))
			case org.StackSetsAdministratorsListed && accountID != org.ManagementAccountID:
				facts = append(facts, fact(FactStackSetsNotDelegatedAdministrator, account, account))
			}
		}
		if org.StackSetsTrustedAccess != nil {
			state := FactStackSetsTrustedAccessOff
			if *org.StackSetsTrustedAccess {
				state = FactStackSetsTrustedAccessOn
			}
			facts = append(facts, fact(state, management, management))
		}
	}

	resources.Range(func(_ string, r output.AWSResource) bool {
		if r.ResourceType == "AWS::CloudFormation::StackSet" && r.Properties["PermissionModel"] == "SERVICE_MANAGED" {
			for _, accountID := range stringList(r.Properties["StackInstanceAccounts"]) {
				facts = append(facts, fact(FactStackSetDeployedTo, r.ARN, root(accountID)))
			}
		}
		return true
	})
	return facts
}

// stringList reads a list that is typed when collected and untyped when it was
// loaded from a snapshot.
func stringList(value any) []string {
	switch list := value.(type) {
	case []string:
		return list
	case []any:
		var out []string
		for _, item := range list {
			if text, ok := item.(string); ok {
				out = append(out, text)
			}
		}
		return out
	}
	return nil
}

// partitionOf returns the partition of an ARN, such as "aws-us-gov".
func partitionOf(principalARN string) string {
	if parsed, err := arn.Parse(principalARN); err == nil && parsed.Partition != "" {
		return parsed.Partition
	}
	return "aws"
}
