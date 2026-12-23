// Package organization reads the place of an AWS account in its organization, as
// far as service-managed CloudFormation StackSets depend on it.
package organization

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cfntypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
)

// stackSetsPrincipal is the service that StackSets delegated administrators are
// registered for.
const stackSetsPrincipal = "member.org.stacksets.cloudformation.amazonaws.com"

// Context is what one account can see of its organization. Only
// DescribeOrganization works from every account. The other calls need the
// management account or a delegated administrator, so the rest may be unknown.
type Context struct {
	AccountID           string `json:"account_id"`
	ManagementAccountID string `json:"management_account_id"`

	// ActiveAccountIDs lists every active account of the organization.
	ActiveAccountIDs []string `json:"active_account_ids,omitempty"`

	// StackSetsAdministratorIDs names the known delegated administrators for
	// StackSets. Any other account is only known not to be one if
	// StackSetsAdministratorsListed is set.
	StackSetsAdministratorIDs     []string `json:"stacksets_administrator_ids,omitempty"`
	StackSetsAdministratorsListed bool     `json:"stacksets_administrators_listed,omitempty"`

	// StackSetsTrustedAccess tells whether StackSets may deploy to the accounts
	// of the organization.
	StackSetsTrustedAccess *bool `json:"stacksets_trusted_access,omitempty"`
}

// IsStackSetsAdministrator tells whether an account is known to be a delegated
// administrator for StackSets.
func (c *Context) IsStackSetsAdministrator(accountID string) bool {
	return c != nil && slices.Contains(c.StackSetsAdministratorIDs, accountID)
}

// OrganizationsClient is the part of the Organizations API that Collect needs.
type OrganizationsClient interface {
	DescribeOrganization(context.Context, *organizations.DescribeOrganizationInput, ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error)
	organizations.ListAccountsAPIClient
	organizations.ListDelegatedAdministratorsAPIClient
}

// CloudFormationClient is the part of the CloudFormation API that Collect needs.
type CloudFormationClient interface {
	DescribeOrganizationsAccess(context.Context, *cloudformation.DescribeOrganizationsAccessInput, ...func(*cloudformation.Options)) (*cloudformation.DescribeOrganizationsAccessOutput, error)
}

// Collect reads the organization of an account. It returns nil for an account
// without one. The errors name what stays unknown although this account could
// have read it; the context is still usable.
func Collect(ctx context.Context, accountID string, org OrganizationsClient, cfn CloudFormationClient) (*Context, []error) {
	described, err := org.DescribeOrganization(ctx, &organizations.DescribeOrganizationInput{})
	if err != nil {
		var none *orgtypes.AWSOrganizationsNotInUseException
		if errors.As(err, &none) {
			return nil, nil
		}
		return nil, []error{fmt.Errorf("describe organization: %w", err)}
	}
	if described.Organization == nil || aws.ToString(described.Organization.MasterAccountId) == "" {
		return nil, []error{errors.New("describe organization: the response names no management account")}
	}

	result := &Context{AccountID: accountID, ManagementAccountID: *described.Organization.MasterAccountId}
	isManagement := accountID == result.ManagementAccountID
	var errs []error

	administrators, err := listStackSetsAdministrators(ctx, org)
	if err == nil {
		result.StackSetsAdministratorIDs = administrators
		result.StackSetsAdministratorsListed = true
	} else if isManagement {
		errs = append(errs, fmt.Errorf("list delegated administrators: %w", err))
	}

	if isManagement || result.IsStackSetsAdministrator(accountID) || !result.StackSetsAdministratorsListed {
		enabled, err := trustedAccess(ctx, cfn, isManagement)
		switch {
		case err == nil:
			result.StackSetsTrustedAccess = enabled
			// AWS only answers a member account that is a delegated administrator.
			if !isManagement && !result.StackSetsAdministratorsListed {
				result.StackSetsAdministratorIDs = []string{accountID}
			}
		case isManagement || result.IsStackSetsAdministrator(accountID):
			errs = append(errs, fmt.Errorf("describe trusted access of StackSets: %w", err))
		}
	}

	active, err := listActiveAccounts(ctx, org)
	if err == nil {
		result.ActiveAccountIDs = active
	} else if isManagement || result.IsStackSetsAdministrator(accountID) {
		errs = append(errs, fmt.Errorf("list the accounts of the organization: %w", err))
	}
	return result, errs
}

func trustedAccess(ctx context.Context, cfn CloudFormationClient, isManagement bool) (*bool, error) {
	callAs := cfntypes.CallAsDelegatedAdmin
	if isManagement {
		callAs = cfntypes.CallAsSelf
	}
	access, err := cfn.DescribeOrganizationsAccess(ctx, &cloudformation.DescribeOrganizationsAccessInput{CallAs: callAs})
	if err != nil {
		return nil, err
	}
	if access.Status == "" {
		return nil, errors.New("the response has no status")
	}
	enabled := access.Status == cfntypes.OrganizationStatusEnabled
	return &enabled, nil
}

func listStackSetsAdministrators(ctx context.Context, org OrganizationsClient) ([]string, error) {
	var ids []string
	pages := organizations.NewListDelegatedAdministratorsPaginator(org, &organizations.ListDelegatedAdministratorsInput{
		ServicePrincipal: aws.String(stackSetsPrincipal),
	})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, administrator := range page.DelegatedAdministrators {
			ids = append(ids, aws.ToString(administrator.Id))
		}
	}
	return ids, nil
}

func listActiveAccounts(ctx context.Context, org OrganizationsClient) ([]string, error) {
	var ids []string
	pages := organizations.NewListAccountsPaginator(org, &organizations.ListAccountsInput{})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, account := range page.Accounts {
			// AWS replaced Status with State in 2026.
			if account.State == orgtypes.AccountStateActive ||
				account.State == "" && account.Status == orgtypes.AccountStatusActive {
				ids = append(ids, aws.ToString(account.Id))
			}
		}
	}
	return ids, nil
}
