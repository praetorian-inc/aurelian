package organization

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cfntypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	management = "111111111111"
	delegate   = "222222222222"
	member     = "333333333333"
)

var errDenied = errors.New("AccessDeniedException")

// fakeAWS answers like an organization whose account `caller` makes the calls.
type fakeAWS struct {
	caller         string
	administrators []string
	describeErr    error
	listErr        error // for ListDelegatedAdministrators and ListAccounts
	accessErr      error
	status         cfntypes.OrganizationStatus
	calledAs       []cfntypes.CallAs
}

func (f *fakeAWS) DescribeOrganization(context.Context, *organizations.DescribeOrganizationInput, ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	if f.describeErr != nil {
		return nil, f.describeErr
	}
	return &organizations.DescribeOrganizationOutput{Organization: &orgtypes.Organization{MasterAccountId: aws.String(management)}}, nil
}

func (f *fakeAWS) ListAccounts(_ context.Context, in *organizations.ListAccountsInput, _ ...func(*organizations.Options)) (*organizations.ListAccountsOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	if in.NextToken == nil {
		return &organizations.ListAccountsOutput{NextToken: aws.String("2"), Accounts: []orgtypes.Account{
			{Id: aws.String(management), State: orgtypes.AccountStateActive},
			{Id: aws.String(delegate), Status: orgtypes.AccountStatusActive},
			{Id: aws.String("444444444444"), State: orgtypes.AccountStateSuspended, Status: orgtypes.AccountStatusActive},
		}}, nil
	}
	return &organizations.ListAccountsOutput{Accounts: []orgtypes.Account{{Id: aws.String(member), State: orgtypes.AccountStateActive}}}, nil
}

func (f *fakeAWS) ListDelegatedAdministrators(_ context.Context, in *organizations.ListDelegatedAdministratorsInput, _ ...func(*organizations.Options)) (*organizations.ListDelegatedAdministratorsOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	if aws.ToString(in.ServicePrincipal) != "member.org.stacksets.cloudformation.amazonaws.com" {
		return nil, errors.New("would list the administrators of every service")
	}
	out := &organizations.ListDelegatedAdministratorsOutput{}
	for _, id := range f.administrators {
		out.DelegatedAdministrators = append(out.DelegatedAdministrators, orgtypes.DelegatedAdministrator{Id: aws.String(id)})
	}
	return out, nil
}

func (f *fakeAWS) DescribeOrganizationsAccess(_ context.Context, in *cloudformation.DescribeOrganizationsAccessInput, _ ...func(*cloudformation.Options)) (*cloudformation.DescribeOrganizationsAccessOutput, error) {
	f.calledAs = append(f.calledAs, in.CallAs)
	if f.accessErr != nil {
		return nil, f.accessErr
	}
	return &cloudformation.DescribeOrganizationsAccessOutput{Status: f.status}, nil
}

func TestCollect(t *testing.T) {
	active := []string{management, delegate, member}
	enabled, disabled := cfntypes.OrganizationStatusEnabled, cfntypes.OrganizationStatusDisabled
	tests := []struct {
		name     string
		aws      fakeAWS
		want     *Context
		wantErrs int
		calledAs []cfntypes.CallAs
	}{
		{
			name: "management account",
			aws:  fakeAWS{caller: management, administrators: []string{delegate}, status: enabled},
			want: &Context{AccountID: management, ManagementAccountID: management, ActiveAccountIDs: active,
				StackSetsAdministratorIDs: []string{delegate}, StackSetsAdministratorsListed: true, StackSetsTrustedAccess: aws.Bool(true)},
			calledAs: []cfntypes.CallAs{cfntypes.CallAsSelf},
		},
		{
			name: "delegated administrator, trusted access off",
			aws:  fakeAWS{caller: delegate, administrators: []string{delegate}, status: disabled},
			want: &Context{AccountID: delegate, ManagementAccountID: management, ActiveAccountIDs: active,
				StackSetsAdministratorIDs: []string{delegate}, StackSetsAdministratorsListed: true, StackSetsTrustedAccess: aws.Bool(false)},
			calledAs: []cfntypes.CallAs{cfntypes.CallAsDelegatedAdmin},
		},
		{
			name: "delegated administrator of another service only",
			aws:  fakeAWS{caller: member, administrators: []string{delegate}},
			want: &Context{AccountID: member, ManagementAccountID: management, ActiveAccountIDs: active,
				StackSetsAdministratorIDs: []string{delegate}, StackSetsAdministratorsListed: true},
		},
		{
			name:     "ordinary member account: nothing is known, and that is no error",
			aws:      fakeAWS{caller: member, listErr: errDenied, accessErr: errDenied},
			want:     &Context{AccountID: member, ManagementAccountID: management},
			calledAs: []cfntypes.CallAs{cfntypes.CallAsDelegatedAdmin},
		},
		{
			name: "delegated administrator that may not list: only its own state is known",
			aws:  fakeAWS{caller: delegate, listErr: errDenied, status: enabled},
			want: &Context{AccountID: delegate, ManagementAccountID: management,
				StackSetsAdministratorIDs: []string{delegate}, StackSetsTrustedAccess: aws.Bool(true)},
			wantErrs: 1,
			calledAs: []cfntypes.CallAs{cfntypes.CallAsDelegatedAdmin},
		},
		{
			name:     "management account without permissions",
			aws:      fakeAWS{caller: management, listErr: errDenied, accessErr: errDenied},
			want:     &Context{AccountID: management, ManagementAccountID: management},
			wantErrs: 3,
			calledAs: []cfntypes.CallAs{cfntypes.CallAsSelf},
		},
		{
			name: "account without an organization",
			aws:  fakeAWS{caller: member, describeErr: &orgtypes.AWSOrganizationsNotInUseException{}},
		},
		{
			name:     "organization cannot be read",
			aws:      fakeAWS{caller: member, describeErr: errDenied},
			wantErrs: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, errs := Collect(context.Background(), tt.aws.caller, &tt.aws, &tt.aws)
			assert.Equal(t, tt.want, got)
			require.Len(t, errs, tt.wantErrs, "%v", errs)
			assert.Equal(t, tt.calledAs, tt.aws.calledAs)
		})
	}
}
