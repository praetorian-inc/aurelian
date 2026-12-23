package enumeration

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cfntypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
)

func TestBuildStackSetResource(t *testing.T) {
	stackSet := &cfntypes.StackSet{
		StackSetName:          aws.String("org-baseline"),
		StackSetARN:           aws.String("arn:aws:cloudformation:us-east-2:123456789012:stackset/org-baseline:abc-123"),
		AdministrationRoleARN: aws.String("arn:aws:iam::123456789012:role/AWSCloudFormationStackSetAdministrationRole"),
		ExecutionRoleName:     aws.String("AWSCloudFormationStackSetExecutionRole"),
	}

	r := buildStackSetResource(stackSet, "123456789012", "us-east-2")

	assert.Equal(t, "AWS::CloudFormation::StackSet", r.ResourceType)
	assert.Equal(t, "org-baseline", r.ResourceID)
	assert.Equal(t, "arn:aws:cloudformation:us-east-2:123456789012:stackset/org-baseline:abc-123", r.ARN)
	assert.Equal(t, "123456789012", r.AccountRef)
	assert.Equal(t, "us-east-2", r.Region)
	// AdministrationRoleARN must be captured so resource_service_role.yaml can substring-match
	// it inside the flattened properties JSON string and create the HAS_ROLE edge.
	assert.Equal(t, "arn:aws:iam::123456789012:role/AWSCloudFormationStackSetAdministrationRole", r.Properties["AdministrationRoleARN"])
	// ExecutionRoleName is a NAME, not an ARN; captured for completeness but never matches a role ARN.
	assert.Equal(t, "AWSCloudFormationStackSetExecutionRole", r.Properties["ExecutionRoleName"])
	// Stack sets carry no resource policy.
	assert.Nil(t, r.ResourcePolicy)
}

func TestBuildStackSetResourceNoRole(t *testing.T) {
	// A service-managed stack set has no administration role — fail-closed: no ARN to match, no edge.
	stackSet := &cfntypes.StackSet{
		StackSetName: aws.String("service-managed"),
		StackSetARN:  aws.String("arn:aws:cloudformation:us-west-2:123456789012:stackset/service-managed:def-456"),
	}

	r := buildStackSetResource(stackSet, "123456789012", "us-west-2")

	assert.Equal(t, "service-managed", r.ResourceID)
	assert.Equal(t, "", r.Properties["AdministrationRoleARN"])
	assert.Equal(t, "", r.Properties["ExecutionRoleName"])
}

func TestBuildStackSetResourceNilArn(t *testing.T) {
	// A missing ARN must not panic; the ARN falls back to a synthesized form.
	stackSet := &cfntypes.StackSet{
		StackSetName:          aws.String("no-arn-ss"),
		AdministrationRoleARN: aws.String("arn:aws:iam::123456789012:role/admin-role"),
	}

	r := buildStackSetResource(stackSet, "123456789012", "eu-west-1")

	assert.Equal(t, "arn:aws:cloudformation:eu-west-1:123456789012:stackset/no-arn-ss", r.ARN)
	assert.Equal(t, "no-arn-ss", r.ResourceID)
	assert.Equal(t, "arn:aws:iam::123456789012:role/admin-role", r.Properties["AdministrationRoleARN"])
}

// fakeStackSets is a member account with one self-managed stack set of its own
// that sees the service-managed one of its organization as a delegated administrator.
type fakeStackSets struct {
	instancesErr error
}

func (f fakeStackSets) ListStackSets(_ context.Context, in *cloudformation.ListStackSetsInput, _ ...func(*cloudformation.Options)) (*cloudformation.ListStackSetsOutput, error) {
	name := "own"
	if in.CallAs == cfntypes.CallAsDelegatedAdmin {
		name = "organization"
	}
	out := &cloudformation.ListStackSetsOutput{Summaries: []cfntypes.StackSetSummary{{StackSetName: &name}}}
	if in.Status != cfntypes.StackSetStatusActive {
		out.Summaries = append(out.Summaries, cfntypes.StackSetSummary{StackSetName: aws.String("deleted")})
	}
	return out, nil
}

func (f fakeStackSets) DescribeStackSet(_ context.Context, in *cloudformation.DescribeStackSetInput, _ ...func(*cloudformation.Options)) (*cloudformation.DescribeStackSetOutput, error) {
	set := &cfntypes.StackSet{StackSetName: in.StackSetName, PermissionModel: cfntypes.PermissionModelsSelfManaged,
		StackSetARN: aws.String("arn:aws:cloudformation:us-east-1:222222222222:stackset/own:id")}
	if in.CallAs == cfntypes.CallAsDelegatedAdmin {
		set.PermissionModel = cfntypes.PermissionModelsServiceManaged
		set.StackSetARN = aws.String("arn:aws:cloudformation:us-east-1:111111111111:stackset/organization:id")
	}
	return &cloudformation.DescribeStackSetOutput{StackSet: set}, nil
}

func (f fakeStackSets) ListStackInstances(_ context.Context, in *cloudformation.ListStackInstancesInput, _ ...func(*cloudformation.Options)) (*cloudformation.ListStackInstancesOutput, error) {
	instance := func(account string, status cfntypes.StackInstanceStatus) cfntypes.StackInstanceSummary {
		return cfntypes.StackInstanceSummary{Account: &account, Status: status}
	}
	if in.NextToken == nil {
		return &cloudformation.ListStackInstancesOutput{NextToken: aws.String("2"), Summaries: []cfntypes.StackInstanceSummary{
			instance("333333333333", cfntypes.StackInstanceStatusCurrent), instance("333333333333", cfntypes.StackInstanceStatusOutdated),
			instance("444444444444", cfntypes.StackInstanceStatusInoperable),
		}}, nil
	}
	if f.instancesErr != nil {
		return nil, f.instancesErr
	}
	return &cloudformation.ListStackInstancesOutput{Summaries: []cfntypes.StackInstanceSummary{
		instance("555555555555", cfntypes.StackInstanceStatusOutdated)}}, nil
}

func TestListStackSets(t *testing.T) {
	list := func(e *CloudFormationStackSetEnumerator, client stackSetClient) (map[string]output.AWSResource, error) {
		e.skipReport = NewSkipReport()
		out := pipeline.New[output.AWSResource]()
		var err error
		go func() {
			defer out.Close()
			err = e.listStackSets(context.Background(), client, "us-east-1", "222222222222", out)
		}()
		got := map[string]output.AWSResource{}
		for r := range out.Range() {
			got[r.ResourceID] = r
		}
		return got, err
	}

	got, err := list(&CloudFormationStackSetEnumerator{}, fakeStackSets{})
	require.NoError(t, err)
	require.Len(t, got, 1, "no deleted stack sets, and none of the organization")
	assert.Equal(t, "222222222222", got["own"].AccountRef)

	e := &CloudFormationStackSetEnumerator{WithInstanceAccounts: true, DelegatedAdministrator: true}
	got, err = list(e, fakeStackSets{})
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.NotContains(t, got["own"].Properties, "StackInstanceAccounts")
	assert.Equal(t, "111111111111", got["organization"].AccountRef, "it belongs to the management account")
	assert.Equal(t, "SERVICE_MANAGED", got["organization"].Properties["PermissionModel"])
	assert.Equal(t, []string{"333333333333", "555555555555"}, got["organization"].Properties["StackInstanceAccounts"])

	got, err = list(e, fakeStackSets{instancesErr: &smithy.GenericAPIError{Code: "AccessDenied"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"333333333333"}, got["organization"].Properties["StackInstanceAccounts"], "keep what was read")
	assert.Len(t, e.skipReport.Snapshot(), 1)
}
