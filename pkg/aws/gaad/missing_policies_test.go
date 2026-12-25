package gaad

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const awsBoundaryARN = "arn:aws:iam::aws:policy/PowerUserAccess"

type mockPolicyClient struct {
	policyErr, versionErr error
	noVersion, noDocument bool
	read                  []string
}

func (m *mockPolicyClient) GetPolicy(_ context.Context, in *iam.GetPolicyInput, _ ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	m.read = append(m.read, *in.PolicyArn)
	if m.policyErr != nil {
		return nil, m.policyErr
	}
	policy := &iamtypes.Policy{Arn: in.PolicyArn, PolicyName: aws.String("PowerUserAccess"), PermissionsBoundaryUsageCount: aws.Int32(2)}
	if !m.noVersion {
		policy.DefaultVersionId = aws.String("v3")
	}
	return &iam.GetPolicyOutput{Policy: policy}, nil
}

func (m *mockPolicyClient) GetPolicyVersion(_ context.Context, in *iam.GetPolicyVersionInput, _ ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	if m.versionErr != nil {
		return nil, m.versionErr
	}
	version := &iamtypes.PolicyVersion{VersionId: in.VersionId, IsDefaultVersion: true}
	if !m.noDocument {
		version.Document = aws.String(url.QueryEscape(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}`))
	}
	return &iam.GetPolicyVersionOutput{PolicyVersion: version}, nil
}

// boundaryDetails has a user and a role with a boundary that the details lack, one
// role with a boundary that they have, and one without a boundary.
func boundaryDetails() *types.AuthorizationAccountDetails {
	limited := types.ManagedPolicy{PolicyArn: awsBoundaryARN}
	return types.NewAuthorizationAccountDetails("111111111111",
		[]types.UserDetail{{Arn: "arn:aws:iam::111111111111:user/limited", PermissionsBoundary: limited}}, nil,
		[]types.RoleDetail{
			{Arn: "arn:aws:iam::111111111111:role/limited", PermissionsBoundary: limited},
			{Arn: "arn:aws:iam::111111111111:role/known", PermissionsBoundary: types.ManagedPolicy{PolicyArn: boundaryARN}},
			{Arn: "arn:aws:iam::111111111111:role/none"},
		},
		[]types.ManagedPolicyDetail{{Arn: boundaryARN, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: &types.PolicyStatementList{}}}}}})
}

func TestAddMissingPolicies(t *testing.T) {
	details, client := boundaryDetails(), &mockPolicyClient{}
	addMissingPolicies(context.Background(), client, details)

	assert.Equal(t, []string{awsBoundaryARN}, client.read, "one read, and only of the missing policy")
	policy, ok := details.Policies.Get(awsBoundaryARN)
	require.True(t, ok)
	assert.Equal(t, "PowerUserAccess", policy.PolicyName)
	assert.Equal(t, "v3", policy.DefaultVersionId)
	assert.True(t, policy.OnlyDefaultVersion)
	assert.Equal(t, 2, policy.PermissionsBoundaryUsageCount)
	statements := details.ResolveManagedPolicyStatements(awsBoundaryARN)
	require.NotNil(t, statements)
	require.Len(t, *statements, 1)
	assert.Equal(t, types.DynaString{"s3:*"}, *(*statements)[0].Action)
}

func TestAddMissingPolicies_Unreadable(t *testing.T) {
	for name, client := range map[string]*mockPolicyClient{
		"policy denied":      {policyErr: accessDenied()},
		"version denied":     {versionErr: accessDenied()},
		"no default version": {noVersion: true},
		"no document":        {noDocument: true},
	} {
		t.Run(name, func(t *testing.T) {
			details := boundaryDetails()
			addMissingPolicies(context.Background(), client, details)
			assert.Equal(t, 1, details.Policies.Len(), "the policy stays missing")
		})
	}
}

// Get reads the missing boundary after the authorization details.
func TestGet_ReadsMissingBoundary(t *testing.T) {
	document := url.QueryEscape(`{"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}`)
	answers := map[string]string{
		"GetCallerIdentity": `<Account>111111111111</Account>`,
		"GetAccountAuthorizationDetails": `<RoleDetailList><member><Arn>arn:aws:iam::111111111111:role/limited</Arn><RoleName>limited</RoleName>
			<PermissionsBoundary><PermissionsBoundaryType>Policy</PermissionsBoundaryType><PermissionsBoundaryArn>` + awsBoundaryARN + `</PermissionsBoundaryArn></PermissionsBoundary></member></RoleDetailList>`,
		"GetPolicy":        `<Policy><Arn>` + awsBoundaryARN + `</Arn><DefaultVersionId>v3</DefaultVersionId></Policy>`,
		"GetPolicyVersion": `<PolicyVersion><VersionId>v3</VersionId><IsDefaultVersion>true</IsDefaultVersion><Document>` + document + `</Document></PolicyVersion>`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action := r.FormValue("Action")
		_, _ = fmt.Fprintf(w, "<%[1]sResponse><%[1]sResult>%[2]s</%[1]sResult></%[1]sResponse>", action, answers[action])
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	details, err := New(plugin.AWSReconBase{}).Get()
	require.NoError(t, err)
	assert.NotNil(t, details.ResolveManagedPolicyStatements(awsBoundaryARN))
}

// Attached policies are read too, each one once.
func TestAddMissingPolicies_Attached(t *testing.T) {
	attached := func(name string) []types.ManagedPolicy {
		return []types.ManagedPolicy{{PolicyArn: "arn:aws:iam::111111111111:policy/" + name}, {PolicyArn: awsBoundaryARN}, {PolicyArn: boundaryARN}}
	}
	details := types.NewAuthorizationAccountDetails("111111111111",
		[]types.UserDetail{{Arn: "arn:aws:iam::111111111111:user/u", AttachedManagedPolicies: attached("of-user")}},
		[]types.GroupDetail{{Arn: "arn:aws:iam::111111111111:group/g", AttachedManagedPolicies: attached("of-group")}},
		[]types.RoleDetail{{Arn: "arn:aws:iam::111111111111:role/r", AttachedManagedPolicies: attached("of-role")}},
		[]types.ManagedPolicyDetail{{Arn: boundaryARN, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: &types.PolicyStatementList{}}}}}})
	client := &mockPolicyClient{}
	addMissingPolicies(context.Background(), client, details)

	prefix := "arn:aws:iam::111111111111:policy/"
	assert.Equal(t, []string{prefix + "of-group", prefix + "of-role", prefix + "of-user", awsBoundaryARN}, client.read)
	assert.Equal(t, 5, details.Policies.Len())
	user, _ := details.Users.Get("arn:aws:iam::111111111111:user/u")
	assert.Len(t, user.AttachedManagedPolicies, 3, "the list of the user does not change")
}
