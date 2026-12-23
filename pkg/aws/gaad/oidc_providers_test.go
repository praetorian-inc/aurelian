package gaad

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	iampkg "github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockOIDCClient maps a provider ARN to its client IDs; a nil list fails the Get.
type mockOIDCClient struct {
	arns      []string
	clientIDs map[string][]string
	listErr   error
}

func (m mockOIDCClient) ListOpenIDConnectProviders(context.Context, *iam.ListOpenIDConnectProvidersInput, ...func(*iam.Options)) (*iam.ListOpenIDConnectProvidersOutput, error) {
	if m.listErr != nil {
		return nil, m.listErr
	}
	out := &iam.ListOpenIDConnectProvidersOutput{}
	for _, arn := range m.arns {
		out.OpenIDConnectProviderList = append(out.OpenIDConnectProviderList, iamtypes.OpenIDConnectProviderListEntry{Arn: &arn})
	}
	return out, nil
}

func (m mockOIDCClient) GetOpenIDConnectProvider(_ context.Context, in *iam.GetOpenIDConnectProviderInput, _ ...func(*iam.Options)) (*iam.GetOpenIDConnectProviderOutput, error) {
	ids := m.clientIDs[*in.OpenIDConnectProviderArn]
	if ids == nil {
		return nil, errors.New("AccessDenied")
	}
	return &iam.GetOpenIDConnectProviderOutput{ClientIDList: ids}, nil
}

func TestListOIDCProviders(t *testing.T) {
	got, err := listOIDCProviders(context.Background(), mockOIDCClient{
		arns:      []string{"readable", "empty", "denied"},
		clientIDs: map[string][]string{"readable": {"sts.amazonaws.com"}, "empty": {}},
	})
	require.NoError(t, err)
	assert.Equal(t, []iampkg.OIDCProvider{
		{ARN: "readable", ClientIDs: []string{"sts.amazonaws.com"}},
		{ARN: "empty", ClientIDs: []string{}},
		{ARN: "denied"},
	}, got, "an unreadable provider must stay distinct from one without audiences")
}

func TestListOIDCProviders_NoneIsNotUnknown(t *testing.T) {
	got, err := listOIDCProviders(context.Background(), mockOIDCClient{})
	require.NoError(t, err)
	assert.NotNil(t, got)
	assert.Empty(t, got)

	got, err = listOIDCProviders(context.Background(), mockOIDCClient{listErr: errors.New("AccessDenied")})
	require.Error(t, err)
	assert.Nil(t, got)
}
