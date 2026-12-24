package gaad

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockSAMLClient struct {
	arns []string
	err  error
}

func (m mockSAMLClient) ListSAMLProviders(context.Context, *iam.ListSAMLProvidersInput, ...func(*iam.Options)) (*iam.ListSAMLProvidersOutput, error) {
	if m.err != nil {
		return nil, m.err
	}
	out := &iam.ListSAMLProvidersOutput{}
	for _, arn := range m.arns {
		out.SAMLProviderList = append(out.SAMLProviderList, iamtypes.SAMLProviderListEntry{Arn: &arn})
	}
	return out, nil
}

func TestListSAMLProviders(t *testing.T) {
	got, err := listSAMLProviders(context.Background(), mockSAMLClient{arns: []string{"a", "b"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b"}, got)

	got, err = listSAMLProviders(context.Background(), mockSAMLClient{})
	require.NoError(t, err)
	assert.NotNil(t, got, "an account without providers differs from a failed lookup")
	assert.Empty(t, got)

	got, err = listSAMLProviders(context.Background(), mockSAMLClient{err: errors.New("AccessDenied")})
	require.ErrorContains(t, err, "AccessDenied")
	assert.Nil(t, got)
}
