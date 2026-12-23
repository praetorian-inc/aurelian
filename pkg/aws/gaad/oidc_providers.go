package gaad

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	iampkg "github.com/praetorian-inc/aurelian/pkg/types"
)

// oidcProviderClient is the subset of the IAM API that lists OIDC providers.
type oidcProviderClient interface {
	ListOpenIDConnectProviders(context.Context, *iam.ListOpenIDConnectProvidersInput, ...func(*iam.Options)) (*iam.ListOpenIDConnectProvidersOutput, error)
	GetOpenIDConnectProvider(context.Context, *iam.GetOpenIDConnectProviderInput, ...func(*iam.Options)) (*iam.GetOpenIDConnectProviderOutput, error)
}

// OIDCProviders lists the account's OpenID Connect providers. Call it after Get.
func (g *GAAD) OIDCProviders() ([]iampkg.OIDCProvider, error) {
	return listOIDCProviders(context.Background(), g.iamClient)
}

// listOIDCProviders returns a non-nil slice on success, even without providers.
// A provider that cannot be read is kept with unknown (nil) ClientIDs.
func listOIDCProviders(ctx context.Context, client oidcProviderClient) ([]iampkg.OIDCProvider, error) {
	providers := []iampkg.OIDCProvider{}
	err := ratelimit.NewCrossRegionActor(1).ActInRegion(iamGlobalRegion, func() error {
		listed, err := client.ListOpenIDConnectProviders(ctx, &iam.ListOpenIDConnectProvidersInput{})
		if err != nil {
			return fmt.Errorf("listing OIDC providers: %w", err)
		}
		for _, entry := range listed.OpenIDConnectProviderList {
			if entry.Arn == nil {
				continue
			}
			provider := iampkg.OIDCProvider{ARN: *entry.Arn}
			detail, err := client.GetOpenIDConnectProvider(ctx, &iam.GetOpenIDConnectProviderInput{OpenIDConnectProviderArn: entry.Arn})
			if err != nil {
				slog.Warn("gaad: GetOpenIDConnectProvider failed; treating accepted audiences as unknown",
					"provider", provider.ARN, "error", err)
			} else {
				provider.ClientIDs = append([]string{}, detail.ClientIDList...)
			}
			providers = append(providers, provider)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return providers, nil
}
