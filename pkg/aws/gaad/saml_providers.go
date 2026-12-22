package gaad

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
)

// samlProviderClient is the subset of the IAM API that lists SAML providers.
type samlProviderClient interface {
	ListSAMLProviders(context.Context, *iam.ListSAMLProvidersInput, ...func(*iam.Options)) (*iam.ListSAMLProvidersOutput, error)
}

// SAMLProviders lists the ARNs of the account's SAML providers. Call it after Get.
func (g *GAAD) SAMLProviders() ([]string, error) {
	return listSAMLProviders(context.Background(), g.iamClient)
}

// listSAMLProviders returns a non-nil slice on success, even without providers.
func listSAMLProviders(ctx context.Context, client samlProviderClient) ([]string, error) {
	providers := []string{}
	err := ratelimit.NewCrossRegionActor(1).ActInRegion(iamGlobalRegion, func() error {
		listed, err := client.ListSAMLProviders(ctx, &iam.ListSAMLProvidersInput{})
		if err != nil {
			return fmt.Errorf("listing SAML providers: %w", err)
		}
		for _, entry := range listed.SAMLProviderList {
			if entry.Arn != nil {
				providers = append(providers, *entry.Arn)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return providers, nil
}
