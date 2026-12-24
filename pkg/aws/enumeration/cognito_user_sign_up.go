package enumeration

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentity"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	idptypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
)

// Who can become a signed-in user of an identity pool. Empty means that it is
// not known.
const (
	userSignUpOpen   = "open"   // anyone can register
	userSignUpClosed = "closed" // only administrators create users
)

// userPoolClient is the subset of the Cognito user pool API that tells who can sign up.
type userPoolClient interface {
	DescribeUserPool(context.Context, *cognitoidentityprovider.DescribeUserPoolInput, ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.DescribeUserPoolOutput, error)
	DescribeUserPoolClient(context.Context, *cognitoidentityprovider.DescribeUserPoolClientInput, ...func(*cognitoidentityprovider.Options)) (*cognitoidentityprovider.DescribeUserPoolClientOutput, error)
}

// WithUserSignUp also reads the user pools that the identity pools accept, to find
// out who can sign up. It needs additional calls.
func (l *CognitoIdentityPoolEnumerator) WithUserSignUp() *CognitoIdentityPoolEnumerator {
	l.userPools = func(region string) (userPoolClient, error) {
		cfg, err := l.provider.GetAWSConfig(region)
		if err != nil {
			return nil, fmt.Errorf("create Cognito user pool client for %s: %w", region, err)
		}
		return cognitoidentityprovider.NewFromConfig(*cfg), nil
	}
	return l
}

// userSignUp combines the login providers of an identity pool. One provider with
// open sign-up is enough for an attacker. Who can sign in with a provider that is
// not a user pool is not known.
func userSignUp(pool *cognitoidentity.DescribeIdentityPoolOutput, clientFor func(region string) (userPoolClient, error), skipped *[]SkippedOp) (string, error) {
	closed := len(pool.CognitoIdentityProviders) > 0 && len(pool.SupportedLoginProviders)+len(pool.OpenIdConnectProviderARNs)+
		len(pool.SamlProviderARNs) == 0 && aws.ToString(pool.DeveloperProviderName) == ""
	for _, provider := range pool.CognitoIdentityProviders {
		// The provider name is cognito-idp.<region>.amazonaws.com/<region>_<id>.
		_, userPoolID, _ := strings.Cut(aws.ToString(provider.ProviderName), "/")
		region, _, ok := strings.Cut(userPoolID, "_")
		if !ok || aws.ToString(provider.ClientId) == "" {
			closed = false
			continue
		}
		client, err := clientFor(region)
		if err != nil {
			return "", err
		}
		signUp, err := userPoolSignUp(client, region, userPoolID, *provider.ClientId, skipped)
		if err != nil {
			return "", err
		}
		if signUp == userSignUpOpen {
			return userSignUpOpen, nil
		}
		closed = closed && signUp == userSignUpClosed
	}
	if closed {
		return userSignUpClosed, nil
	}
	return "", nil
}

func userPoolSignUp(client userPoolClient, region, userPoolID, clientID string, skipped *[]SkippedOp) (string, error) {
	skip := func(err error, operation string) error {
		if op := ClassifySkippable(err, "cognito-idp", operation, region); op != nil {
			*skipped = append(*skipped, *op)
			return nil
		}
		return fmt.Errorf("%s for %s: %w", operation, userPoolID, err)
	}
	poolOut, err := client.DescribeUserPool(context.Background(), &cognitoidentityprovider.DescribeUserPoolInput{UserPoolId: aws.String(userPoolID)})
	if err != nil {
		return "", skip(err, "DescribeUserPool")
	}
	appOut, err := client.DescribeUserPoolClient(context.Background(), &cognitoidentityprovider.DescribeUserPoolClientInput{
		UserPoolId: aws.String(userPoolID), ClientId: aws.String(clientID),
	})
	if err != nil {
		return "", skip(err, "DescribeUserPoolClient")
	}
	pool, app := poolOut.UserPool, appOut.UserPoolClient
	if pool == nil || pool.AdminCreateUserConfig == nil || app == nil {
		return "", nil
	}
	lambda := pool.LambdaConfig
	if lambda == nil {
		lambda = &idptypes.LambdaConfigType{}
	}

	if pool.AdminCreateUserConfig.AllowAdminCreateUserOnly {
		// Users of an external provider, and those that a trigger adds, can still get in.
		external := slices.ContainsFunc(app.SupportedIdentityProviders, func(name string) bool { return name != "COGNITO" })
		if external || aws.ToString(lambda.UserMigration) != "" {
			return "", nil
		}
		return userSignUpClosed, nil
	}
	switch {
	case len(pool.AutoVerifiedAttributes) == 0: // an administrator or a trigger confirms new users
	case aws.ToString(lambda.PreSignUp) != "", aws.ToString(lambda.PreAuthentication) != "": // these can refuse a user
	case aws.ToString(app.ClientSecret) != "": // only the app can send a sign-up
	case !usersCanSignIn(app.ExplicitAuthFlows):
	default:
		return userSignUpOpen, nil
	}
	return "", nil
}

// usersCanSignIn reports whether an app client lets a user sign in without AWS
// credentials. AWS allows it if no flow is set.
func usersCanSignIn(flows []idptypes.ExplicitAuthFlowsType) bool {
	return len(flows) == 0 || slices.ContainsFunc(flows, func(flow idptypes.ExplicitAuthFlowsType) bool {
		switch flow {
		case idptypes.ExplicitAuthFlowsTypeAllowUserSrpAuth, idptypes.ExplicitAuthFlowsTypeAllowUserPasswordAuth,
			idptypes.ExplicitAuthFlowsTypeAllowUserAuth, idptypes.ExplicitAuthFlowsTypeUserPasswordAuth:
			return true
		}
		return false
	})
}
