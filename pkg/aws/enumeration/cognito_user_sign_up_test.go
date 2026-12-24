package enumeration

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentity"
	identitytypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentity/types"
	idp "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	idptypes "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeUserPools struct {
	pool      idptypes.UserPoolType
	client    idptypes.UserPoolClientType
	poolErr   error
	clientErr error
}

func (f fakeUserPools) DescribeUserPool(_ context.Context, in *idp.DescribeUserPoolInput, _ ...func(*idp.Options)) (*idp.DescribeUserPoolOutput, error) {
	if *in.UserPoolId != "eu-west-1_abc" {
		return nil, errors.New("another user pool")
	}
	return &idp.DescribeUserPoolOutput{UserPool: &f.pool}, f.poolErr
}

func (f fakeUserPools) DescribeUserPoolClient(_ context.Context, in *idp.DescribeUserPoolClientInput, _ ...func(*idp.Options)) (*idp.DescribeUserPoolClientOutput, error) {
	if *in.UserPoolId != "eu-west-1_abc" || *in.ClientId != "app" {
		return nil, errors.New("another client")
	}
	return &idp.DescribeUserPoolClientOutput{UserPoolClient: &f.client}, f.clientErr
}

func TestUserSignUp(t *testing.T) {
	admin := func(only bool) *idptypes.AdminCreateUserConfigType {
		return &idptypes.AdminCreateUserConfigType{AllowAdminCreateUserOnly: only}
	}
	email := []idptypes.VerifiedAttributeType{idptypes.VerifiedAttributeTypeEmail}
	open := idptypes.UserPoolType{AdminCreateUserConfig: admin(false), AutoVerifiedAttributes: email}
	closed := idptypes.UserPoolType{AdminCreateUserConfig: admin(true)}
	openWith := func(change func(*idptypes.UserPoolType)) idptypes.UserPoolType {
		pool := open
		change(&pool)
		return pool
	}
	denied := &smithy.GenericAPIError{Code: "AccessDeniedException"}
	userPool := cognitoidentity.DescribeIdentityPoolOutput{CognitoIdentityProviders: []identitytypes.CognitoIdentityProvider{{
		ProviderName: aws.String("cognito-idp.eu-west-1.amazonaws.com/eu-west-1_abc"), ClientId: aws.String("app"),
	}}}
	withProvider := func(change func(*cognitoidentity.DescribeIdentityPoolOutput)) *cognitoidentity.DescribeIdentityPoolOutput {
		pool := userPool
		change(&pool)
		return &pool
	}

	for name, tc := range map[string]struct {
		identityPool *cognitoidentity.DescribeIdentityPoolOutput // default: only the user pool
		pools        fakeUserPools
		want         string
		skipped      int
	}{
		"anyone can sign up":                 {pools: fakeUserPools{pool: open}, want: "open"},
		"password sign-in":                   {pools: fakeUserPools{pool: open, client: idptypes.UserPoolClientType{ExplicitAuthFlows: []idptypes.ExplicitAuthFlowsType{"ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_SRP_AUTH"}}}, want: "open"},
		"open is enough next to another one": {identityPool: withProvider(func(p *cognitoidentity.DescribeIdentityPoolOutput) { p.SamlProviderARNs = []string{"arn"} }), pools: fakeUserPools{pool: open}, want: "open"},

		"only administrators create users":     {pools: fakeUserPools{pool: closed, client: idptypes.UserPoolClientType{SupportedIdentityProviders: []string{"COGNITO"}}}, want: "closed"},
		"closed, but there is a SAML provider": {identityPool: withProvider(func(p *cognitoidentity.DescribeIdentityPoolOutput) { p.SamlProviderARNs = []string{"arn"} }), pools: fakeUserPools{pool: closed}},
		"closed, but Google users can sign in": {pools: fakeUserPools{pool: closed, client: idptypes.UserPoolClientType{SupportedIdentityProviders: []string{"COGNITO", "Google"}}}},
		"closed, but a trigger adds users": {pools: fakeUserPools{pool: idptypes.UserPoolType{
			AdminCreateUserConfig: admin(true), LambdaConfig: &idptypes.LambdaConfigType{UserMigration: aws.String("arn")},
		}}},

		// Something else can stop a new user.
		"new users must be confirmed by hand": {pools: fakeUserPools{pool: idptypes.UserPoolType{AdminCreateUserConfig: admin(false)}}},
		"a trigger can refuse the sign-up": {pools: fakeUserPools{pool: openWith(func(p *idptypes.UserPoolType) {
			p.LambdaConfig = &idptypes.LambdaConfigType{PreSignUp: aws.String("arn")}
		})}},
		"a trigger can refuse the sign-in": {pools: fakeUserPools{pool: openWith(func(p *idptypes.UserPoolType) {
			p.LambdaConfig = &idptypes.LambdaConfigType{PreAuthentication: aws.String("arn")}
		})}},
		"the app has a secret":               {pools: fakeUserPools{pool: open, client: idptypes.UserPoolClientType{ClientSecret: aws.String("s")}}},
		"the app has no sign-in for users":   {pools: fakeUserPools{pool: open, client: idptypes.UserPoolClientType{ExplicitAuthFlows: []idptypes.ExplicitAuthFlowsType{"ALLOW_ADMIN_USER_PASSWORD_AUTH"}}}},
		"AWS does not return the setting":    {pools: fakeUserPools{pool: idptypes.UserPoolType{AutoVerifiedAttributes: email}}},
		"the user pool cannot be read":       {pools: fakeUserPools{poolErr: denied}, skipped: 1},
		"the app client cannot be read":      {pools: fakeUserPools{pool: open, clientErr: denied}, skipped: 1},
		"no user pool, only other providers": {identityPool: &cognitoidentity.DescribeIdentityPoolOutput{OpenIdConnectProviderARNs: []string{"arn"}}},
	} {
		t.Run(name, func(t *testing.T) {
			pool := tc.identityPool
			if pool == nil {
				pool = &userPool
			}
			var skipped []SkippedOp
			got, err := userSignUp(pool, func(region string) (userPoolClient, error) {
				assert.Equal(t, "eu-west-1", region, "the user pool can be in another region")
				return tc.pools, nil
			}, &skipped)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Len(t, skipped, tc.skipped)
		})
	}
}

func TestUserSignUp_ReturnsOtherErrors(t *testing.T) {
	pool := &cognitoidentity.DescribeIdentityPoolOutput{CognitoIdentityProviders: []identitytypes.CognitoIdentityProvider{{
		ProviderName: aws.String("cognito-idp.eu-west-1.amazonaws.com/eu-west-1_abc"), ClientId: aws.String("app"),
	}}}
	var skipped []SkippedOp
	_, err := userSignUp(pool, func(string) (userPoolClient, error) {
		return fakeUserPools{poolErr: errors.New("connection reset")}, nil
	}, &skipped)
	assert.ErrorContains(t, err, "connection reset")
}
