package enumeration

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildIdentityPoolResourceUnauthEnabled(t *testing.T) {
	// GetIdentityPoolRoles keys roles by "authenticated"/"unauthenticated"; the builder
	// suffixes "Role" so the bound ARNs land as quoted values resource_service_role.yaml
	// substring-matches to create the (IdentityPool)-[:HAS_ROLE]->(Role) edges.
	boundRoles := map[string]string{
		"authenticated":   "arn:aws:iam::123456789012:role/pl-prod-idp-007-auth-role",
		"unauthenticated": "arn:aws:iam::123456789012:role/pl-prod-idp-007-unauth-role",
	}

	r := buildIdentityPoolResource("us-east-1:pool-007", "pl-prod-idp-007", true, boundRoles, "123456789012", "us-east-1")

	assert.Equal(t, "AWS::Cognito::IdentityPool", r.ResourceType)
	assert.Equal(t, "us-east-1:pool-007", r.ResourceID)
	assert.Equal(t, "arn:aws:cognito-identity:us-east-1:123456789012:identitypool/us-east-1:pool-007", r.ARN)
	assert.Equal(t, "123456789012", r.AccountRef)
	assert.Equal(t, "us-east-1", r.Region)
	assert.Equal(t, "pl-prod-idp-007", r.DisplayName)
	// AllowUnauthenticatedIdentities relaxes cognito_set_identity_pool_roles' GetId/GetCredentials guard.
	assert.Equal(t, true, r.Properties["AllowUnauthenticatedIdentities"])
	assert.Equal(t, "arn:aws:iam::123456789012:role/pl-prod-idp-007-auth-role", r.Properties["authenticatedRole"])
	assert.Equal(t, "arn:aws:iam::123456789012:role/pl-prod-idp-007-unauth-role", r.Properties["unauthenticatedRole"])
}

func TestBuildIdentityPoolResourceUnauthDisabled(t *testing.T) {
	// Auth-only pool: AllowUnauthenticatedIdentities false; only the authenticated role is bound.
	boundRoles := map[string]string{
		"authenticated": "arn:aws:iam::123456789012:role/pl-prod-idp-008-auth-role",
	}

	r := buildIdentityPoolResource("us-west-2:pool-008", "pl-prod-idp-008", false, boundRoles, "123456789012", "us-west-2")

	assert.Equal(t, "us-west-2:pool-008", r.ResourceID)
	assert.Equal(t, false, r.Properties["AllowUnauthenticatedIdentities"])
	assert.Equal(t, "arn:aws:iam::123456789012:role/pl-prod-idp-008-auth-role", r.Properties["authenticatedRole"])
	// No unauthenticated role bound, so the property is absent (empty ARNs are skipped).
	_, hasUnauth := r.Properties["unauthenticatedRole"]
	assert.False(t, hasUnauth)
}

func TestBuildIdentityPoolResourceSkipsEmptyRoleARN(t *testing.T) {
	// An empty role ARN is fail-closed: no property is emitted, so resource_service_role.yaml
	// cannot match it to any role.
	boundRoles := map[string]string{
		"authenticated":   "arn:aws:iam::123456789012:role/pl-prod-idp-009-auth-role",
		"unauthenticated": "",
	}

	r := buildIdentityPoolResource("us-east-1:pool-009", "pl-prod-idp-009", true, boundRoles, "123456789012", "us-east-1")

	assert.Equal(t, "arn:aws:iam::123456789012:role/pl-prod-idp-009-auth-role", r.Properties["authenticatedRole"])
	_, hasUnauth := r.Properties["unauthenticatedRole"]
	assert.False(t, hasUnauth)
}

func TestDescribePool_WaysToGetARole(t *testing.T) {
	for name, tc := range map[string]struct {
		pool, roles string
		want        map[string]any
	}{
		"everything set": {
			`{"AllowClassicFlow":true,"SupportedLoginProviders":{"accounts.google.com":"app"}}`,
			`{"RoleMappings":{"accounts.google.com":{"Type":"Token"}}}`,
			map[string]any{"AllowClassicFlow": true, "HasRoleMappings": true, "HasLoginProviders": true},
		},
		"AWS leaves out the classic flow": {
			`{}`, `{}`,
			map[string]any{"HasRoleMappings": false, "HasLoginProviders": false},
		},
		"user pool":          {`{"CognitoIdentityProviders":[{"ClientId":"c"}]}`, `{}`, map[string]any{"HasLoginProviders": true}},
		"OIDC provider":      {`{"OpenIdConnectProviderARNs":["arn"]}`, `{}`, map[string]any{"HasLoginProviders": true}},
		"SAML provider":      {`{"SamlProviderARNs":["arn"]}`, `{}`, map[string]any{"HasLoginProviders": true}},
		"developer provider": {`{"DeveloperProviderName":"login.example"}`, `{}`, map[string]any{"HasLoginProviders": true}},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := tc.pool
				if strings.HasSuffix(r.Header.Get("X-Amz-Target"), "GetIdentityPoolRoles") {
					body = tc.roles
				}
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()
			client := cognitoidentity.New(cognitoidentity.Options{
				Region: "us-east-1", BaseEndpoint: aws.String(server.URL), Credentials: aws.AnonymousCredentials{},
			})
			var skipped []SkippedOp
			r, err := (&CognitoIdentityPoolEnumerator{}).describePool(client, "us-east-1:pool", "pool", "us-east-1", "123456789012", &skipped)
			require.NoError(t, err)
			for property, want := range tc.want {
				assert.Equal(t, want, r.Properties[property], property)
			}
			if _, ok := tc.want["AllowClassicFlow"]; !ok {
				assert.NotContains(t, r.Properties, "AllowClassicFlow", "it is unknown, not off")
			}
		})
	}
}
