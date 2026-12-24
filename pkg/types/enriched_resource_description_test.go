package types

import "testing"

// TestBuildResourceARN locks the ARN grammar for CloudControl name/ID-identified
// resource types. CloudControl's ListResources returns a bare name or ID as the
// identifier for these types (not an ARN), and the resulting ImpactedResourceID
// on a finding must be a well-formed ARN. Each expected value below was validated
// against the live resource's real ARN (AWS describe-* / the resource's own ARN
// attribute). region/account are synthetic here; only the grammar is asserted.
func TestBuildResourceARN(t *testing.T) {
	const region = "us-east-1"
	const account = "123456789012"

	albARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/my-alb/abc123"

	cases := []struct {
		name       string
		identifier string
		typeName   string
		want       string
	}{
		// --- property-based types fixed in this change (bare name/ID identifier) ---
		{"eks", "my-cluster", "AWS::EKS::Cluster", "arn:aws:eks:us-east-1:123456789012:cluster/my-cluster"},
		{"transfer", "s-abc123", "AWS::Transfer::Server", "arn:aws:transfer:us-east-1:123456789012:server/s-abc123"},
		{"cloudfront", "EDIST123", "AWS::CloudFront::Distribution", "arn:aws:cloudfront::123456789012:distribution/EDIST123"},
		{"appsync", "api123", "AWS::AppSync::GraphQLApi", "arn:aws:appsync:us-east-1:123456789012:apis/api123"},
		{"apigw-rest", "rest123", "AWS::ApiGateway::RestApi", "arn:aws:apigateway:us-east-1::/restapis/rest123"},
		{"apigw-v2", "http123", "AWS::ApiGatewayV2::Api", "arn:aws:apigateway:us-east-1::/apis/http123"},
		{"cognito", "us-east-1_ABC", "AWS::Cognito::UserPool", "arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_ABC"},
		{"rds", "mydb", "AWS::RDS::DBInstance", "arn:aws:rds:us-east-1:123456789012:db:mydb"},
		{"dynamodb", "orders", "AWS::DynamoDB::Table", "arn:aws:dynamodb:us-east-1:123456789012:table/orders"},

		// --- regression locks for existing/unchanged behavior ---
		{"ec2-instance", "i-0abc", "AWS::EC2::Instance", "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc"},
		// Types whose CloudControl identifier is already an ARN must pass through unchanged.
		{"elbv2-arn-passthrough", albARN, "AWS::ElasticLoadBalancingV2::LoadBalancer", albARN},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildResourceARN(tc.identifier, tc.typeName, region, account).String()
			if got != tc.want {
				t.Errorf("BuildResourceARN(%q, %q)\n  got:  %s\n  want: %s", tc.identifier, tc.typeName, got, tc.want)
			}
		})
	}
}

func TestResolveResourceType_RAM(t *testing.T) {
	rt, ok := ResolveResourceType("ram", "resource-share/abc-123")
	if !ok || rt != "AWS::RAM::ResourceShare" {
		t.Errorf("ResolveResourceType(ram, resource-share/...) = (%q, %v), want (AWS::RAM::ResourceShare, true)", rt, ok)
	}

	// A RAM permission ARN must NOT resolve to ResourceShare.
	if rt, ok := ResolveResourceType("ram", "permission/AWSRAMDefaultPermissionSubnet"); ok {
		t.Errorf("ResolveResourceType(ram, permission/...) unexpectedly resolved to %q", rt)
	}
}

// TestResolveResourceType_OpenSearch locks the by-ARN dispatch for OpenSearch /
// legacy Elasticsearch domains. Both use the "es" service segment, and they must
// resolve to the type the native OpenSearchDomainEnumerator is registered under
// (CloudControl cannot list either), otherwise --resource-arn targeting falls
// through to CloudControl and silently skips the domain.
func TestResolveResourceType_OpenSearch(t *testing.T) {
	cases := []struct {
		name     string
		service  string
		resource string
		wantType string
		wantOK   bool
	}{
		{"opensearch domain by es ARN", "es", "domain/my-domain", "AWS::OpenSearchService::Domain", true},
		{"legacy es domain by es ARN", "es", "domain/legacy-es", "AWS::OpenSearchService::Domain", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ResolveResourceType(tc.service, tc.resource)
			if got != tc.wantType || ok != tc.wantOK {
				t.Errorf("ResolveResourceType(%q, %q)\n  got:  (%q, %v)\n  want: (%q, %v)", tc.service, tc.resource, got, ok, tc.wantType, tc.wantOK)
			}
		})
	}
}

// TestResolveResourceType_CloudFront locks the by-ARN dispatch for CloudFront
// (LAB-7805). Guard invokes public-resources in ARN mode exclusively; with no
// "cloudfront" entry in the service map, every distribution failed with
// `unsupported arn service "cloudfront"` before any AWS call was made.
//
// CloudFront ARNs are path-style under a single service segment, so the
// distribution rule must not swallow the other CloudFront resource kinds.
func TestResolveResourceType_CloudFront(t *testing.T) {
	cases := []struct {
		name     string
		resource string
		wantType string
		wantOK   bool
	}{
		{"distribution", "distribution/E124R3VALIF56C", "AWS::CloudFront::Distribution", true},
		{"function", "function/my-edge-fn", "AWS::CloudFront::Function", true},
		{"origin-access-control", "origin-access-control/E2ABCDEF", "AWS::CloudFront::OriginAccessControl", true},
		{"cache-policy", "cache-policy/4135ea2d-6df8-44a3-9df3-4b5a84be39ad", "AWS::CloudFront::CachePolicy", true},
		{"response-headers-policy", "response-headers-policy/60669652-455b-4ae9-85a4-c4c02393f86c", "AWS::CloudFront::ResponseHeadersPolicy", true},
		// Unprefixed resource segments fall back to the dominant kind rather
		// than failing the job outright.
		{"bare-id-fallback", "E124R3VALIF56C", "AWS::CloudFront::Distribution", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ResolveResourceType("cloudfront", tc.resource)
			if got != tc.wantType || ok != tc.wantOK {
				t.Errorf("ResolveResourceType(cloudfront, %q)\n  got:  (%q, %v)\n  want: (%q, %v)",
					tc.resource, got, ok, tc.wantType, tc.wantOK)
			}
		})
	}
}
