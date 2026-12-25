package types

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
)

type EnrichedResourceDescription struct {
	Identifier string      `json:"Identifier"`
	TypeName   string      `json:"TypeName"`
	Region     string      `json:"Region"`
	Properties interface{} `json:"Properties"`
	AccountId  string      `json:"AccountId"`
	Arn        arn.ARN     `json:"Arn"`
}

func (e *EnrichedResourceDescription) ToArn() arn.ARN {
	a := arn.ARN{
		Partition: PartitionOfRegion(e.Region),
		Service:   e.Service(),
		Region:    e.Region,
		AccountID: e.AccountId,
		Resource:  e.Identifier,
	}
	return a
}

func NewEnrichedResourceDescription(identifier, typeName, region, accountId string, properties interface{}) EnrichedResourceDescription {
	a := BuildResourceARN(identifier, typeName, region, accountId)

	// SQS special case: extract queue name from the parsed ARN
	if typeName == "AWS::SQS::Queue" && a.Resource != "" {
		identifier = a.Resource
	}

	return EnrichedResourceDescription{
		Identifier: identifier,
		TypeName:   typeName,
		Region:     region,
		Properties: properties,
		AccountId:  accountId,
		Arn:        a,
	}
}

// BuildResourceARN constructs an ARN from a resource's identifier, type, region,
// and account. It encodes AWS-specific conventions (e.g., S3 buckets are regionless,
// SQS identifiers are URLs, service entries get wildcard ARNs).
func BuildResourceARN(identifier, typeName, region, accountId string) arn.ARN {
	partition := PartitionOfRegion(region)
	switch typeName {
	case "AWS::SQS::Queue":
		// first, check if SQS URL
		parsed, err := SQSUrlToArn(identifier)
		if err == nil {
			return parsed
		}

		return arn.ARN{
			Partition: partition,
			Service:   "sqs",
			Region:    region,
			AccountID: accountId,
			Resource:  identifier,
		}
	case "AWS::EC2::Instance":
		return arn.ARN{
			Partition: partition,
			Service:   "ec2",
			Region:    region,
			AccountID: accountId,
			Resource:  "instance/" + identifier,
		}
	case "AWS::S3::Bucket":
		return arn.ARN{
			Partition: partition,
			Service:   "s3",
			Region:    "",
			AccountID: "",
			Resource:  identifier,
		}
	case "AWS::Lambda::Function":
		parsed, err := arn.Parse(identifier)
		if err == nil {
			return parsed
		}
		return arn.ARN{
			Partition: partition,
			Service:   "lambda",
			Region:    region,
			AccountID: accountId,
			Resource:  "function:" + identifier,
		}
	case "AWS::Service":
		return arn.ARN{
			Partition: partition,
			Service:   strings.Split(identifier, ".")[0],
			Region:    "*",
			AccountID: "*",
			Resource:  "*",
		}
	// CloudControl ListResources returns a bare name/ID (not an ARN) as the
	// identifier for these types. Synthesize the correct ARN grammar so the
	// finding's ImpactedResourceID is well-formed; each grammar is validated
	// against the live resource's real ARN in the package test.
	case "AWS::EKS::Cluster":
		return cloudControlARN(identifier, partition, "eks", region, accountId, "cluster/")
	case "AWS::Transfer::Server":
		return cloudControlARN(identifier, partition, "transfer", region, accountId, "server/")
	case "AWS::CloudFront::Distribution":
		// CloudFront is a global service: ARNs carry no region.
		return cloudControlARN(identifier, partition, "cloudfront", "", accountId, "distribution/")
	case "AWS::AppSync::GraphQLApi":
		return cloudControlARN(identifier, partition, "appsync", region, accountId, "apis/")
	case "AWS::ApiGateway::RestApi":
		// API Gateway ARNs are path-style and carry no account ID.
		return cloudControlARN(identifier, partition, "apigateway", region, "", "/restapis/")
	case "AWS::ApiGatewayV2::Api":
		return cloudControlARN(identifier, partition, "apigateway", region, "", "/apis/")
	case "AWS::Cognito::UserPool":
		return cloudControlARN(identifier, partition, "cognito-idp", region, accountId, "userpool/")
	case "AWS::DynamoDB::Table":
		return cloudControlARN(identifier, partition, "dynamodb", region, accountId, "table/")
	case "AWS::RDS::DBInstance":
		return cloudControlARN(identifier, partition, "rds", region, accountId, "db:")
	default:
		parsed, err := arn.Parse(identifier)
		if err == nil {
			return parsed
		}
		return arn.ARN{
			Partition: partition,
			Service:   extractServiceFromTypeName(typeName),
			Region:    region,
			AccountID: accountId,
			Resource:  identifier,
		}
	}
}

// cloudControlARN builds an ARN for a CloudControl resource whose identifier is a
// bare name/ID. If the identifier is already a valid ARN it is returned as-is, so
// callers that pass an ARN (e.g. the by-ARN enumeration path) are not double-qualified.
func cloudControlARN(identifier, partition, service, region, accountID, resourcePrefix string) arn.ARN {
	if parsed, err := arn.Parse(identifier); err == nil {
		return parsed
	}
	return arn.ARN{
		Partition: partition,
		Service:   service,
		Region:    region,
		AccountID: accountID,
		Resource:  resourcePrefix + identifier,
	}
}

func NewEnrichedResourceDescriptionFromArn(a string) (EnrichedResourceDescription, error) {
	parsed, err := arn.Parse(a)
	if err != nil {
		return EnrichedResourceDescription{}, err
	}

	typename, ok := ResolveResourceType(parsed.Service, parsed.Resource)
	if !ok {
		typename = fmt.Sprintf("AWS::%s::Unknown", parsed.Service)
	}

	return EnrichedResourceDescription{
		Identifier: parsed.Resource,
		TypeName:   typename,
		Region:     parsed.Region,
		AccountId:  parsed.AccountID,
		Arn:        parsed,
	}, nil
}

type resourceProperties struct {
	Tags []struct {
		Key   string `json:"Key"`
		Value string `json:"Value"`
	} `json:"Tags"`
}

func (e *EnrichedResourceDescription) Tags() map[string]string {
	if e.Properties == nil {
		return map[string]string{}
	}

	propsStr, ok := e.Properties.(string)
	if !ok {
		return map[string]string{}
	}

	var props resourceProperties
	if err := json.Unmarshal([]byte(propsStr), &props); err != nil {
		return map[string]string{}
	}

	tags := make(map[string]string, len(props.Tags))
	for _, tag := range props.Tags {
		tags[tag.Key] = tag.Value
	}

	return tags
}

func (e *EnrichedResourceDescription) Service() string {
	if e.TypeName == "AWS::Service" {
		split := strings.Split(e.Identifier, ".")
		return split[0]
	}

	return extractServiceFromTypeName(e.TypeName)
}

func extractServiceFromTypeName(typeName string) string {
	split := strings.Split(typeName, "::")
	if len(split) < 3 {
		slog.Debug("Failed to parse resource type", slog.String("resourceType", typeName))
		return ""
	}

	service := strings.ToLower(split[1])
	return service
}

// func (erd *EnrichedResourceDescription) ToNPInputs() ([]NpInput, error) {
// 	propsJson, err := json.Marshal(erd.Properties)
// 	if err != nil {
// 		return nil, err
// 	}

// 	return []NpInput{
// 		{
// 			ContentBase64: base64.StdEncoding.EncodeToString(propsJson),
// 			Provenance: NpProvenance{
// 				Platform:     "aws",
// 				ResourceType: erd.TypeName,
// 				ResourceID:   erd.Arn.String(),
// 				Region:       erd.Region,
// 				AccountID:    erd.AccountId,
// 			},
// 		},
// 	}, nil

// }

func (e *EnrichedResourceDescription) Type() string {
	split := strings.Split(e.TypeName, "::")
	if len(split) < 3 {
		slog.Debug("Failed to parse resource type", slog.String("resourceType", e.TypeName))
		return ""
	}

	return split[2]
}

func SQSUrlToArn(sqsUrl string) (arn.ARN, error) {
	// Format: https://sqs.{region}.amazonaws.com/{accountId}/{queueName}
	parts := strings.Split(sqsUrl, ".")
	if len(parts) < 4 || !strings.HasPrefix(sqsUrl, "https://sqs.") {
		return arn.ARN{}, fmt.Errorf("invalid SQS URL format: %s", sqsUrl)
	}

	region := parts[1]

	pathParts := strings.Split(parts[3], "/")
	if len(pathParts) < 3 {
		return arn.ARN{}, fmt.Errorf("invalid SQS URL path format: %s", sqsUrl)
	}

	accountId := pathParts[1]
	queueName := pathParts[2]

	a := arn.ARN{
		Partition: PartitionOfRegion(region),
		Service:   "sqs",
		Region:    region,
		AccountID: accountId,
		Resource:  queueName,
	}

	return a, nil
}

func (erd *EnrichedResourceDescription) PropertiesAsMap() (map[string]any, error) {
	rawProps, ok := erd.Properties.(string)
	if !ok {
		return nil, fmt.Errorf("properties are not a string")
	}

	var props map[string]any
	err := json.Unmarshal([]byte(rawProps), &props)
	if err != nil {
		return nil, err
	}

	return props, nil
}

func (e *EnrichedResourceDescription) GetRoleArn() string {
	if e.Properties == nil {
		return ""
	}

	_, ok := e.Properties.(string)
	if !ok {
		return ""
	}

	props, err := e.PropertiesAsMap()
	if err != nil {
		return ""
	}

	return RoleReferenceFromProperties(props, e.TypeName)
}

// RoleReferenceFromProperties extracts the IAM role reference a resource binds
// to from its CloudControl-style Properties map. The reference is the value that
// resource_to_role.yaml matches against a role (an instance-profile ARN/name for
// EC2, the role ARN for Lambda/CloudFormation). Returns "" when no reference is
// present. Shared by GetRoleArn and the graph transformer so both agree on the
// extraction (the transformer promotes this onto a top-level node property).
func RoleReferenceFromProperties(props map[string]any, typeName string) string {
	switch typeName {
	case "AWS::Lambda::Function":
		if roleArn, ok := props["Role"].(string); ok {
			return roleArn
		}
	case "AWS::EC2::Instance", "AWS::EC2::LaunchTemplate":
		// A launch template references the role its instances run as via an instance
		// profile (ARN or name), exactly like an EC2 instance, so both resolve to the role
		// through the same instance-profile -> role match against the role's
		// InstanceProfileList.
		if profile, ok := props["IamInstanceProfile"].(string); ok {
			return profile
		}
		if profileObj, ok := props["IamInstanceProfile"].(map[string]any); ok {
			if arn, ok := profileObj["Arn"].(string); ok {
				return arn
			}
		}
	case "AWS::CloudFormation::Stack":
		if roleArn, ok := props["RoleARN"].(string); ok {
			return roleArn
		}
	}

	return ""
}

// ResolveResourceType determines the CloudControl resource type from an ARN's
// service and resource components. The resource identifier is used to
// disambiguate services that expose multiple resource types (e.g. ECS clusters
// vs task definitions, IAM roles vs users vs policies).
func ResolveResourceType(service, resource string) (string, bool) {
	// Check service+resource prefix rules first for ambiguous services.
	if prefixes, ok := serviceResourcePrefixes[service]; ok {
		for _, entry := range prefixes {
			if strings.HasPrefix(resource, entry.prefix) {
				return entry.resourceType, true
			}
		}
	}

	// Fall back to default service mapping.
	rt, ok := serviceDefaultResourceType[service]
	return rt, ok
}

type resourcePrefixEntry struct {
	prefix       string
	resourceType string
}

// serviceResourcePrefixes maps services with multiple resource types to
// prefix-based disambiguation rules. Entries are checked in order; the first
// matching prefix wins.
var serviceResourcePrefixes = map[string][]resourcePrefixEntry{
	"ecs": {
		{prefix: "task-definition/", resourceType: "AWS::ECS::TaskDefinition"},
		{prefix: "service/", resourceType: "AWS::ECS::Service"},
		{prefix: "cluster/", resourceType: "AWS::ECS::Cluster"},
	},
	"iam": {
		{prefix: "role/", resourceType: "AWS::IAM::Role"},
		{prefix: "user/", resourceType: "AWS::IAM::User"},
		{prefix: "policy/", resourceType: "AWS::IAM::Policy"},
		{prefix: "group/", resourceType: "AWS::IAM::Group"},
		{prefix: "instance-profile/", resourceType: "AWS::IAM::InstanceProfile"},
	},
	"ec2": {
		{prefix: "instance/", resourceType: "AWS::EC2::Instance"},
		{prefix: "security-group/", resourceType: "AWS::EC2::SecurityGroup"},
		{prefix: "subnet/", resourceType: "AWS::EC2::Subnet"},
		{prefix: "vpc/", resourceType: "AWS::EC2::VPC"},
	},
	"ram": {
		{prefix: "resource-share/", resourceType: "AWS::RAM::ResourceShare"},
	},
	// Load balancer ARNs distinguish v2 from Classic by the scheme segment that
	// follows "loadbalancer/": app|net|gwy means ELBv2, a bare name means Classic.
	// The bare-name rule must stay last — it is a prefix of the other three.
	"elasticloadbalancing": {
		{prefix: "loadbalancer/app/", resourceType: "AWS::ElasticLoadBalancingV2::LoadBalancer"},
		{prefix: "loadbalancer/net/", resourceType: "AWS::ElasticLoadBalancingV2::LoadBalancer"},
		{prefix: "loadbalancer/gwy/", resourceType: "AWS::ElasticLoadBalancingV2::LoadBalancer"},
		{prefix: "targetgroup/", resourceType: "AWS::ElasticLoadBalancingV2::TargetGroup"},
		{prefix: "loadbalancer/", resourceType: "AWS::ElasticLoadBalancing::LoadBalancer"},
	},
	// API Gateway v1 and v2 share the "apigateway" service segment and are told
	// apart only by the path. Without these rules an HTTP API ARN resolves to
	// AWS::ApiGateway::RestApi and the lookup fails against the wrong handler.
	"apigateway": {
		{prefix: "/restapis/", resourceType: "AWS::ApiGateway::RestApi"},
		{prefix: "/apis/", resourceType: "AWS::ApiGatewayV2::Api"},
	},
	"eks": {
		{prefix: "cluster/", resourceType: "AWS::EKS::Cluster"},
		{prefix: "nodegroup/", resourceType: "AWS::EKS::Nodegroup"},
	},
	"elasticbeanstalk": {
		{prefix: "environment/", resourceType: "AWS::ElasticBeanstalk::Environment"},
		{prefix: "application/", resourceType: "AWS::ElasticBeanstalk::Application"},
	},
	"globalaccelerator": {
		{prefix: "accelerator/", resourceType: "AWS::GlobalAccelerator::Accelerator"},
	},
	"apprunner": {
		{prefix: "service/", resourceType: "AWS::AppRunner::Service"},
	},
	"appsync": {
		{prefix: "apis/", resourceType: "AWS::AppSync::GraphQLApi"},
	},
	"transfer": {
		{prefix: "server/", resourceType: "AWS::Transfer::Server"},
		{prefix: "user/", resourceType: "AWS::Transfer::User"},
	},
	"redshift": {
		{prefix: "cluster:", resourceType: "AWS::Redshift::Cluster"},
	},
	// Both the modern "efs" and the historical "elasticfilesystem" service
	// segments appear on live file-system ARNs.
	"efs": {
		{prefix: "file-system/", resourceType: "AWS::EFS::FileSystem"},
		{prefix: "access-point/", resourceType: "AWS::EFS::AccessPoint"},
	},
	"elasticfilesystem": {
		{prefix: "file-system/", resourceType: "AWS::EFS::FileSystem"},
		{prefix: "access-point/", resourceType: "AWS::EFS::AccessPoint"},
	},
	// CloudFront packs every resource kind under one service segment and
	// distinguishes them by path prefix. Without these rules a distribution ARN
	// resolves to nothing and by-ARN targeting fails before any AWS call.
	"cloudfront": {
		{prefix: "distribution/", resourceType: "AWS::CloudFront::Distribution"},
		{prefix: "streaming-distribution/", resourceType: "AWS::CloudFront::StreamingDistribution"},
		{prefix: "function/", resourceType: "AWS::CloudFront::Function"},
		{prefix: "origin-access-control/", resourceType: "AWS::CloudFront::OriginAccessControl"},
		{prefix: "origin-request-policy/", resourceType: "AWS::CloudFront::OriginRequestPolicy"},
		{prefix: "response-headers-policy/", resourceType: "AWS::CloudFront::ResponseHeadersPolicy"},
		{prefix: "cache-policy/", resourceType: "AWS::CloudFront::CachePolicy"},
		{prefix: "key-group/", resourceType: "AWS::CloudFront::KeyGroup"},
		{prefix: "public-key/", resourceType: "AWS::CloudFront::PublicKey"},
	},
	"codebuild": {
		{prefix: "project/", resourceType: "AWS::CodeBuild::Project"},
	},
	"ssm": {
		{prefix: "document/", resourceType: "AWS::SSM::Document"},
		{prefix: "parameter/", resourceType: "AWS::SSM::Parameter"},
	},
	"rds": {
		{prefix: "cluster:", resourceType: "AWS::RDS::DBCluster"},
		{prefix: "db:", resourceType: "AWS::RDS::DBInstance"},
	},
}

// serviceDefaultResourceType is the fallback when no prefix rule matches.
var serviceDefaultResourceType = map[string]string{
	"amplify":              "AWS::Amplify::App",
	"ec2":                  "AWS::EC2::Instance",
	"s3":                   "AWS::S3::Bucket",
	"lambda":               "AWS::Lambda::Function",
	"iam":                  "AWS::IAM::Role",
	"cloudformation":       "AWS::CloudFormation::Stack",
	"cloudfront":           "AWS::CloudFront::Distribution",
	"elasticloadbalancing": "AWS::ElasticLoadBalancingV2::LoadBalancer",
	"eks":                  "AWS::EKS::Cluster",
	"efs":                  "AWS::EFS::FileSystem",
	"appsync":              "AWS::AppSync::GraphQLApi",
	"transfer":             "AWS::Transfer::Server",
	"elasticbeanstalk":     "AWS::ElasticBeanstalk::Environment",
	"globalaccelerator":    "AWS::GlobalAccelerator::Accelerator",
	"redshift":             "AWS::Redshift::Cluster",
	"apprunner":            "AWS::AppRunner::Service",
	"sqs":                  "AWS::SQS::Queue",
	"sns":                  "AWS::SNS::Topic",
	"rds":                  "AWS::RDS::DBInstance",
	"dynamodb":             "AWS::DynamoDB::Table",
	"ecr":                  "AWS::ECR::Repository",
	"ecs":                  "AWS::ECS::Cluster",
	"elasticache":          "AWS::ElastiCache::CacheCluster",
	"elasticsearch":        "AWS::Elasticsearch::Domain",
	// OpenSearch and legacy Elasticsearch domain ARNs both use the "es" service
	// segment (arn:aws:es:...:domain/<name>). Route them to the type the native
	// OpenSearchDomainEnumerator is registered under so by-ARN targeting works;
	// CloudControl cannot list either domain type.
	"es":                "AWS::OpenSearchService::Domain",
	"apigateway":        "AWS::ApiGateway::RestApi",
	"kms":               "AWS::KMS::Key",
	"secretsmanager":    "AWS::SecretsManager::Secret",
	"ssm":               "AWS::SSM::Parameter",
	"elasticfilesystem": "AWS::EFS::FileSystem",
	"cognito-idp":       "AWS::Cognito::UserPool",
	"states":            "AWS::StepFunctions::StateMachine",
	"logs":              "AWS::Logs::LogGroup",
}
