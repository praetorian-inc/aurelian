package enumeration

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsaarn "github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/cloudcontrol"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	awshelpers "github.com/praetorian-inc/aurelian/internal/helpers/aws"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"strings"
)

type CloudControlEnumerator struct {
	plugin.AWSCommonRecon
	CrossRegionActor *ratelimit.CrossRegionActor
	provider         *AWSConfigProvider
	skipReport       *SkipReport
}

func NewCloudControlEnumerator(options plugin.AWSCommonRecon) *CloudControlEnumerator {
	return NewCloudControlEnumeratorWithProvider(options, NewAWSConfigProvider(options), NewSkipReport())
}

func NewCloudControlEnumeratorWithProvider(options plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *CloudControlEnumerator {
	return &CloudControlEnumerator{
		AWSCommonRecon:   options,
		CrossRegionActor: ratelimit.NewCrossRegionActor(options.Concurrency),
		provider:         provider,
		skipReport:       skipReport,
	}
}

func (cc *CloudControlEnumerator) List(identifier string, out *pipeline.P[output.AWSResource]) error {
	_, err := awsaarn.Parse(identifier)
	if err == nil {
		return cc.EnumerateByARN(identifier, out)
	}

	isResourceType := strings.HasPrefix(identifier, "AWS::")
	if isResourceType {
		return cc.EnumerateByType(identifier, out)
	}

	return fmt.Errorf("identifier must be either an ARN or CloudControl resource type: %q", identifier)
}

func (cc *CloudControlEnumerator) EnumerateByARN(resourceARN string, out *pipeline.P[output.AWSResource]) error {
	resource, ok, err := cc.getResourceByARN(resourceARN)
	if err != nil {
		// Design note: we re-parse the ARN here rather than reusing the
		// resolved region from getResourceByARN, because getResourceByARN
		// returns a zero-value AWSResource on error (no region).
		// For most ARNs this gives the correct region. For S3 ARNs
		// (which omit the region component), region will be empty —
		// this is acceptable for the skip report since the inner loop in
		// listInRegionByType handles per-region skips with full metadata.
		// This path is the dispatcher safety net for by-ARN lookups.
		region := ""
		if parsed, parseErr := awsaarn.Parse(resourceARN); parseErr == nil {
			region = parsed.Region
		}
		if op := ClassifySkippable(err, "cloudcontrol", "GetResource", region); op != nil {
			cc.skipReport.RecordBatch([]SkippedOp{*op})
			return nil
		}
		return err
	}

	// ok is false when GetResource returned a malformed description (e.g. a nil
	// Identifier). The helper has already logged the anomaly; skip the send
	// rather than forwarding a phantom zero-value resource.
	if !ok {
		return nil
	}

	out.Send(resource)
	return nil
}

// getResourceByARN fetches a single resource via GetResource. The returned bool
// is false when the response cannot yield a valid resource — either a nil
// ResourceDescription or a description with a nil Identifier — in which case the
// caller must skip emitting it. err is reserved for genuine fetch failures.
func (cc *CloudControlEnumerator) getResourceByARN(arn string) (output.AWSResource, bool, error) {
	region, resourceType, identifier, err := cc.resolveARNTarget(arn)
	if err != nil {
		return output.AWSResource{}, false, err
	}

	client, err := cc.newCloudControlClient(region)
	if err != nil {
		return output.AWSResource{}, false, fmt.Errorf("create client: %w", err)
	}

	accountID, err := cc.provider.GetAccountID(region)
	if err != nil {
		return output.AWSResource{}, false, err
	}

	result, err := client.GetResource(context.Background(), &cloudcontrol.GetResourceInput{
		TypeName:   aws.String(resourceType),
		Identifier: aws.String(identifier),
	})
	if err != nil {
		return output.AWSResource{}, false, fmt.Errorf("get %s %s: %w", resourceType, identifier, err)
	}

	if result.ResourceDescription == nil {
		slog.Warn("cloudcontrol: GetResource returned nil ResourceDescription, skipping",
			"resourceType", resourceType, "identifier", identifier, "region", region)
		return output.AWSResource{}, false, nil
	}

	cr, ok := awshelpers.CloudControlToAWSResource(*result.ResourceDescription, resourceType, accountID, region)
	return cr, ok, nil
}

func (cc *CloudControlEnumerator) resolveARNTarget(resourceARN string) (string, string, string, error) {
	parsed, err := awsaarn.Parse(resourceARN)
	if err != nil {
		return "", "", "", fmt.Errorf("parse arn %q: %w", resourceARN, err)
	}

	resourceType, ok := types.ResolveResourceType(parsed.Service, parsed.Resource)
	if !ok {
		return "", "", "", fmt.Errorf("unsupported arn service %q", parsed.Service)
	}

	region, err := cc.resolveResourceRegion(parsed, resourceType)
	if err != nil {
		return "", "", "", fmt.Errorf("resolve region for %q: %w", resourceARN, err)
	}

	identifier := parsed.Resource
	if newID, ok := cc.requiresSpecialIdentifier(resourceType, resourceARN, identifier); ok {
		identifier = newID
	}

	return region, resourceType, identifier, nil
}

// resolveResourceRegion determines the region for a parsed ARN. It handles
// global services, S3 (which omits region from its ARN), and standard ARNs.
func (cc *CloudControlEnumerator) resolveResourceRegion(parsed awsaarn.ARN, resourceType string) (string, error) {
	region := parsed.Region
	if globalRegion, ok := awshelpers.GlobalServiceControlPlaneRegion(resourceType); ok {
		region = globalRegion
	}

	if region == "" && parsed.Service == "s3" {
		resolved, err := cc.resolveS3BucketRegion(parsed.Resource)
		if err != nil {
			return "", fmt.Errorf("resolve s3 bucket region: %w", err)
		}
		region = resolved
	}

	if region == "" {
		return "", fmt.Errorf("region not found for arn %q", parsed.String())
	}

	return region, nil
}

// resolveS3BucketRegion uses the S3 GetBucketLocation API to determine the
// region of a bucket, since S3 ARNs do not contain a region component.
func (cc *CloudControlEnumerator) resolveS3BucketRegion(bucketName string) (string, error) {
	// GetBucketLocation can be called from any region.
	awsCfg, err := cc.provider.GetAWSConfig("us-east-1")
	if err != nil {
		return "", err
	}

	client := s3.NewFromConfig(*awsCfg)
	locOut, err := client.GetBucketLocation(context.Background(), &s3.GetBucketLocationInput{
		Bucket: &bucketName,
	})
	if err != nil {
		return "", fmt.Errorf("get bucket location: %w", err)
	}

	region := string(locOut.LocationConstraint)
	if region == "" {
		region = "us-east-1"
	}
	return region, nil
}

func (cc *CloudControlEnumerator) requiresSpecialIdentifier(resourceType, resourceARN, resourceID string) (string, bool) {
	parsers := map[string]func(string, string) string{
		"AWS::SNS::Topic":                  cc.parseAsARN,
		"AWS::EC2::Instance":               cc.parseEC2InstanceID,
		"AWS::CloudFormation::Stack":       cc.parseCloudFormationStackID,
		"AWS::StepFunctions::StateMachine": cc.parseAsARN,
		"AWS::ECS::TaskDefinition":         cc.parseTaskDefinition,

		// Cloud Control identifies these by their full ARN; the resource
		// segment on its own is rejected.
		"AWS::ElasticLoadBalancingV2::LoadBalancer": cc.parseAsARN,
		"AWS::GlobalAccelerator::Accelerator":       cc.parseAsARN,
		"AWS::AppRunner::Service":                   cc.parseAsARN,
		"AWS::Transfer::Server":                     cc.parseAsARN,

		// Cloud Control identifies these by a bare name/ID, so the ARN's
		// resource-segment prefix has to come off first.
		"AWS::CloudFront::Distribution": trimResourcePrefix("distribution/"),
		"AWS::EFS::FileSystem":          trimResourcePrefix("file-system/"),
		"AWS::EKS::Cluster":             trimResourcePrefix("cluster/"),
		"AWS::AppSync::GraphQLApi":      trimResourcePrefix("apis/"),
		"AWS::ApiGateway::RestApi":      trimResourcePrefix("/restapis/"),
		"AWS::ApiGatewayV2::Api":        trimResourcePrefix("/apis/"),
		"AWS::Redshift::Cluster":        trimResourcePrefix("cluster:"),

		// A canonical log group ARN — what the console, the CLI and
		// Terraform emit — carries a "log-group:" resource prefix, and from
		// the CloudWatch Logs API also a trailing ":*" meaning "every stream
		// in this group". Cloud Control identifies the group by its bare
		// name, so both have to come off or GetResource returns
		// ResourceNotFoundException.
		//
		// This is not the shape Guard sends. BuildResourceARN has no case for
		// log groups, so list-all emits
		// arn:aws:logs:<region>:<account>:<name> with no resource prefix, and
		// Guard stores and returns that. Round-tripping Aurelian's own ARN
		// has always worked and does not reach this entry; parseLogGroupName
		// leaves that form untouched. This only makes an ARN a user copied
		// from AWS work the same way.
		"AWS::Logs::LogGroup": parseLogGroupName,

		"AWS::ElasticBeanstalk::Environment": cc.parseBeanstalkEnvironmentName,
	}

	parser, ok := parsers[resourceType]
	if !ok {
		return "", false
	}

	return parser(resourceARN, resourceID), ok
}

func (cc *CloudControlEnumerator) parseAsARN(resourceARN, _ string) string {
	return resourceARN
}

func (cc *CloudControlEnumerator) parseEC2InstanceID(_, instanceID string) string {
	// example: instance/i-123456789012
	parts := strings.Split(instanceID, "/")
	if len(parts) != 2 {
		return instanceID
	}

	return parts[1]
}

func (cc *CloudControlEnumerator) parseCloudFormationStackID(_, stackID string) string {
	// example: stack/StackSet-Chariot-Deployment-a00b9d08-b877-4781-a772-c3f798f5eeac/f6eecfa0-837a-11f0-aa31-0affe997852d
	parts := strings.Split(stackID, "/")
	if len(parts) < 2 {
		return stackID
	}

	return parts[1]
}

// trimResourcePrefix builds a parser that strips a known resource-segment
// prefix from an ARN, yielding the bare name/ID that Cloud Control's
// GetResource expects (e.g. "distribution/E124R3VALIF56C" -> "E124R3VALIF56C").
// An identifier that does not carry the prefix is returned unchanged.
// parseLogGroupName extracts the bare log group name from a log group ARN's
// resource segment, which Cloud Control uses as the identifier.
//
//	log-group:/my/group    -> /my/group
//	log-group:/my/group:*  -> /my/group
func parseLogGroupName(_, resourceID string) string {
	name := strings.TrimPrefix(resourceID, "log-group:")
	return strings.TrimSuffix(name, ":*")
}

func trimResourcePrefix(prefix string) func(string, string) string {
	return func(_, resourceID string) string {
		return strings.TrimPrefix(resourceID, prefix)
	}
}

// parseBeanstalkEnvironmentName extracts the environment name from an Elastic
// Beanstalk environment ARN. Cloud Control identifies the environment by name
// alone, while the ARN qualifies it with the owning application.
func (cc *CloudControlEnumerator) parseBeanstalkEnvironmentName(_, environmentID string) string {
	// example: environment/my-application/my-environment
	idx := strings.LastIndex(environmentID, "/")
	if idx < 0 {
		return environmentID
	}

	return environmentID[idx+1:]
}

func (cc *CloudControlEnumerator) parseTaskDefinition(_, taskDefinition string) string {
	// example: task-definition/aurelian-sec-c22f7fe9-secret-task:1
	parts := strings.Split(taskDefinition, "/")
	if len(parts) < 2 {
		return taskDefinition
	}
	return parts[1]
}

// EnumerateByType enumerates a single resource type across all regions, emitting each
// resource into out as pages are fetched. Its signature matches the fn
// parameter of pipeline.Pipe[string, output.AWSResource].
func (cc *CloudControlEnumerator) EnumerateByType(resourceType string, out *pipeline.P[output.AWSResource]) error {
	if len(cc.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	actor := ratelimit.NewCrossRegionActor(cc.Concurrency)
	return actor.ActInRegions(cc.Regions, func(region string) error {
		return cc.listInRegionByType(region, resourceType, out)
	})
}

func (cc *CloudControlEnumerator) listInRegionByType(region, resourceType string, out *pipeline.P[output.AWSResource]) error {
	client, err := cc.newCloudControlClient(region)
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	accountID, err := cc.provider.GetAccountID(region)
	if err != nil {
		return err
	}

	err = cc.listByType(client, accountID, region, resourceType, out)
	if err != nil {
		if op := ClassifySkippable(err, "cloudcontrol", "ListResources", region); op != nil {
			op.ResourceType = resourceType
			cc.skipReport.RecordBatch([]SkippedOp{*op})
			return nil
		}
		return err
	}

	return nil
}

func (cc *CloudControlEnumerator) listByType(
	client *cloudcontrol.Client,
	accountID,
	region,
	resourceType string,
	out *pipeline.P[output.AWSResource],
) error {
	var nextToken *string
	paginator := ratelimit.NewAWSPaginator()

	return paginator.Paginate(func() (bool, error) {
		input := &cloudcontrol.ListResourcesInput{
			TypeName: &resourceType,
		}
		if nextToken != nil {
			input.NextToken = nextToken
		}

		result, err := client.ListResources(context.Background(), input)
		if err != nil {
			return true, fmt.Errorf("list %s: %w", resourceType, err)
		}

		for _, desc := range result.ResourceDescriptions {
			cr, ok := awshelpers.CloudControlToAWSResource(desc, resourceType, accountID, region)
			if !ok {
				continue
			}
			out.Send(cr)
		}

		nextToken = result.NextToken
		return nextToken != nil, nil
	})
}

func (cc *CloudControlEnumerator) newCloudControlClient(region string) (*cloudcontrol.Client, error) {
	awsCfg, err := cc.provider.GetAWSConfig(region)
	if err != nil {
		return nil, err
	}
	return cloudcontrol.NewFromConfig(*awsCfg), nil
}
