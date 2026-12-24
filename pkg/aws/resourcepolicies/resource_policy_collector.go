package resourcepolicies

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/efs"
	"github.com/aws/aws-sdk-go-v2/service/elasticsearchservice"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/opensearch"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// policyMethod is a method signature for fetching a resource policy.
type policyMethod func(ctx context.Context, cfg aws.Config, r *output.AWSResource) (*types.Policy, error)

// ResourcePolicyCollector collects resource policies for AWS resources.
type ResourcePolicyCollector struct {
	opts             plugin.AWSCommonRecon
	crossRegionActor *ratelimit.CrossRegionActor
	configProvider   *enumeration.AWSConfigProvider

	// EmitEmptyPolicies also sends resources without a policy, with an empty one.
	// This tells them apart from resources whose policy could not be read. Set it
	// before collecting.
	EmitEmptyPolicies bool

	mu       sync.Mutex
	failures []Failure
}

// Failure is a resource whose policy could not be read. A resource without a
// policy is not a failure.
type Failure struct {
	Resource output.AWSResource
	Err      error
}

// policyIdentifiers names the property by which each type's policy is requested.
// Without it, the fetchers report no policy although they requested none.
var policyIdentifiers = map[string]string{
	"AWS::Lambda::Function":          "FunctionName",
	"AWS::SNS::Topic":                "TopicArn",
	"AWS::SQS::Queue":                "QueueUrl",
	"AWS::EFS::FileSystem":           "FileSystemId",
	"AWS::OpenSearchService::Domain": "DomainName",
	"AWS::Elasticsearch::Domain":     "DomainName",
}

// New creates a new ResourcePolicyCollector.
func New(opts plugin.AWSCommonRecon) *ResourcePolicyCollector {
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 5
	}
	return &ResourcePolicyCollector{
		opts:             opts,
		crossRegionActor: ratelimit.NewCrossRegionActor(concurrency),
		configProvider:   enumeration.NewAWSConfigProvider(opts),
	}
}

// registry returns the map of resource types to their policy-fetching methods.
func (c *ResourcePolicyCollector) registry() map[string]policyMethod {
	return map[string]policyMethod{
		"AWS::S3::Bucket":                c.s3BucketPolicy,
		"AWS::Lambda::Function":          c.lambdaPolicy,
		"AWS::SNS::Topic":                c.snsTopicPolicy,
		"AWS::SQS::Queue":                c.sqsQueuePolicy,
		"AWS::EFS::FileSystem":           c.efsPolicy,
		"AWS::OpenSearchService::Domain": c.openSearchPolicy,
		"AWS::Elasticsearch::Domain":     c.elasticsearchPolicy,
		"AWS::DynamoDB::Table":           c.dynamoDBTablePolicy,
		"AWS::SecretsManager::Secret":    c.secretPolicy,
	}
}

// SupportedResourceTypes returns the resource types this collector can fetch policies for.
func (c *ResourcePolicyCollector) SupportedResourceTypes() []string {
	reg := c.registry()
	out := make([]string, 0, len(reg))
	for rt := range reg {
		out = append(out, rt)
	}
	return out
}

// Failures returns the resources whose policy could not be read so far, by ARN.
func (c *ResourcePolicyCollector) Failures() []Failure {
	c.mu.Lock()
	defer c.mu.Unlock()
	failures := slices.Clone(c.failures)
	slices.SortStableFunc(failures, func(a, b Failure) int { return strings.Compare(a.Resource.ARN, b.Resource.ARN) })
	return failures
}

func (c *ResourcePolicyCollector) recordFailure(resource output.AWSResource, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures = append(c.failures, Failure{resource, err})
}

// sendPolicy sends a resource whose policy was read. A nil policy means that the
// resource has none.
func (c *ResourcePolicyCollector) sendPolicy(resource output.AWSResource, policy *types.Policy, out *pipeline.P[output.AWSResource]) {
	if policy == nil {
		if !c.EmitEmptyPolicies {
			return
		}
		policy = &types.Policy{Version: "2012-10-17", Statement: &types.PolicyStatementList{}}
	}
	resource.ResourcePolicy = policy
	out.Send(resource)
}

// Collect fetches the resource policy for a single resource and sends it into
// out if a policy exists. Its signature matches pipeline.Pipe's fn parameter.
func (c *ResourcePolicyCollector) Collect(resource output.AWSResource, out *pipeline.P[output.AWSResource]) error {
	if len(c.opts.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	reg := c.registry()

	method, ok := reg[resource.ResourceType]
	if !ok {
		return nil
	}

	return c.crossRegionActor.ActInRegion(resource.Region, func() error {
		awsCfg, err := c.configProvider.GetAWSConfig(resource.Region)
		if err != nil {
			slog.Warn("creating AWS config for resource policies, skipping resource",
				"resource", resource.ResourceID, "region", resource.Region, "error", err)
			c.recordFailure(resource, err)
			return nil
		}

		policy, err := method(context.Background(), *awsCfg, &resource)
		if property, ok := policyIdentifiers[resource.ResourceType]; ok && err == nil {
			if id, _ := resource.Properties[property].(string); id == "" {
				err = fmt.Errorf("the resource was listed without its %s", property)
			}
		}
		if resource.ResourceType == "AWS::S3::Bucket" && resource.ResourceID == "" && err == nil {
			err = errors.New("the bucket was listed without its name")
		}
		if err != nil {
			slog.Warn("fetching resource policy, skipping resource",
				"resource", resource.ResourceID,
				"type", resource.ResourceType,
				"error", err)
			c.recordFailure(resource, err)
			return nil
		}

		c.sendPolicy(resource, policy, out)

		return nil
	})
}

// --- per-service methods (private) ---

func (c *ResourcePolicyCollector) s3BucketPolicy(ctx context.Context, cfg aws.Config, r *output.AWSResource) (*types.Policy, error) {
	client := s3.NewFromConfig(cfg)
	return FetchS3BucketPolicy(ctx, client, r)
}

func (c *ResourcePolicyCollector) lambdaPolicy(ctx context.Context, cfg aws.Config, r *output.AWSResource) (*types.Policy, error) {
	client := lambda.NewFromConfig(cfg)
	return FetchLambdaPolicy(ctx, client, r)
}

func (c *ResourcePolicyCollector) snsTopicPolicy(ctx context.Context, cfg aws.Config, r *output.AWSResource) (*types.Policy, error) {
	client := sns.NewFromConfig(cfg)
	return FetchSNSTopicPolicy(ctx, client, r)
}

func (c *ResourcePolicyCollector) sqsQueuePolicy(ctx context.Context, cfg aws.Config, r *output.AWSResource) (*types.Policy, error) {
	client := sqs.NewFromConfig(cfg)
	return FetchSQSQueuePolicy(ctx, client, r)
}

func (c *ResourcePolicyCollector) efsPolicy(ctx context.Context, cfg aws.Config, r *output.AWSResource) (*types.Policy, error) {
	client := efs.NewFromConfig(cfg)
	return FetchEFSPolicy(ctx, client, r)
}

func (c *ResourcePolicyCollector) openSearchPolicy(ctx context.Context, cfg aws.Config, r *output.AWSResource) (*types.Policy, error) {
	client := opensearch.NewFromConfig(cfg)
	return FetchOpenSearchPolicy(ctx, client, r)
}

func (c *ResourcePolicyCollector) elasticsearchPolicy(ctx context.Context, cfg aws.Config, r *output.AWSResource) (*types.Policy, error) {
	client := elasticsearchservice.NewFromConfig(cfg)
	return FetchElasticsearchPolicy(ctx, client, r)
}

func (c *ResourcePolicyCollector) dynamoDBTablePolicy(ctx context.Context, cfg aws.Config, r *output.AWSResource) (*types.Policy, error) {
	return FetchDynamoDBTablePolicy(ctx, dynamodb.NewFromConfig(cfg), r)
}

func (c *ResourcePolicyCollector) secretPolicy(ctx context.Context, cfg aws.Config, r *output.AWSResource) (*types.Policy, error) {
	return FetchSecretPolicy(ctx, secretsmanager.NewFromConfig(cfg), r)
}
