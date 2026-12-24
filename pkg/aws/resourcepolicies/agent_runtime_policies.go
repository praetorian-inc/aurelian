package resourcepolicies

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/aws/aws-sdk-go-v2/aws"
	bedrockcc "github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol"
	bedrockcctypes "github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// CollectAgentRuntime sends a Bedrock AgentCore runtime and each of its
// endpoints if it has a resource policy, or also without one if
// EmitEmptyPolicies is set. AWS checks both policies: to invoke a
// runtime from another account, both must allow it.
func (c *ResourcePolicyCollector) CollectAgentRuntime(runtime output.AWSResource, out *pipeline.P[output.AWSResource]) error {
	fail := func(resource output.AWSResource, err error) {
		slog.Warn("fetching resource policy, skipping resource",
			"resource", resource.ResourceID, "type", resource.ResourceType, "error", err)
		c.recordFailure(resource, err)
	}
	return c.crossRegionActor.ActInRegion(runtime.Region, func() error {
		awsCfg, err := c.configProvider.GetAWSConfig(runtime.Region)
		if err != nil {
			fail(runtime, err)
			return nil
		}
		ctx := context.Background()
		client := bedrockcc.NewFromConfig(*awsCfg)

		resources := []output.AWSResource{runtime}
		for pages := bedrockcc.NewListAgentRuntimeEndpointsPaginator(client, &bedrockcc.ListAgentRuntimeEndpointsInput{AgentRuntimeId: &runtime.ResourceID}); pages.HasMorePages(); {
			page, err := pages.NextPage(ctx)
			if err != nil {
				fail(runtime, fmt.Errorf("list runtime endpoints: %w", err))
				break
			}
			for _, endpoint := range page.RuntimeEndpoints {
				r := output.NewAWSResource(runtime.Region, "AWS::BedrockAgentCore::RuntimeEndpoint", runtime.AccountRef, aws.ToString(endpoint.AgentRuntimeEndpointArn))
				r.ARN = r.ResourceID
				r.DisplayName = aws.ToString(endpoint.Name)
				resources = append(resources, r)
			}
		}

		for _, r := range resources {
			policy, err := fetchAgentCorePolicy(ctx, client, r.ARN)
			if err != nil {
				fail(r, err)
				continue
			}
			c.sendPolicy(r, policy, out)
		}
		return nil
	})
}

func fetchAgentCorePolicy(ctx context.Context, client *bedrockcc.Client, resourceARN string) (*types.Policy, error) {
	result, err := client.GetResourcePolicy(ctx, &bedrockcc.GetResourcePolicyInput{ResourceArn: &resourceARN})
	if err != nil {
		var notFound *bedrockcctypes.ResourceNotFoundException
		if errors.As(err, &notFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("get resource policy: %w", err)
	}
	if aws.ToString(result.Policy) == "" {
		return nil, nil
	}
	return types.NewPolicyFromJSON([]byte(*result.Policy))
}
