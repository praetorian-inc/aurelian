package resourcepolicies

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
)

// lambdaMaxAttempts is higher than the SDK default of 3, because Lambda allows
// only 15 GetPolicy calls per second and a function can have many versions.
const lambdaMaxAttempts = 10

// CollectLambdaQualifiers sends one resource for each alias and version of a
// Lambda function that has its own policy. GetPolicy without a qualifier does
// not return these policies. The ARN of each resource is the ARN of the
// function, followed by the name of the alias or version.
func (c *ResourcePolicyCollector) CollectLambdaQualifiers(function output.AWSResource, out *pipeline.P[output.AWSResource]) error {
	name, _ := function.Properties["FunctionName"].(string)
	if function.ResourceType != "AWS::Lambda::Function" || name == "" {
		return nil // Collect reports a function without a name
	}

	return c.crossRegionActor.ActInRegion(function.Region, func() error {
		awsCfg, err := c.configProvider.GetAWSConfig(function.Region)
		if err != nil {
			c.recordFailure(function, err)
			return nil
		}
		ctx := context.Background()
		client := lambda.NewFromConfig(*awsCfg, func(o *lambda.Options) { o.RetryMaxAttempts = lambdaMaxAttempts })

		var qualifiers []output.AWSResource
		add := func(resourceType, qualifier string) {
			r := output.NewAWSResource(function.Region, resourceType, function.AccountRef, function.ARN+":"+qualifier)
			r.ARN = r.ResourceID
			r.DisplayName = qualifier
			qualifiers = append(qualifiers, r)
		}
		for pages := lambda.NewListAliasesPaginator(client, &lambda.ListAliasesInput{FunctionName: &name}); pages.HasMorePages(); {
			page, err := pages.NextPage(ctx)
			if err != nil {
				c.recordFailure(function, fmt.Errorf("list aliases: %w", err))
				break
			}
			for _, alias := range page.Aliases {
				add("AWS::Lambda::Alias", aws.ToString(alias.Name))
			}
		}
		for pages := lambda.NewListVersionsByFunctionPaginator(client, &lambda.ListVersionsByFunctionInput{FunctionName: &name}); pages.HasMorePages(); {
			page, err := pages.NextPage(ctx)
			if err != nil {
				c.recordFailure(function, fmt.Errorf("list versions: %w", err))
				break
			}
			for _, version := range page.Versions {
				if v := aws.ToString(version.Version); v != "$LATEST" { // it cannot have a policy
					add("AWS::Lambda::Version", v)
				}
			}
		}

		var firstErr error
		unread := 0
		for _, r := range qualifiers {
			policy, err := fetchLambdaPolicy(ctx, client, &lambda.GetPolicyInput{FunctionName: &name, Qualifier: &r.DisplayName})
			if err != nil {
				unread++
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if policy != nil {
				r.ResourcePolicy = policy
				out.Send(r)
			}
		}
		if unread > 0 {
			c.recordFailure(function, fmt.Errorf("policies of %d of %d aliases and versions not read, first error: %w", unread, len(qualifiers), firstErr))
		}
		return nil
	})
}
