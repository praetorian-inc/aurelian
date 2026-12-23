package enumeration

import (
	"context"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsarn "github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cfntypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
)

// CloudFormationStackSetEnumerator enumerates CloudFormation stack sets using the native
// CloudFormation SDK. Stack sets have no resource policy; they are emitted so the
// resource_service_role enricher can link a stack set to the IAM role it RUNS AS
// (AdministrationRoleARN) via a (StackSet)-[:HAS_ROLE]->(Role) edge, which the
// cloudformation stackset privesc methods re-point their CAN_PRIVESC edge at.
//
// ListStackSets summaries do NOT include the administration role, so each is described
// per-name via DescribeStackSet.
type CloudFormationStackSetEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport

	// WithInstanceAccounts also reads the accounts that each service-managed
	// stack set is deployed to.
	WithInstanceAccounts bool

	// DelegatedAdministrator also lists the service-managed stack sets of the
	// organization. They belong to its management account.
	DelegatedAdministrator bool
}

// stackSetClient is the part of the CloudFormation API that listing needs.
type stackSetClient interface {
	cloudformation.ListStackSetsAPIClient
	cloudformation.ListStackInstancesAPIClient
	DescribeStackSet(context.Context, *cloudformation.DescribeStackSetInput, ...func(*cloudformation.Options)) (*cloudformation.DescribeStackSetOutput, error)
}

// NewCloudFormationStackSetEnumerator creates a CloudFormationStackSetEnumerator that uses the native CloudFormation SDK.
func NewCloudFormationStackSetEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *CloudFormationStackSetEnumerator {
	return &CloudFormationStackSetEnumerator{
		AWSCommonRecon: opts,
		provider:       provider,
		skipReport:     skipReport,
	}
}

// ResourceType returns the CloudControl type string for CloudFormation stack sets.
func (l *CloudFormationStackSetEnumerator) ResourceType() string {
	return "AWS::CloudFormation::StackSet"
}

// EnumerateAll enumerates all CloudFormation stack sets owned by the account across configured regions.
func (l *CloudFormationStackSetEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listStackSetsInRegion(region, accountID, out)
	})
}

func (l *CloudFormationStackSetEnumerator) listStackSetsInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create CloudFormation client for %s: %w", region, err)
	}
	return l.listStackSets(context.Background(), cloudformation.NewFromConfig(*cfg), region, accountID, out)
}

func (l *CloudFormationStackSetEnumerator) listStackSets(ctx context.Context, client stackSetClient, region, accountID string, out *pipeline.P[output.AWSResource]) error {
	views := []cfntypes.CallAs{cfntypes.CallAsSelf}
	if l.DelegatedAdministrator {
		views = append(views, cfntypes.CallAsDelegatedAdmin)
	}
	var skipped []SkippedOp
	for _, callAs := range views {
		ops, err := l.listStackSetsAs(ctx, client, callAs, region, accountID, out)
		if err != nil {
			return err
		}
		skipped = append(skipped, ops...)
	}
	l.skipReport.RecordBatch(skipped)
	return nil
}

func (l *CloudFormationStackSetEnumerator) listStackSetsAs(ctx context.Context, client stackSetClient, callAs cfntypes.CallAs, region, accountID string, out *pipeline.P[output.AWSResource]) ([]SkippedOp, error) {
	var skipped []SkippedOp
	// Without the status filter, AWS also lists deleted stack sets.
	paginator := cloudformation.NewListStackSetsPaginator(client, &cloudformation.ListStackSetsInput{
		CallAs: callAs, Status: cfntypes.StackSetStatusActive,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if op := ClassifySkippable(err, "cloudformation", "ListStackSets", region); op != nil {
				return append(skipped, *op), nil
			}
			return nil, fmt.Errorf("list stack sets in %s: %w", region, err)
		}
		for _, summary := range page.Summaries {
			name := aws.ToString(summary.StackSetName)
			if name == "" {
				continue
			}
			// The summary carries no role; describe per-name.
			detail, err := client.DescribeStackSet(ctx, &cloudformation.DescribeStackSetInput{
				StackSetName: summary.StackSetName, CallAs: callAs,
			})
			if err != nil {
				if op := ClassifySkippable(err, "cloudformation", "DescribeStackSet", region); op != nil {
					skipped = append(skipped, *op)
					continue
				}
				return nil, fmt.Errorf("describe stack set %s in %s: %w", name, region, err)
			}
			if detail.StackSet == nil {
				continue
			}
			resource := buildStackSetResource(detail.StackSet, accountID, region)
			if l.WithInstanceAccounts && detail.StackSet.PermissionModel == cfntypes.PermissionModelsServiceManaged {
				accounts, err := stackInstanceAccounts(ctx, client, summary.StackSetName, callAs)
				if err != nil {
					if op := ClassifySkippable(err, "cloudformation", "ListStackInstances", region); op != nil {
						skipped = append(skipped, *op)
					} else {
						return nil, fmt.Errorf("list stack instances of %s in %s: %w", name, region, err)
					}
				}
				resource.Properties["StackInstanceAccounts"] = accounts
			}
			out.Send(resource)
		}
	}
	return skipped, nil
}

// stackInstanceAccounts returns the accounts that an update of the stack set
// reaches. If listing fails, it returns those found so far.
func stackInstanceAccounts(ctx context.Context, client stackSetClient, name *string, callAs cfntypes.CallAs) ([]string, error) {
	var accounts []string
	paginator := cloudformation.NewListStackInstancesPaginator(client, &cloudformation.ListStackInstancesInput{
		StackSetName: name, CallAs: callAs,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return accounts, err
		}
		for _, instance := range page.Summaries {
			account := aws.ToString(instance.Account)
			// AWS leaves inoperable instances out of updates.
			if account != "" && instance.Status != cfntypes.StackInstanceStatusInoperable && !slices.Contains(accounts, account) {
				accounts = append(accounts, account)
			}
		}
	}
	return accounts, nil
}

func buildStackSetResource(stackSet *cfntypes.StackSet, accountID, region string) output.AWSResource {
	name := aws.ToString(stackSet.StackSetName)

	// StackSetARN is the full ARN; fall back to a synthesized ARN if absent so the node
	// still keys cleanly.
	arn := aws.ToString(stackSet.StackSetARN)
	if arn == "" {
		arn = fmt.Sprintf("arn:aws:cloudformation:%s:%s:stackset/%s", region, accountID, name)
	}
	// A delegated administrator also sees stack sets of the management account.
	if parsed, err := awsarn.Parse(arn); err == nil && parsed.AccountID != "" {
		accountID = parsed.AccountID
	}

	return output.AWSResource{
		ResourceType: "AWS::CloudFormation::StackSet",
		ResourceID:   name,
		ARN:          arn,
		AccountRef:   accountID,
		Region:       region,
		DisplayName:  name,
		Properties: map[string]any{
			"StackSetName": name,
			// AdministrationRoleARN is the role the stack set's operations assume;
			// resource_service_role.yaml substring-matches this quoted ARN value inside the
			// flattened `properties` JSON string to create the (StackSet)-[:HAS_ROLE]->(Role) edge.
			"AdministrationRoleARN": aws.ToString(stackSet.AdministrationRoleARN),
			// ExecutionRoleName is a role NAME, not an ARN, so it will NOT substring-match a
			// role ARN and is left unlinked (fail-closed). Captured for completeness.
			"ExecutionRoleName": aws.ToString(stackSet.ExecutionRoleName),
			"PermissionModel":   string(stackSet.PermissionModel),
		},
	}
}
