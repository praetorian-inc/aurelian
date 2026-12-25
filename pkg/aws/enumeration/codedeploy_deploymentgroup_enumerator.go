package enumeration

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/codedeploy"
	codedeploytypes "github.com/aws/aws-sdk-go-v2/service/codedeploy/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

const (
	// batchGetDeploymentGroupsSize is the number of groups that AWS accepts per
	// BatchGetDeploymentGroups call.
	batchGetDeploymentGroupsSize = 100
	// autoScalingGroupTag is set by AWS on the instances of an Auto Scaling group.
	autoScalingGroupTag = "aws:autoscaling:groupName"
)

// CodeDeployDeploymentGroupEnumerator enumerates the CodeDeploy deployment
// groups that deploy to EC2, each with the instances it selects. A deployment runs
// the scripts of its revision on those that run.
type CodeDeployDeploymentGroupEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewCodeDeployDeploymentGroupEnumerator creates a CodeDeployDeploymentGroupEnumerator that uses the native CodeDeploy SDK.
func NewCodeDeployDeploymentGroupEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *CodeDeployDeploymentGroupEnumerator {
	return &CodeDeployDeploymentGroupEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// EnumerateAll enumerates all EC2 deployment groups of the account across configured regions.
func (l *CodeDeployDeploymentGroupEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listGroupsInRegion(region, accountID, out)
	})
}

func (l *CodeDeployDeploymentGroupEnumerator) listGroupsInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create CodeDeploy client for %s: %w", region, err)
	}
	groups := &deploymentGroupLister{
		client:    codedeploy.NewFromConfig(*cfg),
		ec2Client: ec2.NewFromConfig(*cfg),
		region:    region,
		accountID: accountID,
		out:       out,
	}
	defer func() { l.skipReport.RecordBatch(groups.skipped) }()

	paginator := codedeploy.NewListApplicationsPaginator(groups.client, &codedeploy.ListApplicationsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return groups.skip(err, "codedeploy", "ListApplications")
		}
		for _, application := range page.Applications {
			if err := groups.list(application); err != nil {
				return err
			}
		}
	}
	return nil
}

// deploymentGroupLister emits the EC2 deployment groups of one region.
type deploymentGroupLister struct {
	client            *codedeploy.Client
	ec2Client         *ec2.Client
	region, accountID string
	instances         []ec2types.Instance
	instancesListed   bool
	skipped           []SkippedOp
	out               *pipeline.P[output.AWSResource]
}

func (d *deploymentGroupLister) list(application string) error {
	paginator := codedeploy.NewListDeploymentGroupsPaginator(d.client, &codedeploy.ListDeploymentGroupsInput{ApplicationName: aws.String(application)})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return d.skip(err, "codedeploy", "ListDeploymentGroups")
		}
		for batch := range slices.Chunk(page.DeploymentGroups, batchGetDeploymentGroupsSize) {
			if err := d.describe(application, batch); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *deploymentGroupLister) describe(application string, names []string) error {
	detail, err := d.client.BatchGetDeploymentGroups(context.Background(), &codedeploy.BatchGetDeploymentGroupsInput{
		ApplicationName: aws.String(application), DeploymentGroupNames: names,
	})
	if err != nil {
		return d.skip(err, "codedeploy", "BatchGetDeploymentGroups")
	}
	for _, group := range detail.DeploymentGroupsInfo {
		if group.ComputePlatform != codedeploytypes.ComputePlatformServer {
			continue
		}
		if err := d.listInstances(); err != nil {
			return err
		}
		running, notRunning := []string{}, []string{}
		for _, instance := range d.instances {
			if !DeploysTo(group, instance.Tags) {
				continue
			}
			arn := fmt.Sprintf("arn:%s:ec2:%s:%s:instance/%s", types.PartitionOfRegion(d.region), d.region, d.accountID, aws.ToString(instance.InstanceId))
			if instance.State != nil && instance.State.Name == ec2types.InstanceStateNameRunning {
				running = append(running, arn)
			} else {
				notRunning = append(notRunning, arn)
			}
		}
		name := application + "/" + aws.ToString(group.DeploymentGroupName)
		d.out.Send(output.AWSResource{
			ResourceType: "AWS::CodeDeploy::DeploymentGroup",
			ResourceID:   name,
			ARN:          fmt.Sprintf("arn:%s:codedeploy:%s:%s:deploymentgroup:%s", types.PartitionOfRegion(d.region), d.region, d.accountID, name),
			AccountRef:   d.accountID,
			Region:       d.region,
			DisplayName:  name,
			Properties: map[string]any{
				"ApplicationName":           application,
				"DeploymentGroupName":       aws.ToString(group.DeploymentGroupName),
				"TargetInstances":           running,
				"TargetInstancesNotRunning": notRunning,
				// Shows that the agent runs on the instances.
				"HasSuccessfulDeployment": group.LastSuccessfulDeployment != nil,
			},
		})
	}
	return nil
}

// listInstances lists the instances of the region that run or can run again. It
// does so once, and only if a deployment group needs them.
func (d *deploymentGroupLister) listInstances() error {
	if d.instancesListed {
		return nil
	}
	d.instancesListed = true
	paginator := ec2.NewDescribeInstancesPaginator(d.ec2Client, &ec2.DescribeInstancesInput{
		Filters: []ec2types.Filter{{Name: aws.String("instance-state-name"), Values: []string{"running", "pending", "stopping", "stopped"}}},
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			err = d.skip(err, "ec2", "DescribeInstances")
			if err == nil {
				slog.Warn("could not list all instances, so targets of CodeDeploy deployment groups are missing", "region", d.region)
			}
			return err
		}
		for _, reservation := range page.Reservations {
			d.instances = append(d.instances, reservation.Instances...)
		}
	}
	return nil
}

// skip records an error that enumeration tolerates and returns any other.
func (d *deploymentGroupLister) skip(err error, service, operation string) error {
	if op := ClassifySkippable(err, service, operation, d.region); op != nil {
		op.ResourceType = "AWS::CodeDeploy::DeploymentGroup" // other types use DescribeInstances, too
		d.skipped = append(d.skipped, *op)
		return nil
	}
	return fmt.Errorf("%s in %s: %w", operation, d.region, err)
}

// DeploysTo reports whether a deployment group selects an instance: by its
// Auto Scaling group, or by at least one tag of every tag group.
func DeploysTo(group codedeploytypes.DeploymentGroupInfo, tags []ec2types.Tag) bool {
	for _, tag := range tags {
		if aws.ToString(tag.Key) == autoScalingGroupTag && slices.ContainsFunc(group.AutoScalingGroups, func(g codedeploytypes.AutoScalingGroup) bool {
			return aws.ToString(g.Name) == aws.ToString(tag.Value)
		}) {
			return true
		}
	}

	var tagGroups [][]codedeploytypes.EC2TagFilter
	if group.Ec2TagSet != nil {
		tagGroups = append(tagGroups, group.Ec2TagSet.Ec2TagSetList...)
	}
	if len(group.Ec2TagFilters) > 0 {
		tagGroups = append(tagGroups, group.Ec2TagFilters)
	}
	for _, filters := range tagGroups {
		if !slices.ContainsFunc(filters, func(filter codedeploytypes.EC2TagFilter) bool { return hasTag(tags, filter) }) {
			return false
		}
	}
	return len(tagGroups) > 0
}

func hasTag(tags []ec2types.Tag, filter codedeploytypes.EC2TagFilter) bool {
	return slices.ContainsFunc(tags, func(tag ec2types.Tag) bool {
		sameKey := aws.ToString(tag.Key) == aws.ToString(filter.Key)
		sameValue := aws.ToString(tag.Value) == aws.ToString(filter.Value)
		switch filter.Type {
		case codedeploytypes.EC2TagFilterTypeKeyOnly:
			return sameKey
		case codedeploytypes.EC2TagFilterTypeValueOnly:
			return sameValue
		default:
			return sameKey && sameValue
		}
	})
}
