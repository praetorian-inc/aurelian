package enumeration

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// EC2InstanceEnumerator enumerates EC2 instances using the native EC2 SDK.
// Instances have no resource policy; they are emitted so instance-scoped privesc
// actions (e.g. ec2:ReplaceIamInstanceProfileAssociation) can resolve against a
// concrete instance ARN in the evaluator's resource store.
type EC2InstanceEnumerator struct {
	plugin.AWSCommonRecon
	// ListManagedNodes adds the property SSMPingStatus to every instance: the
	// status that Systems Manager reports for it, "" if it does not manage the
	// instance, or "Unknown" if the managed nodes of the region could not be listed.
	ListManagedNodes bool

	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewEC2InstanceEnumerator creates an EC2InstanceEnumerator that uses the native EC2 SDK.
func NewEC2InstanceEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *EC2InstanceEnumerator {
	return &EC2InstanceEnumerator{
		AWSCommonRecon: opts,
		provider:       provider,
		skipReport:     skipReport,
	}
}

// ResourceType returns the CloudControl type string for EC2 instances.
func (l *EC2InstanceEnumerator) ResourceType() string {
	return "AWS::EC2::Instance"
}

// EnumerateByARN falls back to CloudControl for single-ARN lookups.
func (l *EC2InstanceEnumerator) EnumerateByARN(_ string, _ *pipeline.P[output.AWSResource]) error {
	return errFallbackToCloudControl
}

// EnumerateAll enumerates all EC2 instances owned by the account across configured regions.
func (l *EC2InstanceEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listInstancesInRegion(region, accountID, out)
	})
}

func (l *EC2InstanceEnumerator) listInstancesInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create EC2 client for %s: %w", region, err)
	}
	client := ec2.NewFromConfig(*cfg)

	var skipped []SkippedOp
	var managed map[string]string // nil if not known
	if l.ListManagedNodes {
		var op *SkippedOp
		if managed, op, err = managedNodeStatus(ssm.NewFromConfig(*cfg), region); err != nil {
			return err
		}
		if op != nil {
			skipped = append(skipped, *op)
		}
	}

	paginator := ec2.NewDescribeInstancesPaginator(client, &ec2.DescribeInstancesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "ec2", "DescribeInstances", region); op != nil {
				skipped = append(skipped, *op)
				break
			}
			return fmt.Errorf("describe instances in %s: %w", region, err)
		}
		for _, reservation := range page.Reservations {
			for _, instance := range reservation.Instances {
				resource := buildInstanceResource(instance, accountID, region)
				if l.ListManagedNodes {
					status := managed[resource.ResourceID]
					if managed == nil {
						status = "Unknown"
					}
					resource.Properties["SSMPingStatus"] = status
				}
				out.Send(resource)
			}
		}
	}

	l.skipReport.RecordBatch(skipped)
	return nil
}

// managedNodeStatus returns the ping status of every node that Systems Manager
// manages in the region. The map is nil if AWS denied the operation that is
// returned with it. AWS does not list stopped instances.
func managedNodeStatus(client *ssm.Client, region string) (map[string]string, *SkippedOp, error) {
	nodes := map[string]string{}
	paginator := ssm.NewDescribeInstanceInformationPaginator(client, &ssm.DescribeInstanceInformationInput{MaxResults: aws.Int32(50)})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "ssm", "DescribeInstanceInformation", region); op != nil {
				return nil, op, nil
			}
			return nil, nil, fmt.Errorf("describe instance information in %s: %w", region, err)
		}
		for _, node := range page.InstanceInformationList {
			nodes[aws.ToString(node.InstanceId)] = string(node.PingStatus)
		}
	}
	return nodes, nil, nil
}

func buildInstanceResource(instance ec2types.Instance, accountID, region string) output.AWSResource {
	instanceID := aws.ToString(instance.InstanceId)

	var instanceProfileARN string
	if instance.IamInstanceProfile != nil {
		instanceProfileARN = aws.ToString(instance.IamInstanceProfile.Arn)
	}

	var state string
	if instance.State != nil {
		state = string(instance.State.Name)
	}

	properties := map[string]any{
		"InstanceId":         instanceID,
		"State":              state,
		"IamInstanceProfile": instanceProfileARN,
	}
	if options := instance.MetadataOptions; options != nil {
		properties["MetadataHttpEndpoint"] = string(options.HttpEndpoint)
		properties["MetadataHttpTokens"] = string(options.HttpTokens)
		properties["MetadataHopLimit"] = aws.ToInt32(options.HttpPutResponseHopLimit)
	}

	return output.AWSResource{
		ResourceType: "AWS::EC2::Instance",
		ResourceID:   instanceID,
		ARN:          fmt.Sprintf("arn:%s:ec2:%s:%s:instance/%s", types.PartitionOfRegion(region), region, accountID, instanceID),
		AccountRef:   accountID,
		Region:       region,
		DisplayName:  instanceID,
		Properties:   properties,
	}
}
