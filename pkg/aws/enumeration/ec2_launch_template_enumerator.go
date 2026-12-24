package enumeration

import (
	"context"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/autoscaling"
	autoscalingtypes "github.com/aws/aws-sdk-go-v2/service/autoscaling/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// EC2LaunchTemplateEnumerator enumerates EC2 launch templates using the native EC2 SDK.
// Launch templates have no resource policy; they are emitted so the existing-template
// privesc method (ec2_launch_template_version) can re-point its CAN_PRIVESC edge at the
// IAM role new instances RUN AS. The launch template references that role indirectly via
// an IAM instance profile (IamInstanceProfile in the template's default version), so the
// emitted resource carries the instance-profile reference and resolves to the role the
// SAME way an EC2 instance does: an instance-profile -> role HAS_ROLE enricher matches it
// against the role's InstanceProfileList.
//
// DescribeLaunchTemplates summaries do NOT include the template data, so each template's
// default version is described per-template via DescribeLaunchTemplateVersions.
type EC2LaunchTemplateEnumerator struct {
	plugin.AWSCommonRecon
	// ListGroups adds the instance profile of the latest or default version as
	// GroupLatestInstanceProfile or GroupDefaultInstanceProfile, if an Auto Scaling
	// group of the region launches that version.
	ListGroups bool

	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewEC2LaunchTemplateEnumerator creates an EC2LaunchTemplateEnumerator that uses the native EC2 SDK.
func NewEC2LaunchTemplateEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *EC2LaunchTemplateEnumerator {
	return &EC2LaunchTemplateEnumerator{
		AWSCommonRecon: opts,
		provider:       provider,
		skipReport:     skipReport,
	}
}

// ResourceType returns the CloudControl type string for EC2 launch templates.
func (l *EC2LaunchTemplateEnumerator) ResourceType() string {
	return "AWS::EC2::LaunchTemplate"
}

// EnumerateAll enumerates all EC2 launch templates owned by the account across configured regions.
func (l *EC2LaunchTemplateEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listLaunchTemplatesInRegion(region, accountID, out)
	})
}

func (l *EC2LaunchTemplateEnumerator) listLaunchTemplatesInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create EC2 client for %s: %w", region, err)
	}
	client := ec2.NewFromConfig(*cfg)

	paginator := ec2.NewDescribeLaunchTemplatesPaginator(client, &ec2.DescribeLaunchTemplatesInput{})
	var skipped []SkippedOp
	var groupVersions map[templateVersion]bool
	if l.ListGroups {
		var op *SkippedOp
		if groupVersions, op, err = groupTemplateVersions(autoscaling.NewFromConfig(*cfg), region); err != nil {
			return err
		}
		if op != nil {
			skipped = append(skipped, *op)
		}
	}
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "ec2", "DescribeLaunchTemplates", region); op != nil {
				skipped = append(skipped, *op)
				break
			}
			return fmt.Errorf("describe launch templates in %s: %w", region, err)
		}
		for _, tmpl := range page.LaunchTemplates {
			id := aws.ToString(tmpl.LaunchTemplateId)
			if id == "" {
				continue
			}
			// The template summary carries no template data; describe its default version
			// to read the IamInstanceProfile new instances launch with.
			profileRef, err := l.versionInstanceProfile(client, &tmpl, defaultTemplateVersion, region, &skipped)
			if err != nil {
				return err
			}
			resource := buildLaunchTemplateResource(tmpl, profileRef, accountID, region)
			launched := func(version string) bool {
				return groupVersions[templateVersion{id, version}] || groupVersions[templateVersion{aws.ToString(tmpl.LaunchTemplateName), version}]
			}
			if launched(defaultTemplateVersion) {
				resource.Properties["GroupDefaultInstanceProfile"] = profileRef
			}
			if launched(latestTemplateVersion) {
				latestRef, err := l.versionInstanceProfile(client, &tmpl, latestTemplateVersion, region, &skipped)
				if err != nil {
					return err
				}
				resource.Properties["GroupLatestInstanceProfile"] = latestRef
			}
			out.Send(resource)
		}
	}

	l.skipReport.RecordBatch(skipped)
	return nil
}

const (
	latestTemplateVersion  = "$Latest"
	defaultTemplateVersion = "$Default"
)

// templateVersion is a launch template, by ID or name, and a version of it.
type templateVersion struct{ template, version string }

// canLaunch reports whether a group can launch instances without a change to the
// group itself. A desired size of 0 does not matter, because the group can scale out.
func canLaunch(group autoscalingtypes.AutoScalingGroup) bool {
	return (group.MaxSize == nil || *group.MaxSize > 0) &&
		!slices.ContainsFunc(group.SuspendedProcesses, func(p autoscalingtypes.SuspendedProcess) bool {
			return aws.ToString(p.ProcessName) == "Launch"
		})
}

// groupTemplateVersions returns the launch template versions that the Auto
// Scaling groups of a region can launch, also in a mixed instances policy. It
// returns the operation that AWS denied, if any.
func groupTemplateVersions(client *autoscaling.Client, region string) (map[templateVersion]bool, *SkippedOp, error) {
	versions := map[templateVersion]bool{}
	add := func(spec *autoscalingtypes.LaunchTemplateSpecification) {
		if spec == nil {
			return
		}
		version := aws.ToString(spec.Version)
		if version == "" {
			version = defaultTemplateVersion
		}
		// AWS can return the ID, the name or both.
		for _, template := range []*string{spec.LaunchTemplateId, spec.LaunchTemplateName} {
			if template != nil {
				versions[templateVersion{*template, version}] = true
			}
		}
	}

	paginator := autoscaling.NewDescribeAutoScalingGroupsPaginator(client, &autoscaling.DescribeAutoScalingGroupsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "autoscaling", "DescribeAutoScalingGroups", region); op != nil {
				return versions, op, nil
			}
			return nil, nil, fmt.Errorf("describe Auto Scaling groups in %s: %w", region, err)
		}
		for _, group := range page.AutoScalingGroups {
			if !canLaunch(group) {
				continue
			}
			add(group.LaunchTemplate)
			if group.MixedInstancesPolicy == nil || group.MixedInstancesPolicy.LaunchTemplate == nil {
				continue
			}
			add(group.MixedInstancesPolicy.LaunchTemplate.LaunchTemplateSpecification)
			for _, override := range group.MixedInstancesPolicy.LaunchTemplate.Overrides {
				add(override.LaunchTemplateSpecification)
			}
		}
	}
	return versions, nil, nil
}

// versionInstanceProfile returns the instance-profile reference (ARN or name) that a
// version of the launch template binds, or "" when the version omits one. A skipped
// describe is recorded and treated as "no profile" so one inaccessible template does not
// fail the whole region.
func (l *EC2LaunchTemplateEnumerator) versionInstanceProfile(client *ec2.Client, tmpl *ec2types.LaunchTemplate, version, region string, skipped *[]SkippedOp) (string, error) {
	out, err := client.DescribeLaunchTemplateVersions(context.Background(), &ec2.DescribeLaunchTemplateVersionsInput{
		LaunchTemplateId: tmpl.LaunchTemplateId,
		Versions:         []string{version},
	})
	if err != nil {
		if op := ClassifySkippable(err, "ec2", "DescribeLaunchTemplateVersions", region); op != nil {
			*skipped = append(*skipped, *op)
			return "", nil
		}
		return "", fmt.Errorf("describe launch template versions for %s in %s: %w", aws.ToString(tmpl.LaunchTemplateId), region, err)
	}
	for _, version := range out.LaunchTemplateVersions {
		if version.LaunchTemplateData == nil || version.LaunchTemplateData.IamInstanceProfile == nil {
			continue
		}
		profile := version.LaunchTemplateData.IamInstanceProfile
		if arn := aws.ToString(profile.Arn); arn != "" {
			return arn, nil
		}
		return aws.ToString(profile.Name), nil
	}
	return "", nil
}

func buildLaunchTemplateResource(tmpl ec2types.LaunchTemplate, instanceProfileRef, accountID, region string) output.AWSResource {
	id := aws.ToString(tmpl.LaunchTemplateId)
	name := aws.ToString(tmpl.LaunchTemplateName)

	return output.AWSResource{
		ResourceType: "AWS::EC2::LaunchTemplate",
		ResourceID:   id,
		ARN:          fmt.Sprintf("arn:%s:ec2:%s:%s:launch-template/%s", types.PartitionOfRegion(region), region, accountID, id),
		AccountRef:   accountID,
		Region:       region,
		DisplayName:  name,
		Properties: map[string]any{
			"LaunchTemplateId":   id,
			"LaunchTemplateName": name,
			// IamInstanceProfile is the instance profile new instances launch with (ARN or
			// name). NodeFromAWSResource promotes it to a top-level node property and
			// set_launch_template_role.yaml matches it against the role's InstanceProfileList
			// to create the (LaunchTemplate)-[:HAS_ROLE]->(Role) edge.
			"IamInstanceProfile": instanceProfileRef,
		},
	}
}
