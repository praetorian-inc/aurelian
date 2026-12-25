package enumeration

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sagemaker"
	sagemakertypes "github.com/aws/aws-sdk-go-v2/service/sagemaker/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// SageMakerSpaceEnumerator enumerates SageMaker Studio spaces with the role
// that their apps run as. The space itself does not name that role, so it is
// looked up in the owner's user profile and the domain.
type SageMakerSpaceEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewSageMakerSpaceEnumerator creates a SageMakerSpaceEnumerator that uses the native SageMaker SDK.
func NewSageMakerSpaceEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *SageMakerSpaceEnumerator {
	return &SageMakerSpaceEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// ResourceType returns the CloudControl type string for SageMaker spaces.
func (l *SageMakerSpaceEnumerator) ResourceType() string {
	return "AWS::SageMaker::Space"
}

// EnumerateByARN leaves single lookups to CloudControl.
func (l *SageMakerSpaceEnumerator) EnumerateByARN(string, *pipeline.P[output.AWSResource]) error {
	return errFallbackToCloudControl
}

// EnumerateAll enumerates all SageMaker spaces of the account across configured regions.
func (l *SageMakerSpaceEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listSpacesInRegion(region, accountID, out)
	})
}

func (l *SageMakerSpaceEnumerator) listSpacesInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create SageMaker client for %s: %w", region, err)
	}
	client := sagemaker.NewFromConfig(*cfg)
	roles := &spaceRoleResolver{
		client:   client,
		region:   region,
		domains:  map[string]*sagemaker.DescribeDomainOutput{},
		profiles: map[[2]string]*sagemaker.DescribeUserProfileOutput{},
	}
	defer func() { l.skipReport.RecordBatch(roles.skipped) }()

	paginator := sagemaker.NewListSpacesPaginator(client, &sagemaker.ListSpacesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "sagemaker", "ListSpaces", region); op != nil {
				roles.skipped = append(roles.skipped, *op)
				return nil
			}
			return fmt.Errorf("list spaces in %s: %w", region, err)
		}
		for _, space := range page.Spaces {
			role, err := roles.resolve(space)
			if err != nil {
				return err
			}
			domainID, name := aws.ToString(space.DomainId), aws.ToString(space.SpaceName)
			var sharing, remoteAccess string
			if settings := space.SpaceSharingSettingsSummary; settings != nil {
				sharing = string(settings.SharingType)
			}
			if settings := space.SpaceSettingsSummary; settings != nil {
				remoteAccess = string(settings.RemoteAccess)
			}
			properties := map[string]any{
				"DomainId":      domainID,
				"SpaceName":     name,
				"ExecutionRole": role,
				"SharingType":   sharing,
				"RemoteAccess":  remoteAccess,
			}
			if remoteAccess == string(sagemakertypes.FeatureStatusEnabled) {
				running, known, err := roles.running(domainID, name)
				if err != nil {
					return err
				}
				if known {
					properties["Running"] = running
				}
			}
			out.Send(output.AWSResource{
				ResourceType: "AWS::SageMaker::Space",
				ResourceID:   domainID + "/" + name,
				ARN:          fmt.Sprintf("arn:%s:sagemaker:%s:%s:space/%s/%s", types.PartitionOfRegion(region), region, accountID, domainID, name),
				AccountRef:   accountID,
				Region:       region,
				DisplayName:  name,
				Properties:   properties,
			})
		}
	}
	return nil
}

// spaceRoleResolver looks up each domain and user profile of a region once. A
// lookup that AWS denies is cached as nil and leaves the role unknown.
type spaceRoleResolver struct {
	client   *sagemaker.Client
	region   string
	domains  map[string]*sagemaker.DescribeDomainOutput
	profiles map[[2]string]*sagemaker.DescribeUserProfileOutput
	skipped  []SkippedOp

	appsListed  bool
	runningApps map[[2]string]bool // by domain and space, nil if AWS denied the list
}

// running reports whether a space runs an app that accepts remote sessions. The
// apps of the region are listed once. known is false if AWS denied that.
func (r *spaceRoleResolver) running(domainID, space string) (running, known bool, err error) {
	if !r.appsListed {
		r.appsListed = true
		if r.runningApps, err = r.listRunningApps(); err != nil {
			return false, false, err
		}
	}
	return r.runningApps[[2]string{domainID, space}], r.runningApps != nil, nil
}

func (r *spaceRoleResolver) listRunningApps() (map[[2]string]bool, error) {
	running := make(map[[2]string]bool)
	paginator := sagemaker.NewListAppsPaginator(r.client, &sagemaker.ListAppsInput{MaxResults: aws.Int32(100)})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if err := r.skip(err, "ListApps"); err != nil {
				return nil, fmt.Errorf("list apps in %s: %w", r.region, err)
			}
			return nil, nil
		}
		for _, app := range page.Apps {
			remote := app.AppType == sagemakertypes.AppTypeJupyterLab || app.AppType == sagemakertypes.AppTypeCodeEditor
			if remote && app.Status == sagemakertypes.AppStatusInService {
				running[[2]string{aws.ToString(app.DomainId), aws.ToString(app.SpaceName)}] = true
			}
		}
	}
	return running, nil
}

// resolve returns the execution role of a space. A private space runs as its
// owner's user profile, which inherits the domain's default user role. Every
// other space is shared and runs as the domain's default space role.
func (r *spaceRoleResolver) resolve(space sagemakertypes.SpaceDetails) (string, error) {
	private := space.SpaceSharingSettingsSummary != nil && space.SpaceSharingSettingsSummary.SharingType == sagemakertypes.SharingTypePrivate
	if private {
		if space.OwnershipSettingsSummary == nil {
			return "", nil
		}
		profile, err := r.profile(space.DomainId, space.OwnershipSettingsSummary.OwnerUserProfileName)
		if err != nil || profile == nil {
			return "", err
		}
		if profile.UserSettings != nil && aws.ToString(profile.UserSettings.ExecutionRole) != "" {
			return *profile.UserSettings.ExecutionRole, nil
		}
	}

	domain, err := r.domain(space.DomainId)
	if err != nil || domain == nil {
		return "", err
	}
	if private {
		if domain.DefaultUserSettings != nil {
			return aws.ToString(domain.DefaultUserSettings.ExecutionRole), nil
		}
	} else if domain.DefaultSpaceSettings != nil {
		return aws.ToString(domain.DefaultSpaceSettings.ExecutionRole), nil
	}
	return "", nil
}

func (r *spaceRoleResolver) profile(domainID, name *string) (*sagemaker.DescribeUserProfileOutput, error) {
	key := [2]string{aws.ToString(domainID), aws.ToString(name)}
	if profile, ok := r.profiles[key]; ok {
		return profile, nil
	}
	profile, err := r.client.DescribeUserProfile(context.Background(), &sagemaker.DescribeUserProfileInput{DomainId: domainID, UserProfileName: name})
	if err != nil {
		if err := r.skip(err, "DescribeUserProfile"); err != nil {
			return nil, fmt.Errorf("describe user profile %s of domain %s in %s: %w", key[1], key[0], r.region, err)
		}
		profile = nil
	}
	r.profiles[key] = profile
	return profile, nil
}

func (r *spaceRoleResolver) domain(id *string) (*sagemaker.DescribeDomainOutput, error) {
	key := aws.ToString(id)
	if domain, ok := r.domains[key]; ok {
		return domain, nil
	}
	domain, err := r.client.DescribeDomain(context.Background(), &sagemaker.DescribeDomainInput{DomainId: id})
	if err != nil {
		if err := r.skip(err, "DescribeDomain"); err != nil {
			return nil, fmt.Errorf("describe domain %s in %s: %w", key, r.region, err)
		}
		domain = nil
	}
	r.domains[key] = domain
	return domain, nil
}

// skip records an error that enumeration tolerates and returns any other.
func (r *spaceRoleResolver) skip(err error, operation string) error {
	if op := ClassifySkippable(err, "sagemaker", operation, r.region); op != nil {
		r.skipped = append(r.skipped, *op)
		return nil
	}
	return err
}
