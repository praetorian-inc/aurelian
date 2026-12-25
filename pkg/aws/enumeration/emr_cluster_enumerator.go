package enumeration

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/emr"
	emrtypes "github.com/aws/aws-sdk-go-v2/service/emr/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// EMRClusterEnumerator enumerates the EMR clusters that are not terminated, with
// what decides the role of a step that names none.
type EMRClusterEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewEMRClusterEnumerator creates an EMRClusterEnumerator that uses the native EMR SDK.
func NewEMRClusterEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *EMRClusterEnumerator {
	return &EMRClusterEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// EnumerateAll enumerates the clusters of the account across configured regions.
func (l *EMRClusterEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listClustersInRegion(region, accountID, out)
	})
}

func (l *EMRClusterEnumerator) listClustersInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create EMR client for %s: %w", region, err)
	}
	clusters := &emrClusterLister{client: emr.NewFromConfig(*cfg), region: region, configurations: map[string]*emrStepSettings{}}
	defer func() { l.skipReport.RecordBatch(clusters.skipped) }()

	paginator := emr.NewListClustersPaginator(clusters.client, &emr.ListClustersInput{ClusterStates: []emrtypes.ClusterState{
		emrtypes.ClusterStateStarting, emrtypes.ClusterStateBootstrapping, emrtypes.ClusterStateRunning,
		emrtypes.ClusterStateWaiting, emrtypes.ClusterStateTerminating,
	}})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return clusters.skip(err, "ListClusters")
		}
		for _, summary := range page.Clusters {
			id := aws.ToString(summary.Id)
			properties, err := clusters.describe(id)
			if err != nil {
				return err
			}
			if summary.Status != nil {
				properties["State"] = string(summary.Status.State)
			}
			out.Send(output.AWSResource{
				ResourceType: "AWS::EMR::Cluster",
				ResourceID:   id,
				ARN:          cmp.Or(aws.ToString(summary.ClusterArn), fmt.Sprintf("arn:%s:elasticmapreduce:%s:%s:cluster/%s", types.PartitionOfRegion(region), region, accountID, id)),
				AccountRef:   accountID,
				Region:       region,
				DisplayName:  aws.ToString(summary.Name),
				Properties:   properties,
			})
		}
	}
	return nil
}

// emrClusterLister describes the clusters of one region. It reads each security
// configuration once.
type emrClusterLister struct {
	client         *emr.Client
	region         string
	configurations map[string]*emrStepSettings // nil if not read
	skipped        []SkippedOp
}

// emrStepSettings are the parts of a security configuration that decide which
// role a step without an execution role gets.
type emrStepSettings struct {
	AuthorizationConfiguration struct {
		IAMConfiguration struct {
			EnableApplicationScopedIAMRole  bool
			DefaultApplicationScopedIAMRole string
		}
	}
	AuthenticationConfiguration struct {
		IdentityCenterConfiguration struct {
			EnableIdentityCenter                      bool
			IAMRoleForEMRIdentityCenterApplicationARN string
		}
	}
}

func (l *emrClusterLister) describe(id string) (map[string]any, error) {
	detail, err := l.client.DescribeCluster(context.Background(), &emr.DescribeClusterInput{ClusterId: aws.String(id)})
	if err != nil {
		if err := l.skip(err, "DescribeCluster"); err != nil {
			return nil, err
		}
	}
	profile, settings := "", (*emrStepSettings)(nil)
	if err == nil && detail.Cluster != nil {
		if attributes := detail.Cluster.Ec2InstanceAttributes; attributes != nil {
			profile = aws.ToString(attributes.IamInstanceProfile)
		}
		if settings, err = l.securityConfiguration(aws.ToString(detail.Cluster.SecurityConfiguration)); err != nil {
			return nil, err
		}
	}
	read := settings != nil
	if !read {
		settings = &emrStepSettings{}
	}
	return map[string]any{
		"IamInstanceProfile":        profile,
		"SecurityConfigurationRead": read,
		"ExecutionRoleRequired":     settings.AuthorizationConfiguration.IAMConfiguration.EnableApplicationScopedIAMRole,
		"DefaultExecutionRole":      settings.AuthorizationConfiguration.IAMConfiguration.DefaultApplicationScopedIAMRole,
		"IdentityCenter":            settings.AuthenticationConfiguration.IdentityCenterConfiguration.EnableIdentityCenter,
		"IdentityCenterRole":        settings.AuthenticationConfiguration.IdentityCenterConfiguration.IAMRoleForEMRIdentityCenterApplicationARN,
	}, nil
}

// securityConfiguration returns nil if the configuration could not be read. A
// cluster without one has the default settings.
func (l *emrClusterLister) securityConfiguration(name string) (*emrStepSettings, error) {
	if name == "" {
		return &emrStepSettings{}, nil
	}
	if settings, ok := l.configurations[name]; ok {
		return settings, nil
	}
	l.configurations[name] = nil
	detail, err := l.client.DescribeSecurityConfiguration(context.Background(), &emr.DescribeSecurityConfigurationInput{Name: aws.String(name)})
	if err != nil {
		return nil, l.skip(err, "DescribeSecurityConfiguration")
	}
	settings := &emrStepSettings{}
	if err := json.Unmarshal([]byte(aws.ToString(detail.SecurityConfiguration)), settings); err != nil {
		l.skipped = append(l.skipped, SkippedOp{Region: l.region, Service: "elasticmapreduce", Operation: "DescribeSecurityConfiguration", ErrorCode: "InvalidJSON", Detail: err.Error()})
		return nil, nil
	}
	l.configurations[name] = settings
	return settings, nil
}

// skip records an error that enumeration tolerates and returns any other. EMR
// answers InvalidRequestException for a security configuration that was deleted.
func (l *emrClusterLister) skip(err error, operation string) error {
	if op := ClassifySkippable(err, "elasticmapreduce", operation, l.region); op != nil {
		l.skipped = append(l.skipped, *op)
		return nil
	}
	var invalid *emrtypes.InvalidRequestException
	if errors.As(err, &invalid) {
		l.skipped = append(l.skipped, SkippedOp{Region: l.region, Service: "elasticmapreduce", Operation: operation, ErrorCode: invalid.ErrorCode(), Detail: invalid.ErrorMessage()})
		return nil
	}
	return fmt.Errorf("%s in %s: %w", operation, l.region, err)
}
