package enumeration

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsarn "github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/codebuild"
	codebuildtypes "github.com/aws/aws-sdk-go-v2/service/codebuild/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
)

// CodeBuildEnumerator enumerates CodeBuild projects using the native SDK.
// CloudControl does not support LIST for AWS::CodeBuild::Project.
type CodeBuildEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

func NewCodeBuildEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *CodeBuildEnumerator {
	return &CodeBuildEnumerator{
		AWSCommonRecon: opts,
		provider:       provider,
		skipReport:     skipReport,
	}
}

func (l *CodeBuildEnumerator) ResourceType() string { return "AWS::CodeBuild::Project" }

func (l *CodeBuildEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}
	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listInRegion(region, out)
	})
}

// EnumerateByARN describes one project and emits it. It uses the native SDK,
// because CloudControl does not support the type.
func (l *CodeBuildEnumerator) EnumerateByARN(arn string, out *pipeline.P[output.AWSResource]) error {
	parsed, err := awsarn.Parse(arn)
	if err != nil {
		return fmt.Errorf("parse ARN %q: %w", arn, err)
	}
	if parsed.Region == "" || !strings.HasPrefix(parsed.Resource, "project/") {
		return fmt.Errorf("invalid CodeBuild project ARN: %q", arn)
	}
	cfg, err := l.provider.GetAWSConfig(parsed.Region)
	if err != nil {
		return fmt.Errorf("create CodeBuild client for %s: %w", parsed.Region, err)
	}
	resp, err := codebuild.NewFromConfig(*cfg).BatchGetProjects(context.Background(), &codebuild.BatchGetProjectsInput{
		Names: []string{arn},
	})
	if err != nil {
		return l.skip("BatchGetProjects", parsed.Region, err)
	}
	if len(resp.Projects) == 0 {
		return fmt.Errorf("CodeBuild project not found: %s", arn)
	}
	for _, project := range resp.Projects {
		if project.Arn != nil {
			out.Send(buildCodeBuildResource(project, parsed.Region))
		}
	}
	return nil
}

func (l *CodeBuildEnumerator) listInRegion(region string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create CodeBuild client for %s: %w", region, err)
	}
	client := codebuild.NewFromConfig(*cfg)

	// Each page is described before the next one is listed, so a failed page does
	// not drop the earlier ones.
	paginator := codebuild.NewListProjectsPaginator(client, &codebuild.ListProjectsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return l.skip("ListProjects", region, err)
		}
		// BatchGetProjects accepts at most 100 names per call.
		for batch := range slices.Chunk(page.Projects, 100) {
			resp, err := client.BatchGetProjects(context.Background(), &codebuild.BatchGetProjectsInput{
				Names: batch,
			})
			if err != nil {
				if op := ClassifySkippable(err, "codebuild", "BatchGetProjects", region); op != nil {
					l.skipReport.Record(*op)
					continue // one skipped batch says nothing about the others
				}
				return fmt.Errorf("codebuild BatchGetProjects in %s: %w", region, err)
			}
			for _, project := range resp.Projects {
				if project.Arn != nil {
					out.Send(buildCodeBuildResource(project, region))
				}
			}
		}
	}
	return nil
}

// buildCodeBuildResource leaves out the environment variables and the buildspec:
// they can hold secrets, and list-all writes the properties to its output.
// find-secrets reads them itself (see extractCodeBuild).
func buildCodeBuildResource(project codebuildtypes.Project, region string) output.AWSResource {
	parsed, _ := awsarn.Parse(*project.Arn)

	props := make(map[string]any)
	if project.ServiceRole != nil {
		props["ServiceRole"] = *project.ServiceRole
	}
	if project.Name != nil {
		props["Name"] = *project.Name
	}

	return output.AWSResource{
		ResourceType: "AWS::CodeBuild::Project",
		ResourceID:   *project.Arn,
		ARN:          *project.Arn,
		Region:       region,
		AccountRef:   parsed.AccountID,
		DisplayName:  aws.ToString(project.Name),
		Properties:   props,
		LastModified: project.LastModified,
	}
}

// skip records an error that can be skipped and returns any other one.
func (l *CodeBuildEnumerator) skip(operation, region string, err error) error {
	if op := ClassifySkippable(err, "codebuild", operation, region); op != nil {
		l.skipReport.Record(*op)
		return nil
	}
	return fmt.Errorf("codebuild %s in %s: %w", operation, region, err)
}
