package enumeration

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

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
	cfg, err := l.provider.GetAWSConfig(parsed.Region)
	if err != nil {
		return fmt.Errorf("create CodeBuild client for %s: %w", parsed.Region, err)
	}
	resp, err := codebuild.NewFromConfig(*cfg).BatchGetProjects(context.Background(), &codebuild.BatchGetProjectsInput{
		Names: []string{arn},
	})
	if err != nil {
		if op := ClassifySkippable(err, "codebuild", "BatchGetProjects", parsed.Region); op != nil {
			l.skipReport.Record(*op)
			return nil
		}
		return fmt.Errorf("get project %s: %w", arn, err)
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
		return l.skip("ListProjects", region, err)
	}
	client := codebuild.NewFromConfig(*cfg)

	// Step 1: list project names
	var projectNames []string
	listInput := &codebuild.ListProjectsInput{}
	for {
		resp, err := client.ListProjects(context.Background(), listInput)
		if err != nil {
			return l.skip("ListProjects", region, err)
		}
		projectNames = append(projectNames, resp.Projects...)
		if resp.NextToken == nil {
			break
		}
		listInput.NextToken = resp.NextToken
	}

	if len(projectNames) == 0 {
		return nil
	}

	// Step 2: batch get project details (max 100 per call)
	for batch := range slices.Chunk(projectNames, 100) {
		resp, err := client.BatchGetProjects(context.Background(), &codebuild.BatchGetProjectsInput{
			Names: batch,
		})
		if err != nil {
			if op := ClassifySkippable(err, "codebuild", "BatchGetProjects", region); op != nil {
				l.skipReport.Record(*op)
			} else {
				slog.Warn("CodeBuild call failed", "operation", "BatchGetProjects", "region", region, "error", err)
			}
			continue // one failed batch says nothing about the others
		}

		for _, project := range resp.Projects {
			if project.Arn == nil {
				continue
			}

			out.Send(buildCodeBuildResource(project, region))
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
		DisplayName:  stringVal(project.Name),
		Properties:   props,
		LastModified: project.LastModified,
	}
}

func (l *CodeBuildEnumerator) skip(operation, region string, err error) error {
	if op := ClassifySkippable(err, "codebuild", operation, region); op != nil {
		l.skipReport.Record(*op)
		return nil
	}
	slog.Warn("CodeBuild call failed", "operation", operation, "region", region, "error", err)
	return nil
}

func stringVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
