package extraction

import (
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/codebuild"
	codebuildtypes "github.com/aws/aws-sdk-go-v2/service/codebuild/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
)

func init() {
	mustRegister("AWS::CodeBuild::Project", "codebuild-project", extractCodeBuild)
}

// extractCodeBuild sends the plain text environment variables and the
// buildspecs of a project. It reads them from the API, because the enumerator
// keeps them out of the resource properties.
func extractCodeBuild(ctx extractContext, r output.AWSResource, out *pipeline.P[output.ScanInput]) error {
	client := codebuild.NewFromConfig(ctx.AWSConfig)
	resp, err := client.BatchGetProjects(ctx.Context, &codebuild.BatchGetProjectsInput{Names: []string{r.ARN}})
	if err != nil {
		return fmt.Errorf("BatchGetProjects failed for %s: %w", r.ARN, err)
	}
	if len(resp.Projects) == 0 {
		return fmt.Errorf("CodeBuild project not found: %s", r.ARN)
	}
	project := resp.Projects[0]

	if project.Environment != nil {
		if lines := codeBuildEnvLines(project.Environment.EnvironmentVariables); lines != "" {
			out.Send(output.ScanInputFromAWSResource(r, "CodeBuild Project Env", []byte(lines)))
		}
	}

	sources := project.SecondarySources
	if project.Source != nil {
		sources = append([]codebuildtypes.ProjectSource{*project.Source}, sources...)
	}
	for _, source := range sources {
		// This can also be the path or ARN of a file. That holds no secret.
		buildspec := aws.ToString(source.Buildspec)
		if buildspec == "" {
			continue
		}
		label := "CodeBuild Buildspec"
		if id := aws.ToString(source.SourceIdentifier); id != "" {
			label += " " + id
		}
		out.Send(output.ScanInputFromAWSResource(r, label, []byte(buildspec)))
	}
	return nil
}

// codeBuildEnvLines returns the plain text variables as adjacent NAME=VALUE
// lines. Rules for a pair, such as an access key and its secret, only match
// when both are close together. Variables of the other types hold only the
// name of a parameter or secret.
func codeBuildEnvLines(vars []codebuildtypes.EnvironmentVariable) string {
	var b strings.Builder
	for _, v := range vars {
		// CodeBuild treats a missing type as plain text.
		if v.Type != "" && v.Type != codebuildtypes.EnvironmentVariableTypePlaintext {
			continue
		}
		fmt.Fprintf(&b, "%s=%s\n", aws.ToString(v.Name), aws.ToString(v.Value))
	}
	return b.String()
}
