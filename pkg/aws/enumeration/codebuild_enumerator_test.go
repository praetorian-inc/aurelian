package enumeration

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testCodeBuildARN     = "arn:aws:codebuild:us-east-1:123456789012:project/build"
	testCodeBuildProject = `{"projects":[{
		"name":"build",
		"arn":"arn:aws:codebuild:us-east-1:123456789012:project/build",
		"serviceRole":"arn:aws:iam::123456789012:role/build",
		"lastModified":1700000000,
		"environment":{"environmentVariables":[{"name":"TOKEN","value":"hidden-value","type":"PLAINTEXT"}]},
		"source":{"type":"NO_SOURCE","buildspec":"hidden-buildspec"}
	}]}`
)

func newTestCodeBuildEnumerator(fake *fakeAWS) (*Enumerator, *SkipReport) {
	provider := newFakeProvider(fake, "us-east-1")
	report := &SkipReport{}
	return NewEnumeratorWithProvider(plugin.AWSCommonRecon{Regions: []string{"us-east-1"}, Concurrency: 1}, provider, report), report
}

// find-secrets passes a type or an ARN to the enumerator. Both must give the
// same resource, without the values that can hold secrets.
func TestCodeBuildEnumerator_ByTypeAndARN(t *testing.T) {
	for _, identifier := range []string{"AWS::CodeBuild::Project", testCodeBuildARN} {
		t.Run(identifier, func(t *testing.T) {
			fake := newFakeAWS(t)
			fake.reply("ListProjects", `{"projects":["build"]}`)
			fake.reply("BatchGetProjects", testCodeBuildProject)
			enumerator, _ := newTestCodeBuildEnumerator(fake)

			resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
				return enumerator.List(identifier, out)
			})
			require.NoError(t, err)
			require.Len(t, resources, 1)

			r := resources[0]
			assert.Equal(t, testCodeBuildARN, r.ARN)
			assert.Equal(t, "123456789012", r.AccountRef)
			require.NotNil(t, r.LastModified)
			assert.Equal(t, int64(1700000000), r.LastModified.Unix())
			assert.Equal(t, map[string]any{
				"Name":        "build",
				"ServiceRole": "arn:aws:iam::123456789012:role/build",
			}, r.Properties)
		})
	}
}

func TestCodeBuildEnumerator_DeniedDetailsAreSkipped(t *testing.T) {
	for _, identifier := range []string{"AWS::CodeBuild::Project", testCodeBuildARN} {
		t.Run(identifier, func(t *testing.T) {
			fake := newFakeAWS(t)
			fake.reply("ListProjects", `{"projects":["build"]}`)
			fake.fail("BatchGetProjects", http.StatusBadRequest, jsonError("AccessDeniedException"))
			enumerator, report := newTestCodeBuildEnumerator(fake)

			resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
				return enumerator.List(identifier, out)
			})
			require.NoError(t, err)
			assert.Empty(t, resources)
			assertSkipRecorded(t, report, "codebuild", "BatchGetProjects", "us-east-1", "AccessDeniedException")
		})
	}
}

func TestCodeBuildEnumerator_UnknownProjectIsAnError(t *testing.T) {
	fake := newFakeAWS(t)
	fake.reply("BatchGetProjects", `{"projects":[],"projectsNotFound":["build"]}`)
	enumerator, _ := newTestCodeBuildEnumerator(fake)

	_, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return enumerator.List(testCodeBuildARN, out)
	})
	assert.ErrorContains(t, err, "not found")
}

func TestCodeBuildEnumerator_FailedBatchDoesNotDropTheNextOne(t *testing.T) {
	names := make([]string, 101)
	for i := range names {
		names[i] = fmt.Sprintf("%q", fmt.Sprintf("p%d", i))
	}
	fake := newFakeAWS(t)
	fake.reply("ListProjects", `{"projects":[`+strings.Join(names, ",")+`]}`)
	fake.on("BatchGetProjects", func(body string) fakeAWSResponse {
		if strings.Contains(body, `"p0"`) {
			return fakeAWSResponse{http.StatusBadRequest, jsonError("AccessDeniedException")}
		}
		return fakeAWSResponse{http.StatusOK, testCodeBuildProject}
	})
	enumerator, report := newTestCodeBuildEnumerator(fake)

	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return enumerator.List("AWS::CodeBuild::Project", out)
	})
	require.NoError(t, err)
	assert.Len(t, resources, 1)
	assertSkipRecorded(t, report, "codebuild", "BatchGetProjects", "us-east-1", "AccessDeniedException")
}

// find-secrets moves its checkpoint when a run succeeds, so an error that is not
// recorded as skipped has to be returned.
func TestCodeBuildEnumerator_OtherErrorsAreReturned(t *testing.T) {
	for _, operation := range []string{"ListProjects", "BatchGetProjects"} {
		t.Run(operation, func(t *testing.T) {
			fake := newFakeAWS(t)
			fake.reply("ListProjects", `{"projects":["build"]}`)
			fake.reply("BatchGetProjects", testCodeBuildProject)
			fake.fail(operation, http.StatusBadRequest, jsonError("ExpiredTokenException"))
			enumerator, report := newTestCodeBuildEnumerator(fake)

			_, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
				return enumerator.List("AWS::CodeBuild::Project", out)
			})
			assert.ErrorContains(t, err, operation)
			assert.ErrorContains(t, err, "ExpiredTokenException")
			assert.Zero(t, report.Len())
		})
	}
}

func TestCodeBuildEnumerator_FailedPageKeepsTheEarlierOnes(t *testing.T) {
	fake := newFakeAWS(t)
	fake.on("ListProjects", func(body string) fakeAWSResponse {
		if strings.Contains(body, "second") {
			return fakeAWSResponse{http.StatusBadRequest, jsonError("AccessDeniedException")}
		}
		return fakeAWSResponse{http.StatusOK, `{"projects":["build"],"nextToken":"second"}`}
	})
	fake.reply("BatchGetProjects", testCodeBuildProject)
	enumerator, report := newTestCodeBuildEnumerator(fake)

	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return enumerator.List("AWS::CodeBuild::Project", out)
	})
	require.NoError(t, err)
	assert.Len(t, resources, 1)
	assertSkipRecorded(t, report, "codebuild", "ListProjects", "us-east-1", "AccessDeniedException")
}

func TestCodeBuildEnumerator_InvalidARN(t *testing.T) {
	for _, arn := range []string{
		"arn:aws:codebuild:us-east-1:123456789012:report-group/build",
		"arn:aws:codebuild::123456789012:project/build",
	} {
		fake := newFakeAWS(t)
		enumerator := NewCodeBuildEnumerator(plugin.AWSCommonRecon{}, newFakeProvider(fake, "us-east-1"), &SkipReport{})
		_, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
			return enumerator.EnumerateByARN(arn, out)
		})
		assert.ErrorContains(t, err, "invalid CodeBuild project ARN")
		assert.Empty(t, fake.requests("BatchGetProjects"))
	}
}
