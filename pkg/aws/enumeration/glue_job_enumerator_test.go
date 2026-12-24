package enumeration

import (
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	gluetypes "github.com/aws/aws-sdk-go-v2/service/glue/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildGlueJobResource(t *testing.T) {
	job := gluetypes.Job{
		Name: aws.String("etl-job"),
		Role: aws.String("arn:aws:iam::123456789012:role/glue-job-role"),
	}

	r := buildGlueJobResource(job, "123456789012", "us-east-2")

	assert.Equal(t, "AWS::Glue::Job", r.ResourceType)
	assert.Equal(t, "etl-job", r.ResourceID)
	// Glue jobs carry no ARN field; the ARN is synthesized so the node keys cleanly.
	assert.Equal(t, "arn:aws:glue:us-east-2:123456789012:job/etl-job", r.ARN)
	assert.Equal(t, "123456789012", r.AccountRef)
	assert.Equal(t, "us-east-2", r.Region)
	// Role (when given as an ARN) must be captured so resource_service_role.yaml can
	// substring-match it inside the flattened properties JSON string and create the HAS_ROLE edge.
	assert.Equal(t, "arn:aws:iam::123456789012:role/glue-job-role", r.Properties["Role"])
	// Glue jobs carry no resource policy.
	assert.Nil(t, r.ResourcePolicy)
}

func TestBuildGlueJobResourceRoleName(t *testing.T) {
	// A role given as a NAME (not an ARN) is captured verbatim but will NOT substring-match
	// any role ARN — fail-closed, consistent with resource_service_role.yaml.
	job := gluetypes.Job{
		Name: aws.String("name-role-job"),
		Role: aws.String("glue-job-role"),
	}

	r := buildGlueJobResource(job, "123456789012", "us-west-2")

	assert.Equal(t, "glue-job-role", r.Properties["Role"])
}

func TestBuildGlueJobResourceNilRole(t *testing.T) {
	// A nil Role must not panic and emits an empty value.
	job := gluetypes.Job{
		Name: aws.String("no-role-job"),
	}

	r := buildGlueJobResource(job, "123456789012", "eu-west-1")

	assert.Equal(t, "arn:aws:glue:eu-west-1:123456789012:job/no-role-job", r.ARN)
	assert.Equal(t, "", r.Properties["Role"])
}

func TestGlueJobEnumeratorTriggers(t *testing.T) {
	for name, tc := range map[string]struct {
		listTriggers, denied bool
		want                 map[string]any
		skipped              int
	}{
		"listed":    {listTriggers: true, want: map[string]any{"scheduled": true, "both": true, "chained": nil, "event": nil, "event-both": true, "event-off": false, "manual": false, "none": false}},
		"denied":    {listTriggers: true, denied: true, want: map[string]any{"scheduled": nil, "both": nil, "chained": nil, "event": nil, "event-both": nil, "event-off": nil, "manual": nil, "none": nil}, skipped: 1},
		"not asked": {want: map[string]any{"scheduled": nil, "both": nil, "chained": nil, "event": nil, "event-both": nil, "event-off": nil, "manual": nil, "none": nil}},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeAWS(t)
			fake.reply("GetJobs", `{"Jobs": [{"Name": "scheduled"}, {"Name": "both"}, {"Name": "chained"}, {"Name": "event"}, {"Name": "event-both"}, {"Name": "event-off"}, {"Name": "manual"}, {"Name": "none"}]}`)
			pages := 0
			fake.on("GetTriggers", func(string) fakeAWSResponse {
				if tc.denied {
					return fakeAWSResponse{http.StatusBadRequest, jsonError("AccessDeniedException")}
				}
				pages++
				if pages == 1 {
					return fakeAWSResponse{http.StatusOK, `{"NextToken": "page2", "Triggers": [
						{"Type": "SCHEDULED", "State": "ACTIVATED", "Actions": [{"CrawlerName": "none"}, {"JobName": "scheduled"}, {"JobName": "both"}, {"JobName": "event-both"}]},
						{"Type": "SCHEDULED", "State": "DEACTIVATED", "Actions": [{"JobName": "manual"}]}]}`}
				}
				return fakeAWSResponse{http.StatusOK, `{"Triggers": [
					{"Type": "CONDITIONAL", "State": "ACTIVATED", "Actions": [{"JobName": "chained"}, {"JobName": "both"}]},
					{"Type": "ON_DEMAND", "State": "CREATED", "Actions": [{"JobName": "manual"}]},
					{"Type": "EVENT", "State": "CREATED", "Actions": [{"JobName": "event"}, {"JobName": "event-both"}]},
					{"Type": "EVENT", "State": "DEACTIVATED", "Actions": [{"JobName": "event-off"}]}]}`}
			})
			skipReport := NewSkipReport()
			provider := newFakeProvider(fake, "us-east-1")
			enumerator := NewGlueJobEnumerator(provider.AWSCommonRecon, provider, skipReport)
			enumerator.ListTriggers = tc.listTriggers

			resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error { return enumerator.EnumerateAll(out) })
			require.NoError(t, err)
			got := map[string]any{}
			for _, r := range resources {
				got[r.ResourceID] = r.Properties["HasActiveTrigger"]
			}
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.skipped, skipReport.Len())
		})
	}
}
