package enumeration

import (
	"net/http"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGlueTriggerEnumerator(t *testing.T) {
	fake := newFakeAWS(t)
	fake.reply("GetTriggers", `{"Triggers": [
		{"Name": "nightly", "Type": "SCHEDULED", "State": "ACTIVATED", "Actions": [
			{"JobName": "load"}, {"CrawlerName": "crawl"}, {"JobName": "load", "Arguments": {"--day": "2"}}, {"JobName": "report"}]},
		{"Name": "crawl-only", "Type": "SCHEDULED", "State": "ACTIVATED", "Actions": [{"CrawlerName": "crawl"}]}]}`)
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")
	enumerate := func(out *pipeline.P[output.AWSResource]) error {
		return NewGlueTriggerEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	}

	resources, err := collectFakeResources(t, enumerate)
	require.NoError(t, err)
	assert.Equal(t, []output.AWSResource{{
		ResourceType: "AWS::Glue::Trigger",
		ResourceID:   "nightly",
		ARN:          "arn:aws:glue:us-east-1:123456789012:trigger/nightly",
		AccountRef:   "123456789012",
		Region:       "us-east-1",
		DisplayName:  "nightly",
		Properties: map[string]any{
			"Name": "nightly", "Type": "SCHEDULED", "State": "ACTIVATED", "JobNames": []string{"load", "report"},
		},
	}}, resources, "a trigger that starts no job is left out")
	assert.Equal(t, 0, skipReport.Len())

	fake.fail("GetTriggers", http.StatusBadRequest, jsonError("AccessDeniedException"))
	resources, err = collectFakeResources(t, enumerate)
	require.NoError(t, err)
	assert.Empty(t, resources)
	assert.Equal(t, 1, skipReport.Len(), "a denied call is reported, not fatal")
}
