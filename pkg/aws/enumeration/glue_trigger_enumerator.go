package enumeration

import (
	"context"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/glue"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
)

// GlueTriggerEnumerator enumerates the Glue triggers that start jobs. A changed
// job runs without glue:StartJobRun when a trigger starts it.
type GlueTriggerEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewGlueTriggerEnumerator creates a GlueTriggerEnumerator that uses the native Glue SDK.
func NewGlueTriggerEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *GlueTriggerEnumerator {
	return &GlueTriggerEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// EnumerateAll enumerates the job triggers of the account across configured regions.
func (l *GlueTriggerEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listTriggersInRegion(region, accountID, out)
	})
}

func (l *GlueTriggerEnumerator) listTriggersInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create Glue client for %s: %w", region, err)
	}

	paginator := glue.NewGetTriggersPaginator(glue.NewFromConfig(*cfg), &glue.GetTriggersInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "glue", "GetTriggers", region); op != nil {
				l.skipReport.RecordBatch([]SkippedOp{*op})
				return nil
			}
			return fmt.Errorf("get triggers in %s: %w", region, err)
		}
		for _, trigger := range page.Triggers {
			var jobs []string
			for _, action := range trigger.Actions {
				// An action starts a job or a crawler, and a job can be in several actions.
				if job := aws.ToString(action.JobName); job != "" && !slices.Contains(jobs, job) {
					jobs = append(jobs, job)
				}
			}
			if len(jobs) == 0 {
				continue
			}
			name := aws.ToString(trigger.Name)
			out.Send(output.AWSResource{
				ResourceType: "AWS::Glue::Trigger",
				ResourceID:   name,
				ARN:          fmt.Sprintf("arn:aws:glue:%s:%s:trigger/%s", region, accountID, name),
				AccountRef:   accountID,
				Region:       region,
				DisplayName:  name,
				Properties: map[string]any{
					"Name":     name,
					"Type":     string(trigger.Type),
					"State":    string(trigger.State),
					"JobNames": jobs,
				},
			})
		}
	}
	return nil
}
