package enumeration

import (
	"context"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/glue"
	gluetypes "github.com/aws/aws-sdk-go-v2/service/glue/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// GlueJobEnumerator enumerates Glue jobs using the native Glue SDK. Jobs have no
// resource policy; they are emitted so the resource_service_role enricher can link a
// job to the IAM role it RUNS AS (Job.Role) via a (Job)-[:HAS_ROLE]->(Role) edge,
// which the glue privesc methods re-point their CAN_PRIVESC edge at.
//
// GetJobs returns full job definitions (including Role) directly, so no per-job
// describe is needed. Job.Role can be a role NAME rather than an ARN; only the ARN
// form substring-matches a role node (fail-closed, documented in resource_service_role.yaml).
type GlueJobEnumerator struct {
	plugin.AWSCommonRecon
	// ListTriggers adds the property HasActiveTrigger to every job for which it is
	// known. It is not if the triggers of the region could not be listed, or if only
	// conditional or event triggers start the job: AWS fires the former only if a
	// trigger also started the job they watch, and the latter only on an event.
	ListTriggers bool

	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewGlueJobEnumerator creates a GlueJobEnumerator that uses the native Glue SDK.
func NewGlueJobEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *GlueJobEnumerator {
	return &GlueJobEnumerator{
		AWSCommonRecon: opts,
		provider:       provider,
		skipReport:     skipReport,
	}
}

// ResourceType returns the CloudControl type string for Glue jobs.
func (l *GlueJobEnumerator) ResourceType() string {
	return "AWS::Glue::Job"
}

// EnumerateAll enumerates all Glue jobs owned by the account across configured regions.
func (l *GlueJobEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listJobsInRegion(region, accountID, out)
	})
}

func (l *GlueJobEnumerator) listJobsInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create Glue client for %s: %w", region, err)
	}
	client := glue.NewFromConfig(*cfg)

	var skipped []SkippedOp
	var triggers map[string]gluetypes.TriggerType // nil if not known
	if l.ListTriggers {
		var op *SkippedOp
		if triggers, op, err = activeJobTriggers(client, region); err != nil {
			return err
		}
		if op != nil {
			skipped = append(skipped, *op)
		}
	}

	paginator := glue.NewGetJobsPaginator(client, &glue.GetJobsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "glue", "GetJobs", region); op != nil {
				skipped = append(skipped, *op)
				break
			}
			return fmt.Errorf("get jobs in %s: %w", region, err)
		}
		for _, job := range page.Jobs {
			resource := buildGlueJobResource(job, accountID, region)
			if trigger := triggers[aws.ToString(job.Name)]; triggers != nil && (trigger == "" || trigger == gluetypes.TriggerTypeScheduled) {
				resource.Properties["HasActiveTrigger"] = trigger == gluetypes.TriggerTypeScheduled
			}
			out.Send(resource)
		}
	}

	l.skipReport.RecordBatch(skipped)
	return nil
}

// activeJobTriggers returns for each job the type of a trigger that can start it on
// its own: scheduled, conditional or event. Scheduled wins. The map is nil if AWS
// denied the operation that is returned with it.
func activeJobTriggers(client *glue.Client, region string) (map[string]gluetypes.TriggerType, *SkippedOp, error) {
	jobs := map[string]gluetypes.TriggerType{}
	paginator := glue.NewGetTriggersPaginator(client, &glue.GetTriggersInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if op := ClassifySkippable(err, "glue", "GetTriggers", region); op != nil {
				return nil, op, nil
			}
			return nil, nil, fmt.Errorf("get triggers in %s: %w", region, err)
		}
		for _, trigger := range page.Triggers {
			if !canFire(trigger) {
				continue
			}
			for _, action := range trigger.Actions {
				// An action without a job starts a crawler.
				if action.JobName != nil && jobs[*action.JobName] != gluetypes.TriggerTypeScheduled {
					jobs[*action.JobName] = trigger.Type
				}
			}
		}
	}
	return jobs, nil, nil
}

// canFire reports whether a trigger may start its jobs without a request. AWS does
// not document in which state an event trigger works, and its example does not
// activate one.
func canFire(trigger gluetypes.Trigger) bool {
	switch trigger.Type {
	case gluetypes.TriggerTypeScheduled, gluetypes.TriggerTypeConditional:
		return trigger.State == gluetypes.TriggerStateActivated
	case gluetypes.TriggerTypeEvent:
		return !slices.Contains([]gluetypes.TriggerState{gluetypes.TriggerStateDeactivating, gluetypes.TriggerStateDeactivated, gluetypes.TriggerStateDeleting}, trigger.State)
	}
	return false
}

func buildGlueJobResource(job gluetypes.Job, accountID, region string) output.AWSResource {
	name := aws.ToString(job.Name)

	// Glue jobs carry no ARN field; synthesize the standard Glue job ARN so the node keys cleanly.
	arn := fmt.Sprintf("arn:%s:glue:%s:%s:job/%s", types.PartitionOfRegion(region), region, accountID, name)

	return output.AWSResource{
		ResourceType: "AWS::Glue::Job",
		ResourceID:   name,
		ARN:          arn,
		AccountRef:   accountID,
		Region:       region,
		DisplayName:  name,
		Properties: map[string]any{
			"Name": name,
			// Role is the role the job assumes; resource_service_role.yaml substring-matches
			// this quoted value inside the flattened `properties` JSON string to create the
			// (Job)-[:HAS_ROLE]->(Role) edge. Only the ARN form matches (a role NAME is
			// left unlinked — fail-closed).
			"Role": aws.ToString(job.Role),
		},
	}
}
