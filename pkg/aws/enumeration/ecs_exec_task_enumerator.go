package enumeration

import (
	"context"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
)

// describeTasksBatchSize is the number of tasks that AWS accepts per DescribeTasks call.
const describeTasksBatchSize = 100

// ECSExecTaskEnumerator enumerates the running ECS tasks that accept
// ecs:ExecuteCommand, with the task role whose credentials a command gets.
// ECS Exec is fixed when a task starts, so other tasks are left out.
type ECSExecTaskEnumerator struct {
	plugin.AWSCommonRecon
	provider   *AWSConfigProvider
	skipReport *SkipReport
}

// NewECSExecTaskEnumerator creates an ECSExecTaskEnumerator that uses the native ECS SDK.
func NewECSExecTaskEnumerator(opts plugin.AWSCommonRecon, provider *AWSConfigProvider, skipReport *SkipReport) *ECSExecTaskEnumerator {
	return &ECSExecTaskEnumerator{AWSCommonRecon: opts, provider: provider, skipReport: skipReport}
}

// EnumerateAll enumerates the exec-enabled running tasks of the account across configured regions.
func (l *ECSExecTaskEnumerator) EnumerateAll(out *pipeline.P[output.AWSResource]) error {
	if len(l.Regions) == 0 {
		return fmt.Errorf("no regions configured")
	}

	accountID, err := l.provider.GetAccountID(l.Regions[0])
	if err != nil {
		return fmt.Errorf("get account ID: %w", err)
	}

	actor := ratelimit.NewCrossRegionActor(l.Concurrency)
	return actor.ActInRegions(l.Regions, func(region string) error {
		return l.listTasksInRegion(region, accountID, out)
	})
}

func (l *ECSExecTaskEnumerator) listTasksInRegion(region, accountID string, out *pipeline.P[output.AWSResource]) error {
	cfg, err := l.provider.GetAWSConfig(region)
	if err != nil {
		return fmt.Errorf("create ECS client for %s: %w", region, err)
	}
	tasks := &ecsTaskLister{
		client:          ecs.NewFromConfig(*cfg),
		region:          region,
		accountID:       accountID,
		definitionRoles: map[string]string{},
		out:             out,
	}
	defer func() { l.skipReport.RecordBatch(tasks.skipped) }()

	paginator := ecs.NewListClustersPaginator(tasks.client, &ecs.ListClustersInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return tasks.skip(err, "ListClusters")
		}
		for _, cluster := range page.ClusterArns {
			if err := tasks.list(cluster); err != nil {
				return err
			}
		}
	}
	return nil
}

// ecsTaskLister emits the exec-enabled tasks of one region.
type ecsTaskLister struct {
	client            *ecs.Client
	region, accountID string
	definitionRoles   map[string]string
	skipped           []SkippedOp
	out               *pipeline.P[output.AWSResource]
}

func (t *ecsTaskLister) list(cluster string) error {
	// Without a status filter, AWS lists running tasks.
	paginator := ecs.NewListTasksPaginator(t.client, &ecs.ListTasksInput{Cluster: aws.String(cluster)})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return t.skip(err, "ListTasks")
		}
		for batch := range slices.Chunk(page.TaskArns, describeTasksBatchSize) {
			if err := t.describe(cluster, batch); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *ecsTaskLister) describe(cluster string, arns []string) error {
	detail, err := t.client.DescribeTasks(context.Background(), &ecs.DescribeTasksInput{Cluster: aws.String(cluster), Tasks: arns})
	if err != nil {
		return t.skip(err, "DescribeTasks")
	}
	for _, task := range detail.Tasks {
		if !task.EnableExecuteCommand {
			continue
		}
		role := ""
		if task.Overrides != nil {
			role = aws.ToString(task.Overrides.TaskRoleArn)
		}
		if role == "" {
			if role, err = t.definitionRole(aws.ToString(task.TaskDefinitionArn)); err != nil {
				return err
			}
		}
		arn := aws.ToString(task.TaskArn)
		t.out.Send(output.AWSResource{
			ResourceType: "AWS::ECS::Task",
			ResourceID:   arn,
			ARN:          arn,
			AccountRef:   t.accountID,
			Region:       t.region,
			DisplayName:  arn,
			Properties: map[string]any{
				"ClusterArn":        cluster,
				"TaskDefinitionArn": aws.ToString(task.TaskDefinitionArn),
				"TaskRoleArn":       role,
				"ExecAgentStatus":   execAgentStatus(task.Containers),
			},
		})
	}
	return nil
}

// definitionRole returns the task role of a task definition. Running tasks can
// use a deregistered one, which the task definition enumerator leaves out, so
// the role is looked up here. It is empty if AWS denies the lookup.
func (t *ecsTaskLister) definitionRole(definition string) (string, error) {
	if role, ok := t.definitionRoles[definition]; ok {
		return role, nil
	}
	role := ""
	detail, err := t.client.DescribeTaskDefinition(context.Background(), &ecs.DescribeTaskDefinitionInput{TaskDefinition: aws.String(definition)})
	if err != nil {
		if err := t.skip(err, "DescribeTaskDefinition"); err != nil {
			return "", err
		}
	} else if detail.TaskDefinition != nil {
		role = aws.ToString(detail.TaskDefinition.TaskRoleArn)
	}
	t.definitionRoles[definition] = role
	return role, nil
}

// skip records an error that enumeration tolerates and returns any other.
func (t *ecsTaskLister) skip(err error, operation string) error {
	if op := ClassifySkippable(err, "ecs", operation, t.region); op != nil {
		op.ResourceType = "AWS::ECS::Task" // other types use DescribeTaskDefinition, too
		t.skipped = append(t.skipped, *op)
		return nil
	}
	return fmt.Errorf("%s in %s: %w", operation, t.region, err)
}

// execAgentStatus returns RUNNING if the ECS Exec agent runs in any container,
// because all containers have the credentials of the task role. It returns
// STOPPED only if the agent is stopped in all of them, and is empty if AWS does
// not report the status of one.
func execAgentStatus(containers []ecstypes.Container) string {
	var statuses []string
	for _, container := range containers {
		status := ""
		for _, agent := range container.ManagedAgents {
			if agent.Name == ecstypes.ManagedAgentNameExecuteCommandAgent {
				status = aws.ToString(agent.LastStatus)
			}
		}
		statuses = append(statuses, status)
	}
	if len(statuses) == 0 {
		return ""
	}
	for _, status := range []string{"RUNNING", ""} {
		if slices.Contains(statuses, status) {
			return status
		}
	}
	if i := slices.IndexFunc(statuses, func(s string) bool { return s != "STOPPED" }); i >= 0 {
		return statuses[i]
	}
	return "STOPPED"
}
