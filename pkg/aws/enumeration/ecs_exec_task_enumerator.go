package enumeration

import (
	"context"
	"fmt"
	"slices"
	"strings"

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
		client:      ecs.NewFromConfig(*cfg),
		region:      region,
		accountID:   accountID,
		definitions: map[string]taskDefinition{},
		out:         out,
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
	definitions       map[string]taskDefinition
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
	tasks := slices.DeleteFunc(detail.Tasks, func(task ecstypes.Task) bool { return !task.EnableExecuteCommand })
	instances, err := t.instanceIDs(cluster, tasks)
	if err != nil {
		return err
	}
	for _, task := range tasks {
		role := ""
		if task.Overrides != nil {
			role = aws.ToString(task.Overrides.TaskRoleArn)
		}
		// The network mode only matters for tasks on an instance.
		var definition taskDefinition
		if role == "" || task.ContainerInstanceArn != nil {
			if definition, err = t.definition(aws.ToString(task.TaskDefinitionArn)); err != nil {
				return err
			}
		}
		roleUnread := role == "" && definition.unread
		if role == "" {
			role = definition.role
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
				"TaskRoleUnread":    roleUnread,
				"ExecAgentStatus":   execAgentStatus(task.Containers),
				"LaunchType":        string(task.LaunchType),
				"NetworkMode":       definition.networkMode,
				"InstanceId":        instances[aws.ToString(task.ContainerInstanceArn)],
			},
		})
	}
	return nil
}

// instanceIDs maps the container instances of the tasks to their EC2 instances.
// It is empty if AWS denies the lookup. There are at most as many container
// instances as tasks in a batch, and AWS accepts 100 of either per call.
func (t *ecsTaskLister) instanceIDs(cluster string, tasks []ecstypes.Task) (map[string]string, error) {
	var arns []string
	for _, task := range tasks {
		if arn := aws.ToString(task.ContainerInstanceArn); arn != "" && !slices.Contains(arns, arn) {
			arns = append(arns, arn)
		}
	}
	if len(arns) == 0 {
		return nil, nil
	}
	detail, err := t.client.DescribeContainerInstances(context.Background(), &ecs.DescribeContainerInstancesInput{Cluster: aws.String(cluster), ContainerInstances: arns})
	if err != nil {
		return nil, t.skip(err, "DescribeContainerInstances")
	}
	ids := make(map[string]string, len(arns))
	for _, instance := range detail.ContainerInstances {
		ids[aws.ToString(instance.ContainerInstanceArn)] = aws.ToString(instance.Ec2InstanceId)
	}
	return ids, nil
}

// taskDefinition is what a task takes from its task definition.
type taskDefinition struct {
	role, networkMode string
	unread            bool // AWS denied the lookup
}

// definition looks up a task definition. Running tasks can use a deregistered
// one, which the task definition enumerator leaves out.
func (t *ecsTaskLister) definition(arn string) (taskDefinition, error) {
	if known, ok := t.definitions[arn]; ok {
		return known, nil
	}
	var result taskDefinition
	detail, err := t.client.DescribeTaskDefinition(context.Background(), &ecs.DescribeTaskDefinitionInput{TaskDefinition: aws.String(arn)})
	if err != nil {
		if err := t.skip(err, "DescribeTaskDefinition"); err != nil {
			return taskDefinition{}, err
		}
		result.unread = true
	} else if definition := detail.TaskDefinition; definition != nil {
		result.role = aws.ToString(definition.TaskRoleArn)
		result.networkMode = string(definition.NetworkMode)
		if result.networkMode == "" { // the default depends on the operating system
			result.networkMode = "bridge"
			if platform := definition.RuntimePlatform; platform != nil && strings.HasPrefix(string(platform.OperatingSystemFamily), "WINDOWS") {
				result.networkMode = "default"
			}
		}
	}
	t.definitions[arn] = result
	return result, nil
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
