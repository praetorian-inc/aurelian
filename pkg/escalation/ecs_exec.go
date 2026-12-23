package escalation

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// ECS Exec opens a Session Manager session to an agent in the container. The
// agent must run, and it connects with the permissions of the task role, or of
// the instance role if a task on EC2 has none. Without both, ExecuteCommand fails
// for every caller.

// unconfirmedExec marks a task whose agent or permissions are not fully known.
const unconfirmedExec = 0.5

// execAgentActions are the actions that the agent needs.
var execAgentActions = []string{
	"ssmmessages:CreateControlChannel",
	"ssmmessages:CreateDataChannel",
	"ssmmessages:OpenControlChannel",
	"ssmmessages:OpenDataChannel",
}

// addExecInstanceRoles links tasks on EC2 to the role of their instance. Their
// containers can get it from the metadata service of the instance, even if the
// task has a role of its own.
func addExecInstanceRoles(facts []StructuralFact, resources store.Map[output.AWSResource]) []StructuralFact {
	roles := make(map[string][]StructuralFact) // by instance ARN
	for _, fact := range facts {
		if fact.Type == FactInstanceProfile {
			roles[fact.From] = append(roles[fact.From], fact)
		}
	}
	instances := make(map[string]output.AWSResource) // by instance ID
	resources.Range(func(_ string, r output.AWSResource) bool {
		if id, _ := extractProperty(r, "InstanceId"); r.ResourceType == "AWS::EC2::Instance" && id != "" {
			instances[id] = r
		}
		return true
	})
	resources.Range(func(_ string, task output.AWSResource) bool {
		if task.ResourceType != "AWS::ECS::Task" {
			return true
		}
		id, _ := extractProperty(task, "InstanceId")
		instance, ok := instances[id]
		if !ok {
			return true // on Fargate, outside AWS, or not collected
		}
		taskRole, _ := extractProperty(task, "TaskRoleArn")
		for _, role := range roles[instance.ARN] {
			confidence := min(role.Confidence, metadataReachable(task, instance))
			if confidence > 0 && role.To != taskRole {
				facts = append(facts, StructuralFact{Type: FactECSExecTaskRole, From: task.ARN, To: role.To, Confidence: confidence})
			}
		}
		return true
	})
	return facts
}

// metadataReachable is how sure it is that the containers of a task reach the
// metadata service of their instance. In host mode they use the network of the
// instance. In other modes, settings on the instance that AWS does not show can
// block them (ECS_AWSVPC_BLOCK_IMDS, iptables).
func metadataReachable(task, instance output.AWSResource) float64 {
	mode, _ := extractProperty(task, "NetworkMode")
	launchType, _ := extractProperty(task, "LaunchType")
	endpoint, _ := extractProperty(instance, "MetadataHttpEndpoint")
	tokens, _ := extractProperty(instance, "MetadataHttpTokens")
	switch {
	case endpoint == "disabled", mode == "none":
		return 0
	case mode == "bridge" && tokens == "required" && fmt.Sprint(instance.Properties["MetadataHopLimit"]) == "1":
		return 0 // the bridge is a hop, so the token does not get to the container
	case mode == "host" && endpoint == "enabled" && launchType != "MANAGED_INSTANCES":
		return 1
	}
	return unconfirmedExec
}

// limitExecFacts lowers the confidence of the ecs_exec_task_role facts to how
// sure it is that ECS Exec works on the task, and drops those where it cannot.
func limitExecFacts(facts []StructuralFact, in AssembleInput) []StructuralFact {
	tasks := make(map[string]output.AWSResource)
	in.Resources.Range(func(_ string, r output.AWSResource) bool {
		if r.ResourceType == "AWS::ECS::Task" {
			tasks[r.ARN] = r
		}
		return true
	})
	var limited []StructuralFact
	for _, fact := range facts {
		if fact.Type == FactECSExecTaskRole {
			task := tasks[fact.From]
			fact.Confidence = min(fact.Confidence, execAgentRuns(task), execAgentRole(in, task, fact.To))
			if fact.Confidence == 0 {
				continue
			}
		}
		limited = append(limited, fact)
	}
	return limited
}

func execAgentRuns(task output.AWSResource) float64 {
	switch status, _ := extractProperty(task, "ExecAgentStatus"); status {
	case "RUNNING":
		return 1
	case "STOPPED":
		return 0
	}
	return unconfirmedExec
}

// execAgentRole is how sure it is that the agent has the permissions it needs. It
// uses the task role, or the instance role if the task has none.
func execAgentRole(in AssembleInput, task output.AWSResource, instanceRole string) float64 {
	role, _ := extractProperty(task, "TaskRoleArn")
	if role == "" {
		if task.Properties["TaskRoleUnread"] == true {
			return unconfirmedExec
		}
		return execAgentAllowed(in, instanceRole, task.Region)
	}
	confidence := execAgentAllowed(in, role, task.Region)
	if detail, ok := in.GAAD.Roles.Get(role); ok {
		confidence = min(confidence, serviceTrustConfidence(detail, "ecs-tasks.amazonaws.com"))
	}
	return confidence
}

// execAgentAllowed is how sure it is that the role may do all that the agent
// needs. The role's policies, its boundary and each level of the organization
// must all allow it.
func execAgentAllowed(in AssembleInput, roleARN, region string) float64 {
	role, ok := in.GAAD.Roles.Get(roleARN)
	if !ok {
		return unconfirmedExec
	}
	resolve := GAADPolicyResolver(in.GAAD)
	unread := slices.ContainsFunc(role.AttachedManagedPolicies, func(p types.ManagedPolicy) bool { return resolve(p.PolicyArn) == nil })
	confidence := agentActionsAllowed(CollectRawRoleStatements(&role, resolve), unread, region)

	if boundary := role.PermissionsBoundary.PolicyArn; boundary != "" {
		var statements []types.PolicyStatement
		document := resolve(boundary)
		if document != nil {
			statements = *document
		}
		confidence = min(confidence, agentActionsAllowed(statements, document == nil, region))
	}
	if parsed, err := arn.Parse(roleARN); err == nil && in.OrgPolicies != nil {
		for _, level := range in.OrgPolicies.GetScpLevelsForTarget(parsed.AccountID) {
			if len(level.Statements) == 0 && len(level.Unread) == 0 {
				continue // SCPs are off: AWS requires at least one per level if they are on
			}
			confidence = min(confidence, agentActionsAllowed(level.Statements, len(level.Unread) > 0, region))
		}
	}
	return confidence
}

// agentActionsAllowed is how sure it is that the statements allow every action
// of the agent. unread means that there are more statements than the given ones.
func agentActionsAllowed(statements []types.PolicyStatement, unread bool, region string) float64 {
	result := 1.0
	for _, action := range execAgentActions {
		allowed, denied := 0.0, 0.0
		for _, statement := range statements {
			applies := statementApplies(statement, action, region)
			if strings.EqualFold(statement.Effect, "Deny") {
				denied = max(denied, applies)
			} else {
				allowed = max(allowed, applies)
			}
		}
		if unread {
			allowed = unconfirmedExec
		}
		result = min(result, allowed, 1-denied)
	}
	return result
}

// statementApplies is how sure it is that a statement applies to an action of
// the agent. The only condition that is evaluated is the region.
func statementApplies(statement types.PolicyStatement, action, region string) float64 {
	matches := func(pattern string) bool { return iam.MatchesPattern(pattern, action) }
	if statement.NotAction != nil {
		if slices.ContainsFunc(*statement.NotAction, matches) {
			return 0
		}
	} else if statement.Action == nil || !slices.ContainsFunc(*statement.Action, matches) {
		return 0
	}
	confidence := 1.0
	if statement.Resource == nil || !slices.Contains(*statement.Resource, "*") {
		confidence = unconfirmedExec
	}
	if statement.Condition == nil {
		return confidence
	}
	const regionKey = "aws:RequestedRegion"
	for operator, keys := range *statement.Condition {
		for key, values := range keys {
			if region == "" || !strings.EqualFold(key, regionKey) {
				confidence = min(confidence, unconfirmedExec)
				continue
			}
			condition := types.Condition{operator: {regionKey: values}}
			if !iam.EvaluateConditions(&condition, &iam.RequestContext{RequestedRegion: region}).Allowed() {
				return 0
			}
		}
	}
	return confidence
}
