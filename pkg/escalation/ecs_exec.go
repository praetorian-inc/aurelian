package escalation

import (
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// ECS Exec opens a Session Manager session to an agent in the container. The
// agent must run, and it connects with the permissions of the task role. Without
// both, ExecuteCommand fails for every caller.

// unconfirmedExec marks a task whose agent or permissions are not fully known.
const unconfirmedExec = 0.5

// execAgentActions are the actions that the agent needs.
var execAgentActions = []string{
	"ssmmessages:CreateControlChannel",
	"ssmmessages:CreateDataChannel",
	"ssmmessages:OpenControlChannel",
	"ssmmessages:OpenDataChannel",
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
			fact.Confidence = min(fact.Confidence, execAgentRuns(task), execAgentAllowed(in, fact.To, task.Region))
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
