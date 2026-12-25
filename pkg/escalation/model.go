// Package escalation defines types and builders for the escalation-solver
// model-v1 JSON format. The escalation-solver is an external Rust tool that
// discovers IAM privilege escalation paths; this package bridges Aurelian's
// internal types to the solver's input contract.
package escalation

import (
	"encoding/json"
	"fmt"

	"github.com/praetorian-inc/aurelian/pkg/model"
)

const ModelVersion = "1.2"

// Model is the top-level escalation-solver input (model-v1.schema.json).
// It implements model.SingleObjectOutput so the JSON formatter writes it as
// a bare object rather than wrapping in an array.
type Model struct {
	model.BaseAurelianModel `json:"-"`
	Version            string              `json:"version"`
	CollectionCoverage map[string]*CollectionCoverage `json:"collection_coverage,omitempty"`
	CollectionErrors   []CollectionError   `json:"collection_errors,omitempty"`
	Accounts           []Account           `json:"accounts,omitempty"`
	Principals         []Principal         `json:"principals"`
	Resources          []Resource          `json:"resources,omitempty"`
	PermissionSource   PermissionSource    `json:"permission_source"`
	ManagedPolicies    []ManagedPolicy     `json:"managed_policies,omitempty"`
	ResourcePolicies   []ResourcePolicy    `json:"resource_policies,omitempty"`
	StructuralFacts    []StructuralFact    `json:"structural_facts,omitempty"`
	Goal               Goal                `json:"goal"`
	Config             *SolverConfig       `json:"config,omitempty"`
}

// IsSingleObjectOutput marks Model for bare-object JSON serialization.
func (*Model) IsSingleObjectOutput() {}

// CollectionCoverage flags which data sources were attempted. true = attempted in
// every enabled region (even if zero results found), false/absent = not attempted,
// or only in some regions. A failed call does not reset the flag: it is one of the
// CollectionErrors, with the name of the flag as its source and the affected regions.
// A source is empty in a region only if the flag is true and no such error exists.
type CollectionCoverage struct {
	IAMGAAD                bool `json:"iam_gaad,omitempty"`
	EC2InstanceProfiles    bool `json:"ec2_instance_profiles,omitempty"`
	SSMManagedInstances    bool `json:"ssm_managed_instances,omitempty"`
	LambdaExecutionRoles   bool `json:"lambda_execution_roles,omitempty"`
	ECSTaskRoles           bool `json:"ecs_task_roles,omitempty"`
	CodeBuildServiceRoles  bool `json:"codebuild_service_roles,omitempty"`
	CloudFormationStacks   bool `json:"cloudformation_stacks,omitempty"`
	AppRunnerServices      bool `json:"apprunner_services,omitempty"`
	LaunchTemplates        bool `json:"launch_templates,omitempty"` // and the Auto Scaling groups that use them
	StateMachines          bool `json:"stepfunctions_state_machines,omitempty"`
	BatchJobDefinitions    bool `json:"batch_job_definitions,omitempty"`
	S3BucketPolicies       bool `json:"s3_bucket_policies,omitempty"`
	LambdaResourcePolicies bool `json:"lambda_resource_policies,omitempty"`
	SQSQueuePolicies       bool `json:"sqs_queue_policies,omitempty"`
	KMSKeyPolicies         bool `json:"kms_key_policies,omitempty"`
	RoleInstanceProfiles   bool `json:"role_instance_profiles,omitempty"`
	SNSTopicPolicies       bool `json:"sns_topic_policies,omitempty"`
	DynamoDBTablePolicies  bool `json:"dynamodb_table_policies,omitempty"`
	SecretPolicies         bool `json:"secretsmanager_secret_policies,omitempty"`
	AgentRuntimePolicies   bool `json:"bedrock_agentcore_runtime_policies,omitempty"`
}

// CollectionError records a failure during data collection.
type CollectionError struct {
	Account string `json:"account,omitempty"` // account whose collection failed
	Source  string `json:"source"`  // data source key (matches collection_coverage keys)
	Error   string `json:"error"`   // error message
	Regions []string `json:"regions,omitempty"` // affected regions, if regional

	Resources []string `json:"resources,omitempty"` // affected resources, if known
}

// Account represents an AWS account in scope.
type Account struct {
	ID      string   `json:"id"`
	OrgPath []string `json:"org_path,omitempty"`
}

// PrincipalType is the IAM principal type.
type PrincipalType string

const (
	PrincipalTypeRole  PrincipalType = "role"
	PrincipalTypeUser  PrincipalType = "user"
	PrincipalTypeGroup PrincipalType = "group"

	// PrincipalTypeWebIdentity is the holder of an OIDC token, who has no IAM identity.
	PrincipalTypeWebIdentity PrincipalType = "web_identity"
)

// Principal is an IAM principal in the model.
type Principal struct {
	ARN     string        `json:"arn"`
	Account string        `json:"account"`
	Type    PrincipalType `json:"type"`
	IsAdmin bool          `json:"is_admin,omitempty"`
}

// ResourceType is the solver's resource type enum.
type ResourceType string

const (
	ResourceTypeLambdaFunction   ResourceType = "lambda_function"
	ResourceTypeEC2Instance      ResourceType = "ec2_instance"
	ResourceTypeS3Bucket         ResourceType = "s3_bucket"
	ResourceTypeCodeBuildProject ResourceType = "codebuild_project"
	ResourceTypeECSTask          ResourceType = "ecs_task"
	ResourceTypeSQSQueue         ResourceType = "sqs_queue"
	ResourceTypeSNSTopic         ResourceType = "sns_topic"
	ResourceTypeKMSKey           ResourceType = "kms_key"
	ResourceTypeAthenaWorkgroup  ResourceType = "athena_workgroup"
	ResourceTypeSageMakerSpace   ResourceType = "sagemaker_space"
	ResourceTypeGlueJob          ResourceType = "glue_job"

	ResourceTypeAppRunnerService          ResourceType = "apprunner_service"
	ResourceTypeBatchJobDefinition        ResourceType = "batch_job_definition"
	ResourceTypeBatchJobQueue             ResourceType = "batch_job_queue"
	ResourceTypeCodeInterpreter           ResourceType = "bedrock_agentcore_code_interpreter_custom"
	ResourceTypeEC2LaunchTemplate         ResourceType = "ec2_launch_template"
	ResourceTypeECSCluster                ResourceType = "ecs_cluster"
	ResourceTypeECSExecTask               ResourceType = "ecs_exec_task" // a running task that accepts ExecuteCommand
	ResourceTypeGlueDevEndpoint           ResourceType = "glue_devendpoint"
	ResourceTypeSageMakerNotebookInstance ResourceType = "sagemaker_notebook_instance"
	ResourceTypeDynamoDBTable             ResourceType = "dynamodb_table"
	ResourceTypeStateMachine              ResourceType = "states_statemachine"
	ResourceTypeAgentRuntime              ResourceType = "bedrock_agentcore_runtime"
	ResourceTypeAgentRuntimeEndpoint      ResourceType = "bedrock_agentcore_runtime_endpoint"
	ResourceTypeCloudFormationStack       ResourceType = "cloudformation_stack"
)

// Resource is a non-IAM resource in the model.
type Resource struct {
	ARN     string       `json:"arn"`
	Type    ResourceType `json:"type"`
	Account string       `json:"account"`
}

// PermissionSourceType identifies how permissions are provided.
type PermissionSourceType string

const (
	PermSourcePolicySummary    PermissionSourceType = "policy_summary"
	PermSourceEvaluatedTriples PermissionSourceType = "evaluated_triples"
	PermSourceExternal         PermissionSourceType = "external"
)

// PermissionSource controls which Solver 1 backend is used.
// JSON encoding depends on the Type field (schema uses oneOf).
type PermissionSource struct {
	Type    PermissionSourceType
	Entries []PolicySummaryEntry // used when Type == PermSourcePolicySummary
	Triples []EvaluatedTriple    // used when Type == PermSourceEvaluatedTriples
	Command string               // used when Type == PermSourceExternal
}

func (ps PermissionSource) MarshalJSON() ([]byte, error) {
	switch ps.Type {
	case PermSourcePolicySummary:
		return json.Marshal(struct {
			Type    PermissionSourceType `json:"type"`
			Entries []PolicySummaryEntry `json:"entries"`
		}{Type: ps.Type, Entries: ps.Entries})
	case PermSourceEvaluatedTriples:
		return json.Marshal(struct {
			Type    PermissionSourceType `json:"type"`
			Entries []EvaluatedTriple    `json:"entries"`
		}{Type: ps.Type, Entries: ps.Triples})
	case PermSourceExternal:
		return json.Marshal(struct {
			Type    PermissionSourceType `json:"type"`
			Command string               `json:"command"`
		}{Type: ps.Type, Command: ps.Command})
	default:
		return json.Marshal(struct {
			Type PermissionSourceType `json:"type"`
		}{Type: ps.Type})
	}
}

func (ps *PermissionSource) UnmarshalJSON(data []byte) error {
	var probe struct {
		Type    PermissionSourceType `json:"type"`
		Command string               `json:"command"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}

	switch probe.Type {
	case PermSourcePolicySummary:
		var wrapper struct {
			Entries []PolicySummaryEntry `json:"entries"`
		}
		if err := json.Unmarshal(data, &wrapper); err != nil {
			return err
		}
		ps.Type = probe.Type
		ps.Entries = wrapper.Entries
	case PermSourceEvaluatedTriples:
		var wrapper struct {
			Entries []EvaluatedTriple `json:"entries"`
		}
		if err := json.Unmarshal(data, &wrapper); err != nil {
			return err
		}
		ps.Type = probe.Type
		ps.Triples = wrapper.Entries
	case PermSourceExternal:
		ps.Type = probe.Type
		ps.Command = probe.Command
	default:
		return fmt.Errorf("unknown permission_source type %q", probe.Type)
	}

	return nil
}

// PolicySummaryEntry holds the collapsed effective statements for a single principal.
type PolicySummaryEntry struct {
	Principal           string            `json:"principal"`
	EffectiveStatements []PolicyStatement `json:"effective_statements"`
}

// PolicyStatement is a collapsed IAM statement (Allow or Deny) with a single
// action and resource pattern.
type PolicyStatement struct {
	Effect string `json:"effect"`
	Action string `json:"action"`
	// NotActions are the entries of a NotAction, as in the policy. The statement
	// covers no action that matches one of them.
	NotActions []string    `json:"not_actions,omitempty"`
	Resource   string      `json:"resource"`
	Source     string      `json:"source,omitempty"`
	Conditions []Condition `json:"conditions,omitempty"`
}

// EvaluatedTriple is a pre-evaluated permission (principal, action, target).
type EvaluatedTriple struct {
	Principal  string      `json:"principal"`
	Action     string      `json:"action"`
	Target     string      `json:"target"`
	Allowed    bool        `json:"allowed"`
	Conditions []Condition `json:"conditions,omitempty"`
}

// Condition represents an IAM condition key/operator/values tuple.
type Condition struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values"`
}

// StructuralFactType is the type of non-permission relationship.
type StructuralFactType string

const (
	FactLambdaExecutionRole    StructuralFactType = "lambda_execution_role"
	FactBedrockRuntimeRole     StructuralFactType = "bedrock_runtime_role"
	FactBedrockRuntimeEndpoint StructuralFactType = "bedrock_runtime_endpoint"
	FactInstanceProfile        StructuralFactType = "instance_profile"
	// Deployment group to an instance that runs the scripts of its deployments.
	FactCodeDeployTarget StructuralFactType = "codedeploy_deployment_target"
	// Whether an activated trigger starts a Glue job, from the job to itself. A job
	// has neither fact if that is not known.
	FactGlueJobWithActiveTrigger    StructuralFactType = "glue_job_with_active_trigger"
	FactGlueJobWithoutActiveTrigger StructuralFactType = "glue_job_without_active_trigger"
	FactTrustRelationship      StructuralFactType = "trust_relationship"
	FactAppRunnerServiceRole   StructuralFactType = "apprunner_service_role"
	FactTrustDenied            StructuralFactType = "trust_denied"
	FactServiceTrust           StructuralFactType = "service_trust"
	// Stack that can be updated to its service role.
	FactCloudFormationStackRole StructuralFactType = "cloudformation_stack_role"
	FactCodeBuildServiceRole   StructuralFactType = "codebuild_service_role"
	FactECSTaskRole            StructuralFactType = "ecs_task_role"
	// Running task that accepts ecs:ExecuteCommand to its task role.
	FactECSExecTaskRole StructuralFactType = "ecs_exec_task_role"
	// The same task to its cluster. ExecuteCommand needs a grant on both.
	FactECSTaskCluster StructuralFactType = "ecs_task_cluster"
	FactAthenaWorkgroupRole    StructuralFactType = "athena_workgroup_role"
	FactSageMakerSpaceRole     StructuralFactType = "sagemaker_space_role"
	// Launch template to the role that its latest or default version gives to
	// instances, if an Auto Scaling group launches that version.
	FactLaunchTemplateLatestRole  StructuralFactType = "launch_template_latest_role"
	FactLaunchTemplateDefaultRole StructuralFactType = "launch_template_default_role"
	FactGlueEndpointRole       StructuralFactType = "glue_endpoint_role"
	FactGlueJobRole            StructuralFactType = "glue_job_role"
	FactSageMakerNotebookRole  StructuralFactType = "sagemaker_notebook_role"
	// Notebook instance to the lifecycle configuration whose scripts it runs at start.
	FactSageMakerNotebookLifecycleConfig StructuralFactType = "sagemaker_notebook_lifecycle_config"
	FactBedrockInterpreterRole StructuralFactType = "bedrock_interpreter_role"
	FactStepFunctionsStateMachineRole StructuralFactType = "stepfunctions_state_machine_role"
	FactBatchJobRole           StructuralFactType = "batch_job_role"
	FactGroupMembership        StructuralFactType = "group_membership"
	FactPolicyAttachment       StructuralFactType = "policy_attachment"
	FactWebIdentityTrust       StructuralFactType = "web_identity_trust"

	FactSSMManagedInstance    StructuralFactType = "ssm_managed_instance"
	FactPolicyHasAdminVersion StructuralFactType = "policy_has_admin_version"

	// Whether an IAM user has a console password. From and To are both the user.
	FactUserWithLoginProfile    StructuralFactType = "user_with_login_profile"
	FactUserWithoutLoginProfile StructuralFactType = "user_without_login_profile"
)

// StructuralFact is a non-permission relationship between entities.
type StructuralFact struct {
	Type       StructuralFactType `json:"type"`
	From       string             `json:"from"`
	To         string             `json:"to"`
	Confidence float64            `json:"confidence,omitempty"`
	// Conditions of the policy statement behind the fact. All must hold.
	Conditions []Condition `json:"conditions,omitempty"`
}

// ResourcePolicy holds a resource-based IAM policy attached to a specific resource.
type ResourcePolicy struct {
	Resource string      `json:"resource"`
	Policy   interface{} `json:"policy"`
}

// GoalType is the solver goal type.
type GoalType string

const (
	GoalReachAdmin      GoalType = "reach_admin"
	GoalReachPrincipal  GoalType = "reach_principal"
	GoalReachPermission GoalType = "reach_permission"
)

// Goal defines what the solver should look for.
type Goal struct {
	Type     GoalType `json:"type"`
	Attacker string   `json:"attacker"`
	Target   string   `json:"target,omitempty"`
	Action   string   `json:"action,omitempty"`
	Resource string   `json:"resource,omitempty"`
}

// SolverConfig holds optional solver configuration.
type SolverConfig struct {
	SyntheticResourceSlots int    `json:"synthetic_resource_slots,omitempty"`
	StepSemantics          string `json:"step_semantics,omitempty"`
	TimeoutSeconds         int    `json:"timeout_seconds,omitempty"`
	FindAllPaths           bool   `json:"find_all_paths,omitempty"`
	MaxPaths               int    `json:"max_paths,omitempty"`
}
