package escalation

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// BuildGroupsByName creates an index of GAAD groups keyed by GroupName for O(1)
// lookup. The GAAD Groups store.Map is keyed by ARN, so looking up by name
// requires a linear scan; callers that resolve user.GroupList entries should
// build this index once and reuse it.
func BuildGroupsByName(gaad *types.AuthorizationAccountDetails) map[string]types.GroupDetail {
	groups := make(map[string]types.GroupDetail)
	gaad.Groups.Range(func(_ string, g types.GroupDetail) bool {
		groups[g.GroupName] = g
		return true
	})
	return groups
}

// unconfirmedServiceTrust marks trust that depends on something that cannot be
// evaluated here: a condition such as aws:SourceAccount, or a role that was not
// collected. Dropping it would hide real paths.
const unconfirmedServiceTrust = 0.5

// serviceTrustConfidence tells how surely a role lets an AWS service assume it:
// 1 without conditions, unconfirmedServiceTrust when an Allow or Deny has a
// condition, and 0 when nothing allows it or an unconditional Deny blocks it.
func serviceTrustConfidence(role types.RoleDetail, service string) float64 {
	if role.AssumeRolePolicyDocument.Statement == nil {
		return unconfirmedServiceTrust
	}
	confidence, conditionallyDenied := 0.0, false
	for _, statement := range *role.AssumeRolePolicyDocument.Statement {
		// "*" stands for the services that call sts:AssumeRole, so not for Cognito.
		if !slices.ContainsFunc(assumingServices(statement), func(s string) bool {
			return s == service || s == "*" && service != identityPoolService
		}) {
			continue
		}
		deny := strings.EqualFold(statement.Effect, "Deny")
		switch {
		case deny && statement.Condition == nil:
			return 0
		case deny:
			conditionallyDenied = true
		case statement.Condition == nil:
			confidence = 1
		default:
			confidence = max(confidence, unconfirmedServiceTrust)
		}
	}
	if conditionallyDenied {
		return min(confidence, unconfirmedServiceTrust)
	}
	return confidence
}

// identityPoolService gives a role to the users of a Cognito identity pool. Unlike
// other services, it is a Federated principal and calls AssumeRoleWithWebIdentity.
const identityPoolService = "cognito-identity.amazonaws.com"

// assumingServices lists the services to which a trust policy statement allows or
// denies the role. Names are in lower case, without the suffix that some have in
// the China partition (ec2.amazonaws.com.cn).
func assumingServices(statement types.PolicyStatement) []string {
	if statement.Principal == nil {
		return nil
	}
	var services []string
	if statement.Principal.Service != nil && coversSTSAction(statement, "sts:AssumeRole") {
		for _, service := range *statement.Principal.Service {
			services = append(services, strings.TrimSuffix(strings.ToLower(service), ".cn"))
		}
	}
	if statement.Principal.Federated != nil && coversSTSAction(statement, "sts:AssumeRoleWithWebIdentity") &&
		slices.ContainsFunc(*statement.Principal.Federated, func(p string) bool { return p == "*" || isIdentityPoolService(p) }) {
		services = append(services, identityPoolService)
	}
	return services
}

// coversSTSAction reports whether the Action or NotAction of a statement covers action.
func coversSTSAction(statement types.PolicyStatement, action string) bool {
	matches := func(pattern string) bool { return iam.MatchesPattern(pattern, action) }
	if statement.Action != nil {
		return slices.ContainsFunc(*statement.Action, matches)
	}
	return statement.NotAction != nil && !slices.ContainsFunc(*statement.NotAction, matches)
}

// isIdentityPoolService also recognizes the names of other partitions, such as
// cognito-identity-us-gov.amazonaws.com and cognito-identity.us-gov-east-1.amazonaws.com.
// For China, AWS documents cognito-identity.cn-north-1.amazonaws.com.cn only as the
// issuer of the tokens, not as a principal of trust policies.
func isIdentityPoolService(principal string) bool {
	name, isService := strings.CutSuffix(strings.TrimSuffix(strings.ToLower(principal), ".cn"), ".amazonaws.com")
	return isService && (name == "cognito-identity" || name == "cognito-identity-us-gov" || strings.HasPrefix(name, "cognito-identity."))
}

// serviceTrustFacts reports the AWS services that may assume a role. Services
// that an unconditional Deny blocks are omitted. A condition that names one
// identity pool makes the trust in Cognito unconfirmed and never rules it out:
// whoever may change the roles of that pool can use the role.
func serviceTrustFacts(role types.RoleDetail) []StructuralFact {
	if role.AssumeRolePolicyDocument.Statement == nil {
		return nil
	}
	var facts []StructuralFact
	seen := make(map[string]bool)
	for _, statement := range *role.AssumeRolePolicyDocument.Statement {
		for _, service := range assumingServices(statement) {
			if seen[service] {
				continue
			}
			seen[service] = true
			if confidence := serviceTrustConfidence(role, service); confidence > 0 {
				facts = append(facts, StructuralFact{Type: FactServiceTrust, From: role.Arn, To: service, Confidence: confidence})
			}
		}
	}
	return facts
}

// isDeletedRole reports whether an unknown role would have to be in the account
// that was read. A resource can keep the ARN of a role that no longer exists.
func isDeletedRole(gaad *types.AuthorizationAccountDetails, roleARN string) bool {
	role, err := arn.Parse(roleARN)
	return err == nil && role.AccountID == gaad.AccountID && gaad.Roles.Len() > 0
}

// appendRuntimeRoleFact links a resource to the role that service runs it with,
// as far as the role trusts that service. The role in a resource's configuration
// is only a reference: AWS gives out no credentials for a role that does not.
func appendRuntimeRoleFact(facts []StructuralFact, gaad *types.AuthorizationAccountDetails, factType StructuralFactType, resourceARN, roleARN, service string) []StructuralFact {
	if roleARN == "" {
		return facts
	}
	confidence := unconfirmedServiceTrust
	if role, ok := gaad.Roles.Get(roleARN); ok {
		confidence = serviceTrustConfidence(role, service)
	} else if isDeletedRole(gaad, roleARN) {
		return facts
	}
	if confidence == 0 {
		return facts
	}
	return append(facts, StructuralFact{Type: factType, From: resourceARN, To: roleARN, Confidence: confidence})
}

// roleARNByNameOrARN resolves a role reference that AWS accepts as a name or an
// ARN. A name without a collected role has no known ARN and gives "".
func roleARNByNameOrARN(gaad *types.AuthorizationAccountDetails, role string) string {
	if role == "" || arn.IsARN(role) {
		return role
	}
	roleARN := ""
	gaad.Roles.Range(func(_ string, r types.RoleDetail) bool {
		if r.RoleName == role {
			roleARN = r.Arn
		}
		return roleARN == ""
	})
	return roleARN
}

// awsResourceTypeToSolver maps Aurelian CloudControl resource types to the
// solver's resource type enum.
var awsResourceTypeToSolver = map[string]ResourceType{
	"AWS::Lambda::Function":                  ResourceTypeLambdaFunction,
	"AWS::EC2::Instance":                     ResourceTypeEC2Instance,
	"AWS::S3::Bucket":                        ResourceTypeS3Bucket,
	"AWS::CodeBuild::Project":                ResourceTypeCodeBuildProject,
	"AWS::ECS::Cluster":                      ResourceTypeECSCluster,
	"AWS::ECS::TaskDefinition":               ResourceTypeECSTask,
	"AWS::SQS::Queue":                        ResourceTypeSQSQueue,
	"AWS::EMR::Cluster":                      ResourceTypeEMRCluster,
	"AWS::SNS::Topic":                        ResourceTypeSNSTopic,
	"AWS::KMS::Key":                          ResourceTypeKMSKey,
	"AWS::Athena::WorkGroup":                 ResourceTypeAthenaWorkgroup,
	"AWS::SageMaker::Space":                  ResourceTypeSageMakerSpace,
	"AWS::Glue::Job":                         ResourceTypeGlueJob,
	"AWS::AppRunner::Service":                ResourceTypeAppRunnerService,
	"AWS::Batch::JobQueue":                   ResourceTypeBatchJobQueue,
	"AWS::BedrockAgentCore::CodeInterpreter": ResourceTypeCodeInterpreter,
	"AWS::BedrockAgentCore::Runtime":         ResourceTypeAgentRuntime,
	"AWS::BedrockAgentCore::RuntimeEndpoint": ResourceTypeAgentRuntimeEndpoint,
	"AWS::CloudFormation::Stack":             ResourceTypeCloudFormationStack,
	"AWS::EC2::LaunchTemplate":               ResourceTypeEC2LaunchTemplate,
	"AWS::Glue::DevEndpoint":                 ResourceTypeGlueDevEndpoint,
	"AWS::SageMaker::NotebookInstance":       ResourceTypeSageMakerNotebookInstance,
	"AWS::DynamoDB::Table":                   ResourceTypeDynamoDBTable,
	"AWS::StepFunctions::StateMachine":       ResourceTypeStateMachine,
}

// ---------------------------------------------------------------------------
// Principals (A.2)
// ---------------------------------------------------------------------------

// CollectPrincipals transforms GAAD principals into model-v1 Principal structs.
func CollectPrincipals(gaad *types.AuthorizationAccountDetails) []Principal {
	var principals []Principal
	groupsByName := BuildGroupsByName(gaad)

	gaad.Users.Range(func(_ string, u types.UserDetail) bool {
		a, _ := arn.Parse(u.Arn)
		principals = append(principals, Principal{
			ARN:     u.Arn,
			Account: a.AccountID,
			Type:    PrincipalTypeUser,
			IsAdmin: isAdminUser(u, gaad, groupsByName),
		})
		return true
	})

	gaad.Roles.Range(func(_ string, r types.RoleDetail) bool {
		a, _ := arn.Parse(r.Arn)
		principals = append(principals, Principal{
			ARN:     r.Arn,
			Account: a.AccountID,
			Type:    PrincipalTypeRole,
			IsAdmin: isAdminRole(r, gaad),
		})
		return true
	})

	gaad.Groups.Range(func(_ string, g types.GroupDetail) bool {
		a, _ := arn.Parse(g.Arn)
		principals = append(principals, Principal{
			ARN:     g.Arn,
			Account: a.AccountID,
			Type:    PrincipalTypeGroup,
			IsAdmin: isAdminGroup(g, gaad),
		})
		return true
	})

	return principals
}

// isAdminRole returns true if the role has admin-level access.
// Conservative: false negatives are acceptable.
func isAdminRole(role types.RoleDetail, gaad *types.AuthorizationAccountDetails) bool {
	return isAdminWithin(collectAllRoleStatements(role, gaad), role.PermissionsBoundary, gaad)
}

// isAdminUser returns true if the user (including group policies) has
// admin-level access.
func isAdminUser(user types.UserDetail, gaad *types.AuthorizationAccountDetails, groupsByName map[string]types.GroupDetail) bool {
	return isAdminWithin(collectAllUserStatements(user, gaad, groupsByName), user.PermissionsBoundary, gaad)
}

// isAdminGroup returns true if the group's own policies grant admin-level access.
func isAdminGroup(group types.GroupDetail, gaad *types.AuthorizationAccountDetails) bool {
	stmts := collectAllGroupStatements(group, gaad)
	return isAdmin(stmts)
}

// actionMatchesPattern returns true if any action in the list matches the
// pattern (case-insensitive). The pattern may be a literal like "sts:AssumeRole"
// or a wildcard like "iam:*". The action list may contain wildcards too (e.g.
// "*" matches everything, "iam:*" matches "iam:*").
func actionMatchesPattern(action *types.DynaString, pattern string) bool {
	if action == nil {
		return false
	}
	pattern = strings.ToLower(pattern)
	for _, a := range *action {
		lower := strings.ToLower(a)
		// "*" covers everything
		if lower == "*" {
			return true
		}
		// "iam:*" covers "iam:*", "iam:CreateUser", etc.
		if strings.HasSuffix(lower, ":*") && strings.HasPrefix(pattern, strings.TrimSuffix(lower, "*")) {
			return true
		}
		// Direct match
		if lower == pattern {
			return true
		}
	}
	return false
}

func resourceMatchesStar(resource *types.DynaString) bool {
	if resource == nil {
		return false
	}
	for _, r := range *resource {
		if r == "*" {
			return true
		}
	}
	return false
}

// collectAllRoleStatements gathers all identity policy statements for a role.
func collectAllRoleStatements(role types.RoleDetail, gaad *types.AuthorizationAccountDetails) []types.PolicyStatement {
	return CollectRawRoleStatements(&role, GAADPolicyResolver(gaad))
}

// collectAllGroupStatements gathers all identity policy statements for a group
// (inline + attached-managed).
func collectAllGroupStatements(group types.GroupDetail, gaad *types.AuthorizationAccountDetails) []types.PolicyStatement {
	return CollectRawGroupStatements(&group, GAADPolicyResolver(gaad))
}

// collectAllUserStatements gathers all identity policy statements for a user,
// including group policies.
func collectAllUserStatements(user types.UserDetail, gaad *types.AuthorizationAccountDetails, groupsByName map[string]types.GroupDetail) []types.PolicyStatement {
	return CollectRawUserStatements(&user, groupsByName, GAADPolicyResolver(gaad))
}

// ---------------------------------------------------------------------------
// Resources (A.3)
// ---------------------------------------------------------------------------

// CollectResources transforms Aurelian AWSResource objects into model-v1
// Resource structs. Only resources with a known solver type mapping are included.
func CollectResources(resources store.Map[output.AWSResource]) []Resource {
	var result []Resource
	resources.Range(func(_ string, r output.AWSResource) bool {
		solverType, ok := awsResourceTypeToSolver[r.ResourceType]
		if !ok {
			return true // skip unknown types
		}
		result = append(result, Resource{
			ARN:     r.ARN,
			Type:    solverType,
			Account: r.AccountRef,
		})
		return true
	})
	return result
}

// ---------------------------------------------------------------------------
// Structural Facts (A.4)
// ---------------------------------------------------------------------------

// CollectStructuralFacts extracts non-permission relationships from GAAD data
// and resources.
func CollectStructuralFacts(gaad *types.AuthorizationAccountDetails, resources store.Map[output.AWSResource]) []StructuralFact {
	facts := deliveryFacts(resources)
	groupsByName := BuildGroupsByName(gaad)

	// SetDefaultPolicyVersion can activate an administrative version that is
	// not in force today.
	gaad.Policies.Range(func(_ string, p types.ManagedPolicyDetail) bool {
		if isCustomerManagedPolicyARN(p.Arn) && hasInactiveAdminVersion(p) {
			facts = append(facts, StructuralFact{Type: FactPolicyHasAdminVersion, From: p.Arn, To: p.Arn, Confidence: 1.0})
		}
		return true
	})

	// Group memberships: user → group
	gaad.Users.Range(func(_ string, u types.UserDetail) bool {
		for _, groupName := range u.GroupList {
			if g, ok := groupsByName[groupName]; ok {
				facts = append(facts, StructuralFact{
					Type:       FactGroupMembership,
					From:       u.Arn,
					To:         g.Arn,
					Confidence: 1.0,
				})
			}
		}
		return true
	})

	// Login profile state: CreateLoginProfile fails for a user that already has a
	// profile. An unknown state gets no fact, so it stays apart from both answers.
	gaad.Users.Range(func(_ string, u types.UserDetail) bool {
		if u.HasLoginProfile == nil {
			return true
		}
		state := FactUserWithoutLoginProfile
		if *u.HasLoginProfile {
			state = FactUserWithLoginProfile
		}
		facts = append(facts, StructuralFact{Type: state, From: u.Arn, To: u.Arn, Confidence: 1.0})
		return true
	})

	// Policy attachments: customer-managed policy ARN → principal ARN.
	// AWS-managed policies cannot be rewritten via CreatePolicyVersion.
	gaad.Users.Range(func(_ string, u types.UserDetail) bool {
		facts = appendPolicyAttachmentFacts(facts, u.Arn, u.AttachedManagedPolicies)
		return true
	})
	gaad.Roles.Range(func(_ string, r types.RoleDetail) bool {
		facts = appendPolicyAttachmentFacts(facts, r.Arn, r.AttachedManagedPolicies)
		return true
	})
	gaad.Groups.Range(func(_ string, g types.GroupDetail) bool {
		facts = appendPolicyAttachmentFacts(facts, g.Arn, g.AttachedManagedPolicies)
		return true
	})

	// Trust relationships: from role being assumed → to principal trusted to assume it
	gaad.Roles.Range(func(_ string, r types.RoleDetail) bool {
		facts = append(facts, serviceTrustFacts(r)...)
		facts = append(facts, unrepresentedTrustFacts(r)...)
		if r.AssumeRolePolicyDocument.Statement == nil {
			return true
		}
		for _, stmt := range *r.AssumeRolePolicyDocument.Statement {
			if !strings.EqualFold(stmt.Effect, "Allow") {
				continue
			}
			// Per-statement scope: dedup within a statement only (ExtractPrincipals
			// returns "*" 4 times). Cross-statement duplicates are kept because each
			// statement has its own Effect/Condition context.
			seen := make(map[string]bool)
			for _, p := range stmt.ExtractPrincipals() {
				if p == "" || seen[p] {
					continue
				}
				if p != "*" && !arn.IsARN(p) {
					continue
				}
				seen[p] = true
				facts = append(facts, StructuralFact{
					Type:       FactTrustRelationship,
					From:       r.Arn,
					To:         p,
					Confidence: 1.0,
				})
			}
		}
		return true
	})

	// Instance profiles: build IP ARN → role ARN(s) index from GAAD, then
	// resolve EC2 instances through to their roles. Per spec section 3.5,
	// from = EC2 instance ARN, to = IAM role ARN.
	ipToRoles := make(map[string][]string)
	ipNameToARN := make(map[string]string)
	gaad.Roles.Range(func(_ string, r types.RoleDetail) bool {
		for _, ip := range r.InstanceProfileList {
			for _, ipr := range ip.Roles {
				ipToRoles[ip.Arn] = append(ipToRoles[ip.Arn], ipr.Arn)
			}
			// Also index by instance profile name for CloudControl lookups
			// where the property may be a name or ID rather than a full ARN.
			ipNameToARN[ip.InstanceProfileName] = ip.Arn
		}
		return true
	})
	for name, profileARN := range ipNameToARN {
		ipToRoles[name] = append([]string(nil), ipToRoles[profileARN]...)
	}

	// Roles that resources run with: from resource properties.
	resources.Range(func(_ string, r output.AWSResource) bool {
		facts = appendGlueJobTriggerFact(facts, r)
		switch r.ResourceType {
		case "AWS::CodeDeploy::DeploymentGroup":
			confidence := codeDeployTargetConfidence(r)
			for _, instanceARN := range extractStrings(r, "TargetInstances") {
				facts = append(facts, StructuralFact{Type: FactCodeDeployTarget, From: r.ARN, To: instanceARN, Confidence: confidence})
			}
			for _, instanceARN := range extractStrings(r, "TargetInstancesNotRunning") {
				// It must be started first, and may never be.
				facts = append(facts, StructuralFact{Type: FactCodeDeployTarget, From: r.ARN, To: instanceARN, Confidence: 0.5})
			}
		case "AWS::Lambda::Function":
			if roleARN, ok := extractProperty(r, "Role"); ok {
				facts = appendRuntimeRoleFact(facts, gaad, FactLambdaExecutionRole, r.ARN, roleARN, "lambda.amazonaws.com")
			}
		case "AWS::BedrockAgentCore::RuntimeEndpoint":
			if runtimeARN, _ := extractProperty(r, "AgentRuntimeArn"); runtimeARN != "" {
				facts = append(facts, StructuralFact{Type: FactBedrockRuntimeEndpoint, From: runtimeARN, To: r.ARN, Confidence: 1.0})
			}
		case "AWS::BedrockAgentCore::Runtime":
			// A runtime that takes JWTs refuses IAM requests, and AWS refuses all
			// requests to a runtime without MMDSv2.
			if r.Properties["InboundAuth"] == "JWT" || r.Properties["RequireMMDSV2"] == false {
				return true
			}
			roleARN, _ := extractProperty(r, "RoleArn")
			facts = appendRuntimeRoleFact(facts, gaad, FactBedrockRuntimeRole, r.ARN, roleARN, "bedrock-agentcore.amazonaws.com")
		case "AWS::CodeBuild::Project":
			if roleARN, ok := extractProperty(r, "ServiceRole"); ok {
				facts = appendRuntimeRoleFact(facts, gaad, FactCodeBuildServiceRole, r.ARN, roleARN, "codebuild.amazonaws.com")
			}
		case "AWS::ECS::Task":
			roleARN, _ := extractProperty(r, "TaskRoleArn")
			facts = appendRuntimeRoleFact(facts, gaad, FactECSExecTaskRole, r.ARN, roleARN, "ecs-tasks.amazonaws.com")
			if clusterARN, _ := extractProperty(r, "ClusterArn"); clusterARN != "" {
				facts = append(facts, StructuralFact{Type: FactECSTaskCluster, From: r.ARN, To: clusterARN, Confidence: 1.0})
			}
		case "AWS::EC2::Instance":
			if profileRef, ok := extractProperty(r, "IamInstanceProfile"); ok {
				// Resolve instance profile → role(s) via the GAAD index.
				if roles, found := ipToRoles[profileRef]; found {
					for _, roleARN := range roles {
						facts = appendRuntimeRoleFact(facts, gaad, FactInstanceProfile, r.ARN, roleARN, "ec2.amazonaws.com")
						facts = appendManagedInstanceFact(facts, gaad, r, roleARN)
					}
				}
			}
		case "AWS::CloudFormation::Stack":
			if status, _ := extractProperty(r, "StackStatus"); updatableStackStatuses[status] {
				roleARN, _ := extractProperty(r, "RoleARN")
				facts = appendRuntimeRoleFact(facts, gaad, FactCloudFormationStackRole, r.ARN, roleARN, "cloudformation.amazonaws.com")
			}
		case "AWS::ECS::TaskDefinition":
			if roleARN, ok := extractProperty(r, "TaskRoleArn"); ok {
				facts = appendRuntimeRoleFact(facts, gaad, FactECSTaskRole, r.ARN, roleARN, "ecs-tasks.amazonaws.com")
			}
		case "AWS::AppRunner::Service":
			roleARN, _ := extractProperty(r, "InstanceRoleArn")
			facts = appendRuntimeRoleFact(facts, gaad, FactAppRunnerServiceRole, r.ARN, roleARN, "tasks.apprunner.amazonaws.com")
		case "AWS::Athena::WorkGroup":
			// Only Spark sessions run code as the role; SQL queries do not.
			engine, _ := extractProperty(r, "EngineVersion")
			if engine != "" && !strings.Contains(engine, "Spark") {
				return true
			}
			facts = appendSparkConnectFact(facts, r, engine)
			roleARN, _ := extractProperty(r, "ExecutionRole")
			facts = appendRuntimeRoleFact(facts, gaad, FactAthenaWorkgroupRole, r.ARN, roleARN, "athena.amazonaws.com")
		case "AWS::EC2::LaunchTemplate":
			latest, _ := extractProperty(r, "GroupLatestInstanceProfile")
			for _, roleARN := range ipToRoles[latest] {
				facts = appendRuntimeRoleFact(facts, gaad, FactLaunchTemplateLatestRole, r.ARN, roleARN, "ec2.amazonaws.com")
			}
			defaultRef, _ := extractProperty(r, "GroupDefaultInstanceProfile")
			for _, roleARN := range ipToRoles[defaultRef] {
				facts = appendRuntimeRoleFact(facts, gaad, FactLaunchTemplateDefaultRole, r.ARN, roleARN, "ec2.amazonaws.com")
			}
		case "AWS::SageMaker::Space":
			roleARN, _ := extractProperty(r, "ExecutionRole")
			if roleARN == "" {
				roleARN, _ = extractProperty(r, "ExecutionRoleArn")
			}
			for _, fact := range appendRuntimeRoleFact(nil, gaad, FactSageMakerSpaceRole, r.ARN, roleARN, "sagemaker.amazonaws.com") {
				fact.Confidence = min(fact.Confidence, spaceRoleConfidence(r))
				facts = append(facts, fact)
			}
		case "AWS::SageMaker::NotebookInstance":
			roleARN, _ := extractProperty(r, "RoleArn")
			facts = appendRuntimeRoleFact(facts, gaad, FactSageMakerNotebookRole, r.ARN, roleARN, "sagemaker.amazonaws.com")
			// AWS returns the configuration by name. It is in the notebook's account and region.
			config, _ := extractProperty(r, "NotebookInstanceLifecycleConfigName")
			if target, err := arn.Parse(r.ARN); err == nil && config != "" {
				target.Resource = "notebook-instance-lifecycle-config/" + config
				facts = append(facts, StructuralFact{
					Type:       FactSageMakerNotebookLifecycleConfig,
					From:       r.ARN,
					To:         target.String(),
					Confidence: 1.0,
				})
			}
		case "AWS::Glue::DevEndpoint":
			roleARN, _ := extractProperty(r, "RoleArn")
			facts = appendRuntimeRoleFact(facts, gaad, FactGlueEndpointRole, r.ARN, roleARN, "glue.amazonaws.com")
		case "AWS::EMR::Cluster":
			facts = appendEMRFacts(facts, gaad, r, ipToRoles)
		case "AWS::Glue::Job":
			role, _ := extractProperty(r, "Role")
			facts = appendRuntimeRoleFact(facts, gaad, FactGlueJobRole, r.ARN, roleARNByNameOrARN(gaad, role), "glue.amazonaws.com")
		case "AWS::BedrockAgentCore::CodeInterpreter":
			roleARN, _ := extractProperty(r, "ExecutionRoleArn")
			facts = appendRuntimeRoleFact(facts, gaad, FactBedrockInterpreterRole, r.ARN, roleARN, "bedrock-agentcore.amazonaws.com")
		case "AWS::StepFunctions::StateMachine":
			roleARN, _ := extractProperty(r, "RoleArn")
			facts = appendRuntimeRoleFact(facts, gaad, FactStepFunctionsStateMachineRole, r.ARN, roleARN, "states.amazonaws.com")
		}
		return true
	})

	return facts
}

// ssmAgentActions are the calls the SSM agent makes to register an instance and
// to receive commands. AWS supports only "*" as their resource.
var ssmAgentActions = []string{
	"ssm:UpdateInstanceInformation",
	"ssmmessages:CreateControlChannel",
	"ssmmessages:CreateDataChannel",
	"ssmmessages:OpenControlChannel",
	"ssmmessages:OpenDataChannel",
}

// lostConnectionConfidence scales the fact of a managed node whose agent does not
// answer. A command waits for the agent, but expires if it does not come back.
const lostConnectionConfidence = 0.5

// appendManagedInstanceFact emits ssm_managed_instance if Systems Manager manages
// the instance. Whether the role trusts EC2 is part of the instance_profile fact.
// If nobody asked Systems Manager, as for a Terraform plan, the role decides.
func appendManagedInstanceFact(facts []StructuralFact, gaad *types.AuthorizationAccountDetails, instance output.AWSResource, roleARN string) []StructuralFact {
	status, collected := instance.Properties["SSMPingStatus"]
	if !collected {
		role, ok := gaad.Roles.Get(roleARN)
		if registers, _ := canRegisterWithSSM(role, gaad); !ok || !registers {
			return facts
		}
		return appendRuntimeRoleFact(facts, gaad, FactSSMManagedInstance, instance.ARN, roleARN, "ec2.amazonaws.com")
	}
	fact := StructuralFact{Type: FactSSMManagedInstance, From: instance.ARN, To: roleARN}
	switch status {
	case "Online":
		fact.Confidence = 1
	case "ConnectionLost":
		fact.Confidence = lostConnectionConfidence
	default:
		return facts
	}
	return append(facts, fact)
}

// managedNodesKnown reports whether the roles of all instances show if Systems
// Manager can manage them. An instance without a profile counts as not managed,
// although Default Host Management Configuration could manage it.
func managedNodesKnown(gaad *types.AuthorizationAccountDetails, resources []output.AWSResource) bool {
	for _, r := range resources {
		profile, _ := extractProperty(r, "IamInstanceProfile")
		if r.ResourceType != "AWS::EC2::Instance" || profile == "" {
			continue
		}
		known := false
		gaad.Roles.Range(func(_ string, role types.RoleDetail) bool {
			if slices.ContainsFunc(role.InstanceProfileList, func(p types.InstanceProfile) bool {
				return p.Arn == profile || p.InstanceProfileName == profile
			}) {
				_, known = canRegisterWithSSM(role, gaad)
				return false
			}
			return true
		})
		if !known {
			return false
		}
	}
	return true
}

// canRegisterWithSSM reports whether an instance that runs as role can become
// an SSM managed node. It shows that the role allows it, not that an agent is
// running. A permissions boundary counts like it does for any other request.
// known is false if that depends on a condition or on a resource pattern.
func canRegisterWithSSM(role types.RoleDetail, gaad *types.AuthorizationAccountDetails) (registers, known bool) {
	identity := collectAllRoleStatements(role, gaad)
	boundary := gaad.ResolveManagedPolicyStatements(role.PermissionsBoundary.PolicyArn)
	known = true
	for _, action := range ssmAgentActions {
		allowed, certain := allowsOnAnyResource(identity, action)
		if boundary != nil && (allowed || !certain) {
			if inBoundary, boundaryCertain := allowsOnAnyResource(*boundary, action); !inBoundary {
				allowed, certain = false, boundaryCertain
			}
		}
		if !allowed && certain {
			return false, true
		}
		known = known && certain
	}
	return known, known // no action is surely refused, so it registers if all are certain
}

// allowsOnAnyResource reports whether stmts allow action on "*". certain is false
// if that depends on a condition or on a resource pattern; allowed is then false.
func allowsOnAnyResource(stmts []types.PolicyStatement, action string) (allowed, certain bool) {
	matches := func(patterns *types.DynaString) bool {
		return patterns != nil && slices.ContainsFunc(*patterns, func(a string) bool { return iam.MatchesPattern(a, action) })
	}
	maybeAllowed, maybeDenied := false, false
	for _, stmt := range stmts {
		if !matches(stmt.Action) && (stmt.NotAction == nil || matches(stmt.NotAction)) {
			continue
		}
		plain := stmt.Condition == nil && resourceMatchesStar(stmt.Resource)
		switch deny := strings.EqualFold(stmt.Effect, "Deny"); {
		case deny && plain:
			return false, true
		case deny:
			maybeDenied = true
		case plain:
			allowed = true
		default:
			maybeAllowed = true
		}
	}
	if maybeDenied && (allowed || maybeAllowed) {
		return false, false
	}
	return allowed, allowed || !maybeAllowed
}

func hasInactiveAdminVersion(policy types.ManagedPolicyDetail) bool {
	for _, version := range policy.PolicyVersionList {
		if !version.IsDefaultVersion && version.Document.Statement != nil && isAdmin(*version.Document.Statement) {
			return true
		}
	}
	return false
}

// appendPolicyAttachmentFacts emits policy_attachment facts for customer-managed
// IAM policies attached to a principal. from = policy ARN, to = principal ARN.
func appendPolicyAttachmentFacts(facts []StructuralFact, principalARN string, attached []types.ManagedPolicy) []StructuralFact {
	for _, mp := range attached {
		if !isCustomerManagedPolicyARN(mp.PolicyArn) {
			continue
		}
		facts = append(facts, StructuralFact{
			Type:       FactPolicyAttachment,
			From:       mp.PolicyArn,
			To:         principalARN,
			Confidence: 1.0,
		})
	}
	return facts
}

// isCustomerManagedPolicyARN reports whether policyARN is a rewriteable IAM
// managed policy. Empty ARNs, non-IAM/non-policy ARNs, and AWS-managed
// policies (account "aws") are rejected. Uses proper ARN parsing to avoid
// false positives from substring matching.
func isCustomerManagedPolicyARN(policyARN string) bool {
	parsed, err := arn.Parse(policyARN)
	if err != nil {
		return false
	}
	if parsed.Service != "iam" {
		return false
	}
	if parsed.AccountID == "aws" {
		return false
	}
	return strings.HasPrefix(parsed.Resource, "policy/")
}

// updatableStackStatuses are the statuses in which CloudFormation accepts an
// update. An update can also resume a failed create or update, see
// https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stack-failure-options.html
var updatableStackStatuses = map[string]bool{
	"CREATE_COMPLETE":          true,
	"CREATE_FAILED":            true,
	"IMPORT_COMPLETE":          true,
	"IMPORT_ROLLBACK_COMPLETE": true,
	"UPDATE_COMPLETE":          true,
	"UPDATE_FAILED":            true,
	"UPDATE_ROLLBACK_COMPLETE": true,
}

// extractProperty returns a string property from an AWSResource's Properties map.
func extractProperty(r output.AWSResource, key string) (string, bool) {
	if r.Properties == nil {
		return "", false
	}
	v, ok := r.Properties[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// appendGlueJobTriggerFact states whether an activated trigger surely starts a
// Glue job, or surely does not. Otherwise the job gets no fact.
func appendGlueJobTriggerFact(facts []StructuralFact, r output.AWSResource) []StructuralFact {
	active, known := r.Properties["HasActiveTrigger"].(bool)
	if r.ResourceType != "AWS::Glue::Job" || !known {
		return facts
	}
	factType := FactGlueJobWithoutActiveTrigger
	if active {
		factType = FactGlueJobWithActiveTrigger
	}
	return append(facts, StructuralFact{Type: factType, From: r.ARN, To: r.ARN, Confidence: 1.0})
}

// extractStrings reads a list property. It is []any after a JSON round trip.
func extractStrings(r output.AWSResource, key string) []string {
	switch values := r.Properties[key].(type) {
	case []string:
		return values
	case []any:
		var result []string
		for _, value := range values {
			if s, ok := value.(string); ok {
				result = append(result, s)
			}
		}
		return result
	}
	return nil
}

// ---------------------------------------------------------------------------
// Resource Policies (pass-through)
// ---------------------------------------------------------------------------

// CollectResourcePolicies extracts resource-based policies from collected
// resources that have them.
func CollectResourcePolicies(resources store.Map[output.AWSResource]) []ResourcePolicy {
	var policies []ResourcePolicy
	resources.Range(func(_ string, r output.AWSResource) bool {
		if r.ResourcePolicy != nil && r.ARN != "" {
			policies = append(policies, ResourcePolicy{
				Resource: r.ARN,
				Policy:   r.ResourcePolicy,
			})
		}
		return true
	})
	return policies
}

// ---------------------------------------------------------------------------
// Collection Coverage (A.6)
// ---------------------------------------------------------------------------

// CoverageTracker tracks which data sources were attempted and any errors.
// Coverage semantics: true = attempted (even if zero results), false/absent =
// not attempted. Errors record partial failures.
type CoverageTracker struct {
	partialScan bool

	coverage CollectionCoverage
	errors   []CollectionError
}

// NewCoverageTracker returns a new tracker with all flags set to false.
func NewCoverageTracker() *CoverageTracker {
	return &CoverageTracker{}
}

// MarkIAMGAAD marks IAM GAAD as attempted.
func (ct *CoverageTracker) MarkIAMGAAD() { ct.coverage.IAMGAAD = true }

// SourceSSMManagedInstances is the source of errors about SSM managed nodes.
const SourceSSMManagedInstances = "ssm_managed_instances"

// MarkSSMManagedInstances marks the list of SSM managed nodes as attempted.
func (ct *CoverageTracker) MarkSSMManagedInstances() { ct.coverage.SSMManagedInstances = true }

// MarkAttempted marks a resource type as attempted. Call this for every type
// the enumerator tried, regardless of whether it found results.
func (ct *CoverageTracker) MarkAttempted(resourceType string) {
	switch resourceType {
	case "AWS::Lambda::Function":
		ct.coverage.LambdaExecutionRoles = true
		ct.coverage.LambdaResourcePolicies = true
	case "AWS::EC2::Instance":
		ct.coverage.EC2InstanceProfiles = true
	case "AWS::CodeBuild::Project":
		ct.coverage.CodeBuildServiceRoles = true
	case "AWS::ECS::TaskDefinition":
		ct.coverage.ECSTaskRoles = true
	case "AWS::S3::Bucket":
		ct.coverage.S3BucketPolicies = true
	case "AWS::SQS::Queue":
		ct.coverage.SQSQueuePolicies = true
	case "AWS::SNS::Topic":
		ct.coverage.SNSTopicPolicies = true
	case "AWS::KMS::Key":
		ct.coverage.KMSKeyPolicies = true
	case "AWS::DynamoDB::Table":
		ct.coverage.DynamoDBTablePolicies = true
	case "AWS::SecretsManager::Secret":
		ct.coverage.SecretPolicies = true
	case "AWS::BedrockAgentCore::Runtime":
		ct.coverage.AgentRuntimePolicies = true
	}
}

// RecordError records a collection failure for a data source.
func (ct *CoverageTracker) RecordError(source, errMsg string, regions ...string) {
	ct.errors = append(ct.errors, CollectionError{
		Source:  source,
		Error:   errMsg,
		Regions: regions,
	})
}

// policySources maps each resource type to the source of errors about its
// resource policies. Other types are their own source.
var policySources = map[string]string{
	"AWS::S3::Bucket":                "s3_bucket_policies",
	"AWS::Lambda::Function":          "lambda_resource_policies",
	"AWS::SQS::Queue":                "sqs_queue_policies",
	"AWS::SNS::Topic":                "sns_topic_policies",
	"AWS::EFS::FileSystem":           "efs_file_system_policies",
	"AWS::OpenSearchService::Domain": "opensearch_domain_policies",
	"AWS::Elasticsearch::Domain":     "elasticsearch_domain_policies",
	"AWS::DynamoDB::Table":           "dynamodb_table_policies",
	"AWS::SecretsManager::Secret":    "secretsmanager_secret_policies",

	"AWS::BedrockAgentCore::Runtime":         "bedrock_agentcore_runtime_policies",
	"AWS::BedrockAgentCore::RuntimeEndpoint": "bedrock_agentcore_runtime_policies",
}

// RecordUnreadPolicy records that the resource policy of a resource could not be
// read. Without it, the resource looks as if it had no policy.
func (ct *CoverageTracker) RecordUnreadPolicy(resource output.AWSResource, err error) {
	id := resource.ARN
	if id == "" {
		id = resource.ResourceID
	}
	ct.RecordError(cmp.Or(policySources[resource.ResourceType], resource.ResourceType), fmt.Sprintf("%s: %v", id, err), resource.Region)
}

// globalCoverageFlags names, by JSON name, the coverage flags of sources that AWS
// serves once per account. A scan of a few regions reads them completely. A flag
// that is not listed counts as regional. S3 is regional here, because the buckets
// are listed per scanned region.
var globalCoverageFlags = []string{
	"iam_gaad", // iam:GetAccountAuthorizationDetails
}

// MarkPartialScan records that the scan may have left out regions of the account.
// Build then reports only the flags in globalCoverageFlags, whatever was marked: a
// flag for a regional source would hide that data of the other regions is missing.
func (ct *CoverageTracker) MarkPartialScan() { ct.partialScan = true }

// Build returns the current coverage state.
func (ct *CoverageTracker) Build() *CollectionCoverage {
	if !ct.partialScan {
		return &ct.coverage
	}
	reported := ct.coverage
	flags := reflect.ValueOf(&reported).Elem()
	for i := range flags.NumField() {
		if !slices.Contains(globalCoverageFlags, coverageFlagName(flags.Type().Field(i))) {
			flags.Field(i).SetZero()
		}
	}
	return &reported
}

func coverageFlagName(field reflect.StructField) string {
	name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
	return name
}

// Errors returns any collection errors recorded.
func (ct *CoverageTracker) Errors() []CollectionError {
	return ct.errors
}
