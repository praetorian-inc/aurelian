package recon

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/escalation"
	"github.com/stretchr/testify/assert"
)

func TestRecordSkippedCalls(t *testing.T) {
	coverage := escalation.NewCoverageTracker()
	recordSkippedCalls(coverage, []enumeration.SkippedOp{
		{Service: "ec2", Operation: "DescribeInstances", Region: "us-east-1", ErrorCode: "UnauthorizedOperation"},
		{Service: "ec2", Operation: "DescribeInstances", Region: "eu-west-1", ErrorCode: "UnauthorizedOperation"},
		{Service: "ec2", Operation: "DescribeInstances", Region: "us-east-1", ErrorCode: "UnauthorizedOperation"},
		{Service: "ec2", Operation: "DescribeInstances", Region: "eu-west-1", ErrorCode: "OptInRequired"},
		{Service: "cloudcontrol", Operation: "ListResources", ResourceType: "AWS::SNS::Topic", Region: "us-east-1", ErrorCode: "AccessDeniedException"},
		{Service: "s3", Operation: "List", ResourceType: "AWS::S3::Bucket", ErrorCode: "AccessDenied"},
		{Service: "lambda", Operation: "ListFunctions", Region: "us-east-1", ErrorCode: "AccessDeniedException"},
		{Service: "codebuild", Operation: "BatchGetProjects", Region: "us-east-1", ErrorCode: "AccessDeniedException"},
		{Service: "ecs", Operation: "DescribeTaskDefinition", Region: "us-east-1", ErrorCode: "AccessDeniedException"},
		{Service: "apprunner", Operation: "DescribeService", Region: "us-east-1", ErrorCode: "AccessDeniedException"},
		{Service: "autoscaling", Operation: "DescribeAutoScalingGroups", Region: "us-east-1", ErrorCode: "AccessDenied"},
		{Service: "ec2", Operation: "DescribeLaunchTemplateVersions", Region: "us-east-1", ErrorCode: "UnauthorizedOperation"},
		{Service: "batch", Operation: "DescribeJobDefinitions", Region: "us-east-1", ErrorCode: "AccessDeniedException"},
		{Service: "batch", Operation: "DescribeJobQueues", Region: "us-east-1", ErrorCode: "AccessDeniedException"}, // names no role
		{Service: "stepfunctions", Operation: "DescribeStateMachine", Region: "us-east-1", ErrorCode: "AccessDeniedException"},
		{Service: "stepfunctions", Operation: "ListExecutions", Region: "us-east-1", ErrorCode: "AccessDeniedException"}, // only for the date
		{Service: "bedrock-agentcore", Operation: "ListAgentRuntimeEndpoints", Region: "us-east-1", ErrorCode: "AccessDeniedException"},
		// These types have no coverage flag, so the flag of another type stays as it is.
		{Service: "athena", Operation: "ListWorkGroups", Region: "us-east-1", ErrorCode: "AccessDeniedException"},
		{Service: "ec2", Operation: "DescribeInstances", ResourceType: "AWS::CodeDeploy::DeploymentGroup", Region: "us-west-2", ErrorCode: "UnauthorizedOperation"},
		// These would fail in every account, so they are not reported.
		{Service: "cloudcontrol", Operation: "ListResources", ResourceType: "AWS::Elasticsearch::Domain", Region: "us-east-1", ErrorCode: "UnsupportedActionException"},
		{Service: "apprunner", Operation: "ListServices", Region: "eu-west-1", ErrorCode: "RegionUnsupported"},
		{Service: "cloudcontrol", Operation: "ListResources", ResourceType: "AWS::SageMaker::Space", Region: "eu-west-1", ErrorCode: "TypeNotFoundException"},
	})
	assert.Equal(t, []escalation.CollectionError{
		{Source: "AWS::CodeDeploy::DeploymentGroup", Error: "ec2:DescribeInstances: UnauthorizedOperation", Regions: []string{"us-west-2"}},
		{Source: "apprunner_services", Error: "apprunner:DescribeService: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "athena:ListWorkGroups", Error: "athena:ListWorkGroups: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "batch:DescribeJobQueues", Error: "batch:DescribeJobQueues: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "batch_job_definitions", Error: "batch:DescribeJobDefinitions: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "bedrock_agentcore_runtime_policies", Error: "bedrock-agentcore:ListAgentRuntimeEndpoints: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "codebuild_service_roles", Error: "codebuild:BatchGetProjects: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "ec2_instance_profiles", Error: "ec2:DescribeInstances: OptInRequired", Regions: []string{"eu-west-1"}},
		{Source: "ec2_instance_profiles", Error: "ec2:DescribeInstances: UnauthorizedOperation", Regions: []string{"eu-west-1", "us-east-1"}},
		{Source: "ecs_task_roles", Error: "ecs:DescribeTaskDefinition: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "lambda_execution_roles", Error: "lambda:ListFunctions: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "lambda_resource_policies", Error: "lambda:ListFunctions: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "launch_templates", Error: "autoscaling:DescribeAutoScalingGroups: AccessDenied", Regions: []string{"us-east-1"}},
		{Source: "launch_templates", Error: "ec2:DescribeLaunchTemplateVersions: UnauthorizedOperation", Regions: []string{"us-east-1"}},
		{Source: "s3_bucket_policies", Error: "s3:List: AccessDenied", Regions: []string{}},
		{Source: "sns_topic_policies", Error: "cloudcontrol:ListResources: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "stepfunctions:ListExecutions", Error: "stepfunctions:ListExecutions: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "stepfunctions_state_machines", Error: "stepfunctions:DescribeStateMachine: AccessDeniedException", Regions: []string{"us-east-1"}},
	}, coverage.Errors())
}
