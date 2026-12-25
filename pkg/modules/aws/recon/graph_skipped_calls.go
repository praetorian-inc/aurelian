package recon

import (
	"cmp"
	"maps"
	"slices"

	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/escalation"
)

// notOffered are the errors for a service that does not exist in the region, and
// for a type that Cloud Control does not have or cannot list. No permission
// would change them, so they say nothing about the account.
var notOffered = []string{"RegionUnsupported", "TypeNotFoundException", "UnsupportedActionException"}

// typeOfCall names the resource type that a call reads, for the types with a
// coverage flag. A call for another type has the type in its SkippedOp.
var typeOfCall = map[string]string{
	"lambda:ListFunctions":                  "AWS::Lambda::Function",
	"ec2:DescribeInstances":                 "AWS::EC2::Instance",
	"codebuild:ListProjects":                "AWS::CodeBuild::Project",
	"codebuild:BatchGetProjects":            "AWS::CodeBuild::Project",
	"ecs:ListTaskDefinitions":               "AWS::ECS::TaskDefinition",
	"ecs:DescribeTaskDefinition":            "AWS::ECS::TaskDefinition",
	"s3:ListBuckets":                        "AWS::S3::Bucket",
	"cloudformation:DescribeStacks":         "AWS::CloudFormation::Stack",
	"apprunner:ListServices":                "AWS::AppRunner::Service",
	"apprunner:DescribeService":             "AWS::AppRunner::Service",
	"ec2:DescribeLaunchTemplates":           "AWS::EC2::LaunchTemplate",
	"ec2:DescribeLaunchTemplateVersions":    "AWS::EC2::LaunchTemplate",
	"autoscaling:DescribeAutoScalingGroups": "AWS::EC2::LaunchTemplate",
	"stepfunctions:ListStateMachines":       "AWS::StepFunctions::StateMachine",
	"stepfunctions:DescribeStateMachine":    "AWS::StepFunctions::StateMachine",
	"batch:DescribeJobDefinitions":          "AWS::Batch::JobDefinition",

	"bedrock-agentcore:ListAgentRuntimes":         "AWS::BedrockAgentCore::Runtime",
	"bedrock-agentcore:GetAgentRuntime":           "AWS::BedrockAgentCore::Runtime",
	"bedrock-agentcore:ListAgentRuntimeEndpoints": "AWS::BedrockAgentCore::Runtime",
}

// recordSkippedCalls reports the calls that were denied or failed during
// enumeration. Without them, the resources they should have listed look as if
// they did not exist. The regions with the same error share one entry. The source
// is the coverage flag, which would otherwise say that everything was read.
func recordSkippedCalls(coverage *escalation.CoverageTracker, ops []enumeration.SkippedOp) {
	type failure struct{ source, err string }
	regions := map[failure][]string{}
	for _, op := range ops {
		if slices.Contains(notOffered, op.ErrorCode) {
			continue
		}
		call := op.Service + ":" + op.Operation
		if call == "ssm:DescribeInstanceInformation" {
			continue // markManagedNodes reports it
		}
		resourceType := cmp.Or(op.ResourceType, typeOfCall[call])
		sources := escalation.CoverageFlags(resourceType)
		if len(sources) == 0 {
			sources = []string{cmp.Or(op.ResourceType, call)}
		}
		for _, source := range sources {
			key := failure{source, call + ": " + op.ErrorCode}
			regions[key] = append(regions[key], op.Region)
		}
	}
	byName := func(a, b failure) int {
		return cmp.Or(cmp.Compare(a.source, b.source), cmp.Compare(a.err, b.err))
	}
	for _, key := range slices.SortedFunc(maps.Keys(regions), byName) {
		affected := slices.DeleteFunc(regions[key], func(region string) bool { return region == "" })
		slices.Sort(affected)
		coverage.RecordError(key.source, key.err, slices.Compact(affected)...)
	}
}
