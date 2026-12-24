package escalation

import (
	"fmt"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

// terraformCodeInterpreterIDTag names the ID of a code interpreter to assume in
// a plan, because AWS assigns the real one.
const terraformCodeInterpreterIDTag = "aurelian:simulated-code-interpreter-id"

// appendTerraformCodeInterpreter reads a planned Bedrock AgentCore code
// interpreter with the role that its sessions run as.
func appendTerraformCodeInterpreter(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, arns map[string]string, opts TerraformPlanOptions) {
	opts, ok := opts.inRegionOf(snapshot, resource, config)
	if !ok {
		return
	}
	id := stringValue(resource.Values, "code_interpreter_id")
	if id == "" {
		tags, _ := resource.Values["tags"].(map[string]any)
		id = stringValue(tags, terraformCodeInterpreterIDTag)
	}
	if id == "" {
		appendTerraformUnknown(snapshot, resource.Address, "code_interpreter_id", "ID is unknown after plan; set the "+terraformCodeInterpreterIDTag+" tag")
		return
	}
	// A plan writes an unset role as null and leaves out an unknown one.
	role := stringValue(resource.Values, "execution_role_arn")
	if _, planned := resource.Values["execution_role_arn"]; !planned {
		var ok bool
		if role, ok = resolveTerraformReference(resource, config, "execution_role_arn", arns); !ok {
			appendTerraformUnknown(snapshot, resource.Address, "execution_role_arn", "role is unknown after plan")
			return
		}
	}
	snapshot.Resources = append(snapshot.Resources, output.AWSResource{
		ResourceType: "AWS::BedrockAgentCore::CodeInterpreter", ResourceID: id, AccountRef: opts.AccountID, Region: opts.Region,
		ARN:        fmt.Sprintf("arn:%s:bedrock-agentcore:%s:%s:code-interpreter-custom/%s", opts.Partition, opts.Region, opts.AccountID, id),
		Properties: map[string]any{"Name": stringValue(resource.Values, "name"), "ExecutionRoleArn": role},
	})
}
