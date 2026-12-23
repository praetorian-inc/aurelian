package enumeration

import (
	codedeploytypes "github.com/aws/aws-sdk-go-v2/service/codedeploy/types"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

// DeploysTo reports whether a deployment group selects an instance with these
// tags. Terraform plans use the same rules as live accounts.
func DeploysTo(group codedeploytypes.DeploymentGroupInfo, tags []ec2types.Tag) bool {
	return deploysTo(group, tags)
}
