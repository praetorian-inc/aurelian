package output

import "github.com/praetorian-inc/aurelian/pkg/model"

// AWSIAMRelationship represents an allowed permission edge:
// a principal that can perform an action on a resource.
type AWSIAMRelationship struct {
	model.BaseAurelianModel

	Principal AWSIAMResource `json:"principal"`
	Resource  AWSResource    `json:"resource"`
	Action    string         `json:"action"`

	// UnreadBoundary is the ARN of the principal's permissions boundary if its
	// content was not read. The boundary may still deny the action.
	UnreadBoundary string `json:"unread_boundary,omitempty"`
}
