package types

import (
	"cmp"
	"encoding/json"
)

// InlinePolicy represents an inline policy attached to an IAM principal
// (user, role, or group) in a GAAD report.
type InlinePolicy struct {
	PolicyName     string `json:"PolicyName"`
	PolicyDocument Policy `json:"PolicyDocument"`
}

// ManagedPolicy represents a managed policy attachment reference.
type ManagedPolicy struct {
	PolicyName string `json:"PolicyName"`
	PolicyArn  string `json:"PolicyArn"`
}

// UnmarshalJSON also reads the policy of a permissions boundary. AWS calls its ARN
// PermissionsBoundaryArn there, while a file of Aurelian has PolicyArn.
func (p *ManagedPolicy) UnmarshalJSON(data []byte) error {
	type plain ManagedPolicy
	var policy struct {
		plain
		PermissionsBoundaryArn string
	}
	if err := json.Unmarshal(data, &policy); err != nil {
		return err
	}
	*p = ManagedPolicy(policy.plain)
	p.PolicyArn = cmp.Or(p.PolicyArn, policy.PermissionsBoundaryArn)
	return nil
}

// InstanceProfile represents an IAM instance profile from a GAAD report.
type InstanceProfile struct {
	Path                string                `json:"Path"`
	InstanceProfileName string                `json:"InstanceProfileName"`
	InstanceProfileId   string                `json:"InstanceProfileId"`
	Arn                 string                `json:"Arn"`
	CreateDate          string                `json:"CreateDate"`
	Roles               []InstanceProfileRole `json:"Roles"`
}

// InstanceProfileRole represents a role associated with an instance profile.
type InstanceProfileRole struct {
	Path                     string `json:"Path"`
	RoleName                 string `json:"RoleName"`
	RoleId                   string `json:"RoleId"`
	Arn                      string `json:"Arn"`
	CreateDate               string `json:"CreateDate"`
	AssumeRolePolicyDocument Policy `json:"AssumeRolePolicyDocument"`
}

// PolicyVersion represents a policy version entry in a GAAD report.
type PolicyVersion struct {
	VersionId        string `json:"VersionId"`
	IsDefaultVersion bool   `json:"IsDefaultVersion"`
	CreateDate       string `json:"CreateDate"`
	Document         Policy `json:"Document"`
}

// Tag represents an IAM resource tag.
type Tag struct {
	Key   string `json:"Key"`
	Value string `json:"Value"`
}
