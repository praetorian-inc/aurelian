package orgpolicies

import (
	"slices"

	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// PolicySummaryRef replaces awstypes.PolicySummary to avoid pulling AWS SDK
// into the types package. Field names match AWS SDK for JSON serialization.
type PolicySummaryRef struct {
	Arn         *string
	AwsManaged  *bool
	Description *string
	Id          *string
	Name        *string
	Type        *string // PolicyType enum as string
}

type OrgUnit struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Children []OrgUnit `json:"children"`
	Accounts []Account `json:"accounts"`
}

type Account struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Status string `json:"status"`
}

type PolicyData struct {
	PolicySummary PolicySummaryRef `json:"policySummary"`
	PolicyContent types.Policy     `json:"policyContent"`
	Targets       []PolicyTarget   `json:"targets"`

	// ContentUnread and TargetsUnread mark a policy that AWS lists but whose
	// content or targets could not be read.
	ContentUnread bool `json:"contentUnread,omitempty"`
	TargetsUnread bool `json:"targetsUnread,omitempty"`
}

type PolicyTarget struct {
	TargetID string `json:"targetId"`
	Name     string `json:"name"`
	Type     string `json:"type"`
}

type OrgPolicies struct {
	model.BaseAurelianModel
	// ManagementAccountID is the account that SCPs and RCPs never apply to. It is
	// empty if it could not be read.
	ManagementAccountID string `json:"managementAccountId,omitempty"`

	SCPs    []PolicyData      `json:"scps"`
	RCPs    []PolicyData      `json:"rcps"`
	Targets []OrgPolicyTarget `json:"targets"`
}

func (o *OrgPolicies) GetAccount(accountID string) *Account {
	for _, target := range o.Targets {
		if target.Type == "ACCOUNT" && target.Account != nil && target.Account.ID == accountID {
			return target.Account
		}
	}
	return nil
}

func (o *OrgPolicies) GetPolicyForTarget(accountID string) *OrgPolicyTarget {
	for _, target := range o.Targets {
		if target.Account != nil && target.Account.ID == accountID {
			return &target
		}
	}
	return nil
}

// GetPolicyContent returns the content of a policy, or nil if it is unknown.
func (o *OrgPolicies) GetPolicyContent(policyArn, policyType string) *types.Policy {
	policies := o.policies(policyType)
	for i := range policies {
		if *policies[i].PolicySummary.Arn == policyArn && !policies[i].ContentUnread {
			return &policies[i].PolicyContent
		}
	}
	return nil
}

func (o *OrgPolicies) policies(policyType string) []PolicyData {
	switch policyType {
	case "scps":
		return o.SCPs
	case "rcps":
		return o.RCPs
	}
	return nil
}

// PolicyLevel holds the statements of the policies attached to one level of the
// organization: the root, an organizational unit or an account.
type PolicyLevel struct {
	ID         string
	Statements types.PolicyStatementList

	// Unread lists the policies that may be attached here but could not be read.
	// What they allow is unknown, so a missing Allow at this level means nothing.
	Unread []string
}

// limits returns the statements to evaluate a request against. A level with
// unread policies gets an Allow for everything, so that only its Denies count.
func (l PolicyLevel) limits() types.PolicyStatementList {
	if len(l.Unread) == 0 {
		return l.Statements
	}
	return append(slices.Clip(l.Statements), types.PolicyStatement{
		Effect: "Allow", Action: types.NewDynaString([]string{"*"}), Resource: types.NewDynaString([]string{"*"}),
	})
}

// GetScpLevelsForTarget returns the SCP levels that apply to an account: first
// its own, then those above it from the root down. There are none for an unknown
// account or the management account.
func (o *OrgPolicies) GetScpLevelsForTarget(accountID string) []PolicyLevel {
	return o.levels(accountID, "scps")
}

func (o *OrgPolicies) levels(accountID, policyType string) []PolicyLevel {
	target := o.GetPolicyForTarget(accountID)
	if target == nil || accountID == o.ManagementAccountID {
		return nil
	}
	attached := target.SCPs
	if policyType == "rcps" {
		attached = target.RCPs
	}
	levels := []PolicyLevel{o.level(accountID, attached.DirectPolicies, policyType)}
	for _, parent := range attached.ParentPolicies {
		levels = append(levels, o.level(parent.ID, parent.Policies, policyType))
	}
	return levels
}

func (o *OrgPolicies) level(id string, policyArns []string, policyType string) PolicyLevel {
	level := PolicyLevel{ID: id}
	for _, policy := range o.policies(policyType) {
		policyArn := *policy.PolicySummary.Arn
		if policy.TargetsUnread || policy.ContentUnread && slices.Contains(policyArns, policyArn) {
			level.Unread = append(level.Unread, policyArn)
		}
	}
	for _, policyArn := range policyArns {
		if content := o.GetPolicyContent(policyArn, policyType); content != nil {
			for _, stmt := range *content.Statement {
				stmt.OriginArn = policyArn
				level.Statements = append(level.Statements, stmt)
			}
		}
	}
	return level
}

// joinLevels returns the statements of all levels together, or nil if levels is nil.
func joinLevels(levels []PolicyLevel) *types.PolicyStatementList {
	if levels == nil {
		return nil
	}
	var psl types.PolicyStatementList
	for _, level := range levels {
		psl = append(psl, level.limits()...)
	}
	return &psl
}

func directLevel(levels []PolicyLevel) *types.PolicyStatementList {
	return joinLevels(levels[:min(1, len(levels))])
}

func parentLevels(levels []PolicyLevel) *types.PolicyStatementList {
	return joinLevels(levels[min(1, len(levels)):])
}

func parentLevelsByID(levels []PolicyLevel) map[string]*types.PolicyStatementList {
	if levels == nil {
		return nil
	}
	merged := make(map[string]*types.PolicyStatementList)
	for _, level := range levels[1:] {
		if limits := level.limits(); len(limits) > 0 {
			merged[level.ID] = &limits
		}
	}
	return merged
}

func (o *OrgPolicies) GetDirectScpStatementsForTarget(accountID string) *types.PolicyStatementList {
	return directLevel(o.levels(accountID, "scps"))
}

func (o *OrgPolicies) GetParentScpStatementsForTarget(accountID string) *types.PolicyStatementList {
	return parentLevels(o.levels(accountID, "scps"))
}

func (o *OrgPolicies) GetMergedParentScpsForTarget(accountID string) map[string]*types.PolicyStatementList {
	return parentLevelsByID(o.levels(accountID, "scps"))
}

func (o *OrgPolicies) GetMergedParentRcpsForTarget(accountID string) map[string]*types.PolicyStatementList {
	return parentLevelsByID(o.levels(accountID, "rcps"))
}

func (o *OrgPolicies) GetAllScpPoliciesForTarget(accountID string) *types.PolicyStatementList {
	return joinLevels(o.levels(accountID, "scps"))
}

type OrgPolicyTarget struct {
	Name    string                  `json:"name"`
	ID      string                  `json:"id"`
	SCPs    OrgPolicyTargetPolicies `json:"scps"`
	RCPs    OrgPolicyTargetPolicies `json:"rcps"`
	Account *Account                `json:"account,omitempty"`
	Type    string                  `json:"type"`
}

type OrgPolicyTargetPolicies struct {
	DirectPolicies []string       `json:"direct"`
	ParentPolicies []ParentPolicy `json:"parents"`
}

type ParentPolicy struct {
	Name     string   `json:"name"`
	ID       string   `json:"id"`
	Policies []string `json:"policies"`
}

func (o *OrgPolicies) GetAllRcpPoliciesForTarget(accountID string) *types.PolicyStatementList {
	return joinLevels(o.levels(accountID, "rcps"))
}

func (o *OrgPolicies) GetDirectRcpStatementsForTarget(accountID string) *types.PolicyStatementList {
	return directLevel(o.levels(accountID, "rcps"))
}

func (o *OrgPolicies) GetParentRcpStatementsForTarget(accountID string) *types.PolicyStatementList {
	return parentLevels(o.levels(accountID, "rcps"))
}

func (o *OrgPolicies) TargetHasParentAllowed(targetID string) bool {
	orgPolicyTarget := o.GetPolicyForTarget(targetID)
	if orgPolicyTarget == nil {
		return false
	}
	return false
}

// NewDefaultOrgPolicies creates a default OrgPolicies with full AWS access
func NewDefaultOrgPolicies() *OrgPolicies {
	fullAccessArn := "arn:aws:organizations::aws:policy/service_control_policy/p-FullAWSAccess"
	return &OrgPolicies{
		SCPs: []PolicyData{
			{
				PolicySummary: PolicySummaryRef{
					Name: strPtr("FullAWSAccess"),
					Id:   strPtr("p-FullAWSAccess"),
					Arn:  strPtr(fullAccessArn),
				},
				PolicyContent: types.Policy{
					Version: "2012-10-17",
					Statement: &types.PolicyStatementList{
						{
							Effect:   "Allow",
							Action:   types.NewDynaString([]string{"*"}),
							Resource: types.NewDynaString([]string{"*"}),
						},
					},
				},
				Targets: []PolicyTarget{
					{
						TargetID: "r-root",
						Name:     "Root",
						Type:     "ROOT",
					},
				},
			},
		},
		RCPs: []PolicyData{},
		Targets: []OrgPolicyTarget{
			{
				Name: "Root",
				ID:   "r-root",
				Type: "OU",
				SCPs: OrgPolicyTargetPolicies{
					DirectPolicies: []string{fullAccessArn},
					ParentPolicies: []ParentPolicy{},
				},
				RCPs: OrgPolicyTargetPolicies{
					DirectPolicies: []string{},
					ParentPolicies: []ParentPolicy{},
				},
			},
		},
	}
}

func strPtr(s string) *string {
	return &s
}
