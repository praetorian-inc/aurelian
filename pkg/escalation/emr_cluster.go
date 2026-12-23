package escalation

import (
	"cmp"
	"slices"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

const (
	ResourceTypeEMRCluster ResourceType = "elasticmapreduce_cluster"

	// FactEMRStepRole links a cluster to the role of a step that names none.
	FactEMRStepRole StructuralFactType = "emr_step_role"
	// Whether such a step works. From and To are both the cluster. If it is not
	// known, or if the step gets another role than that of the instances, the
	// cluster has neither fact.
	FactEMRClusterRunsSteps    StructuralFactType = "emr_cluster_runs_steps"
	FactEMRClusterRejectsSteps StructuralFactType = "emr_cluster_rejects_steps"
)

// unconfirmedStepRole marks a step role other than that of the instances. It
// needs a trust policy and an application that supports it.
const unconfirmedStepRole = 0.5

// appendEMRFacts says which role a step gets that names none, and whether EMR
// accepts such a step. instanceProfileRoles are the roles of each instance
// profile, by name and ARN.
func appendEMRFacts(facts []StructuralFact, gaad *types.AuthorizationAccountDetails, cluster output.AWSResource, instanceProfileRoles map[string][]string) []StructuralFact {
	flag := func(key string) bool {
		value, _ := cluster.Properties[key].(bool)
		return value
	}
	state, _ := extractProperty(cluster, "State")
	defaultRole, _ := extractProperty(cluster, "DefaultExecutionRole")
	identityCenterRole := ""
	if defaultRole == "" && flag("IdentityCenter") {
		identityCenterRole, _ = extractProperty(cluster, "IdentityCenterRole")
	}

	if role := cmp.Or(defaultRole, identityCenterRole); role != "" {
		facts = append(facts, StructuralFact{Type: FactEMRStepRole, From: cluster.ARN, To: role, Confidence: unconfirmedStepRole})
	}
	if defaultRole == "" {
		var instanceRoles []StructuralFact
		profile, _ := extractProperty(cluster, "IamInstanceProfile")
		for _, role := range instanceProfileRoles[profile] {
			instanceRoles = appendRuntimeRoleFact(instanceRoles, gaad, FactEMRStepRole, cluster.ARN, role, "ec2.amazonaws.com")
		}
		for _, fact := range instanceRoles {
			// AWS documents the Identity Center role only for some callers, and does
			// not say which role the others get.
			if identityCenterRole != "" {
				fact.Confidence = min(fact.Confidence, unconfirmedStepRole)
			}
			facts = append(facts, fact)
		}
	}

	switch {
	case flag("ExecutionRoleRequired") || slices.Contains([]string{"TERMINATING", "TERMINATED", "TERMINATED_WITH_ERRORS"}, state):
		facts = append(facts, StructuralFact{Type: FactEMRClusterRejectsSteps, From: cluster.ARN, To: cluster.ARN, Confidence: 1})
	case flag("SecurityConfigurationRead") && defaultRole == "" && !flag("IdentityCenter") &&
		slices.Contains([]string{"STARTING", "BOOTSTRAPPING", "RUNNING", "WAITING"}, state):
		facts = append(facts, StructuralFact{Type: FactEMRClusterRunsSteps, From: cluster.ARN, To: cluster.ARN, Confidence: 1})
	}
	return facts
}
