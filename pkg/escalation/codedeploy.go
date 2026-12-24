package escalation

import "github.com/praetorian-inc/aurelian/pkg/output"

// codeDeployTargetConfidence is how sure it is that a deployment runs scripts on
// the instances of a group. That needs the CodeDeploy agent on each of them, which
// AWS does not report. A successful deployment shows that the group had it. An
// instance that joined the group later, or that failed in that deployment, can
// still be without the agent.
func codeDeployTargetConfidence(group output.AWSResource) float64 {
	if group.Properties["HasSuccessfulDeployment"] == true {
		return 1
	}
	return 0.5
}
