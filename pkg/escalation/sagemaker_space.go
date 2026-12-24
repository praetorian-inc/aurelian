package escalation

import "github.com/praetorian-inc/aurelian/pkg/output"

// unconfirmedSpaceRole marks a space whose role, or whether it accepts remote
// sessions, is not certain.
const unconfirmedSpaceRole = 0.5

// spaceRoleConfidence is how sure it is that a session on a SageMaker space
// gives the credentials of the role. A session needs remote access and a running
// space. Both can change, so a space without them is not left out. Without
// sharing settings, AWS does not say if the role is that of a private or of a
// shared space.
func spaceRoleConfidence(space output.AWSResource) float64 {
	sharing, _ := extractProperty(space, "SharingType")
	remoteAccess, _ := extractProperty(space, "RemoteAccess")
	if sharing != "" && remoteAccess == "ENABLED" && space.Properties["Running"] == true {
		return 1
	}
	return unconfirmedSpaceRole
}
