package escalation

import "github.com/praetorian-inc/aurelian/pkg/output"

// What AWS returned about a SageMaker space. From and To are both the space. If AWS
// did not say it, the space has neither fact of the pair.
const (
	FactSageMakerSpaceRemoteAccessOn  StructuralFactType = "sagemaker_space_remote_access_on"
	FactSageMakerSpaceRemoteAccessOff StructuralFactType = "sagemaker_space_remote_access_off"
	FactSageMakerSpaceRunning         StructuralFactType = "sagemaker_space_running"
	FactSageMakerSpaceStopped         StructuralFactType = "sagemaker_space_stopped"
)

// unconfirmedSpaceRole marks a space without sharing settings. AWS does not say
// whether it has the role of a private or of a shared space.
const unconfirmedSpaceRole = 0.5

func appendSageMakerSpaceState(facts []StructuralFact, space output.AWSResource) []StructuralFact {
	add := func(kind StructuralFactType) {
		facts = append(facts, StructuralFact{Type: kind, From: space.ARN, To: space.ARN, Confidence: 1})
	}
	switch remoteAccess, _ := extractProperty(space, "RemoteAccess"); remoteAccess {
	case "ENABLED":
		add(FactSageMakerSpaceRemoteAccessOn)
	case "DISABLED":
		add(FactSageMakerSpaceRemoteAccessOff)
	}
	switch space.Properties["Running"] {
	case true:
		add(FactSageMakerSpaceRunning)
	case false:
		add(FactSageMakerSpaceStopped)
	}
	return facts
}
