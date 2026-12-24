package enrichers

import (
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/software"
)

func init() {
	// Register for exactly the types software.Detect can decode. Reading the
	// list from the decoder registry keeps the two from drifting when a
	// decoder is added.
	for _, resourceType := range software.RegisteredGCPTypes() {
		plugin.RegisterGCPEnricher(resourceType, enrichTechnologies)
	}
}

// enrichTechnologies populates r.Technologies from the resource's property
// bag. It makes no API call — the versions are already in the bag, so there is
// no GCP equivalent of the AWS hydration step — and Detect is pure, so it
// never fails.
func enrichTechnologies(_ plugin.GCPEnricherConfig, r *output.GCPResource) error {
	// Assigned, not appended: running twice must not double the field.
	r.Technologies = software.Detect(r.ResourceType, r.Properties)
	return nil
}
