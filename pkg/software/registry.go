package software

import (
	"maps"
	"slices"
	"strings"
)

// registry is the union of the per-cloud decoder tables, keyed by lowercased
// resource type: Detect is handed whatever spelling the provider used, and
// ARG's lowercasing of `type` is current behaviour, not a contract.
var registry map[string][]decoder

func init() {
	registry = make(map[string][]decoder, len(awsDecoders)+len(azureDecoders)+len(gcpDecoders))
	for _, m := range []map[string][]decoder{awsDecoders, azureDecoders, gcpDecoders} {
		for resourceType, decoders := range m {
			registry[strings.ToLower(resourceType)] = decoders
		}
	}
}

// decodersFor returns the decoders registered for a resource type, matching
// case-insensitively.
func decodersFor(resourceType string) []decoder {
	if d, ok := registry[resourceType]; ok {
		return d
	}
	return registry[strings.ToLower(resourceType)]
}

// RegisteredAWSTypes returns the AWS resource types Detect can decode, sorted,
// so the AWS enricher registers for exactly these without a second list to
// drift. The partition also keeps microsoft.* out of the AWS enricher and is
// what the reachability test holds against AWS's enumerated types.
func RegisteredAWSTypes() []string {
	return slices.Sorted(maps.Keys(awsDecoders))
}

// RegisteredAzureTypes returns the Azure resource types Detect can decode,
// sorted. Azure has no registration step — parseARGRow calls Detect for every
// row — so this is for tests.
func RegisteredAzureTypes() []string {
	return slices.Sorted(maps.Keys(azureDecoders))
}

// RegisteredGCPTypes returns the GCP resource types Detect can decode, sorted.
func RegisteredGCPTypes() []string {
	return slices.Sorted(maps.Keys(gcpDecoders))
}
