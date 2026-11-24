package software

import (
	"maps"
	"slices"
	"strings"
)

// The decoder registry is partitioned per cloud. Each cloud's call site
// registers itself for exactly the types it can see — the AWS enricher has no
// business registering for microsoft.web/sites — and the AWS partition is what
// pkg/software's reachability test holds against AWS's enumerated type list.
//
// registry is the union the lookup actually reads, keyed by the lowercased
// resource type. Detect is called with whatever string the provider handed the
// call site, and those spellings are not under aurelian's control: ARG returns
// `type` lowercased today, but nothing in the API contract says it must.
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

// RegisteredAWSTypes returns the AWS resource types Detect can decode, sorted.
// It exists so a caller can register itself for exactly those types without
// restating the list — a second copy would drift the moment a decoder is added.
func RegisteredAWSTypes() []string {
	return slices.Sorted(maps.Keys(awsDecoders))
}

// RegisteredAzureTypes returns the Azure resource types Detect can decode,
// sorted. Azure has no registration step — parseARGRow calls Detect for every
// row — so this exists for tests and for symmetry.
func RegisteredAzureTypes() []string {
	return slices.Sorted(maps.Keys(azureDecoders))
}

// RegisteredGCPTypes returns the GCP resource types Detect can decode, sorted.
func RegisteredGCPTypes() []string {
	return slices.Sorted(maps.Keys(gcpDecoders))
}
