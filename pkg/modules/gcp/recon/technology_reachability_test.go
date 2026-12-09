package recon

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/software"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A decoder for a type list-all never enumerates is dead code that reads as
// coverage: the registry lists it, unit tests exercise it, and no resource
// ever reaches it. This shipped once on the AWS side — AWS::MSK::Cluster and
// AWS::ElastiCache::CacheCluster had working decoders and were enumerated by
// nothing. See pkg/software/reachability_test.go.
//
// The honest fix for a failure is adding the type to listResourceMap or
// deleting the decoder, never relaxing this test.
func TestEveryGCPDecodedTypeIsEnumerated(t *testing.T) {
	enumerated := allResourceTypes()
	require.Contains(t, enumerated, "storage.googleapis.com/Bucket",
		"allResourceTypes looks wrong; this test would pass by observing less")

	registered := software.RegisteredGCPTypes()
	require.NotEmpty(t, registered)
	for _, rt := range registered {
		assert.Contains(t, enumerated, rt,
			"%q has a decoder but list-all never enumerates it", rt)
	}
}
