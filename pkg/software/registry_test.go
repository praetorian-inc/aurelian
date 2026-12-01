package software_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/software"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The decoder registry is partitioned per cloud so each cloud's call site can
// register for exactly its own types. A flat registry would make the AWS
// enricher register itself for microsoft.web/sites, and would break
// TestEveryDecodedTypeIsEnumerated, which asserts every registered type is
// something AWS enumerates.
func TestRegisteredTypes_PartitionedByCloud(t *testing.T) {
	aws := software.RegisteredAWSTypes()
	gcp := software.RegisteredGCPTypes()
	azure := software.RegisteredAzureTypes()

	require.NotEmpty(t, aws)
	assert.Contains(t, aws, "AWS::RDS::DBInstance")
	for _, rt := range aws {
		assert.True(t, strings.HasPrefix(rt, "AWS::"), "non-AWS type %q in the AWS list", rt)
	}
	for _, rt := range append(slices.Clone(gcp), azure...) {
		assert.NotContains(t, aws, rt, "%q appears in two clouds' lists", rt)
	}
	assert.True(t, slices.IsSorted(aws), "AWS types are not sorted")
	assert.True(t, slices.IsSorted(gcp), "GCP types are not sorted")
	assert.True(t, slices.IsSorted(azure), "Azure types are not sorted")
}

// Review Focus 1. ARG lowercases `type` today; nothing guarantees it, and the
// registry is an exact-match map.
func TestDetect_ResourceTypeLookupIsCaseInsensitive(t *testing.T) {
	props := map[string]any{"Engine": "postgres", "EngineVersion": "15.4"}

	// Asserted against the canonical spelling rather than a frozen vendor
	// list: this test is about the lookup, and the vendor set moves whenever
	// the table is regenerated.
	canonical := cpeStrings(software.Detect("AWS::RDS::DBInstance", props))
	require.NotEmpty(t, canonical)
	assert.Contains(t, canonical, "cpe:2.3:a:postgresql:postgresql:15.4:*:*:*:*:*:*:*")
	assert.ElementsMatch(t, canonical, cpeStrings(software.Detect("aws::rds::dbinstance", props)))
}
