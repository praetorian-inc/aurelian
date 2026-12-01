package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured against live NVD on 2026-11-30. microsoft:python is the VS Code
// Python extension and jenkins:kubernetes is a Jenkins plugin; both carry a
// target_sw naming the application they run inside, in their dictionary
// records and in the CVE criteria alike.
const hostedChunk = `{"products":[
{"cpe":{"cpeName":"cpe:2.3:a:microsoft:python:0.1.0:*:*:*:*:visual_studio_code:*:*","deprecated":false,"deprecatedBy":[]}},
{"cpe":{"cpeName":"cpe:2.3:a:python:python:3.9.1:*:*:*:*:*:*:*","deprecated":false,"deprecatedBy":[]}}
]}`

const hostedCVEChunk = `{"vulnerabilities":[
{"cve":{"configurations":[{"nodes":[{"cpeMatch":[
{"criteria":"cpe:2.3:a:microsoft:python:*:*:*:*:*:visual_studio_code:*:*"},
{"criteria":"cpe:2.3:a:python:python:*:*:*:*:*:*:*:*"},
{"criteria":"cpe:2.3:a:jenkins:kubernetes:1.0:*:*:*:*:jenkins:*:*"},
{"criteria":"cpe:2.3:a:kubernetes:kubernetes:1.29:*:*:*:*:*:*:*"}
],"children":[]}]}]}}
]}`

// A live record deprecated in favour of a hosted one must contribute nothing:
// the successor is what the lookup resolves to, so the successor's target_sw
// is what decides.
const deprecatedToHostedChunk = `{"products":[
{"cpe":{"cpeName":"cpe:2.3:a:oldvendor:plugin:1.0:*:*:*:*:*:*:*","deprecated":true,
 "deprecatedBy":[{"cpeName":"cpe:2.3:a:hostvendor:plugin:1.0:*:*:*:*:somehost:*:*"}]}},
{"cpe":{"cpeName":"cpe:2.3:a:hostvendor:plugin:1.0:*:*:*:*:somehost:*:*","deprecated":false,"deprecatedBy":[]}}
]}`

func TestParseCPE_ExtractsTargetSW(t *testing.T) {
	ref, ok := parseCPE(`cpe:2.3:a:microsoft:python:*:*:*:*:*:visual_studio_code:*:*`)
	require.True(t, ok)
	assert.Equal(t, "microsoft", ref.Vendor)
	assert.Equal(t, "python", ref.Product)
	assert.Equal(t, "visual_studio_code", ref.TargetSW)
	assert.True(t, hostedElsewhere(ref.TargetSW))
}

func TestParseCPE_WildcardAndNotApplicableAreNotHosted(t *testing.T) {
	for _, tsw := range []string{"*", "-"} {
		assert.False(t, hostedElsewhere(tsw), "%q", tsw)
	}
}

// Review Focus 1: a malformed name must be rejected, never partially read.
func TestParseCPE_RejectsMalformed(t *testing.T) {
	for _, name := range []string{
		"cpe:2.3:a:v:p:1:*:*:*:*:*:*",     // 12 components
		"cpe:2.3:a:v:p:1:*:*:*:*:*:*:*:*", // 14
		"cpe:2.3:o:v:p:1:*:*:*:*:*:*:*",   // part o, not an application
		"cpe:2.3:h:v:p:1:*:*:*:*:*:*:*",   // part h
		"", "cpe:2.3:a",
	} {
		_, ok := parseCPE(name)
		assert.False(t, ok, "%q", name)
	}
}

func TestDistillChunk_DropsHostedTargetSW(t *testing.T) {
	into := Table{}
	require.NoError(t, DistillChunk([]byte(hostedChunk), into))
	assert.NotContains(t, keys(into["python"]), "microsoft")
	assert.Contains(t, keys(into["python"]), "python")
}

// Review Focus 4: the successor's target_sw decides, not the original's. A
// live record deprecated in favour of a hosted one contributes nothing.
func TestDistillChunk_GatesOnTheSuccessorsTargetSW(t *testing.T) {
	into := Table{}
	require.NoError(t, DistillChunk([]byte(deprecatedToHostedChunk), into))
	assert.NotContains(t, keys(into["plugin"]), "hostvendor")
}

func TestHarvestCVEChunk_DropsHostedTargetSW(t *testing.T) {
	into := Table{}
	require.NoError(t, HarvestCVEChunk([]byte(hostedCVEChunk), into))
	assert.NotContains(t, keys(into["python"]), "microsoft")
	assert.Contains(t, keys(into["python"]), "python")
	assert.Contains(t, keys(into["kubernetes"]), "kubernetes")
	assert.NotContains(t, keys(into["kubernetes"]), "jenkins")
}

// A hosted record deprecated to a clean successor. The gate must read both:
// the original says what the product key means, and a VS Code extension
// renamed to its own product is still a VS Code extension.
const hostedToCleanChunk = `{"products":[
{"cpe":{"cpeName":"cpe:2.3:a:microsoft:python:1.0:*:*:*:*:visual_studio_code:*:*","deprecated":true,
 "deprecatedBy":[{"cpeName":"cpe:2.3:a:microsoft:python_extension:1.0:*:*:*:*:*:*:*"}]}},
{"cpe":{"cpeName":"cpe:2.3:a:microsoft:python_extension:1.0:*:*:*:*:*:*:*","deprecated":false,"deprecatedBy":[]}}
]}`

// The mirror of TestDistillChunk_GatesOnTheSuccessorsTargetSW, in the
// direction that re-injects the exact false positive this gate exists to
// kill: the record is keyed on the ORIGINAL's product, so a hosted original
// puts `microsoft` back under `python` however clean its successor looks.
func TestDistillChunk_GatesOnTheOriginalsTargetSW(t *testing.T) {
	into := Table{}
	require.NoError(t, DistillChunk([]byte(hostedToCleanChunk), into))
	assert.NotContains(t, keys(into["python"]), "microsoft")
}
