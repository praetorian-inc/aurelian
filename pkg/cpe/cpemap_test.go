package cpe_test

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/cpe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests replaced a suite that encoded "the observed version selects the
// vendor" — vendors carrying the version win, else a sole vendor, else
// nothing, with a dotted-prefix version match behind it.
//
// That rule was measured against the live NVD CVE corpus on 2026-11-24 and
// retired: it missed CVEs filed under a product's other vendors, and the
// truncation it forced on callers fabricated CVEs. See ResolveVendors' doc
// comment for the numbers. Vendor selection no longer looks at the version.

func TestResolveVendors_ReturnsEveryVendorForTheProduct(t *testing.T) {
	// http_server is the measured case: its CVEs are filed under several
	// vendors, and emitting only apache matched 11 of 15.
	got := cpe.ResolveVendors("http_server")
	assert.Contains(t, got, "apache")
	assert.Greater(t, len(got), 1, "http_server has several dictionary vendors")
}

func TestResolveVendors_IgnoresTheVersionEntirely(t *testing.T) {
	// There is no version parameter, and that is the point: a version absent
	// from the dictionary still matches CVEs through NVD's version ranges, so
	// gating vendor choice on dictionary version presence only lost recall.
	assert.NotEmpty(t, cpe.ResolveVendors("python"))
	assert.NotEmpty(t, cpe.ResolveVendors("postgresql"))
	assert.NotEmpty(t, cpe.ResolveVendors("openjdk"))
}

func TestResolveVendors_UnknownProductResolvesToNothing(t *testing.T) {
	assert.Empty(t, cpe.ResolveVendors("not_a_real_product_anywhere"))
	assert.Empty(t, cpe.ResolveVendors(""))
}

func TestResolveVendors_SiblingVendorsAreBothReturned(t *testing.T) {
	// DECIDED 2026-11-23 and unchanged: emit both, alias neither. NVD moved
	// redis CVE filing from redislabs to redis without deprecating the
	// redislabs dictionary rows, and the two vendors' CVE sets do not
	// intersect, so collapsing to one silently drops an era of real CVEs.
	got := cpe.ResolveVendors("redis")
	assert.Contains(t, got, "redis")
	assert.Contains(t, got, "redislabs")
}

func TestResolveVendors_HostedHomonymsAreNotReturned(t *testing.T) {
	// A homonym is unrelated software sharing a product string —
	// voxpupuli:rabbitmq is a Puppet module, microsoft:python the VS Code
	// extension, jenkins:kubernetes a Jenkins plugin.
	//
	// This assertion is the inverse of what it was until 2026-11-30, and the
	// reversal is the point. The old rule kept homonyms on the measured
	// premise that "a homonym never shipped the observed version, so its CPE
	// matches no CVE". That was measured on rabbitmq 3.13.7, where it holds,
	// and generalised. It does not generalise: a homonym whose CVE criteria
	// carry a wildcard version matches *every* observed version, and no
	// version rule can exclude it.
	//
	// Measured against live NVD on 2026-11-30 over the 46 CPEs emitted for a
	// representative tier-1 corpus, 7 of the 21 that matched any CVE named the
	// wrong software. All of these carry a target_sw naming the application
	// they run inside, which is what now excludes them.
	assert.NotContains(t, cpe.ResolveVendors("rabbitmq"), "voxpupuli")
	assert.NotContains(t, cpe.ResolveVendors("python"), "microsoft")
	assert.NotContains(t, cpe.ResolveVendors("kubernetes"), "jenkins")

	// The real vendor survives, so this is exclusion and not silence.
	assert.Contains(t, cpe.ResolveVendors("rabbitmq"), "vmware")
}

// This was pinned as a known recall gap, and is now the fix for it.
//
// Every vendor below is cited by live NVD CVE configurations and has NO CPE
// dictionary record at all — not a deprecated one, not any. sun:openjdk is
// cited by 17 CVEs and simply does not exist in the dictionary. No resolution
// rule over a dictionary-only table could ever have reached them; the table is
// now distilled from the CVE corpus as well (pkg/cpe/gen/cve.go), which is
// what took measured recall from 0.906 to 1.000.
//
// If one of these regresses, the CVE pass has stopped contributing and the
// recall figures in ResolveVendors' doc comment are no longer true.
func TestResolveVendors_IncludesVendorsOnlyTheCVECorpusCites(t *testing.T) {
	for _, tc := range []struct {
		product, vendor string
		cves            int
	}{
		{"openjdk", "sun", 17},
		{"ruby", "yukihiro_matsumoto", 8},
		{"memcached", "memcachedb", 4},
		{"php", "php_group", 3},
		{"nginx", "nginx", 2},
		{"python", "python_software_foundation", 2},
	} {
		assert.Contains(t, cpe.ResolveVendors(tc.product), tc.vendor,
			"%s:%s is cited by %d CVEs and has no dictionary record; only the CVE pass supplies it",
			tc.vendor, tc.product, tc.cves)
	}
}

// The dictionary half must survive the union. A CVE pass that overwrote rather
// than merged would pass the test above and silently drop every vendor the
// dictionary alone knows about.
func TestResolveVendors_KeepsDictionaryOnlyVendorsAfterTheUnion(t *testing.T) {
	assert.Contains(t, cpe.ResolveVendors("nginx"), "f5")
	assert.Contains(t, cpe.ResolveVendors("openjdk"), "oracle")
	assert.Contains(t, cpe.ResolveVendors("tomcat"), "apache")
}

func TestResolveVendors_SortedAndStable(t *testing.T) {
	first := cpe.ResolveVendors("redis")
	require.NotEmpty(t, first)
	for range 20 {
		assert.Equal(t, first, cpe.ResolveVendors("redis"), "map iteration order must not reach the output")
	}
	for i := 1; i < len(first); i++ {
		assert.Less(t, first[i-1], first[i], "vendors must be sorted")
	}
}

// The committed table is a floor check, not a coverage claim. It was both
// until 2026-11-30, when this stopped being true in each clause: the table no
// longer covers the whole dictionary, because records naming a host
// application in target_sw are dropped, and there is now a curated denylist
// (pkg/cpe/gen/overrides.json).
//
// What remains worth asserting is that a regeneration which silently produced
// almost nothing cannot ship. The generator's own minProducts floor is the
// real gate; this catches a committed artifact that never passed it.
func TestTableSize_IsNotCatastrophicallySmall(t *testing.T) {
	assert.Greater(t, cpe.TableSize(), 40_000,
		"the committed table is far smaller than a healthy regeneration produces")
}

func TestNVDSnapshot_RecordsTheFeedDate(t *testing.T) {
	assert.NotEmpty(t, cpe.NVDSnapshot)
}

// Measured against live NVD on 2026-11-30. Each of these named the wrong
// software for a real cloud resource: 21 of the 46 CPEs this branch emits for
// a representative tier-1 corpus matched at least one CVE, and 7 of those 21
// were these. See docs/superpowers/specs/2026-11-30-technology-fingerprinting-design.md.
func TestResolveVendors_ExcludesMeasuredFalsePositives(t *testing.T) {
	for _, tc := range []struct{ product, vendor, what string }{
		{"python", "microsoft", "the VS Code Python extension"},
		{"kubernetes", "jenkins", "a Jenkins plugin"},
		{"go", "ecies", "an ECIES library"},
	} {
		assert.NotContains(t, cpe.ResolveVendors(tc.product), tc.vendor,
			"%s must not resolve to %s (%s)", tc.product, tc.vendor, tc.what)
	}
}

// The gates must not take the real vendor with them. Every product a tier-1
// decoder can emit, with the vendor that actually ships it.
func TestResolveVendors_KeepsTheRealVendors(t *testing.T) {
	for product, vendor := range map[string]string{
		"python": "python", "kubernetes": "kubernetes", "go": "golang",
		"mysql": "oracle", "postgresql": "postgresql", "opensearch": "amazon",
		"node.js": "nodejs", "openjdk": "oracle", "ruby": "ruby-lang",
		"kafka": "apache", "redis": "redis",
	} {
		assert.Contains(t, cpe.ResolveVendors(product), vendor, "%s", product)
	}
}
