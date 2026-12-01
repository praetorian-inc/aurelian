package software_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/software"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The resolution rule this package shipped before 2026-11-30 was justified by
// a measurement nobody re-ran. It was taken on one product (rabbitmq 3.13.7),
// generalised into "a homonym vendor never shipped the observed version, so it
// matches no CVE", and held for eight days until a live guard deployment found
// a third of the emitted edges naming the wrong software.
//
// This file is that measurement, committed, so the next rule change has to
// face it.
//
// Be precise about what it does and does not catch. bannedVendors names the
// three mistakes found on 2026-11-30; it detects their return, not a fourth
// category nobody has seen. The general guard is
// TestProbe_EmissionMatchesTheCommittedSnapshot, which cannot recognise wrong
// software either but turns any change in what aurelian claims about a
// tenant's estate into a diff somebody has to approve.
//
// Only TestProbe_AgainstLiveNVD reaches NVD, so only it is gated: the
// scheduled table refresh runs it (see .github/workflows/cpe-refresh.yml),
// ordinary CI does not. The other three run everywhere and are the real
// gate.
//
//	AURELIAN_NVD_PROBE=1 go test ./pkg/software/ -run Probe -v -timeout 20m
const probeEnv = "AURELIAN_NVD_PROBE"

// nvdRate is the unauthenticated NVD limit: 5 requests per rolling 30 seconds.
// 6.5s leaves headroom for a retry without tripping it.
const nvdRate = 6500 * time.Millisecond

// probeCorpus is a representative observation per tier-1 decoder across all
// three clouds — the same 22 that produced the 2026-11-30 measurement.
var probeCorpus = []struct {
	name, resourceType string
	props              map[string]any
}{
	{"lambda python", "AWS::Lambda::Function", map[string]any{"Runtime": "python3.9"}},
	{"lambda python 3.12", "AWS::Lambda::Function", map[string]any{"Runtime": "python3.12"}},
	{"lambda node", "AWS::Lambda::Function", map[string]any{"Runtime": "nodejs20.x"}},
	{"lambda java", "AWS::Lambda::Function", map[string]any{"Runtime": "java21"}},
	{"lambda ruby", "AWS::Lambda::Function", map[string]any{"Runtime": "ruby3.2"}},
	{"lambda dotnet", "AWS::Lambda::Function", map[string]any{"Runtime": "dotnet8"}},
	{"eks", "AWS::EKS::Cluster", map[string]any{"Version": "1.29"}},
	{"opensearch", "AWS::OpenSearchService::Domain", map[string]any{"EngineVersion": "OpenSearch_2.11"}},
	{"rds postgres", "AWS::RDS::DBInstance", map[string]any{"Engine": "postgres", "EngineVersion": "15.4"}},
	{"rds mysql", "AWS::RDS::DBInstance", map[string]any{"Engine": "mysql", "EngineVersion": "8.0.35"}},
	{"msk", "AWS::MSK::Cluster", map[string]any{"KafkaVersion": "3.6.0"}},
	{"elasticache redis", "AWS::ElastiCache::CacheCluster", map[string]any{"Engine": "redis", "EngineVersion": "7.1"}},
	{"beanstalk python", "AWS::ElasticBeanstalk::Environment", map[string]any{"SolutionStackName": "64bit Amazon Linux 2 v3.5.9 running Python 3.11"}},
	{"azure postgres", "microsoft.dbforpostgresql/flexibleservers", map[string]any{"version": "16"}},
	{"aks", "microsoft.containerservice/managedclusters", map[string]any{"currentKubernetesVersion": "1.30.8"}},
	{"azure redis", "microsoft.cache/redis", map[string]any{"redisVersion": "6.0"}},
	{"app service python", "microsoft.web/sites", map[string]any{"siteConfig": map[string]any{"linuxFxVersion": "PYTHON|3.11"}}},
	{"gke", "container.googleapis.com/Cluster", map[string]any{"currentMasterVersion": "1.30.8-gke.1051000"}},
	{"cloudsql postgres", "sqladmin.googleapis.com/Instance", map[string]any{"databaseVersion": "POSTGRES_15"}},
	{"cloud function python", "cloudfunctions.googleapis.com/Function", map[string]any{"runtime": "python311"}},
	{"cloud function node", "cloudfunctions.googleapis.com/Function", map[string]any{"runtime": "nodejs20"}},
	{"cloud function go", "cloudfunctions.googleapis.com/Function", map[string]any{"runtime": "go121"}},
}

// bannedVendors are the vendors measured on 2026-11-30 as naming software no
// managed cloud service runs. None may appear for any observation above.
//
// redislabs:redis is deliberately absent. It looks like the same kind of
// mistake — a pre-rename vendor NVD never deprecated — and it was in this list
// until the CVE sets were compared: redislabs:redis:6.0 matches CVE-2021-32761
// and redis:redis:6.0 matches twenty others, with no overlap. Dropping it
// would lose a real Redis CVE. A stale-looking vendor is not evidence of a
// wrong one; only the CVE sets are.
var bannedVendors = map[string]string{
	"microsoft:python":   "the VS Code Python extension",
	"jenkins:kubernetes": "a Jenkins plugin",
	"ecies:go":           "a Go ECIES library",
}

func vendorProductOf(cpeString string) string {
	c := strings.Split(cpeString, ":")
	if len(c) < 6 {
		return ""
	}
	return c[3] + ":" + c[4]
}

// TestProbe_NoEmittedCPENamesTheWrongSoftware is the offline half: it needs no
// network and states the invariant the gates exist to hold.
func TestProbe_NoEmittedCPENamesTheWrongSoftware(t *testing.T) {
	for _, tc := range probeCorpus {
		t.Run(tc.name, func(t *testing.T) {
			for _, tech := range software.Detect(tc.resourceType, tc.props) {
				vp := vendorProductOf(tech.CPE)
				if what, banned := bannedVendors[vp]; banned {
					t.Errorf("%s emits %s, which is %s", tc.name, tech.CPE, what)
				}
			}
		})
	}
}

// TestProbe_EveryObservationStillFingerprints guards the other direction: a
// gate that silenced the corpus would "fix" accuracy by emitting nothing.
func TestProbe_EveryObservationStillFingerprints(t *testing.T) {
	for _, tc := range probeCorpus {
		assert.NotEmpty(t, software.Detect(tc.resourceType, tc.props),
			"%s fingerprints nothing", tc.name)
	}
}

// TestProbe_AgainstLiveNVD counts, for every emitted CPE, how many CVEs NVD
// matches it to under NVD's own range semantics, and logs the table.
//
// It asserts only what it can prove offline plus one live invariant: nothing
// banned appears. The counts are reported, not asserted — they move as NVD
// publishes, and a test that pinned them would fail for the wrong reason. A
// reviewer reads the log to see coverage move.
//
// virtualMatchString is NVD's expansion endpoint, not the cpeMatch windows a
// consumer's matcher evaluates. The two correlate but are not the same
// measurement, so these counts are not any consumer's expected output.
func TestProbe_AgainstLiveNVD(t *testing.T) {
	if os.Getenv(probeEnv) != "1" {
		t.Skipf("set %s=1 to run (reaches nvd.nist.gov, ~6.5s per CPE)", probeEnv)
	}

	seen := map[string]bool{}
	var emitted []output.Technology
	for _, tc := range probeCorpus {
		for _, tech := range software.Detect(tc.resourceType, tc.props) {
			if seen[tech.CPE] {
				continue
			}
			seen[tech.CPE] = true
			emitted = append(emitted, tech)
		}
	}
	slices.SortFunc(emitted, func(a, b output.Technology) int { return strings.Compare(a.CPE, b.CPE) })
	t.Logf("%d distinct CPEs across %d observations", len(emitted), len(probeCorpus))

	matching, total := 0, 0
	for _, tech := range emitted {
		if what, banned := bannedVendors[vendorProductOf(tech.CPE)]; banned {
			t.Errorf("emitted %s, which is %s", tech.CPE, what)
		}
		n, ok := cveCount(t, tech.CPE)
		// Paced on every attempt, not only on success. Sleeping only after a
		// 200 removes the throttle exactly when NVD has started refusing, so
		// one 429 would cascade into 25 more and the run would report a
		// confident measurement of three CPEs.
		time.Sleep(nvdRate)
		if !ok {
			continue
		}
		total++
		if n > 0 {
			matching++
		}
		t.Logf("%6d  %s  (%s)", n, tech.CPE, tech.Source)
	}
	t.Logf("%d of %d queried CPEs match at least one CVE", matching, total)

	// Without a floor, a run that reached NVD twice and gave up reports
	// "2 of 2 match" and passes, and so does one that reached it zero times.
	// A measurement that covered almost nothing must not read as a clean
	// bill of health for the table.
	require.Greaterf(t, total, len(emitted)*3/4,
		"only %d of %d CPEs were queried successfully; NVD refused too many for this to measure anything",
		total, len(emitted))
}

// cveCount returns how many CVEs NVD matches the CPE to. A transport or
// status failure reports !ok and is skipped rather than failed: the probe
// measures our table, not NVD's uptime.
func cveCount(t *testing.T, cpeString string) (int, bool) {
	t.Helper()
	q := url.Values{"virtualMatchString": {cpeString}, "resultsPerPage": {"1"}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://services.nvd.nist.gov/rest/json/cves/2.0?"+q.Encode(), nil)
	if err != nil {
		t.Logf("build request for %s: %v", cpeString, err)
		return 0, false
	}
	// A generic client name: the probe says nothing about who is running it.
	req.Header.Set("User-Agent", "aurelian-cpe-probe/1.0")

	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		t.Logf("query %s: %v", cpeString, err)
		return 0, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Logf("query %s: %s", cpeString, resp.Status)
		return 0, false
	}

	var body struct {
		TotalResults int `json:"totalResults"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Logf("decode %s: %v", cpeString, err)
		return 0, false
	}
	return body.TotalResults, true
}

// snapshotPath holds every CPE the corpus emits, sorted. It is the general
// guard the bannedVendors list is not: that list names the three mistakes
// found on 2026-11-30, so a rule change that introduces a *fourth* category
// of wrong software passes every other assertion in this file. A snapshot
// cannot recognise wrong software, but it makes every change to what we
// claim about a tenant's estate show up as a line a human has to approve —
// and the monthly refresh PR is where they see it.
const snapshotPath = "testdata/fingerprint_snapshot.txt"

func emittedSnapshot() []string {
	var out []string
	seen := map[string]bool{}
	for _, tc := range probeCorpus {
		for _, tech := range software.Detect(tc.resourceType, tc.props) {
			line := tc.name + "\t" + tech.CPE
			if seen[line] {
				continue
			}
			seen[line] = true
			out = append(out, line)
		}
	}
	slices.Sort(out)
	return out
}

func TestProbe_EmissionMatchesTheCommittedSnapshot(t *testing.T) {
	got := emittedSnapshot()

	if os.Getenv("AURELIAN_UPDATE_SNAPSHOT") == "1" {
		require.NoError(t, os.MkdirAll("testdata", 0o755))
		require.NoError(t, os.WriteFile(snapshotPath,
			[]byte(strings.Join(got, "\n")+"\n"), 0o644))
		t.Log("snapshot rewritten")
		return
	}

	raw, err := os.ReadFile(snapshotPath)
	require.NoError(t, err, "missing snapshot; regenerate with AURELIAN_UPDATE_SNAPSHOT=1")
	want := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")

	assert.Equal(t, want, got,
		"what aurelian claims about these resources changed.\n"+
			"Every added line is a new assertion about a customer's estate and every removed line is lost coverage.\n"+
			"Check each against NVD, then rerun with AURELIAN_UPDATE_SNAPSHOT=1 to accept.")
}
