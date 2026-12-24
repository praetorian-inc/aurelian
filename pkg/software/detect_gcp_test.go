package software_test

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/software"
	"github.com/stretchr/testify/assert"
)

func TestDetect_GCP(t *testing.T) {
	for _, tc := range []struct {
		name, resourceType string
		props              map[string]any
		wantCPEs           []string
	}{
		{"gke drops the -gke suffix", "container.googleapis.com/Cluster",
			map[string]any{"currentMasterVersion": "1.30.8-gke.1051000"},
			[]string{"cpe:2.3:a:kubernetes:kubernetes:1.30.8:*:*:*:*:*:*:*"}},
		{"cloud sql postgres", "sqladmin.googleapis.com/Instance",
			map[string]any{"databaseVersion": "POSTGRES_15"},
			[]string{"cpe:2.3:a:postgresql:postgresql:15:*:*:*:*:*:*:*"}},
		{"cloud sql mysql splits the underscored version", "sqladmin.googleapis.com/Instance",
			map[string]any{"databaseVersion": "MYSQL_8_0"},
			[]string{"cpe:2.3:a:oracle:mysql:8.0:*:*:*:*:*:*:*"}},
		{"cloud function python311 is 3.11", "cloudfunctions.googleapis.com/Function",
			map[string]any{"runtime": "python311"},
			[]string{"cpe:2.3:a:python:python:3.11:*:*:*:*:*:*:*"}},
		{"app engine java8 is a bare major", "appengine.googleapis.com/Version",
			map[string]any{"runtime": "java8"},
			[]string{"cpe:2.3:a:oracle:openjdk:8:*:*:*:*:*:*:*"}},
		{"unknown engine emits nothing", "sqladmin.googleapis.com/Instance",
			map[string]any{"databaseVersion": "ORACLE_19"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertEmits(t, tc.wantCPEs, cpeStrings(software.Detect(tc.resourceType, tc.props)))
		})
	}
}

// DecodeForTest keeps the version arithmetic independent of the vendor table,
// which fans one product out to a CPE per vendor and changes whenever the NVD
// feed is regenerated.
//
// GCP writes these runtime versions with the separator removed — python311 is
// Python 3.11, not 311 — so the split is the whole correctness question.
func TestDecode_GCPRuntimeVersionArithmetic(t *testing.T) {
	for _, tc := range []struct{ runtime, product, version string }{
		{"python312", "python", "3.12"},
		{"python311", "python", "3.11"},
		{"python27", "python", "2.7"},
		{"go121", "go", "1.21"},
		{"go111", "go", "1.11"},
		{"php82", "php", "8.2"},
		{"ruby32", "ruby", "3.2"},
		{"nodejs20", "node.js", "20"},
		{"java17", "openjdk", "17"},
		{"java8", "openjdk", "8"},
		{"dotnet8", ".net", "8"},

		// Review Focus 3: runtimes outside the table, or with no usable
		// version, emit nothing rather than a nonsense version.
		{"custom", "", ""},
		{"", "", ""},
		{"123", "", ""},
		{"rust180", "", ""},
		{"python", "", ""},
	} {
		t.Run(tc.runtime, func(t *testing.T) {
			p, v := software.DecodeForTest("cloudfunctions.googleapis.com/Function",
				map[string]any{"runtime": tc.runtime})
			assert.Equal(t, tc.product, p)
			assert.Equal(t, tc.version, v)
		})
	}
}

// Review Focus 4: Cloud SQL databaseVersion has two, three and one-segment
// shapes, and the segment separator is an underscore the CPE version component
// cannot carry.
func TestDecode_CloudSQLDatabaseVersionShapes(t *testing.T) {
	for _, tc := range []struct{ raw, product, version string }{
		{"POSTGRES_15", "postgresql", "15"},
		{"POSTGRES_9_6", "postgresql", "9.6"},
		{"MYSQL_8_0", "mysql", "8.0"},
		{"MYSQL_5_7", "mysql", "5.7"},
		{"SQLSERVER_2019_STANDARD", "sql_server", "2019"},
		{"POSTGRES", "", ""},
		{"ORACLE_19", "", ""},
		{"", "", ""},

		// A known engine with no version behind it names the product and
		// stops. Decoders report what they saw; resolveFindings is the single
		// place a versionless finding is dropped, which is the same contract
		// every AWS decoder follows.
		{"POSTGRES_", "postgresql", ""},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			p, v := software.DecodeForTest("sqladmin.googleapis.com/Instance",
				map[string]any{"databaseVersion": tc.raw})
			assert.Equal(t, tc.product, p)
			assert.Equal(t, tc.version, v)

			if tc.version == "" {
				assert.Empty(t, software.Detect("sqladmin.googleapis.com/Instance",
					map[string]any{"databaseVersion": tc.raw}),
					"a finding with no version must emit no technology")
			}
		})
	}
}

// GCP property bags are built by hand in pkg/gcp/enumeration, but the API
// fields behind them are typed and a nil pointer deref reaches the bag as an
// absent key or a wrongly-typed value.
func TestDetect_GCPSparseOrMistypedProps(t *testing.T) {
	bags := []map[string]any{
		{"runtime": 7, "databaseVersion": nil, "currentMasterVersion": []any{"1.2"}},
		{},
		nil,
	}
	for _, rt := range software.RegisteredGCPTypes() {
		for _, props := range bags {
			assert.NotPanics(t, func() {
				assert.Empty(t, software.Detect(rt, props))
			}, "%s", rt)
		}
	}
}
