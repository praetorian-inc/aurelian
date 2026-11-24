package software

import (
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/cpe"
)

// gcpDecoders maps a GCP asset type to its decoders.
//
// Unlike AWS, these property bags are not a provider's generic schema output:
// pkg/gcp/enumeration builds each one by hand from an API response it already
// holds, so the keys below are the exact keys written there — clusters.go,
// sql.go, functions.go and appengine.go. No hydration is needed or possible;
// what the enumerator put in the bag is all there is.
var gcpDecoders = map[string][]decoder{
	"container.googleapis.com/Cluster":       {gkeVersion},
	"sqladmin.googleapis.com/Instance":       {cloudSQLVersion},
	"cloudfunctions.googleapis.com/Function": {gcpRuntime},
	"appengine.googleapis.com/Version":       {gcpRuntime},
}

// gkeVersion reads the running control-plane version, e.g.
// 1.30.8-gke.1051000. NormalizeVersion's dotted numeric prefix takes 1.30.8
// and drops the GKE build number, which NVD does not index.
func gkeVersion(props map[string]any) []finding {
	raw, ok := stringProp(props, "currentMasterVersion")
	if !ok {
		return nil
	}
	return []finding{{
		product:  "kubernetes",
		version:  cpe.NormalizeVersion(raw),
		source:   "gke-version",
		evidence: "currentMasterVersion=" + raw,
	}}
}

// cloudSQLProducts maps the engine prefix of a Cloud SQL databaseVersion to
// the product NVD indexes. An unlisted engine yields nothing.
var cloudSQLProducts = map[string]string{
	"POSTGRES":  "postgresql",
	"MYSQL":     "mysql",
	"SQLSERVER": "sql_server",
}

// cloudSQLVersion reads a databaseVersion like POSTGRES_15, MYSQL_8_0 or
// SQLSERVER_2019_STANDARD. The engine prefix selects the product; the
// remainder is the version with underscores standing in for dots, so 8_0 is
// 8.0. SQL Server appends an edition, which NormalizeVersion's dotted numeric
// prefix drops along with the separator that precedes it.
func cloudSQLVersion(props map[string]any) []finding {
	raw, ok := stringProp(props, "databaseVersion")
	if !ok {
		return nil
	}
	engine, rest, found := strings.Cut(raw, "_")
	if !found {
		return nil
	}
	product, ok := cloudSQLProducts[strings.ToUpper(engine)]
	if !ok {
		return nil
	}
	return []finding{{
		product:  product,
		version:  cpe.NormalizeVersion(strings.ReplaceAll(rest, "_", ".")),
		source:   "cloudsql-database-version",
		evidence: "databaseVersion=" + raw,
	}}
}

// gcpRuntimeProduct is a product plus how GCP spells its version in a runtime
// identifier. Cloud Functions and App Engine write the version with the
// separator removed, so python311 is Python 3.11 and go121 is Go 1.21, while
// nodejs20, java17 and dotnet8 carry a bare major. Which of the two applies is
// a property of the language's own versioning, not of the digits, so it is
// recorded per product rather than guessed from length.
type gcpRuntimeProduct struct {
	product string
	dotted  bool
}

var gcpRuntimeProducts = map[string]gcpRuntimeProduct{
	"python": {"python", true},
	"go":     {"go", true},
	"php":    {"php", true},
	"ruby":   {"ruby", true},
	"nodejs": {"node.js", false},
	"java":   {"openjdk", false},
	"dotnet": {".net", false},
}

// gcpRuntime reads the runtime identifier Cloud Functions and App Engine
// share: an alphabetic language prefix followed by a run of digits.
func gcpRuntime(props map[string]any) []finding {
	raw, ok := stringProp(props, "runtime")
	if !ok {
		return nil
	}

	i := strings.IndexFunc(raw, isDigit)
	if i <= 0 {
		return nil
	}
	rt, ok := gcpRuntimeProducts[strings.ToLower(raw[:i])]
	if !ok {
		return nil
	}

	digits := raw[i:]
	if rt.dotted && len(digits) >= 2 {
		digits = digits[:1] + "." + digits[1:]
	}
	return []finding{{
		product:  rt.product,
		version:  cpe.NormalizeVersion(digits),
		source:   "gcp-runtime",
		evidence: "runtime=" + raw,
	}}
}
