package escalation

import (
	"strconv"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

// Whether the Spark sessions of a workgroup have an endpoint that accepts client
// code. From and To are both the workgroup. If the Spark version is not known,
// the workgroup has neither fact.
const (
	FactAthenaWithSparkConnect    StructuralFactType = "athena_workgroup_with_spark_connect"
	FactAthenaWithoutSparkConnect StructuralFactType = "athena_workgroup_without_spark_connect"
)

// appendSparkConnectFact reads the version from the name of the engine, which is
// "Apache Spark version 3.5" or, for Spark 3.2, "PySpark engine version 3".
// Spark Connect needs Spark 3.5:
// https://docs.aws.amazon.com/athena/latest/ug/notebooks-spark-connect.html
func appendSparkConnectFact(facts []StructuralFact, workgroup output.AWSResource, engine string) []StructuralFact {
	fact := StructuralFact{Type: FactAthenaWithoutSparkConnect, From: workgroup.ARN, To: workgroup.ARN, Confidence: 1}
	if engine != "PySpark engine version 3" {
		version, isSpark := strings.CutPrefix(engine, "Apache Spark version ")
		major, minor, _ := strings.Cut(version, ".")
		minor, _, _ = strings.Cut(minor, ".")
		x, errMajor := strconv.Atoi(major)
		y, errMinor := strconv.Atoi(minor)
		if !isSpark || errMajor != nil || errMinor != nil {
			return facts
		}
		if x > 3 || x == 3 && y >= 5 {
			fact.Type = FactAthenaWithSparkConnect
		}
	}
	return append(facts, fact)
}
