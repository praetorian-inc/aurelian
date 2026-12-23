package escalation

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
)

// A new flag for a regional source is covered without a change here.
func TestPartialScanReportsNoRegionalSource(t *testing.T) {
	ct := NewCoverageTracker()
	flags := reflect.ValueOf(&ct.coverage).Elem()
	for i := range flags.NumField() {
		flags.Field(i).SetBool(true)
	}
	assert.Equal(t, &ct.coverage, ct.Build(), "a complete scan reports every flag")

	ct.MarkPartialScan()
	ct.RecordError("s3_bucket_policies", "AccessDenied", "us-east-1")
	assert.Equal(t, &CollectionCoverage{IAMGAAD: true}, ct.Build())
	assert.Len(t, ct.Errors(), 1, "errors stay")
}
