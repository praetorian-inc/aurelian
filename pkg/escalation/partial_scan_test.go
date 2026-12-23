package escalation

import (
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPartialScanKeepsGlobalFlagsAndDropsRegionalOnes(t *testing.T) {
	ct := NewCoverageTracker()
	ct.MarkIAMGAAD()
	ct.MarkAttempted("AWS::S3::Bucket")
	ct.MarkAttempted("AWS::CodeBuild::Project")
	ct.RecordError("s3_bucket_policies", "AccessDenied", "us-east-1")
	assert.Equal(t, &CollectionCoverage{IAMGAAD: true, S3BucketPolicies: true, CodeBuildServiceRoles: true}, ct.Build(),
		"a complete scan reports every flag")

	ct.MarkPartialScan()
	assert.Equal(t, &CollectionCoverage{IAMGAAD: true}, ct.Build())
	assert.Len(t, ct.Errors(), 1, "errors stay")
}

func TestPartialScanDoesNotInventGlobalFlags(t *testing.T) {
	ct := NewCoverageTracker()
	ct.MarkPartialScan()
	assert.Equal(t, &CollectionCoverage{}, ct.Build())
}

// The expected names are written out here again on purpose: a flag that is added to
// the model is regional until somebody decides otherwise in both places.
func TestEveryFlagThatIsNotListedAsGlobalIsRegional(t *testing.T) {
	global := []string{"iam_gaad", "role_instance_profiles"}

	ct := NewCoverageTracker()
	marked := reflect.ValueOf(&ct.coverage).Elem()
	for i := range marked.NumField() {
		marked.Field(i).SetBool(true)
	}
	ct.MarkPartialScan()

	reported := reflect.ValueOf(ct.Build()).Elem()
	for i := range reported.NumField() {
		name := coverageFlagName(reported.Type().Field(i))
		assert.Equal(t, slices.Contains(global, name), reported.Field(i).Bool(), name)
	}
}
