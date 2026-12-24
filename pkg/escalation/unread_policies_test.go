package escalation

import (
	"errors"
	"fmt"
	"testing"

	"github.com/aws/smithy-go"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/stretchr/testify/assert"
)

func TestCoverageTracker_CombinesUnreadPolicies(t *testing.T) {
	bucket := func(name, region string) output.AWSResource {
		return output.AWSResource{ResourceType: "AWS::S3::Bucket", ARN: "arn:aws:s3:::" + name, ResourceID: name, Region: region}
	}
	apiError := func(step, resource, code, reason string) error {
		return fmt.Errorf("%s: %w", step, &smithy.OperationError{ServiceID: "S3", OperationName: "GetBucketPolicy", Err: fmt.Errorf(
			"https response error StatusCode: 403, RequestID: %s-ID, %w", resource,
			&smithy.GenericAPIError{Code: code, Message: `User: arn:aws:iam::1:user/u is not authorized to perform: s3:GetBucketPolicy on resource: "` + resource + `"` + reason})})
	}
	const step = "get bucket policy"
	const noAllow = " because no identity-based policy allows the s3:GetBucketPolicy action"
	const denied = " with an explicit deny in a service control policy"

	for name, tc := range map[string]struct {
		record func(ct *CoverageTracker)
		want   []CollectionError
	}{
		"same reason": {
			func(ct *CoverageTracker) {
				ct.RecordUnreadPolicy(bucket("b", "us-east-1"), apiError(step, "b", "AccessDenied", noAllow))
				ct.RecordUnreadPolicy(bucket("a", "eu-west-1"), apiError(step, "a", "AccessDenied", noAllow))
				ct.RecordUnreadPolicy(bucket("c", "us-east-1"), apiError(step, "c", "AccessDenied", noAllow))
			},
			[]CollectionError{{Source: "s3_bucket_policies", Error: step + ": AccessDenied" + noAllow + " (3 resources)",
				Regions: []string{"eu-west-1", "us-east-1"}, Resources: []string{"arn:aws:s3:::a", "arn:aws:s3:::b", "arn:aws:s3:::c"}}},
		},
		"other reason, step or source": {
			func(ct *CoverageTracker) {
				ct.RecordUnreadPolicy(bucket("a", "us-east-1"), apiError(step, "a", "AccessDenied", noAllow))
				ct.RecordUnreadPolicy(bucket("b", "us-east-1"), apiError(step, "b", "AccessDenied", denied+": arn:aws:organizations::1:policy/o-1/service_control_policy/p-1"))
				ct.RecordUnreadPolicy(bucket("c", "us-east-1"), apiError("list runtime endpoints", "c", "SlowDown", ""))
				ct.RecordUnreadPolicy(output.AWSResource{ResourceType: "AWS::Other", ResourceID: "x", Region: "us-east-1"}, apiError(step, "x", "AccessDenied", noAllow))
			},
			[]CollectionError{
				{Source: "AWS::Other", Error: step + ": AccessDenied" + noAllow + " (1 resource)", Regions: []string{"us-east-1"}, Resources: []string{"x"}},
				{Source: "s3_bucket_policies", Error: step + ": AccessDenied" + noAllow + " (1 resource)", Regions: []string{"us-east-1"}, Resources: []string{"arn:aws:s3:::a"}},
				{Source: "s3_bucket_policies", Error: step + ": AccessDenied" + denied + " (1 resource)", Regions: []string{"us-east-1"}, Resources: []string{"arn:aws:s3:::b"}},
				{Source: "s3_bucket_policies", Error: "list runtime endpoints: SlowDown (1 resource)", Regions: []string{"us-east-1"}, Resources: []string{"arn:aws:s3:::c"}},
			},
		},
		// No regions means all of them.
		"a region is not known": {
			func(ct *CoverageTracker) {
				ct.RecordUnreadPolicy(bucket("a", "us-east-1"), errors.New("the bucket was listed without its name"))
				ct.RecordUnreadPolicy(bucket("b", ""), errors.New("the bucket was listed without its name"))
			},
			[]CollectionError{{Source: "s3_bucket_policies", Error: "the bucket was listed without its name (2 resources)", Resources: []string{"arn:aws:s3:::a", "arn:aws:s3:::b"}}},
		},
		"after other errors": {
			func(ct *CoverageTracker) {
				ct.RecordUnreadPolicy(bucket("a", "us-east-1"), errors.New("timeout"))
				ct.RecordError("iam_gaad", "denied")
			},
			[]CollectionError{{Source: "iam_gaad", Error: "denied"}, {Source: "s3_bucket_policies", Error: "timeout (1 resource)", Regions: []string{"us-east-1"}, Resources: []string{"arn:aws:s3:::a"}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			ct := NewCoverageTracker()
			tc.record(ct)
			assert.Equal(t, tc.want, ct.Errors())
			assert.Equal(t, tc.want, ct.Errors(), "reading the errors does not change them")
		})
	}
}
