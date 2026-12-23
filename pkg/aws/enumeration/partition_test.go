package enumeration

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnumeratorsUseThePartitionOfTheRegion(t *testing.T) {
	const region = "us-gov-west-1"
	fake := newFakeAWS(t)
	fake.reply("GetJobs", `{"Jobs": [{"Name": "j", "Role": "r"}]}`)
	provider := newFakeProvider(fake, region)
	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewGlueJobEnumerator(provider.AWSCommonRecon, provider, NewSkipReport()).EnumerateAll(out)
	})
	require.NoError(t, err)
	require.Len(t, resources, 1)
	assert.Equal(t, "arn:aws-us-gov:glue:us-gov-west-1:123456789012:job/j", resources[0].ARN)
}

func TestS3EnumeratorFindsABucketByARNInEveryPartition(t *testing.T) {
	fake := newFakeAWS(t)
	// S3 requests name no operation, so the fake routes them as "".
	fake.reply("", ``)
	provider := newFakeProvider(fake, "us-gov-west-1")
	list := func(arn string) ([]output.AWSResource, error) {
		return collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
			return (&S3Enumerator{AWSCommonRecon: provider.AWSCommonRecon, provider: provider, skipReport: NewSkipReport()}).EnumerateByARN(arn, out)
		})
	}
	resources, err := list("arn:aws-us-gov:s3:::b")
	require.NoError(t, err)
	require.Len(t, resources, 1)
	assert.Equal(t, "b", resources[0].ResourceID)
	assert.Equal(t, "arn:aws-us-gov:s3:::b", resources[0].ARN)
	_, err = list("arn:aws:sns:us-east-1:123456789012:b")
	assert.ErrorContains(t, err, "invalid S3 ARN")
}
