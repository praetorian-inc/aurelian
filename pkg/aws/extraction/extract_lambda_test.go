package extraction

import (
	"context"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractors_LambdaCodeRegistered(t *testing.T) {
	extractors := getExtractors("AWS::Lambda::Function")
	require.NotEmpty(t, extractors, "expected extractors registered for AWS::Lambda::Function")

	var found bool
	for _, e := range extractors {
		if e.Name == "lambda-code" {
			found = true
			break
		}
	}
	assert.True(t, found, "expected lambda-code extractor registered for AWS::Lambda::Function")
}

// An access key and its secret only match as a pair if they are in one input,
// next to each other.
func TestExtractLambda_VariablesAreSentTogether(t *testing.T) {
	cfg := fakeAWSConfigWithResponse(`{"Configuration":{"Environment":{"Variables":{
		"Z_LAST":"z","S3_SECRET_KEY":"secret","A_FIRST":"a","S3_ACCESS_KEY":"key"}}}}`)
	r := output.AWSResource{ResourceType: "AWS::Lambda::Function", ResourceID: "f", ARN: "arn:aws:lambda:us-east-1:123456789012:function:f"}

	out := pipeline.New[output.ScanInput]()
	go func() {
		defer out.Close()
		assert.NoError(t, extractLambda(extractContext{Context: context.Background(), AWSConfig: cfg}, r, out))
	}()
	items, err := out.Collect()
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, r.ARN, items[0].ResourceID)
	assert.Equal(t, "A_FIRST=a\nS3_ACCESS_KEY=key\nS3_SECRET_KEY=secret\nZ_LAST=z\n", string(items[0].Content))
}
