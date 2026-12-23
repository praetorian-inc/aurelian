package types

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPartitionOfRegion(t *testing.T) {
	for region, want := range map[string]string{
		"us-east-1": "aws", "": "aws", "cn-north-1": "aws-cn", "us-gov-west-1": "aws-us-gov",
		"eusc-de-east-1": "aws-eusc", "us-iso-east-1": "aws-iso", "us-isob-east-1": "aws-iso-b",
	} {
		assert.Equal(t, want, PartitionOfRegion(region), region)
	}
}

func TestBuildResourceARNPartition(t *testing.T) {
	const region, account = "us-gov-west-1", "111111111111"
	for _, tc := range [][3]string{
		{"AWS::SQS::Queue", "https://sqs.us-gov-west-1.amazonaws.com/111111111111/q", "arn:aws-us-gov:sqs:us-gov-west-1:111111111111:q"},
		{"AWS::SQS::Queue", "q", "arn:aws-us-gov:sqs:us-gov-west-1:111111111111:q"},
		{"AWS::EC2::Instance", "i-1", "arn:aws-us-gov:ec2:us-gov-west-1:111111111111:instance/i-1"},
		{"AWS::S3::Bucket", "b", "arn:aws-us-gov:s3:::b"},
		{"AWS::Lambda::Function", "f", "arn:aws-us-gov:lambda:us-gov-west-1:111111111111:function:f"},
		{"AWS::SNS::Topic", "arn:aws-cn:sns:cn-north-1:111111111111:t", "arn:aws-cn:sns:cn-north-1:111111111111:t"},
	} {
		assert.Equal(t, tc[2], BuildResourceARN(tc[1], tc[0], region, account).String(), tc[1])
	}
}

// A collector that writes a fixed partition gives resources in GovCloud and China
// an ARN that no policy names.
func TestCollectorsWriteNoFixedPartition(t *testing.T) {
	for _, dir := range []string{".", "../aws/enumeration", "../aws/resourcepolicies", "../modules/aws/enrichers"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		require.NoError(t, err)
		require.NotEmpty(t, files, dir)
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
			require.NoError(t, err)
			ast.Inspect(file, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.BasicLit:
					assert.NotContains(t, node.Value, "arn:aws:", "%s: use PartitionOfRegion", name)
				case *ast.KeyValueExpr:
					key, _ := node.Key.(*ast.Ident)
					value, _ := node.Value.(*ast.BasicLit)
					if key != nil && key.Name == "Partition" && value != nil {
						assert.Fail(t, "fixed partition", "%s: use PartitionOfRegion", name)
					}
				}
				return true
			})
		}
	}
}
