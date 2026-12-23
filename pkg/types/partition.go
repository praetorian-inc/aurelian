package types

import "strings"

// regionPartitions maps the prefix of a region to its partition; every other
// region is in the partition aws.
var regionPartitions = map[string]string{
	"cn-":      "aws-cn",
	"us-gov-":  "aws-us-gov",
	"eusc-":    "aws-eusc",
	"us-iso-":  "aws-iso",
	"us-isob-": "aws-iso-b",
	"eu-isoe-": "aws-iso-e",
	"us-isof-": "aws-iso-f",
}

// PartitionOfRegion returns the partition in the ARNs of a region.
func PartitionOfRegion(region string) string {
	for prefix, partition := range regionPartitions {
		if strings.HasPrefix(region, prefix) {
			return partition
		}
	}
	return "aws"
}
