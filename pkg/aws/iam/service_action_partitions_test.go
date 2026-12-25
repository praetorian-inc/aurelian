package iam

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResourcePatternsMatchEveryPartition(t *testing.T) {
	for _, partition := range []string{"aws", "aws-us-gov", "aws-cn", "aws-iso-b"} {
		role := "arn:" + partition + ":iam::111111111111:role/r"
		assert.True(t, IsValidActionForResource("iam:PassRole", role), partition)
		matched := false
		for _, pattern := range GetResourcePatternsFromAction("iam:PassRole") {
			matched = matched || pattern.MatchString(role)
		}
		assert.True(t, matched, partition)
	}
	assert.False(t, IsValidActionForResource("iam:PassRole", "arn:aws-us-gov:iam::111111111111:user/u"))
	assert.False(t, IsValidActionForResource("iam:PassRole", "arn:other:iam::111111111111:role/r"))
}
