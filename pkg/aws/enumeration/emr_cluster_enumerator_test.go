package enumeration

import (
	"net/http"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEMRClusterEnumerator(t *testing.T) {
	const arn = "arn:aws:elasticmapreduce:us-east-1:123456789012:cluster/"
	fake := newFakeAWS(t)
	fake.on("ListClusters", func(body string) fakeAWSResponse {
		if strings.Contains(body, "page2") {
			return fakeAWSResponse{http.StatusOK, `{"Clusters": [
				{"Id": "j-IDC", "Status": {"State": "WAITING"}}, {"Id": "j-LOCKED", "Status": {"State": "WAITING"}},
				{"Id": "j-GONE", "Status": {"State": "WAITING"}}, {"Id": "j-HIDDEN", "Status": {"State": "RUNNING"}}]}`}
		}
		return fakeAWSResponse{http.StatusOK, `{"Marker": "page2", "Clusters": [{"Id": "j-PLAIN", "ClusterArn": "arn:aws-us-gov:elasticmapreduce:us-gov-west-1:123456789012:cluster/j-PLAIN", "Status": {"State": "WAITING"}}, {"Id": "j-ROLES", "Status": {"State": "RUNNING"}}, {"Id": "j-SAME", "Status": {"State": "RUNNING"}}]}`}
	})
	denied := fakeAWSResponse{http.StatusBadRequest, `{"__type": "AccessDeniedException", "message": "denied"}`}
	configs := map[string]string{"j-ROLES": "roles", "j-SAME": "roles", "j-IDC": "idc", "j-LOCKED": "locked", "j-GONE": "gone"}
	fake.on("DescribeCluster", func(body string) fakeAWSResponse {
		if strings.Contains(body, "j-HIDDEN") {
			return denied
		}
		for id, config := range configs {
			if strings.Contains(body, id) {
				return fakeAWSResponse{http.StatusOK, `{"Cluster": {"Id": "` + id + `", "SecurityConfiguration": "` + config + `", "Ec2InstanceAttributes": {"IamInstanceProfile": "EMR_EC2"}}}`}
			}
		}
		return fakeAWSResponse{http.StatusOK, `{"Cluster": {"Id": "j-PLAIN", "Name": "plain", "ClusterArn": "` + arn + `j-PLAIN", "Ec2InstanceAttributes": {"IamInstanceProfile": "EMR_EC2"}}}`}
	})
	fake.on("DescribeSecurityConfiguration", func(body string) fakeAWSResponse {
		config := func(json string) fakeAWSResponse {
			return fakeAWSResponse{http.StatusOK, `{"SecurityConfiguration": "` + strings.ReplaceAll(json, `"`, `\"`) + `"}`}
		}
		switch {
		case strings.Contains(body, "roles"):
			return config(`{"AuthorizationConfiguration":{"IAMConfiguration":{"EnableApplicationScopedIAMRole":true,"DefaultApplicationScopedIAMRole":"arn:role/Default"}}}`)
		case strings.Contains(body, "idc"):
			return config(`{"AuthenticationConfiguration":{"IdentityCenterConfiguration":{"EnableIdentityCenter":true,"IAMRoleForEMRIdentityCenterApplicationARN":"arn:role/IDC"}}}`)
		case strings.Contains(body, "gone"):
			return fakeAWSResponse{http.StatusBadRequest, `{"__type": "InvalidRequestException", "message": "Security configuration with name 'gone' does not exist"}`}
		}
		return denied
	})

	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")
	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewEMRClusterEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
	})
	require.NoError(t, err)

	got := map[string]map[string]any{}
	for _, r := range resources {
		assert.Equal(t, "AWS::EMR::Cluster", r.ResourceType)
		want := arn + r.ResourceID
		if r.ResourceID == "j-PLAIN" { // as AWS says, also in other partitions
			want = "arn:aws-us-gov:elasticmapreduce:us-gov-west-1:123456789012:cluster/j-PLAIN"
		}
		assert.Equal(t, want, r.ARN)
		assert.Equal(t, "us-east-1", r.Region)
		got[r.ResourceID] = r.Properties
	}
	props := func(state, profile string, read, required bool, defaultRole string, idc bool, idcRole string) map[string]any {
		return map[string]any{
			"State": state, "IamInstanceProfile": profile, "SecurityConfigurationRead": read,
			"ExecutionRoleRequired": required, "DefaultExecutionRole": defaultRole,
			"IdentityCenter": idc, "IdentityCenterRole": idcRole,
		}
	}
	assert.Equal(t, map[string]map[string]any{
		"j-PLAIN":  props("WAITING", "EMR_EC2", true, false, "", false, ""),
		"j-ROLES":  props("RUNNING", "EMR_EC2", true, true, "arn:role/Default", false, ""),
		"j-SAME":   props("RUNNING", "EMR_EC2", true, true, "arn:role/Default", false, ""),
		"j-IDC":    props("WAITING", "EMR_EC2", true, false, "", true, "arn:role/IDC"),
		"j-LOCKED": props("WAITING", "EMR_EC2", false, false, "", false, ""),
		"j-GONE":   props("WAITING", "EMR_EC2", false, false, "", false, ""),
		"j-HIDDEN": props("RUNNING", "", false, false, "", false, ""),
	}, got)
	assert.Len(t, fake.requests("DescribeSecurityConfiguration"), 4, "one call per configuration")
	assert.Equal(t, 3, skipReport.Len(), "calls that failed are reported, not fatal")
	assert.NotContains(t, fake.requests("ListClusters")[0], "TERMINATED")
}
