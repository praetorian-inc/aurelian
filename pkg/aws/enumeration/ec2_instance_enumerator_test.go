package enumeration

import (
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildInstanceResource(t *testing.T) {
	instance := ec2types.Instance{
		InstanceId: aws.String("i-0e2d24b9aec1606c2"),
		State:      &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning},
		IamInstanceProfile: &ec2types.IamInstanceProfile{
			Arn: aws.String("arn:aws:iam::123456789012:instance-profile/admin-profile"),
		},
		MetadataOptions: &ec2types.InstanceMetadataOptionsResponse{
			HttpEndpoint: ec2types.InstanceMetadataEndpointStateEnabled, HttpTokens: ec2types.HttpTokensStateRequired, HttpPutResponseHopLimit: aws.Int32(1),
		},
	}

	r := buildInstanceResource(instance, "123456789012", "us-east-2")

	assert.Equal(t, "AWS::EC2::Instance", r.ResourceType)
	assert.Equal(t, "i-0e2d24b9aec1606c2", r.ResourceID)
	// ARN form must match the ssm/ec2 instance ResourcePatterns so instance-scoped
	// privesc actions (ec2:ReplaceIamInstanceProfileAssociation) resolve against it.
	assert.Equal(t, "arn:aws:ec2:us-east-2:123456789012:instance/i-0e2d24b9aec1606c2", r.ARN)
	assert.Equal(t, "123456789012", r.AccountRef)
	assert.Equal(t, "us-east-2", r.Region)
	assert.Equal(t, "running", r.Properties["State"])
	assert.Equal(t, "arn:aws:iam::123456789012:instance-profile/admin-profile", r.Properties["IamInstanceProfile"])
	assert.Equal(t, "enabled", r.Properties["MetadataHttpEndpoint"])
	assert.Equal(t, "required", r.Properties["MetadataHttpTokens"])
	assert.EqualValues(t, 1, r.Properties["MetadataHopLimit"])
	// Instances carry no resource policy.
	assert.Nil(t, r.ResourcePolicy)
}

func TestBuildInstanceResourceNilFields(t *testing.T) {
	instance := ec2types.Instance{
		InstanceId: aws.String("i-abc123"),
	}

	r := buildInstanceResource(instance, "123456789012", "us-west-2")

	assert.Equal(t, "arn:aws:ec2:us-west-2:123456789012:instance/i-abc123", r.ARN)
	assert.Equal(t, "", r.Properties["State"])
	assert.Equal(t, "", r.Properties["IamInstanceProfile"])
	assert.NotContains(t, r.Properties, "MetadataHttpEndpoint", "unknown, not off")
}

func TestEC2InstanceEnumeratorManagedNodes(t *testing.T) {
	for name, tc := range map[string]struct {
		listManagedNodes, denied bool
		want                     map[string]any
	}{
		"listed":    {listManagedNodes: true, want: map[string]any{"i-online": "Online", "i-lost": "ConnectionLost", "i-unmanaged": ""}},
		"denied":    {listManagedNodes: true, denied: true, want: map[string]any{"i-online": "Unknown", "i-lost": "Unknown", "i-unmanaged": "Unknown"}},
		"not asked": {want: map[string]any{"i-online": nil, "i-lost": nil, "i-unmanaged": nil}},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeAWS(t)
			fake.reply("DescribeInstances", `<DescribeInstancesResponse><reservationSet><item><instancesSet>
				<item><instanceId>i-online</instanceId></item><item><instanceId>i-lost</instanceId></item><item><instanceId>i-unmanaged</instanceId></item>
				</instancesSet></item></reservationSet></DescribeInstancesResponse>`)
			pages := 0
			fake.on("DescribeInstanceInformation", func(string) fakeAWSResponse {
				pages++
				if pages == 1 {
					return fakeAWSResponse{http.StatusOK, `{"NextToken": "page2", "InstanceInformationList": [
						{"InstanceId": "i-online", "PingStatus": "Online"}, {"InstanceId": "mi-0123456789abcdef0", "PingStatus": "Online"}]}`}
				}
				if tc.denied {
					return fakeAWSResponse{http.StatusBadRequest, jsonError("AccessDeniedException")}
				}
				return fakeAWSResponse{http.StatusOK, `{"InstanceInformationList": [{"InstanceId": "i-lost", "PingStatus": "ConnectionLost"}]}`}
			})
			skipReport := NewSkipReport()
			enum := NewEC2InstanceEnumerator(plugin.AWSCommonRecon{Regions: []string{"us-east-1"}, Concurrency: 1}, newFakeProvider(fake, "us-east-1"), skipReport)
			enum.ListManagedNodes = tc.listManagedNodes

			resources, err := collectFakeResources(t, enum.EnumerateAll)

			require.NoError(t, err)
			got := map[string]any{}
			for id, r := range byResourceID(resources) {
				got[id] = r.Properties["SSMPingStatus"]
			}
			assert.Equal(t, tc.want, got)
			if tc.denied {
				assertSkipRecorded(t, skipReport, "ssm", "DescribeInstanceInformation", "us-east-1", "AccessDeniedException")
			} else {
				assert.Zero(t, skipReport.Len())
			}
		})
	}
}
