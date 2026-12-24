package recon

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/escalation"
	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every call except the IAM snapshot is denied, so the account looks empty.
func TestGraphReportsDeniedListCalls(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.Contains(string(body), "Action=GetCallerIdentity"):
			_, _ = w.Write([]byte(`<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::111111111111:user/u</Arn><UserId>U</UserId><Account>111111111111</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))
		case strings.Contains(string(body), "Action=GetAccountAuthorizationDetails"):
			_, _ = w.Write([]byte(`<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><IsTruncated>false</IsTruncated><UserDetailList><member><Arn>arn:aws:iam::111111111111:user/u</Arn><UserName>u</UserName></member></UserDetailList></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`))
		case strings.Contains(string(body), "Version=2016-11-15"): // EC2
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>denied</Message></Error></Errors></Response>`))
		default:
			w.Header().Set("X-Amzn-ErrorType", "AccessDeniedException")
			w.WriteHeader(http.StatusForbidden)
			if strings.Contains(string(body), "Action=") {
				_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>`))
			} else {
				_, _ = w.Write([]byte(`{}`))
			}
		}
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	m := &AWSGraphModule{}
	m.Regions = []string{"us-east-1", "eu-west-1"}
	m.Concurrency = 2
	m.OutputDir = t.TempDir()
	m.Format = "escalation-solver-v1"
	m.ResourceType = []string{"all"}
	out := pipeline.New[model.AurelianModel]()
	var err error
	go func() {
		defer out.Close()
		err = m.Run(plugin.Config{Log: plugin.NewLogger(nil, true, true)}, out)
	}()
	var got *escalation.Model
	for result := range out.Range() {
		got, _ = result.(*escalation.Model)
	}

	require.NoError(t, err)
	require.NotNil(t, got)
	failed := map[string][]string{}
	for _, e := range got.CollectionErrors {
		failed[e.Source+" "+e.Error] = e.Regions
	}
	for _, want := range []string{
		"ec2:DescribeInstances ec2:DescribeInstances: UnauthorizedOperation",
		"stepfunctions:ListStateMachines stepfunctions:ListStateMachines: AccessDeniedException",
		"AWS::SNS::Topic cloudcontrol:ListResources: AccessDeniedException",
	} {
		assert.Equal(t, []string{"eu-west-1", "us-east-1"}, failed[want], want)
	}
}

func TestRecordSkippedCalls(t *testing.T) {
	coverage := escalation.NewCoverageTracker()
	recordSkippedCalls(coverage, []enumeration.SkippedOp{
		{Service: "ec2", Operation: "DescribeInstances", Region: "us-east-1", ErrorCode: "UnauthorizedOperation"},
		{Service: "ec2", Operation: "DescribeInstances", Region: "eu-west-1", ErrorCode: "UnauthorizedOperation"},
		{Service: "ec2", Operation: "DescribeInstances", Region: "us-east-1", ErrorCode: "UnauthorizedOperation"},
		{Service: "ec2", Operation: "DescribeInstances", Region: "eu-west-1", ErrorCode: "OptInRequired"},
		{Service: "cloudcontrol", Operation: "ListResources", ResourceType: "AWS::SNS::Topic", Region: "us-east-1", ErrorCode: "AccessDeniedException"},
		{Service: "athena", Operation: "List", ErrorCode: "AccessDeniedException"},
		// These would fail in every account, so they are not reported.
		{Service: "cloudcontrol", Operation: "ListResources", ResourceType: "AWS::Elasticsearch::Domain", Region: "us-east-1", ErrorCode: "UnsupportedActionException"},
		{Service: "apprunner", Operation: "ListServices", Region: "eu-west-1", ErrorCode: "RegionUnsupported"},
		{Service: "cloudcontrol", Operation: "ListResources", ResourceType: "AWS::SageMaker::Space", Region: "eu-west-1", ErrorCode: "TypeNotFoundException"},
	})
	assert.Equal(t, []escalation.CollectionError{
		{Source: "AWS::SNS::Topic", Error: "cloudcontrol:ListResources: AccessDeniedException", Regions: []string{"us-east-1"}},
		{Source: "athena:List", Error: "athena:List: AccessDeniedException", Regions: []string{}},
		{Source: "ec2:DescribeInstances", Error: "ec2:DescribeInstances: OptInRequired", Regions: []string{"eu-west-1"}},
		{Source: "ec2:DescribeInstances", Error: "ec2:DescribeInstances: UnauthorizedOperation", Regions: []string{"eu-west-1", "us-east-1"}},
	}, coverage.Errors())
}
