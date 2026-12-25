package recon

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/escalation"
	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeAccount answers the IAM snapshot, and every other call as an account without
// resources would. answers are the answers to some JSON calls, by operation or path.
type fakeAccount struct {
	deniedIn []string // regions
	answers  map[string]string
}

func (f fakeAccount) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	body := string(data)
	_, operation, _ := strings.Cut(r.Header.Get("X-Amz-Target"), ".")
	if operation == "" {
		operation = r.URL.Path
	}
	isEC2 := strings.Contains(body, "Version=2016-11-15")
	reply := func(status int, text string) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(text))
	}
	switch {
	case strings.Contains(body, "Action=GetCallerIdentity"):
		reply(http.StatusOK, `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::111111111111:user/u</Arn><UserId>U</UserId><Account>111111111111</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	case strings.Contains(body, "Action=GetAccountAuthorizationDetails"):
		reply(http.StatusOK, `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><IsTruncated>false</IsTruncated><UserDetailList><member><Arn>arn:aws:iam::111111111111:user/u</Arn><UserName>u</UserName></member></UserDetailList></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`)
	case slices.ContainsFunc(f.deniedIn, func(region string) bool { return strings.Contains(r.Header.Get("Authorization"), "/"+region+"/") }):
		w.Header().Set("X-Amzn-ErrorType", "AccessDeniedException")
		switch {
		case isEC2:
			reply(http.StatusForbidden, `<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>denied</Message></Error></Errors></Response>`)
		case strings.Contains(body, "Action="):
			reply(http.StatusForbidden, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>`)
		default:
			reply(http.StatusForbidden, `{}`)
		}
	case f.answers[operation] != "":
		reply(http.StatusOK, f.answers[operation])
	case strings.Contains(body, "Action="):
		action, _, _ := strings.Cut(body[strings.Index(body, "Action=")+len("Action="):], "&")
		reply(http.StatusOK, "<"+action+"Response><"+action+"Result></"+action+"Result></"+action+"Response>")
	case strings.Contains(r.Header.Get("Authorization"), "/s3/"):
		reply(http.StatusOK, `<ListAllMyBucketsResult></ListAllMyBucketsResult>`)
	default:
		reply(http.StatusOK, `{}`)
	}
}

func scanFakeAccount(t *testing.T, account fakeAccount, allRegions bool) *escalation.Model {
	server := httptest.NewServer(account)
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")

	m := &AWSGraphModule{}
	m.Regions, m.AllRegions = []string{"us-east-1", "eu-west-1"}, allRegions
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
	return got
}

// A resource that does not exist, one that could not be read and a region that was not
// scanned must not look the same, for any source that has a coverage flag.
func TestGraphTellsMissingFromUnread(t *testing.T) {
	both := []string{"eu-west-1", "us-east-1"}
	project, role := `"arn":"arn:aws:codebuild:us-east-1:111111111111:project/p"`, `"arn:aws:iam::111111111111:role/r"`
	definition := `"arn:aws:ecs:us-east-1:111111111111:task-definition/t:1"`
	jobDefinition := `"arn:aws:batch:us-east-1:111111111111:job-definition/j:2"`
	for name, tc := range map[string]struct {
		account    fakeAccount
		partial    bool
		unread     []string // regions
		wantInside []string // resources
	}{
		"nothing exists": {},
		"something exists": {
			account: fakeAccount{answers: map[string]string{
				"ListProjects": `{"projects":["p"]}`, "BatchGetProjects": `{"projects":[{"name":"p",` + project + `,"serviceRole":` + role + `}]}`,
				"ListTaskDefinitions": `{"taskDefinitionArns":[` + definition + `]}`, "DescribeTaskDefinition": `{"taskDefinition":{"family":"t","taskDefinitionArn":` + definition + `,"taskRoleArn":` + role + `}}`,
				"/v1/describejobdefinitions": `{"jobDefinitions":[{"jobDefinitionName":"j","jobDefinitionArn":` + jobDefinition + `,"containerProperties":{"jobRoleArn":` + role + `}}]}`,
			}},
			wantInside: []string{"arn:aws:codebuild:us-east-1:111111111111:project/p", "arn:aws:ecs:us-east-1:111111111111:task-definition/t:1", "arn:aws:batch:us-east-1:111111111111:job-definition/j:2"},
		},
		"denied":               {account: fakeAccount{deniedIn: both}, unread: both},
		"denied in one region": {account: fakeAccount{deniedIn: both[:1]}, unread: both[:1]},
		"not all regions":      {partial: true},
	} {
		t.Run(name, func(t *testing.T) {
			got := scanFakeAccount(t, tc.account, !tc.partial)

			unread := map[string][]string{}
			for _, e := range got.CollectionErrors {
				unread[e.Source] = append(unread[e.Source], e.Regions...)
			}
			var flags map[string]bool
			data, err := json.Marshal(got.CollectionCoverage["111111111111"])
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(data, &flags))
			assert.True(t, flags["iam_gaad"])
			for _, fromIAM := range []string{"iam_gaad", "role_instance_profiles"} {
				delete(flags, fromIAM) // without the IAM snapshot, there is no model
			}
			if tc.partial {
				assert.Empty(t, flags)
				return
			}
			assert.Len(t, flags, 17, "all flags except kms_key_policies, whose source is not collected")
			for flag := range flags {
				slices.Sort(unread[flag])
				assert.Equal(t, tc.unread, slices.Compact(unread[flag]), flag)
			}
			assert.ElementsMatch(t, tc.unread, unread["elasticmapreduce:ListClusters"], "a source without a flag")
			for _, want := range tc.wantInside {
				assert.True(t, slices.ContainsFunc(got.Resources, func(r escalation.Resource) bool { return r.ARN == want }), want)
			}
		})
	}
}

// The roles of jobs on EKS are not read. As long as the model can't say so, the flag
// must not claim that every role of a job definition is known.
func TestGraphBatchJobDefinitionsFlag(t *testing.T) {
	const arn = "arn:aws:batch:us-east-1:111111111111:job-definition/"
	const role = "arn:aws:iam::111111111111:role/r"
	ecs := `{"jobDefinitionName":"ecs","jobDefinitionArn":"` + arn + `ecs:1","containerProperties":{"jobRoleArn":"` + role + `"}}`
	eks := `{"jobDefinitionName":"eks","jobDefinitionArn":"` + arn + `eks:1","eksProperties":{"podProperties":{}}}`
	for name, tc := range map[string]struct {
		definitions string
		flag        bool
		resources   []string
		roles       int
	}{
		"only ECS": {ecs, true, []string{arn + "ecs:1"}, 1},
		"only EKS": {eks, false, []string{arn + "eks:1"}, 0},
		"both":     {ecs + "," + eks, false, []string{arn + "ecs:1", arn + "eks:1"}, 1},
		"none":     {"", true, nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := scanFakeAccount(t, fakeAccount{answers: map[string]string{"/v1/describejobdefinitions": `{"jobDefinitions":[` + tc.definitions + `]}`}}, true)

			coverage := got.CollectionCoverage["111111111111"]
			assert.Equal(t, tc.flag, coverage.BatchJobDefinitions)
			assert.True(t, coverage.StateMachines, "the other flags stay")
			var resources []string
			for _, r := range got.Resources {
				if r.Type == escalation.ResourceTypeBatchJobDefinition {
					resources = append(resources, r.ARN)
				}
			}
			assert.ElementsMatch(t, tc.resources, resources)
			roles := 0
			for _, fact := range got.StructuralFacts {
				if fact.Type == escalation.FactBatchJobRole {
					roles++
				}
			}
			assert.Equal(t, tc.roles, roles)
			for _, e := range got.CollectionErrors {
				assert.NotContains(t, e.Source, "batch")
			}
		})
	}
}
