package recon

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/escalation"
	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAWSGraphModuleRegistration(t *testing.T) {
	mod, ok := plugin.Get(plugin.PlatformAWS, plugin.CategoryRecon, "graph")
	require.True(t, ok, "graph module should be registered")
	require.NotNil(t, mod)
}

func TestAWSGraphModuleMetadata(t *testing.T) {
	m := &AWSGraphModule{}
	assert.Equal(t, "graph", m.ID())
	assert.Equal(t, "AWS Graph Analysis", m.Name())
	assert.Equal(t, plugin.PlatformAWS, m.Platform())
	assert.Equal(t, plugin.CategoryRecon, m.Category())
	assert.Equal(t, "moderate", m.OpsecLevel())

	authors := m.Authors()
	require.Len(t, authors, 1)
	assert.Equal(t, "Praetorian", authors[0])
}

func TestAWSGraphModuleParameters(t *testing.T) {
	m := &AWSGraphModule{}
	params, err := plugin.ParametersFrom(m.Parameters())
	require.NoError(t, err)

	paramNames := make(map[string]bool)
	for _, p := range params {
		paramNames[p.Name] = true
	}

	// Must include Neo4j params from GraphOutputBase
	assert.True(t, paramNames["neo4j-uri"], "should have neo4j-uri param")
	assert.True(t, paramNames["neo4j-username"], "should have neo4j-username param")
	assert.True(t, paramNames["neo4j-password"], "should have neo4j-password param")

	// Must include AWS params from AWSCommonRecon
	assert.True(t, paramNames["profile"], "should have profile param")
	assert.True(t, paramNames["regions"], "should have regions param")

	// Must include org-policies-file
	assert.True(t, paramNames["org-policies-file"], "should have org-policies-file param")

	// Must include gaad-file and offline
	assert.True(t, paramNames["gaad-file"], "should have gaad-file param")
	assert.True(t, paramNames["offline"], "should have offline param")
}

func TestOfflineGraphOptsOutOfRegionDiscoveryWithoutRawArgumentCoupling(t *testing.T) {
	m := &AWSGraphModule{GraphConfig: GraphConfig{
		AWSCommonRecon: plugin.AWSCommonRecon{Regions: []string{"all"}},
		Offline:        true,
	}}

	err := m.AWSCommonRecon.PostBind(plugin.Config{}, m)
	require.NoError(t, err)
	require.Empty(t, m.Regions)
}

// TestEmitOutputsEmitsStructuralFacts verifies that emitOutputs emits
// StructuralFact values for collected resources that carry role references.
// This is the integration-level contract between the graph module and the
// structural facts collector: resources stored in resourcesWithPolicies
// produce structural facts in the output pipeline.
func TestEmitOutputsEmitsStructuralFacts(t *testing.T) {
	m := &AWSGraphModule{}
	m.log = plugin.NewLogger(nil, true, true)

	// Provide an empty GAAD so emitOutputs does not panic on nil.
	m.gaadData = &types.AuthorizationAccountDetails{
		AccountID: "111",
		Users:     store.NewMap[types.UserDetail](),
		Groups:    store.NewMap[types.GroupDetail](),
		Roles:     store.NewMap[types.RoleDetail](),
		Policies:  store.NewMap[types.ManagedPolicyDetail](),
	}

	// Seed the module with collected resources that carry role references.
	m.resourcesWithPolicies = store.NewMap[output.AWSResource]()
	m.resourcesWithPolicies.Set("cb", output.AWSResource{
		ResourceType: "AWS::CodeBuild::Project",
		ARN:          "arn:aws:codebuild:us-east-1:111:project/p",
		AccountRef:   "111",
		Region:       "us-east-1",
		Properties:   map[string]any{"ServiceRole": "arn:aws:iam::111:role/cb-role"},
	})
	m.resourcesWithPolicies.Set("lt", output.AWSResource{
		ResourceType: "AWS::EC2::LaunchTemplate",
		ARN:          "arn:aws:ec2:us-east-1:111:launch-template/lt-1",
		AccountRef:   "111",
		Region:       "us-east-1",
		Properties:   map[string]any{"IamInstanceProfile": "arn:aws:iam::111:instance-profile/ip"},
	})
	m.resourcesWithPolicies.Set("cfn", output.AWSResource{
		ResourceType: "AWS::CloudFormation::Stack",
		ARN:          "arn:aws:cloudformation:us-east-1:111:stack/s/g",
		AccountRef:   "111",
		Region:       "us-east-1",
		Properties:   map[string]any{"RoleARN": "arn:aws:iam::111:role/cfn-role"},
	})
	m.relationships = store.NewMap[output.AWSIAMRelationship]()

	out := pipeline.New[model.AurelianModel]()
	go func() {
		m.emitOutputs(out)
		out.Close()
	}()

	var facts []output.StructuralFact
	for result := range out.Range() {
		if f, ok := result.(output.StructuralFact); ok {
			facts = append(facts, f)
		}
	}

	require.GreaterOrEqual(t, len(facts), 3, "should emit at least 3 structural facts")

	factTypes := map[string]bool{}
	for _, f := range facts {
		factTypes[f.FactType] = true
	}
	assert.True(t, factTypes["codebuild_service_role"], "should emit codebuild_service_role fact")
	assert.True(t, factTypes["launch_template_instance_profile"], "should emit launch_template_instance_profile fact")
	assert.True(t, factTypes["cloudformation_stack_role"], "should emit cloudformation_stack_role fact")
}

func TestLoadGAADFromFile(t *testing.T) {
	gaadJSON := `{
		"accountId": "123456789012",
		"UserDetailList": [
			{"Arn": "arn:aws:iam::123456789012:user/admin", "UserName": "admin"}
		],
		"GroupDetailList": [],
		"RoleDetailList": [
			{"Arn": "arn:aws:iam::123456789012:role/test-role", "RoleName": "test-role"}
		],
		"Policies": []
	}`

	dir := t.TempDir()
	path := filepath.Join(dir, "gaad.json")
	require.NoError(t, os.WriteFile(path, []byte(gaadJSON), 0o644))

	m := &AWSGraphModule{}
	m.log = plugin.NewLogger(nil, true, true)

	err := m.loadGAADFromFile(path)
	require.NoError(t, err)
	require.NotNil(t, m.gaadData)

	assert.Equal(t, "123456789012", m.gaadData.AccountID)
	assert.Equal(t, 1, m.gaadData.Users.Len())
	assert.Equal(t, 1, m.gaadData.Roles.Len())
	assert.Equal(t, 0, m.gaadData.Groups.Len())
	assert.Equal(t, 0, m.gaadData.Policies.Len())
}

func TestLoadGAADFromRawAWSFileInfersAccountID(t *testing.T) {
	gaadJSON := `{
		"UserDetailList": [],
		"GroupDetailList": [],
		"RoleDetailList": [
			{"Arn": "arn:aws:iam::123456789012:role/test-role", "RoleName": "test-role"}
		],
		"Policies": []
	}`

	dir := t.TempDir()
	path := filepath.Join(dir, "raw-gaad.json")
	require.NoError(t, os.WriteFile(path, []byte(gaadJSON), 0o644))

	m := &AWSGraphModule{}
	m.log = plugin.NewLogger(nil, true, true)

	require.NoError(t, m.loadGAADFromFile(path))
	assert.Equal(t, "123456789012", m.gaadData.AccountID)
}

func TestLoadGAADFromFileRejectsMixedAccounts(t *testing.T) {
	gaadJSON := `{
		"UserDetailList": [
			{"Arn": "arn:aws:iam::111111111111:user/a", "UserName": "a"}
		],
		"GroupDetailList": [],
		"RoleDetailList": [
			{"Arn": "arn:aws:iam::222222222222:role/b", "RoleName": "b"}
		],
		"Policies": []
	}`

	dir := t.TempDir()
	path := filepath.Join(dir, "mixed-gaad.json")
	require.NoError(t, os.WriteFile(path, []byte(gaadJSON), 0o644))

	m := &AWSGraphModule{}
	m.log = plugin.NewLogger(nil, true, true)

	err := m.loadGAADFromFile(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "multiple account IDs")
}

func TestLoadGAADFromFile_FileNotFound(t *testing.T) {
	m := &AWSGraphModule{}
	m.log = plugin.NewLogger(nil, true, true)

	err := m.loadGAADFromFile("/nonexistent/gaad.json")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reading GAAD file")
}

func TestLoadGAADFromFile_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(path, []byte("not json"), 0o644))

	m := &AWSGraphModule{}
	m.log = plugin.NewLogger(nil, true, true)

	err := m.loadGAADFromFile(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parsing GAAD file")
}

func TestCollectInputs_OfflineMode(t *testing.T) {
	gaadJSON := `{
		"accountId": "123456789012",
		"UserDetailList": [],
		"GroupDetailList": [],
		"RoleDetailList": [],
		"Policies": []
	}`

	dir := t.TempDir()
	path := filepath.Join(dir, "gaad.json")
	require.NoError(t, os.WriteFile(path, []byte(gaadJSON), 0o644))

	m := &AWSGraphModule{}
	m.log = plugin.NewLogger(nil, true, true)
	m.GAADFile = path
	m.Offline = true

	err := m.collectInputs()
	require.NoError(t, err)
	require.NotNil(t, m.gaadData)
	assert.Equal(t, "123456789012", m.gaadData.AccountID)
}

// Offline analysis finds the permissions behind a wildcard as well as those that a
// policy names in full.
func TestOfflineAnalysisExpandsWildcards(t *testing.T) {
	const statement = `{"Effect": "Allow", %s, "Resource": "*"}`
	var roles []string
	for name, actions := range map[string]string{
		"named": `"Action": "iam:AttachRolePolicy"`, "service": `"Action": "iam:*"`, "all": `"Action": "*"`,
		"others": `"NotAction": "s3:*"`, "without": `"NotAction": "iam:*"`,
	} {
		roles = append(roles, fmt.Sprintf(`{"Arn": "arn:aws:iam::111111111111:role/%[1]s", "RoleName": "%[1]s",
			"RolePolicyList": [{"PolicyName": "p", "PolicyDocument": {"Statement": [%[2]s]}}]}`, name, fmt.Sprintf(statement, actions)))
	}
	m := &AWSGraphModule{}
	m.log = plugin.NewLogger(nil, true, true)
	m.Offline = true
	m.GAADFile = filepath.Join(t.TempDir(), "gaad.json")
	require.NoError(t, os.WriteFile(m.GAADFile, []byte(`{"RoleDetailList": [`+strings.Join(roles, ",")+`]}`), 0o600))
	require.NoError(t, m.collectInputs())
	require.NoError(t, m.analyzeIAMPermissions())

	for role, want := range map[string]bool{"named": true, "service": true, "all": true, "others": true, "without": false} {
		_, found := m.relationships.Get("arn:aws:iam::111111111111:role/" + role + "|iam:AttachRolePolicy|arn:aws:iam::111111111111:role/named")
		assert.Equal(t, want, found, role)
	}
}

// An offline model must use the login profiles, service trust and SCPs that its
// files contain, and must tell the operator what they do not contain.
func TestOfflineSolverModel(t *testing.T) {
	const (
		account = "111111111111"
		user    = `{"Arn": "arn:aws:iam::111111111111:user/%s", "UserName": "%s"%s}`
		role    = `{"Arn": "arn:aws:iam::111111111111:role/R", "RoleName": "R", "AssumeRolePolicyDocument": {"Statement": [
			{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}}`
		orgPolicies = `{"scps": [{"policySummary": {"Arn": "arn:scp"}, "policyContent": {"Statement": [
				{"Effect": "Deny", "Action": "iam:*", "Resource": "*"}]}}],
			"targets": [{"id": "111111111111", "type": "ACCOUNT", "account": {"id": "111111111111"}, "scps": {"direct": ["arn:scp"]}}]}`

		unknownUsers = "2 of 2 users"
		truncated    = "all pages"
		noSCPs       = "--org-policies-file"
	)
	enriched := `, "AccessKeyCount": 0, "HasLoginProfile": `
	for name, tc := range map[string]struct {
		alice, bob, extra string
		orgPolicies       bool
		wantFacts         []escalation.StructuralFactType
		warns, silent     []string
		incomplete        bool // the model has an error about it
	}{
		"complete files": {
			alice: enriched + "true", bob: enriched + "false", orgPolicies: true,
			wantFacts: []escalation.StructuralFactType{"service_trust", "trust_policy_read", "user_with_login_profile", "user_without_login_profile"},
			silent:    []string{unknownUsers, truncated, noSCPs},
		},
		"AWS CLI output without SCPs": {
			wantFacts: []escalation.StructuralFactType{"service_trust", "trust_policy_read"},
			warns:     []string{unknownUsers, noSCPs},
			silent:    []string{truncated},
		},
		"one page of the API response": {
			alice: enriched + "true", bob: enriched + "false", orgPolicies: true, extra: `"IsTruncated": true,`,
			wantFacts: []escalation.StructuralFactType{"service_trust", "trust_policy_read", "user_with_login_profile", "user_without_login_profile"},
			warns:     []string{truncated},
			silent:    []string{unknownUsers, noSCPs}, incomplete: true,
		},
		"AWS CLI output with --max-items": {
			alice: enriched + "true", bob: enriched + "false", orgPolicies: true, extra: `"NextToken": "eyJNYXJrZXIiOiAibTEifQ==",`,
			wantFacts: []escalation.StructuralFactType{"service_trust", "trust_policy_read", "user_with_login_profile", "user_without_login_profile"},
			warns:     []string{truncated},
			silent:    []string{unknownUsers, noSCPs}, incomplete: true,
		},
		"last page of the API response": {
			alice: enriched + "true", bob: enriched + "false", orgPolicies: true, extra: `"IsTruncated": false,`,
			wantFacts: []escalation.StructuralFactType{"service_trust", "trust_policy_read", "user_with_login_profile", "user_without_login_profile"},
			silent:    []string{unknownUsers, truncated, noSCPs},
		},
	} {
		t.Run(name, func(t *testing.T) {
			write := func(name, content string) string {
				path := filepath.Join(t.TempDir(), name)
				require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
				return path
			}
			m := &AWSGraphModule{}
			m.Offline, m.Format = true, "escalation-solver-v1"
			m.GAADFile = write("gaad.json", fmt.Sprintf(`{%s "UserDetailList": [%s, %s], "RoleDetailList": [%s]}`, tc.extra,
				fmt.Sprintf(user, "alice", "alice", tc.alice), fmt.Sprintf(user, "bob", "bob", tc.bob), role))
			if tc.orgPolicies {
				m.OrgPoliciesFile = write("org.json", orgPolicies)
			}
			require.NoError(t, m.OrgPoliciesParam.PostBind(plugin.Config{}, m))

			var log bytes.Buffer
			out := pipeline.New[model.AurelianModel]()
			var runErr error
			go func() {
				defer out.Close()
				runErr = m.Run(plugin.Config{Log: plugin.NewLogger(&log, true, false)}, out)
			}()
			models, err := out.Collect()
			require.NoError(t, err)
			require.NoError(t, runErr)
			require.Len(t, models, 1)
			solverModel := models[0].(*escalation.Model)

			var facts []escalation.StructuralFactType
			for _, fact := range solverModel.StructuralFacts {
				facts = append(facts, fact.Type)
			}
			assert.ElementsMatch(t, tc.wantFacts, facts)
			assert.True(t, solverModel.CollectionCoverage[account].IAMGAAD)
			if tc.incomplete {
				require.Len(t, solverModel.CollectionErrors, 1)
				assert.Equal(t, "iam_gaad", solverModel.CollectionErrors[0].Source)
				assert.Contains(t, solverModel.CollectionErrors[0].Error, "get-account-authorization-details")
			} else {
				assert.Empty(t, solverModel.CollectionErrors)
			}
			for _, entry := range solverModel.PermissionSource.Entries {
				var sources []string
				for _, statement := range entry.EffectiveStatements {
					sources = append(sources, statement.Source)
				}
				if tc.orgPolicies {
					assert.Equal(t, []string{"scp:" + account}, sources, entry.Principal)
				} else {
					assert.Empty(t, sources, entry.Principal)
				}
			}
			assert.Contains(t, log.String(), "resource policies")
			for _, warning := range tc.warns {
				assert.Contains(t, log.String(), warning)
			}
			for _, warning := range tc.silent {
				assert.NotContains(t, log.String(), warning)
			}
		})
	}
}

func TestEmitEscalationModelReportsManagedNodes(t *testing.T) {
	m := &AWSGraphModule{}
	m.AllRegions = true
	m.log = plugin.NewLogger(nil, true, true)
	m.gaadData = types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{Arn: "arn:aws:iam::111111111111:role/R", RoleName: "R"}}, nil)
	m.resourcesWithPolicies = store.NewMap[output.AWSResource]()
	m.skippedCalls = []enumeration.SkippedOp{
		{Region: "us-west-2", Service: "ssm", Operation: "DescribeInstanceInformation", ErrorCode: "AccessDeniedException"},
		{Region: "eu-west-1", Service: "ssm", Operation: "DescribeInstanceInformation", ErrorCode: "AccessDeniedException"},
		{Region: "us-east-1", Service: "ssm", Operation: "ListDocuments", ErrorCode: "AccessDeniedException"},
	}

	out := pipeline.New[model.AurelianModel]()
	var err error
	go func() {
		defer out.Close()
		err = m.emitEscalationModel(out)
	}()
	var got *escalation.Model
	for result := range out.Range() {
		got, _ = result.(*escalation.Model)
	}

	require.NoError(t, err)
	require.NotNil(t, got)
	assert.True(t, got.CollectionCoverage["111111111111"].SSMManagedInstances)
	require.Len(t, got.CollectionErrors, 2, "each denied call is reported once")
	assert.Equal(t, "ssm:ListDocuments", got.CollectionErrors[1].Source)
	assert.Equal(t, "ssm_managed_instances", got.CollectionErrors[0].Source)
	assert.Contains(t, got.CollectionErrors[0].Error, "AccessDeniedException")
	assert.Equal(t, []string{"eu-west-1", "us-west-2"}, got.CollectionErrors[0].Regions)
}
