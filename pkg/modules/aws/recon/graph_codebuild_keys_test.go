package recon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/escalation"
	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	ownerKeyID    = "AKIAIOSFODNN7EXAMPLE"
	inactiveKeyID = "AKIAI44QH8DHBEXAMPLE"
	unknownKeyID  = "AKIAUNKNOWN7EXAMPLE1"
	exampleSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

// keyVariables are the variables of a project that holds an access key.
func keyVariables(prefix, keyID, valueType string) string {
	return fmt.Sprintf(`{"name":"%[1]sAWS_ACCESS_KEY_ID","value":"%[2]s","type":"%[3]s"},
		{"name":"%[1]sAWS_SECRET_ACCESS_KEY","value":"%[4]s","type":"%[3]s"}`, prefix, keyID, valueType, exampleSecret)
}

var projectVariables = map[string]string{
	"standard": keyVariables("", ownerKeyID, "PLAINTEXT"),
	"prefixed": keyVariables("DEPLOY_", ownerKeyID, "PLAINTEXT"),
	"both":     keyVariables("", ownerKeyID, "PLAINTEXT") + "," + keyVariables("DEPLOY_", ownerKeyID, "PLAINTEXT"),
	"inactive": keyVariables("", inactiveKeyID, "PLAINTEXT"),
	"unknown":  keyVariables("", unknownKeyID, "PLAINTEXT"),
	"stored":   keyVariables("", ownerKeyID, "SECRETS_MANAGER"),
	"empty":    "",
}

// unknownKeys is the error for projects with a key that belongs to no known user.
func unknownKeys(projects ...string) string {
	for i, name := range projects {
		projects[i] = "arn:aws:codebuild:us-east-1:123456789012:project/" + name
	}
	return unknownKeyReason + strings.Join(projects, ", ") + " []"
}

func TestGraphLinksProjectsToTheOwnersOfPlaintextKeys(t *testing.T) {
	fact := func(project string, confidence float64) escalation.StructuralFact {
		return escalation.StructuralFact{
			Type:       escalation.FactCodeBuildPlaintextAccessKey,
			From:       "arn:aws:codebuild:us-east-1:123456789012:project/" + project,
			To:         "arn:aws:iam::123456789012:user/owner",
			Confidence: confidence,
		}
	}
	found := []escalation.StructuralFact{fact("both", 1), fact("prefixed", 0.5), fact("standard", 1)}

	for name, tt := range map[string]struct {
		denied string
		facts  []escalation.StructuralFact
		errors []string
	}{
		"everything was read": {facts: found, errors: []string{unknownKeys("unknown")}},
		"projects were not listed": {denied: "ListProjects", errors: []string{
			"codebuild:ListProjects: AccessDeniedException [us-east-1]",
		}},
		"projects were not described": {denied: "BatchGetProjects", errors: []string{
			"codebuild:BatchGetProjects: AccessDeniedException [us-east-1]",
		}},
		"the keys of the users were not read": {denied: "ListAccessKeys", errors: []string{
			"iam:ListAccessKeys failed for 2 of 2 users []",
			strings.TrimSuffix(unknownKeys("both", "inactive", "prefixed", "standard", "unknown"), " []") + unreadOwnerReason + " []",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			results, _ := runGraphWithProjects(t, "escalation-solver-v1", tt.denied)
			require.Len(t, results, 1)
			m := results[0].(*escalation.Model)

			var facts []escalation.StructuralFact
			for _, f := range m.StructuralFacts {
				if f.Type == escalation.FactCodeBuildPlaintextAccessKey {
					facts = append(facts, f)
				}
			}
			assert.Equal(t, tt.facts, facts)
			assert.True(t, m.CollectionCoverage["123456789012"].CodeBuildEnvironmentVariables)

			var errors []string
			for _, e := range m.CollectionErrors {
				if e.Source == codeBuildVariablesSource {
					errors = append(errors, fmt.Sprint(e.Error, " ", e.Regions))
				}
			}
			assert.Equal(t, tt.errors, errors)
		})
	}
}

func TestRegionsWithoutCodeBuildAreNotUnread(t *testing.T) {
	coverage := escalation.NewCoverageTracker()
	recordUnreadKeys(coverage, []enumeration.SkippedOp{
		{Region: "us-west-1", Service: "codebuild", Operation: "ListProjects", ErrorCode: "RegionUnsupported"},
		{Region: "af-south-1", Service: "codebuild", Operation: "ListProjects", ErrorCode: "OptInRequired"},
	}, types.NewAuthorizationAccountDetails("123456789012", nil, nil, nil, nil))
	assert.Empty(t, coverage.Errors())
}

func TestGraphNeverWritesPlaintextKeys(t *testing.T) {
	for _, format := range []string{"json", "escalation-solver-v1"} {
		t.Run(format, func(t *testing.T) {
			results, log := runGraphWithProjects(t, format, "")
			data, err := json.Marshal(results)
			require.NoError(t, err)
			assert.Contains(t, string(data), "project/standard")
			for _, value := range []string{ownerKeyID, inactiveKeyID, unknownKeyID, exampleSecret} {
				assert.NotContains(t, string(data), value)
				assert.NotContains(t, log, value)
			}
		})
	}
}

// runGraphWithProjects runs the graph command against a local server with two users
// and the projects of projectVariables. It returns the results and the debug log.
func runGraphWithProjects(t *testing.T, format, denied string) ([]model.AurelianModel, string) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, action, _ := strings.Cut(r.Header.Get("X-Amz-Target"), ".")
		form, _ := url.ParseQuery(string(body))
		if action == "" {
			action = form.Get("Action")
		}
		if action == denied {
			action = ""
		}
		switch action {
		case "GetCallerIdentity":
			_, _ = fmt.Fprint(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
		case "GetAccountAuthorizationDetails":
			_, _ = fmt.Fprint(w, `<GetAccountAuthorizationDetailsResponse><GetAccountAuthorizationDetailsResult><UserDetailList>
				<member><UserName>owner</UserName><Arn>arn:aws:iam::123456789012:user/owner</Arn></member>
				<member><UserName>other</UserName><Arn>arn:aws:iam::123456789012:user/other</Arn></member>
				</UserDetailList></GetAccountAuthorizationDetailsResult></GetAccountAuthorizationDetailsResponse>`)
		case "ListAccessKeys":
			keyID, status := ownerKeyID, "Active"
			if form.Get("UserName") == "other" {
				keyID, status = inactiveKeyID, "Inactive"
			}
			_, _ = fmt.Fprintf(w, `<ListAccessKeysResponse><ListAccessKeysResult><AccessKeyMetadata><member>
				<AccessKeyId>%s</AccessKeyId><Status>%s</Status></member></AccessKeyMetadata></ListAccessKeysResult></ListAccessKeysResponse>`, keyID, status)
		case "ListProjects":
			names := []string{}
			for name := range projectVariables {
				names = append(names, name)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"projects": names})
		case "BatchGetProjects":
			var projects []string
			for name, variables := range projectVariables {
				projects = append(projects, fmt.Sprintf(`{"name":"%[1]s","arn":"arn:aws:codebuild:us-east-1:123456789012:project/%[1]s",
					"environment":{"environmentVariables":[%[2]s]}}`, name, variables))
			}
			_, _ = fmt.Fprintf(w, `{"projects":[%s]}`, strings.Join(projects, ","))
		default:
			w.WriteHeader(http.StatusForbidden)
			if form.Get("Action") != "" {
				_, _ = fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>`)
			} else {
				_, _ = fmt.Fprint(w, `{"__type":"AccessDeniedException","message":"denied"}`)
			}
		}
	}))
	t.Cleanup(server.Close)

	missing := filepath.Join(t.TempDir(), "none")
	for name, value := range map[string]string{
		"AWS_ENDPOINT_URL": server.URL, "AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test",
		"AWS_SESSION_TOKEN": "", "AWS_PROFILE": "", "AWS_EC2_METADATA_DISABLED": "true",
		"AWS_CONFIG_FILE": missing, "AWS_SHARED_CREDENTIALS_FILE": missing,
	} {
		t.Setenv(name, value)
	}
	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(previous)

	m := &AWSGraphModule{}
	m.AWSCommonRecon = plugin.AWSCommonRecon{
		AWSReconBase: plugin.AWSReconBase{OutputDir: t.TempDir()},
		Concurrency:  2, Regions: []string{"us-east-1"}, ResourceType: []string{"all"},
	}
	m.Format = format
	out := pipeline.New[model.AurelianModel]()
	done := make(chan error, 1)
	go func() {
		defer out.Close()
		done <- m.Run(plugin.Config{Log: plugin.NewLogger(io.Discard, true, true)}, out)
	}()
	results, err := out.Collect()
	require.NoError(t, err)
	require.NoError(t, <-done)
	return results, log.String()
}
