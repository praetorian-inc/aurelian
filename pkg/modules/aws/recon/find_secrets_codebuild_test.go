package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Not a real key. It is split so that secret scanners ignore this file.
var (
	codeBuildTestKeyID  = "AKIA" + "DEADBEEFDEADBEEF"
	codeBuildTestSecret = "kX9vQ2mZ7pLr4TnW8sYb" + "1HdJ6fGc3RaVe5UiOq0M"
)

func codeBuildTestVar(name, value, varType string) map[string]any {
	return map[string]any{"name": name, "value": value, "type": varType}
}

// runFindSecretsOnCodeBuild runs the whole module against a local server that
// answers as CodeBuild. A project without an entry in projects is denied, or the
// token expires if its name is "expired".
func runFindSecretsOnCodeBuild(t *testing.T, modifiedSince string, names []string, projects map[string]map[string]any) ([]output.AurelianRisk, error) {
	t.Helper()
	arnOf := func(name string) string { return "arn:aws:codebuild:ca-west-1:123456789012:project/" + name }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		body, _ := io.ReadAll(r.Body)
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, ".ListProjects"):
			_ = json.NewEncoder(w).Encode(map[string]any{"projects": names})
		case strings.HasSuffix(target, ".BatchGetProjects"):
			var req struct{ Names []string }
			_ = json.Unmarshal(body, &req)
			var found []map[string]any
			for _, name := range req.Names {
				single := strings.HasPrefix(name, "arn:")
				name = strings.TrimPrefix(name, arnOf(""))
				project := map[string]any{"name": name, "arn": arnOf(name)}
				details, ok := projects[name]
				if single && !ok {
					w.WriteHeader(http.StatusBadRequest)
					code := "AccessDeniedException"
					if name == "expired" {
						code = "ExpiredTokenException"
					}
					_, _ = fmt.Fprintf(w, `{"__type":%q}`, code)
					return
				}
				for k, v := range details {
					project[k] = v
				}
				found = append(found, project)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"projects": found})
		default:
			t.Errorf("unexpected call %q", target)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)

	t.Setenv("AWS_ENDPOINT_URL", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))

	m := &AWSFindSecretsModule{}
	// The limit per region is shared by the whole process, so this test uses a
	// region that no other test here uses. With a limit of 1 the module hangs.
	m.Regions = []string{"ca-west-1"}
	m.ResourceType = []string{"AWS::CodeBuild::Project"}
	m.Concurrency = 5
	m.ModifiedSince = modifiedSince
	m.DBPath = filepath.Join(t.TempDir(), "titus.db")

	out := pipeline.New[model.AurelianModel]()
	var runErr error
	go func() {
		runErr = m.Run(plugin.Config{Context: context.Background(), Log: plugin.NewLogger(io.Discard, true, true)}, out)
		out.Close()
	}()
	items, err := out.Collect()
	require.NoError(t, err)

	var risks []output.AurelianRisk
	for _, item := range items {
		if risk, ok := item.(output.AurelianRisk); ok {
			risks = append(risks, risk)
		}
	}
	return risks, runErr
}

func riskContexts(risks []output.AurelianRisk, project string) string {
	var b strings.Builder
	for _, risk := range risks {
		if strings.Contains(risk.ImpactedResourceID, ":project/"+project+":") {
			b.WriteString(risk.Name + " " + string(risk.Context) + "\n")
		}
	}
	return b.String()
}

func TestFindSecrets_CodeBuild(t *testing.T) {
	buildspec := func(id string) map[string]any {
		return map[string]any{
			"type":             "NO_SOURCE",
			"sourceIdentifier": id,
			"buildspec":        "version: 0.2\nenv:\n  variables:\n    KEY: " + codeBuildTestKeyID + "\n    SECRET: " + codeBuildTestSecret + "\n",
		}
	}
	risks, err := runFindSecretsOnCodeBuild(t, "",
		[]string{"denied", "variables", "inline", "secondary", "references"},
		map[string]map[string]any{
			"variables": {"environment": map[string]any{"environmentVariables": []any{
				codeBuildTestVar("AWS_ACCESS_KEY_ID", codeBuildTestKeyID, "PLAINTEXT"),
				codeBuildTestVar("AWS_SECRET_ACCESS_KEY", codeBuildTestSecret, "PLAINTEXT"),
			}}},
			"inline":    {"source": buildspec("")},
			"secondary": {"secondarySources": []any{buildspec("tools")}},
			// The values have the shape of a key only to show that they are not read.
			"references": {"environment": map[string]any{"environmentVariables": []any{
				codeBuildTestVar("AWS_ACCESS_KEY_ID", codeBuildTestKeyID, "PARAMETER_STORE"),
				codeBuildTestVar("AWS_SECRET_ACCESS_KEY", codeBuildTestSecret, "SECRETS_MANAGER"),
			}}},
		})
	require.NoError(t, err)

	for _, project := range []string{"variables", "inline", "secondary"} {
		assert.Contains(t, riskContexts(risks, project), "np.aws.6", "%s: the key and its secret are found as a pair", project)
	}
	assert.Empty(t, riskContexts(risks, "references"))
	assert.Empty(t, riskContexts(risks, "denied"))
}

func TestFindSecrets_CodeBuildModifiedSince(t *testing.T) {
	project := func(lastModified int) map[string]any {
		return map[string]any{"lastModified": lastModified, "environment": map[string]any{"environmentVariables": []any{
			codeBuildTestVar("AWS_ACCESS_KEY_ID", codeBuildTestKeyID, "PLAINTEXT"),
			codeBuildTestVar("AWS_SECRET_ACCESS_KEY", codeBuildTestSecret, "PLAINTEXT"),
		}}}
	}
	projects := map[string]map[string]any{"old": project(1600000000), "new": project(1800000000)}
	const since = "2023-11-14T00:00:00Z" // between the two

	risks, err := runFindSecretsOnCodeBuild(t, since, []string{"old", "new"}, projects)
	require.NoError(t, err)
	assert.Contains(t, riskContexts(risks, "new"), "np.aws.6")
	assert.Empty(t, riskContexts(risks, "old"))

	_, err = runFindSecretsOnCodeBuild(t, since, []string{"new", "expired"}, projects)
	assert.Error(t, err, "a project that could not be read must not move the checkpoint")
}
