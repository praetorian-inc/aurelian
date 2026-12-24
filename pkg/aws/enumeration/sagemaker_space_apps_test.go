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

// A session on a space needs a running app, so the space says if it has one.
func TestSageMakerSpaceEnumeratorRunningApps(t *testing.T) {
	space := func(domain, name, remoteAccess string) string {
		return `{"DomainId": "` + domain + `", "SpaceName": "` + name + `", "SpaceSharingSettingsSummary": {"SharingType": "Shared"}, "SpaceSettingsSummary": {"RemoteAccess": "` + remoteAccess + `"}}`
	}
	app := func(domain, name, kind, status string) string {
		return `{"DomainId": "` + domain + `", "SpaceName": "` + name + `", "AppType": "` + kind + `", "Status": "` + status + `"}`
	}
	list := func(t *testing.T, spaces []string, apps func(body string) fakeAWSResponse) (map[string]any, *fakeAWS, *SkipReport) {
		fake := newFakeAWS(t)
		fake.on("ListSpaces", func(string) fakeAWSResponse {
			return fakeAWSResponse{http.StatusOK, `{"Spaces": [` + strings.Join(spaces, ",") + `]}`}
		})
		fake.on("DescribeDomain", func(string) fakeAWSResponse { return fakeAWSResponse{http.StatusOK, `{}`} })
		fake.on("ListApps", apps)
		skipReport := NewSkipReport()
		provider := newFakeProvider(fake, "us-east-1")
		resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
			return NewSageMakerSpaceEnumerator(provider.AWSCommonRecon, provider, skipReport).EnumerateAll(out)
		})
		require.NoError(t, err)
		running := map[string]any{}
		for _, r := range resources {
			if value, ok := r.Properties["Running"]; ok {
				running[r.ResourceID] = value
			}
		}
		return running, fake, skipReport
	}

	t.Run("apps", func(t *testing.T) {
		running, fake, _ := list(t, []string{
			space("d-1", "lab", "ENABLED"), space("d-1", "editor", "ENABLED"), space("d-1", "stopped", "ENABLED"),
			space("d-1", "starting", "ENABLED"), space("d-1", "kernel", "ENABLED"), space("d-2", "lab", "ENABLED"), space("d-1", "off", "DISABLED"),
		}, func(body string) fakeAWSResponse {
			if strings.Contains(body, "page2") {
				return fakeAWSResponse{http.StatusOK, `{"Apps": [` + app("d-1", "editor", "CodeEditor", "InService") + `]}`}
			}
			return fakeAWSResponse{http.StatusOK, `{"NextToken": "page2", "Apps": [` + strings.Join([]string{
				app("d-1", "lab", "JupyterLab", "Deleted"), app("d-1", "lab", "JupyterLab", "InService"), app("d-1", "stopped", "JupyterLab", "Deleted"),
				app("d-1", "starting", "JupyterLab", "Pending"), app("d-1", "kernel", "KernelGateway", "InService"),
			}, ",") + `]}`}
		})
		assert.Equal(t, map[string]any{"d-1/lab": true, "d-1/editor": true, "d-1/stopped": false, "d-1/starting": false, "d-1/kernel": false, "d-2/lab": false}, running)
		assert.Len(t, fake.requests("ListApps"), 2, "one list with two pages")
	})
	t.Run("denied", func(t *testing.T) {
		running, fake, skipReport := list(t, []string{space("d-1", "a", "ENABLED"), space("d-1", "b", "ENABLED")}, func(string) fakeAWSResponse {
			return fakeAWSResponse{http.StatusBadRequest, `{"__type": "AccessDeniedException", "message": "denied"}`}
		})
		assert.Empty(t, running, "unknown, not stopped")
		assert.Len(t, fake.requests("ListApps"), 1)
		assert.Equal(t, 1, skipReport.Len())
	})
	t.Run("no remote access", func(t *testing.T) {
		_, fake, _ := list(t, []string{space("d-1", "a", "DISABLED")}, func(string) fakeAWSResponse { return fakeAWSResponse{http.StatusOK, `{}`} })
		assert.Empty(t, fake.requests("ListApps"))
	})
}
