package software_test

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/software"
	"github.com/stretchr/testify/assert"
)

func TestDetect_Azure(t *testing.T) {
	for _, tc := range []struct {
		name, resourceType string
		props              map[string]any
		wantCPEs           []string
	}{
		{"postgres flexible server", "microsoft.dbforpostgresql/flexibleservers",
			map[string]any{"version": "16"},
			[]string{"cpe:2.3:a:postgresql:postgresql:16:*:*:*:*:*:*:*"}},
		{"mysql flexible server", "microsoft.dbformysql/flexibleservers",
			map[string]any{"version": "8.0.21"},
			[]string{"cpe:2.3:a:oracle:mysql:8.0.21:*:*:*:*:*:*:*"}},
		{"aks", "microsoft.containerservice/managedclusters",
			map[string]any{"kubernetesVersion": "1.30", "currentKubernetesVersion": "1.30.8"},
			[]string{"cpe:2.3:a:kubernetes:kubernetes:1.30.8:*:*:*:*:*:*:*"}},
		{"redis", "microsoft.cache/redis",
			map[string]any{"redisVersion": "6.0"},
			[]string{"cpe:2.3:a:redis:redis:6.0:*:*:*:*:*:*:*"}},
		{"web app python stack", "microsoft.web/sites",
			map[string]any{"siteConfig": map[string]any{"linuxFxVersion": "PYTHON|3.11"}},
			[]string{"cpe:2.3:a:python:python:3.11:*:*:*:*:*:*:*"}},
		{"web app dotnetcore 3.1 is .net_core", "microsoft.web/sites",
			map[string]any{"siteConfig": map[string]any{"linuxFxVersion": "DOTNETCORE|3.1"}},
			[]string{"cpe:2.3:a:microsoft:.net_core:3.1:*:*:*:*:*:*:*"}},
		{"web app with no stack emits nothing", "microsoft.web/sites",
			map[string]any{"siteConfig": map[string]any{"linuxFxVersion": ""}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertEmits(t, tc.wantCPEs, cpeStrings(software.Detect(tc.resourceType, tc.props)))
		})
	}
}

// AKS reports both the requested minor and the patch actually running. The
// running patch is the more precise observation and the one CVE matching
// wants; kubernetesVersion is only the coarser request.
func TestDecode_AKSPrefersTheRunningPatchVersion(t *testing.T) {
	p, v := software.DecodeForTest("microsoft.containerservice/managedclusters",
		map[string]any{"kubernetesVersion": "1.30", "currentKubernetesVersion": "1.30.8"})
	assert.Equal(t, "kubernetes", p)
	assert.Equal(t, "1.30.8", v)

	_, v = software.DecodeForTest("microsoft.containerservice/managedclusters",
		map[string]any{"kubernetesVersion": "1.30"})
	assert.Equal(t, "1.30", v, "the requested minor is used when no patch is reported")
}

func TestDecode_LinuxFxVersionShapes(t *testing.T) {
	for _, tc := range []struct{ raw, product, version string }{
		{"PYTHON|3.11", "python", "3.11"},
		{"NODE|20-lts", "node.js", "20"},
		{"PHP|8.2", "php", "8.2"},
		{"DOTNETCORE|8.0", ".net", "8.0"},
		{"DOTNETCORE|5.0", ".net", "5.0"},
		{"DOTNETCORE|3.1", ".net_core", "3.1"},
		{"DOTNETCORE|2.1", ".net_core", "2.1"},
		{"DOTNETCORE|abc", "", ""},
		{"JAVA|17-java17", "openjdk", "17"},
		{"TOMCAT|10.0-java17", "tomcat", "10.0"},

		// A container site names its image, which goes through the same
		// allowlist tier 2 uses rather than a second one.
		{"DOCKER|nginx:1.25.3", "nginx", "1.25.3"},
		{"DOCKER|myreg.azurecr.io/private/app:1.0", "", ""},

		{"PYTHON", "", ""},
		{"RUST|1.80", "", ""},
		{"|3.11", "", ""},
		{"", "", ""},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			p, v := software.DecodeForTest("microsoft.web/sites",
				map[string]any{"siteConfig": map[string]any{"linuxFxVersion": tc.raw}})
			assert.Equal(t, tc.product, p)
			assert.Equal(t, tc.version, v)
		})
	}
}

// Review Focus 2. ARG can return siteConfig as nil, as a string, or not at
// all; an unchecked map assertion would panic and take down list-all.
func TestDetect_WebAppSiteConfigIsNotAMap(t *testing.T) {
	for _, props := range []map[string]any{
		{"siteConfig": nil},
		{"siteConfig": "PYTHON|3.11"},
		{"siteConfig": []any{"PYTHON|3.11"}},
		{"siteConfig": map[string]any{"linuxFxVersion": 311}},
		{"siteConfig": map[string]any{"linuxFxVersion": nil}},
		{"siteConfig": map[string]any{}},
		{"state": "Running"},
	} {
		assert.NotPanics(t, func() {
			assert.Empty(t, software.Detect("microsoft.web/sites", props))
		})
	}
}

// Review Focus 1, at the Azure call site's own spelling: ARG lowercases `type`
// today, but the ARM type as Azure documents it is mixed case.
func TestDetect_AzureTypeCasingFromARG(t *testing.T) {
	props := map[string]any{"version": "16"}
	lower := cpeStrings(software.Detect("microsoft.dbforpostgresql/flexibleservers", props))
	mixed := cpeStrings(software.Detect("Microsoft.DBforPostgreSQL/flexibleServers", props))

	assert.NotEmpty(t, mixed)
	assert.ElementsMatch(t, lower, mixed)
}

func TestDetect_AzureSparseOrMistypedProps(t *testing.T) {
	bags := []map[string]any{
		{"version": 16, "redisVersion": nil, "kubernetesVersion": []any{"1.30"}},
		{},
		nil,
	}
	for _, rt := range software.RegisteredAzureTypes() {
		for _, props := range bags {
			assert.NotPanics(t, func() {
				assert.Empty(t, software.Detect(rt, props))
			}, "%s", rt)
		}
	}
}
