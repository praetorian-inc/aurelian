package resourcegraph

import (
	"testing"

	azuretypes "github.com/praetorian-inc/aurelian/pkg/azure/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testSub() azuretypes.SubscriptionInfo {
	return azuretypes.SubscriptionInfo{ID: "sub-1", DisplayName: "test", TenantID: "tenant-1"}
}

func TestParseARGRowPopulatesTechnologies(t *testing.T) {
	row := map[string]any{
		"id":            "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg",
		"name":          "pg",
		"type":          "microsoft.dbforpostgresql/flexibleservers",
		"location":      "eastus",
		"resourceGroup": "rg",
		"properties":    map[string]any{"version": "16", "state": "Ready"},
	}

	resource, err := parseARGRow(row, testSub())
	require.NoError(t, err)
	require.NotEmpty(t, resource.Technologies)

	var cpes []string
	for _, tech := range resource.Technologies {
		cpes = append(cpes, tech.CPE)
		// Guard rejects a Technology whose key does not match this, silently.
		assert.Regexp(t, `^cpe:2\.3(:[^:]+){11}$`, tech.CPE)
		assert.Equal(t, "azure-db-version", tech.Source)
		assert.Contains(t, tech.Evidence, "16")
	}
	assert.Contains(t, cpes, "cpe:2.3:a:postgresql:postgresql:16:*:*:*:*:*:*:*")
}

// ARG delivers siteConfig inline in the list-all projection; the nested read
// must reach it.
func TestParseARGRowWebAppReadsNestedSiteConfig(t *testing.T) {
	row := map[string]any{
		"id":   "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Web/sites/app",
		"name": "app",
		"type": "microsoft.web/sites",
		"properties": map[string]any{
			"siteConfig": map[string]any{"linuxFxVersion": "PYTHON|3.11"},
		},
	}

	resource, err := parseARGRow(row, testSub())
	require.NoError(t, err)
	require.NotEmpty(t, resource.Technologies)
	assert.Equal(t, "azure-linuxfxversion", resource.Technologies[0].Source)
}

// ARG can hand back a properties object as a JSON string. Detection has to run
// after tryUnmarshalJSONStrings, or the nested read sees a string.
func TestParseARGRowDetectsAfterJSONStringsAreUnmarshalled(t *testing.T) {
	row := map[string]any{
		"id":   "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Web/sites/app",
		"name": "app",
		"type": "microsoft.web/sites",
		"properties": map[string]any{
			"siteConfig": `{"linuxFxVersion":"NODE|20-lts"}`,
		},
	}

	resource, err := parseARGRow(row, testSub())
	require.NoError(t, err)
	require.NotEmpty(t, resource.Technologies,
		"siteConfig arrived as a JSON string; detection must run after it is parsed")
}

// Review Focus 5: an empty result must leave the field nil, or omitempty lets
// an empty array into the JSON and asserts "this resource runs no software".
func TestParseARGRowLeavesTechnologiesNilWhenNothingIsIdentifiable(t *testing.T) {
	row := map[string]any{
		"id":         "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet",
		"name":       "vnet",
		"type":       "microsoft.network/virtualnetworks",
		"properties": map[string]any{"addressSpace": map[string]any{}},
	}

	resource, err := parseARGRow(row, testSub())
	require.NoError(t, err)
	assert.Nil(t, resource.Technologies)
}

func TestParseARGRowWithNoPropertiesDoesNotPanic(t *testing.T) {
	for _, row := range []map[string]any{
		{"id": "/x", "name": "x", "type": "microsoft.web/sites"},
		{"id": "/x", "name": "x", "type": "microsoft.web/sites", "properties": nil},
		{"id": "/x", "name": "x", "type": "microsoft.cache/redis", "properties": "not-an-object"},
	} {
		assert.NotPanics(t, func() {
			resource, err := parseARGRow(row, testSub())
			require.NoError(t, err)
			assert.Nil(t, resource.Technologies)
		})
	}
}
