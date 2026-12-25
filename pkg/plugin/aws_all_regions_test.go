package plugin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startFakeRegionList answers the lookup of the enabled regions.
func startFakeRegionList(t *testing.T, denied bool) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if denied || r.URL.Path != "/listRegions" {
			w.Header().Set("X-Amzn-Errortype", "AccessDeniedException")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"Regions":[{"RegionName":"us-east-1","RegionOptStatus":"ENABLED_BY_DEFAULT"}]}`)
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
}

func TestAllRegionsIsOnlyTrueIfAWSListedThem(t *testing.T) {
	for name, tt := range map[string]struct {
		regions []string
		denied  bool
		want    bool
	}{
		"AWS listed the regions": {regions: []string{"all"}, want: true},
		"AWS denied the list":    {regions: []string{"all"}, denied: true},
		"the user chose regions": {regions: []string{"us-east-1"}},
	} {
		t.Run(name, func(t *testing.T) {
			startFakeRegionList(t, tt.denied)
			c := &AWSCommonRecon{Regions: tt.regions}
			require.NoError(t, c.PostBind(Config{}, nil))
			assert.Equal(t, tt.want, c.AllRegions)
			assert.NotEmpty(t, c.Regions)
		})
	}
}

// The registry gives every caller the same module, so a program can run it again.
func TestAllRegionsIsDecidedAgainForEachRun(t *testing.T) {
	startFakeRegionList(t, false)
	// For a struct like this one, runPostBinders calls PostBind twice.
	module := &struct{ AWSCommonRecon }{}
	for _, run := range []struct {
		regions []string
		want    bool
	}{
		{[]string{"all"}, true},
		{[]string{"us-east-1"}, false}, // the same region as AWS listed
		{[]string{"all"}, true},
		{[]string{"eu-west-1"}, false},
		{nil, false},
	} {
		module.Regions = run.regions
		require.NoError(t, runPostBinders(Config{}, nil, module))
		assert.Equal(t, run.want, module.AllRegions, run.regions)
	}
}

func TestRegionLookupEndsWithTheContext(t *testing.T) {
	startFakeRegionList(t, false)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := &AWSCommonRecon{Regions: []string{"all"}}
	assert.ErrorIs(t, c.PostBind(Config{Context: ctx}, nil), context.Canceled)
}

type offlineModule struct {
	Module
	AWSCommonRecon
}

func (*offlineModule) SkipAWSRegionDiscovery() bool { return true }

func TestAllRegionsIsFalseWithoutTheLookup(t *testing.T) {
	c := &AWSCommonRecon{Regions: []string{"all"}, AllRegions: true} // true from an earlier run
	require.NoError(t, c.PostBind(Config{}, &offlineModule{}))
	assert.Empty(t, c.Regions)
	assert.False(t, c.AllRegions)
}

// Each request of the region lookup needs admission, like all others of the run.
func TestAllRegionsLookupUsesTheRequestHook(t *testing.T) {
	startFakeRegionList(t, false)
	calls := 0
	c := &AWSCommonRecon{Regions: []string{"all"}}
	c.BeforeRequest = func(context.Context) error { calls++; return nil }
	require.NoError(t, c.PostBind(Config{}, nil))
	assert.True(t, c.AllRegions)
	assert.Equal(t, 1, calls)
}
