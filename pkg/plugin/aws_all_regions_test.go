package plugin

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.denied || r.URL.Path != "/listRegions" {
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

			c := &AWSCommonRecon{Regions: tt.regions}
			require.NoError(t, c.PostBind(Config{}, nil))
			assert.Equal(t, tt.want, c.AllRegions)
			assert.NotEmpty(t, c.Regions)
		})
	}
}
