package enumeration

import "testing"

// TestParseLogGroupName covers the Cloud Control identifier for a log group,
// which is its bare name.
//
// The last case is the important one. BuildResourceARN has no log group case,
// so list-all emits arn:aws:logs:<region>:<account>:<name> with no resource
// prefix, and that is what Guard stores and sends back as resource-arn. That
// form already resolved before this function existed, so it must pass through
// unchanged; the other cases are the canonical AWS forms that did not resolve.
func TestParseLogGroupName(t *testing.T) {
	cases := []struct {
		name       string
		resourceID string
		want       string
	}{
		{
			name:       "terraform form, no stream suffix",
			resourceID: "log-group:/aurelian/secret-logs",
			want:       "/aurelian/secret-logs",
		},
		{
			// The CloudWatch Logs API returns the ARN with a trailing ":*".
			name:       "api form, trailing all-streams suffix",
			resourceID: "log-group:/aurelian/secret-logs:*",
			want:       "/aurelian/secret-logs",
		},
		{
			name:       "name without a leading slash",
			resourceID: "log-group:aurelian-secret-logs",
			want:       "aurelian-secret-logs",
		},
		{
			// The shape Aurelian's own list-all emits, and therefore the
			// shape Guard round-trips. Must not change.
			name:       "aurelian-emitted form passes through unchanged",
			resourceID: "/aurelian/secret-logs",
			want:       "/aurelian/secret-logs",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseLogGroupName("", tc.resourceID); got != tc.want {
				t.Errorf("parseLogGroupName(%q) = %q, want %q", tc.resourceID, got, tc.want)
			}
		})
	}
}
