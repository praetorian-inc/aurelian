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

// The role of a space is not part of the space: a private space runs as its
// owner's user profile and a shared one as the domain's default space role.
func TestSageMakerSpaceEnumerator(t *testing.T) {
	fake := newFakeAWS(t)
	fake.on("ListSpaces", func(body string) fakeAWSResponse {
		if strings.Contains(body, "page2") {
			return fakeAWSResponse{http.StatusOK, `{"Spaces": [
				{"DomainId": "d-1", "SpaceName": "shared", "SpaceSharingSettingsSummary": {"SharingType": "Shared"}, "OwnershipSettingsSummary": {"OwnerUserProfileName": "own-role"}},
				{"DomainId": "d-1", "SpaceName": "classic"},
				{"DomainId": "d-1", "SpaceName": "hidden", "SpaceSharingSettingsSummary": {"SharingType": "Private"}, "OwnershipSettingsSummary": {"OwnerUserProfileName": "denied"}},
				{"DomainId": "d-2", "SpaceName": "lost", "SpaceSharingSettingsSummary": {"SharingType": "Shared"}}]}`}
		}
		return fakeAWSResponse{http.StatusOK, `{"NextToken": "page2", "Spaces": [
			{"DomainId": "d-1", "SpaceName": "private", "SpaceSharingSettingsSummary": {"SharingType": "Private"}, "OwnershipSettingsSummary": {"OwnerUserProfileName": "own-role"},
			 "SpaceSettingsSummary": {"RemoteAccess": "ENABLED"}},
			{"DomainId": "d-1", "SpaceName": "private2", "SpaceSharingSettingsSummary": {"SharingType": "Private"}, "OwnershipSettingsSummary": {"OwnerUserProfileName": "own-role"}},
			{"DomainId": "d-1", "SpaceName": "inherits", "SpaceSharingSettingsSummary": {"SharingType": "Private"}, "OwnershipSettingsSummary": {"OwnerUserProfileName": "no-role"}}]}`}
	})
	denied := fakeAWSResponse{http.StatusBadRequest, `{"__type": "AccessDeniedException", "message": "denied"}`}
	fake.on("DescribeDomain", func(body string) fakeAWSResponse {
		if strings.Contains(body, "d-2") {
			return denied
		}
		return fakeAWSResponse{http.StatusOK, `{"DomainId": "d-1", "DefaultUserSettings": {"ExecutionRole": "arn:role/DomainUser"}, "DefaultSpaceSettings": {"ExecutionRole": "arn:role/DomainSpace"}}`}
	})
	fake.on("DescribeUserProfile", func(body string) fakeAWSResponse {
		switch {
		case strings.Contains(body, "own-role"):
			return fakeAWSResponse{http.StatusOK, `{"UserSettings": {"ExecutionRole": "arn:role/Owner"}}`}
		case strings.Contains(body, "no-role"):
			return fakeAWSResponse{http.StatusOK, `{}`}
		}
		return denied
	})
	fake.on("ListApps", func(string) fakeAWSResponse { return fakeAWSResponse{http.StatusOK, `{"Apps": []}`} })
	skipReport := NewSkipReport()
	provider := newFakeProvider(fake, "us-east-1")

	resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error {
		return NewEnumeratorWithProvider(provider.AWSCommonRecon, provider, skipReport).List("AWS::SageMaker::Space", out)
	})
	require.NoError(t, err)

	roles, settings := map[string]any{}, map[string]any{}
	for _, r := range resources {
		assert.Equal(t, "AWS::SageMaker::Space", r.ResourceType)
		assert.Equal(t, fakeAccountID, r.AccountRef)
		roles[r.ARN] = r.Properties["ExecutionRole"]
		settings[r.DisplayName] = [2]any{r.Properties["SharingType"], r.Properties["RemoteAccess"]}
	}
	const arn = "arn:aws:sagemaker:us-east-1:123456789012:space/"
	assert.Equal(t, map[string]any{
		arn + "d-1/private":  "arn:role/Owner",
		arn + "d-1/private2": "arn:role/Owner",
		arn + "d-1/inherits": "arn:role/DomainUser",
		arn + "d-1/shared":   "arn:role/DomainSpace",
		arn + "d-1/classic":  "arn:role/DomainSpace",
		// Unknown, not a guess: the owner's profile could have its own role.
		arn + "d-1/hidden": "",
		arn + "d-2/lost":   "",
	}, roles)
	assert.Equal(t, [2]any{"Private", "ENABLED"}, settings["private"])
	assert.Equal(t, [2]any{"Shared", ""}, settings["shared"])
	assert.Equal(t, [2]any{"", ""}, settings["classic"])
	assert.Len(t, fake.requests("DescribeDomain"), 2, "one lookup per domain")
	assert.Len(t, fake.requests("DescribeUserProfile"), 3, "one lookup per profile")
	assert.Equal(t, 2, skipReport.Len(), "denied lookups are reported, not fatal")
}
