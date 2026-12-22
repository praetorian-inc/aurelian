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

func TestEC2LaunchTemplateEnumeratorGroups(t *testing.T) {
	template := func(id string) string {
		return "<item><launchTemplateId>" + id + "</launchTemplateId><launchTemplateName>name-" + id + "</launchTemplateName></item>"
	}
	spec := func(tag, idOrName, version string) string {
		field := "LaunchTemplateId"
		if strings.HasPrefix(idOrName, "name-") {
			field = "LaunchTemplateName"
		}
		if version != "" {
			version = "<Version>" + version + "</Version>"
		}
		return "<" + tag + "><" + field + ">" + idOrName + "</" + field + ">" + version + "</" + tag + ">"
	}
	mixed := func(base, override string) string {
		return "<MixedInstancesPolicy><LaunchTemplate>" + base + "<Overrides><member>" + override + "</member></Overrides></LaunchTemplate></MixedInstancesPolicy>"
	}
	groups := func(next string, members ...string) fakeAWSResponse {
		return fakeAWSResponse{http.StatusOK, "<DescribeAutoScalingGroupsResponse><DescribeAutoScalingGroupsResult><AutoScalingGroups><member>" +
			strings.Join(members, "</member><member>") + "</member></AutoScalingGroups>" + next + "</DescribeAutoScalingGroupsResult></DescribeAutoScalingGroupsResponse>"}
	}

	for name, tc := range map[string]struct {
		listGroups, denied bool
		want               map[string][2]any // template: latest, default
		skipped            int
	}{
		"listed": {listGroups: true, want: map[string][2]any{
			"lt-latest":   {"lt-latest/$Latest", nil},
			"lt-default":  {nil, "lt-default/$Default"},
			"lt-omitted":  {nil, "lt-omitted/$Default"}, // AWS uses the default version
			"lt-fixed":    {nil, nil},
			"lt-base":     {"lt-base/$Latest", nil},
			"lt-override": {"lt-override/$Latest", "lt-override/$Default"},
			"lt-unused":   {nil, nil},
			"lt-idle":     {"lt-idle/$Latest", nil}, // can still scale out
			"lt-empty":    {nil, nil},
			"lt-stopped":  {nil, nil},
		}},
		"denied":    {listGroups: true, denied: true, want: map[string][2]any{}, skipped: 1},
		"not asked": {want: map[string][2]any{}},
	} {
		t.Run(name, func(t *testing.T) {
			ids := []string{"lt-latest", "lt-default", "lt-omitted", "lt-fixed", "lt-base", "lt-override", "lt-unused", "lt-idle", "lt-empty", "lt-stopped"}
			fake := newFakeAWS(t)
			var templates string
			for _, id := range ids {
				templates += template(id)
			}
			fake.reply("DescribeLaunchTemplates", "<DescribeLaunchTemplatesResponse><launchTemplates>"+templates+"</launchTemplates></DescribeLaunchTemplatesResponse>")
			fake.on("DescribeLaunchTemplateVersions", func(body string) fakeAWSResponse {
				id := body[strings.Index(body, "LaunchTemplateId=")+len("LaunchTemplateId="):]
				id, _, _ = strings.Cut(id, "&")
				version := "$Default"
				if strings.Contains(body, "%24Latest") {
					version = "$Latest"
				}
				return fakeAWSResponse{http.StatusOK, "<DescribeLaunchTemplateVersionsResponse><launchTemplateVersionSet><item><launchTemplateData><iamInstanceProfile><name>" +
					id + "/" + version + "</name></iamInstanceProfile></launchTemplateData></item></launchTemplateVersionSet></DescribeLaunchTemplateVersionsResponse>"}
			})
			fake.on("DescribeAutoScalingGroups", func(body string) fakeAWSResponse {
				if tc.denied {
					return fakeAWSResponse{http.StatusForbidden, "<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>"}
				}
				if !strings.Contains(body, "NextToken") {
					return groups("<NextToken>page2</NextToken>",
						spec("LaunchTemplate", "lt-latest", "$Latest"),
						spec("LaunchTemplate", "name-lt-default", "$Default"),
						spec("LaunchTemplate", "lt-omitted", ""),
						spec("LaunchTemplate", "lt-fixed", "3"))
				}
				return groups("",
					mixed(spec("LaunchTemplateSpecification", "lt-base", "$Latest"), spec("LaunchTemplateSpecification", "lt-override", "$Latest")),
					spec("LaunchTemplate", "lt-override", "$Default"),
					spec("LaunchTemplate", "lt-idle", "$Latest")+"<DesiredCapacity>0</DesiredCapacity><MaxSize>2</MaxSize><SuspendedProcesses><member><ProcessName>Terminate</ProcessName></member></SuspendedProcesses>",
					spec("LaunchTemplate", "lt-empty", "$Latest")+"<MaxSize>0</MaxSize>",
					spec("LaunchTemplate", "lt-stopped", "$Latest")+"<MaxSize>2</MaxSize><SuspendedProcesses><member><ProcessName>Terminate</ProcessName></member><member><ProcessName>Launch</ProcessName></member></SuspendedProcesses>",
					"<LaunchConfigurationName>old</LaunchConfigurationName>")
			})
			skipReport := NewSkipReport()
			provider := newFakeProvider(fake, "us-east-1")
			enumerator := NewEC2LaunchTemplateEnumerator(provider.AWSCommonRecon, provider, skipReport)
			enumerator.ListGroups = tc.listGroups

			resources, err := collectFakeResources(t, func(out *pipeline.P[output.AWSResource]) error { return enumerator.EnumerateAll(out) })
			require.NoError(t, err)
			require.Len(t, resources, len(ids))
			for _, r := range resources {
				got := [2]any{r.Properties["GroupLatestInstanceProfile"], r.Properties["GroupDefaultInstanceProfile"]}
				assert.Equal(t, tc.want[r.ResourceID], got, r.ResourceID)
				assert.Equal(t, r.ResourceID+"/$Default", r.Properties["IamInstanceProfile"])
			}
			assert.Equal(t, tc.skipped, skipReport.Len())
		})
	}
}
