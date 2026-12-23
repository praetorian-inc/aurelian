package escalation

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTerraformPlanReadsServiceControlPolicies(t *testing.T) {
	const account, root = "111111111111", "r-ab12"
	const deny = `"content":"{\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"iam:*\",\"Resource\":\"*\"}]}"`
	const scp = `"type":"SERVICE_CONTROL_POLICY"`
	policy := func(address, values string) string {
		return fmt.Sprintf(`{"address":%q,"type":"aws_organizations_policy","values":{%s}}`, address, values)
	}
	attachment := func(values string) string {
		return `{"address":"aws_organizations_policy_attachment.a","type":"aws_organizations_policy_attachment","values":{` + values + `}}`
	}
	to := func(target string) string { return attachment(`"target_id":"` + target + `"`) }
	reference := func(field string, references ...string) string {
		return fmt.Sprintf(`%q:{"references":["%s"]}`, field, strings.Join(references, `","`))
	}
	byPolicy := reference("policy_id", "aws_organizations_policy.p.id", "aws_organizations_policy.p")
	planned := policy("aws_organizations_policy.p", deny+","+scp)

	for name, tc := range map[string]struct {
		resources   []string
		expressions string
		levels      []string // ID, then "deny" if the Deny counts and "unread" if a policy is unknown
	}{
		"no organization":                     {nil, "", nil},
		"not attached":                        {[]string{planned}, "", nil},
		"on the account":                      {[]string{planned, to(account)}, byPolicy, []string{account + " deny"}},
		"on the root":                         {[]string{planned, to(root)}, byPolicy, []string{account, root + " deny"}},
		"on another account":                  {[]string{planned, to("222222222222")}, byPolicy, nil},
		"on a unit that may hold the account": {[]string{planned, to("ou-ab12-11111111")}, byPolicy, []string{account + " unread"}},
		"on a planned unit": {
			[]string{planned, attachment("")},
			byPolicy + "," + reference("target_id", "aws_organizations_organizational_unit.u.id", "aws_organizations_organizational_unit.u"),
			[]string{account + " unread"},
		},
		"unknown content": {[]string{policy("aws_organizations_policy.p", scp), to(account)}, byPolicy, []string{account + " unread"}},
		"unknown type":    {[]string{policy("aws_organizations_policy.p", deny), to(account)}, byPolicy, []string{account + " unread"}},
		"another type": {
			[]string{policy("aws_organizations_policy.p", deny+`,"type":"TAG_POLICY"`), to(account)}, byPolicy, nil,
		},
		"a policy outside the plan": {[]string{attachment(`"policy_id":"p-12345678","target_id":"` + account + `"`)}, "", []string{account + " unread"}},
		"an unknown policy":         {[]string{to(account)}, reference("policy_id", "var.policy"), []string{account + " unread"}},
		"the default policy":        {[]string{attachment(`"policy_id":"p-FullAWSAccess","target_id":"` + account + `"`)}, "", []string{account}},
		"one of several instances": {
			[]string{policy(`aws_organizations_policy.p["x"]`, deny+","+scp), to(account)},
			reference("policy_id", `aws_organizations_policy.p[\"x\"].id`, `aws_organizations_policy.p[\"x\"]`, "aws_organizations_policy.p"),
			[]string{account + " deny"},
		},
		"in the management account": {
			[]string{planned, to(account), `{"address":"aws_organizations_organization.o","type":"aws_organizations_organization","values":{}}`}, byPolicy, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [` + strings.Join(tc.resources, ",") + `]}},
  "configuration": {"root_module": {"resources": [
    {"address":"aws_organizations_policy_attachment.a","expressions":{` + tc.expressions + `}}
  ]}}
}`)
			snapshot, err := CollectionSnapshotFromTerraformPlan(plan, TerraformPlanOptions{AccountID: account, Region: "us-east-1"})
			require.NoError(t, err)
			require.Empty(t, snapshot.Unknowns)
			var got []string
			if snapshot.OrgPolicies != nil {
				for _, level := range snapshot.OrgPolicies.GetScpLevelsForTarget(account) {
					text, allows := level.ID, 0
					for _, statement := range level.Statements {
						if statement.Effect == "Deny" {
							text += " deny"
						} else {
							allows++
						}
					}
					require.Equal(t, 1, allows, "AWS attaches FullAWSAccess to every level")
					if len(level.Unread) > 0 {
						text += " unread"
					}
					got = append(got, text)
				}
			}
			require.Equal(t, tc.levels, got)
		})
	}
}

func TestTerraformPlanRejectsAMalformedServiceControlPolicy(t *testing.T) {
	_, err := CollectionSnapshotFromTerraformPlan([]byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address":"aws_organizations_policy.p","type":"aws_organizations_policy","values":{"content":"{","type":"SERVICE_CONTROL_POLICY"}}
  ]}}
}`), TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.ErrorContains(t, err, "aws_organizations_policy.p")
}
