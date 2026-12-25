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
	memberAccount := `{"address":"aws_organizations_account.m","type":"aws_organizations_account","values":{"id":"` + account + `"}}`
	organization := func(values string) string {
		return `{"address":"aws_organizations_organization.o","type":"aws_organizations_organization","values":{` + values + `}}`
	}
	managedBy := func(id string) string { return organization(`"master_account_id":"` + id + `"`) }

	for name, tc := range map[string]struct {
		resources   []string
		prior       string // a data source that Terraform read before the plan
		expressions string
		levels      []string // ID, then "deny" if the Deny counts and "unread" if a policy is unknown
	}{
		"no organization": {nil, "", "", nil},
		"not attached":    {[]string{planned}, "", "", nil},
		"on the account":  {[]string{planned, to(account)}, "", byPolicy, []string{account + " deny"}},
		"on the root, account may be the management account": {[]string{planned, to(root)}, "", byPolicy, []string{account + " unread"}},
		"on the root, account of the organization":           {[]string{planned, to(root), memberAccount}, "", byPolicy, []string{account, root + " deny"}},
		"on the root, other management account":              {[]string{planned, to(root)}, managedBy("222222222222"), byPolicy, []string{account, root + " deny"}},
		"on the root, other management account in the plan":  {[]string{planned, to(root), managedBy("222222222222")}, "", byPolicy, []string{account, root + " deny"}},
		"on the root, organization without a known manager":  {[]string{planned, to(root)}, organization(""), byPolicy, []string{account + " unread"}},
		"on the root, another account of the organization": {
			[]string{planned, to(root), strings.Replace(memberAccount, account, "333333333333", 1)}, "", byPolicy, []string{account + " unread"},
		},
		"on the root, management account":    {[]string{planned, to(root)}, managedBy(account), byPolicy, nil},
		"on the account, management account": {[]string{planned, to(account)}, managedBy(account), byPolicy, nil},
		"on the root and the account": {
			[]string{planned, to(root), strings.Replace(to(account), ".a", ".b", 1)}, "", byPolicy + `}},{"address":"aws_organizations_policy_attachment.b","expressions":{` + byPolicy,
			[]string{account + " deny unread"},
		},
		"on another account":                  {[]string{planned, to("222222222222")}, "", byPolicy, nil},
		"on a unit that may hold the account": {[]string{planned, to("ou-ab12-11111111")}, "", byPolicy, []string{account + " unread"}},
		"on a planned unit": {
			[]string{planned, attachment("")}, "",
			byPolicy + "," + reference("target_id", "aws_organizations_organizational_unit.u.id", "aws_organizations_organizational_unit.u"),
			[]string{account + " unread"},
		},
		"unknown content": {[]string{policy("aws_organizations_policy.p", scp), to(account)}, "", byPolicy, []string{account + " unread"}},
		"unknown type":    {[]string{policy("aws_organizations_policy.p", deny), to(account)}, "", byPolicy, []string{account + " unread"}},
		"another type": {
			[]string{policy("aws_organizations_policy.p", deny+`,"type":"TAG_POLICY"`), to(account)}, "", byPolicy, nil,
		},
		"a policy outside the plan": {[]string{attachment(`"policy_id":"p-12345678","target_id":"` + account + `"`)}, "", "", []string{account + " unread"}},
		"an unknown policy":         {[]string{to(account)}, "", reference("policy_id", "var.policy"), []string{account + " unread"}},
		"the default policy":        {[]string{attachment(`"policy_id":"p-FullAWSAccess","target_id":"` + account + `"`)}, "", "", []string{account}},
		"one of several instances": {
			[]string{policy(`aws_organizations_policy.p["x"]`, deny+","+scp), to(account)}, "",
			reference("policy_id", `aws_organizations_policy.p[\"x\"].id`, `aws_organizations_policy.p[\"x\"]`, "aws_organizations_policy.p"),
			[]string{account + " deny"},
		},
		"the instance with the same key": {
			[]string{
				strings.Replace(policy(`aws_organizations_policy.p["x"]`, deny+","+scp), `"type"`, `"index":"x","type"`, 1),
				strings.Replace(to(account), `.a","type"`, `.a[\"x\"]","index":"x","type"`, 1),
			}, "",
			reference("policy_id", "aws_organizations_policy.p", "each.key") + `}},{"address":"aws_organizations_policy.p","expressions":{`,
			[]string{account + " deny"},
		},
		"in the management account": {[]string{planned, to(account), organization("")}, "", byPolicy, nil},
	} {
		t.Run(name, func(t *testing.T) {
			plan := []byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [` + strings.Join(tc.resources, ",") + `]}},
  "prior_state": {"values": {"root_module": {"resources": [` + tc.prior + `]}}},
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

func TestTerraformPlanOrdersRootsWithServiceControlPolicies(t *testing.T) {
	var attachments []string
	for i, root := range []string{"r-cccc", "r-aaaa", "r-dddd", "r-bbbb"} {
		attachments = append(attachments, fmt.Sprintf(
			`{"address":"aws_organizations_policy_attachment.a[%d]","type":"aws_organizations_policy_attachment","values":{"policy_id":"p-1","target_id":%q}}`, i, root))
	}
	snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{
  "format_version": "1.2",
  "planned_values": {"root_module": {"resources": [
    {"address":"aws_organizations_account.m","type":"aws_organizations_account","values":{"id":"111111111111"}},`+strings.Join(attachments, ",")+`]}}
}`), TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	var roots []string
	for _, parent := range snapshot.OrgPolicies.Targets[0].SCPs.ParentPolicies {
		roots = append(roots, parent.ID)
	}
	require.Equal(t, []string{"r-aaaa", "r-bbbb", "r-cccc", "r-dddd"}, roots)
}

func TestTerraformPlanStatesTheUnitsAboveTheAccount(t *testing.T) {
	const account = "111111111111"
	const unit, parent, root = "ou-ab12-11111111", "ou-ab12-22222222", "r-ab12"
	stated := func(ids any) map[string]any {
		return map[string]any{terraformReplayOutput: map[string]any{"value": map[string]any{
			"version": "1", "iam_managed_policy_versions": []any{}, accountParentsField: ids,
		}}}
	}
	resources := func(target string) []planResource {
		return []planResource{
			{address: "aws_organizations_policy.p", values: map[string]any{"type": "SERVICE_CONTROL_POLICY",
				"content": `{"Statement":[{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}`}},
			{address: "aws_organizations_policy_attachment.a", values: map[string]any{"target_id": target},
				refs: map[string][]string{"policy_id": {"aws_organizations_policy.p.id", "aws_organizations_policy.p"}}},
		}
	}
	for name, tc := range map[string]struct {
		target string
		denies bool
		unread bool
	}{
		"unit of the account":      {unit, true, false},
		"unit above it":            {parent, true, false},
		"root":                     {root, true, false},
		"the account":              {account, true, false},
		"a unit elsewhere":         {"ou-ab12-33333333", false, false},
		"a unit that is not known": {unknownPlanned, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			snapshot := snapshotFromPlan(t, stated([]string{unit, parent, root}), resources(tc.target)...)
			require.Empty(t, snapshot.Unknowns)
			if !tc.denies && !tc.unread {
				require.Nil(t, snapshot.OrgPolicies)
				return
			}
			denies, unread := false, false
			for _, level := range snapshot.OrgPolicies.GetScpLevelsForTarget(account) {
				unread = unread || len(level.Unread) > 0
				for _, statement := range level.Statements {
					if statement.Effect == "Deny" {
						require.Equal(t, tc.target, level.ID)
						denies = true
					}
				}
			}
			require.Equal(t, []bool{tc.denies, tc.unread}, []bool{denies, unread})
		})
	}

	for name, ids := range map[string]any{
		"empty": []string{}, "no list": unit, "no root": []string{unit}, "root first": []string{root, unit},
		"twice": []string{unit, unit, root}, "an account": []string{account, root}, "no text": []any{unit, 1, root}, "null": nil,
	} {
		t.Run(name, func(t *testing.T) {
			requireUnknown(t, snapshotFromPlan(t, stated(ids), resources(unit)...), accountParentsField)
		})
	}

	manager := []terraformResource{{Type: "aws_organizations_organization", Values: map[string]any{"master_account_id": account}}}
	_, err := terraformOrgPolicies(manager, nil, nil, account, []string{root})
	require.ErrorContains(t, err, "management account")
}
