package escalation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Terraform lists only the parts of a reference that depends on the instance:
// p[each.key].arn, p[lower(each.key)].arn and p["${each.key}-x"].arn all give
// ["aws_iam_policy.p", "each.key"].
func TestTerraformPlanReferenceDependsOnInstance(t *testing.T) {
	const (
		eachKey   = `"aws_iam_policy.p","each.key"`
		eachValue = `"aws_iam_policy.p","each.value"`
		count     = `"aws_iam_policy.p","count.index"`
	)
	type keys = []any
	for name, tc := range map[string]struct {
		policies, users keys
		module          string         // instance of the module that all of them are in
		references      string         // of the boundary of the users
		forEach         string         // of the users
		variables       string         // of the plan
		null            any            // user whose boundary is known to be null
		want            map[string]any // user to policy, or nil if it cannot be resolved
	}{
		"each.key":            {policies: keys{"a", "b"}, users: keys{"a", "b"}, references: eachKey, want: map[string]any{"a": "a", "b": "b"}},
		"key with brackets":   {policies: keys{`a].b["c"`, "b"}, users: keys{`a].b["c"`, "b"}, references: eachKey, want: map[string]any{`a].b["c"`: `a].b["c"`, "b": "b"}},
		"count.index":         {policies: keys{0, 1}, users: keys{0, 1}, references: count, want: map[string]any{"0": 0, "1": 1}},
		"in a module":         {module: "module.team.", policies: keys{"a"}, users: keys{"a"}, references: eachKey, want: map[string]any{"a": "a"}},
		"in a module, count":  {module: "module.team[1].", policies: keys{0}, users: keys{0}, references: count, want: map[string]any{"0": 0}},
		"each.value, literal": {policies: keys{"a", "b"}, users: keys{"x", "y"}, references: eachValue, forEach: `"constant_value":{"x":"b","y":"a"}`, want: map[string]any{"x": "b", "y": "a"}},
		"each.value, variable": {policies: keys{"a", "b"}, users: keys{"x", "y"}, references: eachValue, forEach: `"references":["var.m"]`,
			variables: `"m":{"value":{"x":"b","y":"a"}}`, want: map[string]any{"x": "b", "y": "a"}},
		"each.value, list": {policies: keys{"a", "b"}, users: keys{"a", "b"}, references: eachValue, forEach: `"references":["var.names"]`,
			variables: `"names":{"value":["b","a"]}`, want: map[string]any{"a": "a", "b": "b"}},
		"each.value, attribute": {policies: keys{"a", "b"}, users: keys{"x", "y"}, references: `"aws_iam_policy.p","each.value.policy","each.value"`, forEach: `"references":["var.m"]`,
			variables: `"m":{"value":{"x":{"policy":"b"},"y":{"policy":"a"}}}`, want: map[string]any{"x": "b", "y": "a"}},
		"two users, same policy": {policies: keys{"a"}, users: keys{"x", "y"}, references: eachValue, forEach: `"constant_value":{"x":"a","y":"a"}`, want: map[string]any{"x": "a", "y": "a"}},
		"for_each over policies": {policies: keys{"a", "b"}, users: keys{"a", "b"}, references: `"each.value.arn","each.value"`, forEach: `"references":["aws_iam_policy.p"]`, want: map[string]any{"a": "a", "b": "b"}},
		"for_each over ARNs":     {policies: keys{"a", "b"}, users: keys{"a", "b"}, references: `"each.value"`, forEach: `"references":["aws_iam_policy.p"]`, want: map[string]any{"a": "a", "b": "b"}},
		"known to be null":       {policies: keys{"a", "b"}, users: keys{"a", "b"}, references: eachKey, null: "b", want: map[string]any{"a": "a", "b": nil}},

		// The key can be p["${each.key}-exec"], and the index count.index % 2 or + 1.
		"more policies than users":     {policies: keys{"a", "a-exec"}, users: keys{"a"}, references: eachKey},
		"more users than policies":     {policies: keys{0, 1}, users: keys{0, 1, 2, 3}, references: count},
		"index out of range":           {policies: keys{0, 1, 2}, users: keys{0, 1}, references: count},
		"other keys":                   {policies: keys{"a"}, users: keys{"A"}, references: eachKey},
		"values leave out a policy":    {policies: keys{"a", "a-exec"}, users: keys{"x"}, references: eachValue, forEach: `"constant_value":{"x":"a"}`},
		"policy without instances":     {policies: keys{nil}, users: keys{"a"}, references: eachKey},
		"another reference":            {policies: keys{"a"}, users: keys{"a"}, references: eachKey + `,"var.m"`},
		"a second policy":              {policies: keys{"a"}, users: keys{"a"}, references: eachKey + `,"aws_iam_policy.other.arn","aws_iam_policy.other"`},
		"key and value":                {policies: keys{"a"}, users: keys{"a"}, references: eachKey + `,"each.value"`, forEach: `"constant_value":{"a":"a"}`},
		"each.value, not known":        {policies: keys{"a"}, users: keys{"a"}, references: eachValue},
		"each.value, rebuilt map":      {policies: keys{"a"}, users: keys{"x"}, references: eachValue, forEach: `"references":["var.m"]`, variables: `"m":{"value":{"a":"x"}}`},
		"each.value, module variable":  {module: "module.team.", policies: keys{"a"}, users: keys{"x"}, references: eachValue, forEach: `"references":["var.m"]`, variables: `"m":{"value":{"x":"a"}}`},
		"for_each over single ARNs":    {policies: keys{"a", "b"}, users: keys{"a", "b"}, references: `"each.value"`, forEach: `"references":["aws_iam_policy.p[\"b\"].arn","aws_iam_policy.p[\"b\"]","aws_iam_policy.p","aws_iam_policy.p[\"a\"].arn","aws_iam_policy.p[\"a\"]","aws_iam_policy.p"]`},
		"for_each over policy names":   {policies: keys{"a"}, users: keys{"boundary-a"}, references: `"each.value"`, forEach: `"references":["aws_iam_policy.p"]`},
		"for_each, attribute of value": {policies: keys{"a"}, users: keys{"a"}, references: `"each.value.other","each.value"`, forEach: `"references":["aws_iam_policy.p"]`},
	} {
		t.Run(name, func(t *testing.T) {
			address := func(kind string, key any) string {
				switch key := key.(type) {
				case nil:
					return tc.module + kind
				case int:
					return fmt.Sprintf("%s%s[%d]", tc.module, kind, key)
				default:
					return fmt.Sprintf("%s%s[%q]", tc.module, kind, key)
				}
			}
			planned := []any{}
			for _, key := range tc.policies {
				planned = append(planned, map[string]any{"address": address("aws_iam_policy.p", key), "type": "aws_iam_policy", "index": key,
					"values": map[string]any{"name": fmt.Sprintf("p-%v", key), "policy": `{"Statement":[]}`}})
			}
			for _, key := range tc.users {
				values := map[string]any{"name": fmt.Sprintf("u-%v", key)}
				if key == tc.null {
					values["permissions_boundary"] = nil
				}
				planned = append(planned, map[string]any{"address": address("aws_iam_user.u", key), "type": "aws_iam_user", "index": key, "values": values})
			}
			root := map[string]any{"resources": planned}
			configured := `{"resources":[{"address":"aws_iam_policy.p","type":"aws_iam_policy"},{"address":"aws_iam_user.u","type":"aws_iam_user",
				"expressions":{"permissions_boundary":{"references":[` + tc.references + `]}},"for_each_expression":{` + tc.forEach + `}}]}`
			if tc.module != "" {
				root = map[string]any{"child_modules": []any{root}}
				configured = `{"module_calls":{"team":{"module":` + configured + `}}}`
			}
			module, err := json.Marshal(root)
			require.NoError(t, err)
			snapshot, err := CollectionSnapshotFromTerraformPlan(fmt.Appendf(nil,
				`{"format_version":"1.2","variables":{%s},"planned_values":{"root_module":%s},"configuration":{"root_module":%s}}`, tc.variables, module, configured),
				TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)

			_, err = snapshot.Assemble()
			if tc.want == nil {
				assert.ErrorContains(t, err, ".permissions_boundary:")
				return
			}
			require.NoError(t, err)
			for user, policy := range tc.want {
				got, ok := snapshot.GAAD.Users.Get("arn:aws:iam::111111111111:user/u-" + user)
				require.True(t, ok)
				want := ""
				if policy != nil {
					want = fmt.Sprintf("arn:aws:iam::111111111111:policy/p-%v", policy)
				}
				assert.Equal(t, want, got.PermissionsBoundary.PolicyArn, strings.TrimSpace(user))
			}
		})
	}
}

// The reference is in a nested block, and still belongs to the instance of the resource.
func TestTerraformPlanReferenceInABlockDependsOnInstance(t *testing.T) {
	var planned []string
	for i, key := range []string{"a", "b"} {
		for kind, values := range map[string]string{
			"aws_iam_role":             `"name":"r-%[1]s","assume_role_policy":"{\"Statement\":[]}"`,
			"aws_iam_instance_profile": `"name":"p-%[1]s","role":"r-%[1]s"`,
			"aws_athena_workgroup":     `"name":"w-%[1]s","configuration":[{"engine_version":[{"selected_engine_version":"PySpark engine version 3"}]}]`,
			"aws_launch_template":      `"name":"t-%[1]s","iam_instance_profile":[{"name":null}],"tag_specifications":[]`,
			"aws_autoscaling_group":    `"name":"g-%[1]s","desired_capacity":1,"launch_template":[{"version":"1"}],"tag":[{"key":"aurelian:simulated-instance-id","propagate_at_launch":true,"value":"i-%[2]d"}]`,
		} {
			planned = append(planned, fmt.Sprintf(`{"address":"%[3]s.x[\"%[1]s\"]","type":"%[3]s","index":"%[1]s","values":{`+values+`}}`, key, i, kind))
		}
	}
	snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2",
		"planned_values":{"root_module":{"resources":[`+strings.Join(planned, ",")+`]}},
		"configuration":{"root_module":{"resources":[
			{"address":"aws_iam_role.x"},
			{"address":"aws_iam_instance_profile.x"},
			{"address":"aws_athena_workgroup.x","expressions":{"configuration":[{"execution_role":{"references":["aws_iam_role.x","each.key"]}}]}},
			{"address":"aws_launch_template.x","expressions":{"iam_instance_profile":[{"arn":{"references":["aws_iam_instance_profile.x","each.key"]}}]}},
			{"address":"aws_autoscaling_group.x","expressions":{"launch_template":[{"id":{"references":["aws_launch_template.x","each.key"]}}]}}]}}}`),
		TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	require.Empty(t, snapshot.Unknowns)
	got := make(map[string]any)
	for _, resource := range snapshot.Resources {
		switch resource.ResourceType {
		case "AWS::Athena::WorkGroup":
			got[resource.ResourceID] = resource.Properties["ExecutionRole"]
		case "AWS::EC2::Instance":
			got[resource.ResourceID] = resource.Properties["IamInstanceProfile"]
		}
	}
	assert.Equal(t, map[string]any{
		"w-a": "arn:aws:iam::111111111111:role/r-a", "i-0": "arn:aws:iam::111111111111:instance-profile/p-a",
		"w-b": "arn:aws:iam::111111111111:role/r-b", "i-1": "arn:aws:iam::111111111111:instance-profile/p-b",
	}, got)
}

// A plan does not show the full expression, so aws_iam_policy.p[(count.index + 1) % 2]
// looks like aws_iam_policy.p[count.index] and gives the wrong policy. One warning
// says how many references were matched by key.
func TestTerraformPlanWarnsAboutReferencesMatchedByKey(t *testing.T) {
	const count, eachKey = "count.index", "each.key"
	user := func(name, iterator string, keys ...any) (planned, configured []string) {
		for _, key := range keys {
			index, _ := json.Marshal(key)
			for _, kind := range []string{"policy", "user"} {
				address, _ := json.Marshal(fmt.Sprintf("aws_iam_%s.%s[%s]", kind, name, index))
				planned = append(planned, fmt.Sprintf(`{"address":%s,"type":"aws_iam_%s","index":%s,"values":{"name":"%s-%v","policy":"{\"Statement\":[]}"}}`, address, kind, index, name, key))
			}
		}
		return planned, []string{
			fmt.Sprintf(`{"address":"aws_iam_policy.%s","type":"aws_iam_policy"}`, name),
			fmt.Sprintf(`{"address":"aws_iam_user.%[1]s","type":"aws_iam_user","expressions":{"permissions_boundary":{"references":["aws_iam_policy.%[1]s","%[2]s"]}}}`, name, iterator),
		}
	}
	type users struct {
		name, iterator string
		keys           []any
	}
	for name, tc := range map[string]struct {
		users []users
		want  []string // parts of the warning, or none
	}{
		"swapped or not": {[]users{{"swap", count, []any{0, 1}}}, []string{"count_index=2 ", "each=0 ", "aws_iam_user.swap[0], aws_iam_user.swap[1]\""}},
		"each.key":       {[]users{{"key", eachKey, []any{"a", "b"}}}, []string{"count_index=0 ", "each=2 ", `aws_iam_user.key[\"a\"], aws_iam_user.key[\"b\"]`}},
		"both, count.index first": {[]users{{"a", eachKey, []any{"a", "b"}}, {"z", count, []any{0, 1}}},
			[]string{"count_index=2 ", "each=2 ", `aws_iam_user.z[0], aws_iam_user.z[1], aws_iam_user.a[\"a\"], and 1 more`}},
		"only one key, so no other choice": {[]users{{"one", count, []any{0}}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			var planned, configured []string
			for _, u := range tc.users {
				p, c := user(u.name, u.iterator, u.keys...)
				planned, configured = append(planned, p...), append(configured, c...)
			}
			snapshot, err := CollectionSnapshotFromTerraformPlan(fmt.Appendf(nil,
				`{"format_version":"1.2","planned_values":{"root_module":{"resources":[%s]}},"configuration":{"root_module":{"resources":[%s]}}}`, strings.Join(planned, ","), strings.Join(configured, ",")),
				TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
			require.NoError(t, err)
			require.Empty(t, snapshot.Unknowns)

			if tc.want == nil {
				assert.Empty(t, logs.String())
				return
			}
			assert.Equal(t, 1, strings.Count(logs.String(), "\n"), logs.String())
			assert.Contains(t, logs.String(), "level=WARN")
			for _, part := range tc.want {
				assert.Contains(t, logs.String(), part)
			}
		})
	}
}
