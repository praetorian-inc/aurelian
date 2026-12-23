package escalation

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestCollectStructuralFactsPolicyWithoutWiderVersion(t *testing.T) {
	const (
		read   = `{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":"*"}`
		write  = `{"Effect":"Allow","Action":"s3:PutObject","Resource":"*"}`
		noIAM  = `{"Effect":"Deny","Action":"iam:*","Resource":"*"}`
		notIAM = `{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}`
		admin  = `{"Effect":"Allow","Action":"*","Resource":"*"}`
	)
	inVersion := func(language, statements string) string {
		return fmt.Sprintf(`{"Version":%q,"Statement":[%s]}`, language, statements)
	}
	document := func(statements string) string { return inVersion("2012-10-17", statements) }
	withCondition := func(ip string) string {
		return `{"Effect":"Allow","Action":"s3:PutObject","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"` + ip + `"}}}`
	}
	for name, tc := range map[string]struct {
		versions []string // the first is the default; "" is a document that was not read
		want     StructuralFactType
	}{
		"only the default":               {[]string{document(read)}, FactPolicyWithoutWiderVersion},
		"only an unread default":         {[]string{""}, FactPolicyWithoutWiderVersion},
		"no version":                     {nil, ""},
		"the same":                       {[]string{document(read), document(read)}, FactPolicyWithoutWiderVersion},
		"fewer statements":               {[]string{document(read + "," + write), document(read)}, FactPolicyWithoutWiderVersion},
		"another order and Sid":          {[]string{document(read), document(`{"Sid":"x","Effect":"Allow","Action":["s3:ListBucket","s3:GetObject"],"Resource":["*"]}`)}, FactPolicyWithoutWiderVersion},
		"one more Deny":                  {[]string{document(read), document(read + "," + noIAM)}, FactPolicyWithoutWiderVersion},
		"the same condition":             {[]string{document(withCondition("10.0.0.0/8")), document(withCondition("10.0.0.0/8"))}, FactPolicyWithoutWiderVersion},
		"the same NotAction":             {[]string{document(notIAM), document(notIAM)}, FactPolicyWithoutWiderVersion},
		"one more Allow":                 {[]string{document(read), document(read + "," + write)}, ""},
		"a wider one among others":       {[]string{document(read), document(read), document(write)}, ""},
		"an unread version":              {[]string{document(read), document(read), ""}, ""},
		"an unread default":              {[]string{"", document(read)}, ""},
		"a missing Deny":                 {[]string{document(read + "," + noIAM), document(read)}, ""},
		"a changed Deny":                 {[]string{document(read + "," + noIAM), document(read + `,{"Effect":"Deny","Action":"iam:Create*","Resource":"*"}`)}, ""},
		"a changed condition":            {[]string{document(withCondition("10.0.0.0/8")), document(withCondition("0.0.0.0/0"))}, ""},
		"a dropped condition":            {[]string{document(withCondition("10.0.0.0/8")), document(write)}, ""},
		"NotAction instead of Action":    {[]string{document(`{"Effect":"Allow","Action":"iam:*","Resource":"*"}`), document(notIAM)}, ""},
		"NotResource instead of all":     {[]string{document(write), document(`{"Effect":"Allow","Action":"s3:PutObject","NotResource":"*"}`)}, ""},
		"another policy language":        {[]string{inVersion("2008-10-17", read), document(read)}, ""},
		"an administrator version":       {[]string{document(read), document(admin)}, FactPolicyHasAdminVersion},
		"administrator in both versions": {[]string{document(admin), document(admin)}, FactPolicyHasAdminVersion},
	} {
		t.Run(name, func(t *testing.T) {
			policy := types.ManagedPolicyDetail{Arn: planAccount + "policy/shared"}
			for i, text := range tc.versions {
				version := types.PolicyVersion{VersionId: fmt.Sprintf("v%d", i+1), IsDefaultVersion: i == 0}
				if text != "" {
					require.NoError(t, json.Unmarshal([]byte(text), &version.Document))
				}
				policy.PolicyVersionList = append(policy.PolicyVersionList, version)
			}
			require.Equal(t, tc.want, policyVersionFact(t, policy, policy.Arn))
		})
	}

	single := []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true}}
	t.Run("not attached", func(t *testing.T) {
		require.Empty(t, policyVersionFact(t, types.ManagedPolicyDetail{Arn: planAccount + "policy/shared", PolicyVersionList: single}))
	})
	t.Run("AWS-managed", func(t *testing.T) {
		const arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
		require.Empty(t, policyVersionFact(t, types.ManagedPolicyDetail{Arn: arn, PolicyVersionList: single}, arn))
	})
}

// policyVersionFact returns the fact about the versions of policy, if there is one.
func policyVersionFact(t *testing.T, policy types.ManagedPolicyDetail, attached ...string) StructuralFactType {
	t.Helper()
	user := types.UserDetail{Arn: planAttacker, UserName: "attacker"}
	for _, arn := range attached {
		user.AttachedManagedPolicies = append(user.AttachedManagedPolicies, types.ManagedPolicy{PolicyArn: arn})
	}
	gaad := types.NewAuthorizationAccountDetails("111111111111", []types.UserDetail{user}, nil, nil, []types.ManagedPolicyDetail{policy})
	return onlyPolicyVersionFact(t, CollectStructuralFacts(gaad, store.NewMap[output.AWSResource]()), policy.Arn)
}

func onlyPolicyVersionFact(t *testing.T, facts []StructuralFact, policyARN string) StructuralFactType {
	t.Helper()
	var found StructuralFactType
	for _, fact := range facts {
		if fact.Type != FactPolicyHasAdminVersion && fact.Type != FactPolicyWithoutWiderVersion {
			continue
		}
		require.Empty(t, found, "the two facts exclude each other")
		require.Equal(t, StructuralFact{Type: fact.Type, From: policyARN, To: policyARN, Confidence: 1}, fact)
		found = fact.Type
	}
	return found
}

func TestTerraformPlanPolicyWithoutWiderVersion(t *testing.T) {
	policyARN := planAccount + "policy/shared"
	existing := planPolicy("shared", planReadDoc)
	existing.values["arn"] = policyARN
	version := func(document string) map[string]any {
		return map[string]any{"policy_arn": policyARN, "version_id": "v0", "is_default": false, "document": document}
	}
	for name, tc := range map[string]struct {
		policy   planResource
		versions any // of the replay output; nil for no output
		want     StructuralFactType
	}{
		"new policy":                        {planPolicy("shared", planReadDoc), nil, FactPolicyWithoutWiderVersion},
		"new policy, same version":          {planPolicy("shared", planReadDoc), []any{version(planReadDoc)}, FactPolicyWithoutWiderVersion},
		"existing policy may have versions": {existing, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var outputs map[string]any
			if tc.versions != nil {
				outputs = map[string]any{terraformReplayOutput: map[string]any{"value": map[string]any{
					"version": "1", "iam_managed_policy_versions": tc.versions,
				}}}
			}
			model, err := snapshotFromPlan(t, outputs, planUser("attacker"), tc.policy, planResource{
				address: "aws_iam_user_policy_attachment.a", values: map[string]any{"user": "attacker", "policy_arn": policyARN},
			}).Assemble()
			require.NoError(t, err)
			require.Equal(t, tc.want, onlyPolicyVersionFact(t, model.StructuralFacts, policyARN))
		})
	}
}
