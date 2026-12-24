package escalation

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	poolID       = "us-east-1:11111111-2222-3333-4444-555555555555"
	otherPoolID  = "us-east-1:99999999-2222-3333-4444-555555555555"
	poolOutsider = "arn:aurelian:oidc::111111111111:web-identity/cognito-identity.amazonaws.com/"
	poolIs       = `"StringEquals":{"cognito-identity.amazonaws.com:aud":"` + poolID + `"}`
	guestsOnly   = `"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"unauthenticated"}`
	usersOnly    = `"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"authenticated"}`
)

// identityPool describes a pool that lets guests use the classic flow and has no
// login provider. changes overrides its properties, and nil removes one.
func identityPool(id string, changes map[string]any) output.AWSResource {
	properties := map[string]any{
		"IdentityPoolId":                 id,
		"AllowUnauthenticatedIdentities": true,
		"AllowClassicFlow":               true,
		"HasRoleMappings":                false,
		"HasLoginProviders":              false,
	}
	for key, value := range changes {
		if value == nil {
			delete(properties, key)
		} else {
			properties[key] = value
		}
	}
	return output.AWSResource{ResourceType: "AWS::Cognito::IdentityPool", ARN: "arn:" + id, Properties: properties}
}

// poolTrust returns the confidence of each web_identity_trust fact by outsider,
// without the part of the ARN that all of them share.
func poolTrust(t *testing.T, statements string, unread bool, pools ...output.AWSResource) map[string]float64 {
	t.Helper()
	var list types.PolicyStatementList
	require.NoError(t, json.Unmarshal([]byte("["+statements+"]"), &list))
	gaad := types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{
		Arn: webRoleARN, RoleName: "Deploy", AssumeRolePolicyDocument: types.Policy{Statement: &list},
	}}, nil)
	resources := store.NewMap[output.AWSResource]()
	for _, pool := range pools {
		resources.Set(pool.ARN, pool)
	}
	principals, facts := CollectIdentityPoolTrust(gaad, resources, unread)
	require.Equal(t, len(facts), len(principals), "an outsider without a fact is noise")
	got := map[string]float64{}
	for i, fact := range facts {
		assert.Equal(t, Principal{ARN: fact.From, Account: "external", Type: PrincipalTypeWebIdentity}, principals[i])
		assert.Equal(t, FactWebIdentityTrust, fact.Type)
		assert.Equal(t, webRoleARN, fact.To)
		require.Contains(t, fact.From, poolOutsider)
		got[fact.From[len(poolOutsider):]] = fact.Confidence
	}
	return got
}

func poolStatement(effect, conditions string) string {
	return webStatement(effect, "cognito-identity.amazonaws.com", "{"+conditions+"}")
}

func TestCollectIdentityPoolTrust_Pools(t *testing.T) {
	guests := poolStatement("Allow", poolIs+","+guestsOnly)
	signedIn := poolStatement("Allow", poolIs+","+usersOnly)
	anyone := poolStatement("Allow", poolIs)
	login := map[string]any{"HasLoginProviders": true}
	open := map[string]any{"HasLoginProviders": true, "UserSignUp": "open"}
	enhanced := func(role string, more map[string]any) map[string]any {
		changes := map[string]any{"AllowClassicFlow": false, role: webRoleARN}
		for key, value := range more {
			changes[key] = value
		}
		return changes
	}
	const guest, user = poolID + "/guest", poolID + "/user"
	for name, tc := range map[string]struct {
		statements string
		pool       map[string]any
		want       map[string]float64
	}{
		// In the classic flow the guest picks the role, bound to the pool or not.
		"guest, classic flow":            {guests, nil, map[string]float64{guest: 1}},
		"guest, guests are off":          {guests, map[string]any{"AllowUnauthenticatedIdentities": false}, nil},
		"guest, role is for users":       {signedIn, nil, nil},
		"guest, flow settings not known": {guests, map[string]any{"AllowClassicFlow": nil, "HasRoleMappings": nil}, map[string]float64{guest: 0.5}},

		// In the enhanced flow Cognito picks the role and limits the session.
		"guest, enhanced flow":                    {guests, enhanced("unauthenticatedRole", nil), map[string]float64{guest: 0.5}},
		"guest, role mappings turn classic off":   {guests, map[string]any{"HasRoleMappings": true, "unauthenticatedRole": webRoleARN}, map[string]float64{guest: 0.5}},
		"guest, enhanced flow gives another role": {guests, enhanced("unauthenticatedRole", map[string]any{"unauthenticatedRole": webRoleARN + "2"}), nil},
		"guest, enhanced flow, users' role":       {anyone, enhanced("authenticatedRole", nil), nil},

		// It is not known whether an attacker can sign in.
		"user, classic flow":                         {signedIn, login, map[string]float64{user: 0.5}},
		"user, no login provider":                    {signedIn, nil, nil},
		"user, login providers not known":            {signedIn, map[string]any{"HasLoginProviders": nil}, map[string]float64{user: 0.5}},
		"user, enhanced flow":                        {signedIn, enhanced("authenticatedRole", login), map[string]float64{user: 0.5}},
		"user, enhanced flow gives another role":     {signedIn, enhanced("unauthenticatedRole", login), nil},
		"user, role mappings can give any role":      {signedIn, map[string]any{"HasLoginProviders": true, "HasRoleMappings": true}, map[string]float64{user: 0.5}},
		"both, the certain outsider is enough":       {anyone, login, map[string]float64{guest: 1}},
		"both, a guest that is as uncertain is, too": {anyone, enhanced("unauthenticatedRole", map[string]any{"HasLoginProviders": true, "authenticatedRole": webRoleARN}), map[string]float64{guest: 0.5}},

		// It is known who can sign up.
		"open sign-up, classic flow":                  {signedIn, map[string]any{"HasLoginProviders": true, "UserSignUp": "open"}, map[string]float64{user: 1}},
		"open sign-up, enhanced flow":                 {signedIn, enhanced("authenticatedRole", open), map[string]float64{user: 1}},
		"open sign-up, enhanced flow, another role":   {signedIn, enhanced("unauthenticatedRole", open), nil},
		"open sign-up, role mappings":                 {signedIn, map[string]any{"HasLoginProviders": true, "UserSignUp": "open", "HasRoleMappings": true, "authenticatedRole": webRoleARN}, map[string]float64{user: 0.5}},
		"open sign-up, flow settings not known":       {signedIn, map[string]any{"HasLoginProviders": true, "UserSignUp": "open", "AllowClassicFlow": nil}, map[string]float64{user: 0.5}},
		"open sign-up, only guests are accepted":      {guests, map[string]any{"AllowUnauthenticatedIdentities": false, "HasLoginProviders": true, "UserSignUp": "open"}, nil},
		"open sign-up is better than a limited guest": {anyone, enhanced("unauthenticatedRole", map[string]any{"HasLoginProviders": true, "UserSignUp": "open", "authenticatedRole": webRoleARN}), map[string]float64{guest: 0.5, user: 1}},
		"closed sign-up":                              {signedIn, map[string]any{"HasLoginProviders": true, "UserSignUp": "closed"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			want := tc.want
			if want == nil {
				want = map[string]float64{}
			}
			assert.Equal(t, want, poolTrust(t, tc.statements, false, identityPool(poolID, tc.pool)))
		})
	}
}

func TestCollectIdentityPoolTrust_Conditions(t *testing.T) {
	const key = "cognito-identity.amazonaws.com:"
	const poolIsAnd = `"StringEquals":{"` + key + `aud":"` + poolID + `","`
	for name, tc := range map[string]struct {
		conditions string
		want       float64 // for a guest of the pool
	}{
		"guest without set operator":      {poolIsAnd + key + `amr":"unauthenticated"}`, 1},
		"wildcard matches both":           {poolIs + `,"ForAnyValue:StringLike":{"` + key + `amr":"*authenticated"}`, 1},
		"all values, guest":               {poolIs + `,"ForAllValues:StringEquals":{"` + key + `amr":"unauthenticated"}`, 1},
		"key and operator case":           {`"stringequals":{"Cognito-Identity.amazonaws.com:AUD":"` + poolID + `"}`, 1},
		"if exists":                       {`"StringEqualsIfExists":{"` + key + `aud":"` + poolID + `"}`, 1},
		"one of several pools":            {`"StringEquals":{"` + key + `aud":["` + otherPoolID + `x","` + poolID + `"]}`, 1},
		"not a user":                      {poolIs + `,"ForAllValues:StringNotEquals":{"` + key + `amr":"authenticated"}`, 1},
		"not a guest":                     {poolIs + `,"ForAnyValue:StringNotEquals":{"` + key + `amr":"unauthenticated"}`, 0},
		"one login provider":              {poolIs + `,"ForAnyValue:StringLike":{"` + key + `amr":"graph.facebook.com"}`, 0},
		"one identity":                    {poolIsAnd + key + `sub":"us-east-1:12345678-1234-1234-1234-123456790abc"}`, 0},
		"any identity of the region":      {poolIs + `,"StringLike":{"` + key + `sub":"us-east-1:*"}`, 1},
		"identities of another region":    {poolIs + `,"StringLike":{"` + key + `sub":"eu-west-1:*"}`, 0},
		"identities with a prefix":        {poolIs + `,"StringLike":{"` + key + `sub":"us-east-1:1234*"}`, 0.5},
		"any identity but one":            {poolIs + `,"StringNotEquals":{"` + key + `sub":"us-east-1:12345678-1234-1234-1234-123456790abc"}`, 1},
		"condition that is not evaluated": {poolIs + `,"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}`, 0.5},
	} {
		t.Run(name, func(t *testing.T) {
			got := poolTrust(t, poolStatement("Allow", tc.conditions), false, identityPool(poolID, nil))
			if tc.want == 0 {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, tc.want, got[poolID+"/guest"])
		})
	}
}

func TestCollectIdentityPoolTrust_Statements(t *testing.T) {
	const amr = "cognito-identity.amazonaws.com:amr"
	open := poolStatement("Allow", poolIs)
	for name, tc := range map[string]struct {
		statements string
		want       float64
	}{
		"one open statement is enough":   {poolStatement("Allow", poolIs+","+usersOnly) + "," + open, 1},
		"deny everyone":                  {open + `,{"Effect":"Deny","Principal":"*","Action":"*"}`, 0},
		"deny guests":                    {open + "," + poolStatement("Deny", guestsOnly), 0},
		"deny all but users":             {open + "," + poolStatement("Deny", `"ForAllValues:StringNotEquals":{"`+amr+`":"authenticated"}`), 0},
		"deny users":                     {open + "," + poolStatement("Deny", usersOnly), 1},
		"deny another pool":              {open + "," + poolStatement("Deny", `"StringEquals":{"cognito-identity.amazonaws.com:aud":"`+otherPoolID+`"}`), 1},
		"deny that is not evaluated":     {open + "," + poolStatement("Deny", `"NotIpAddress":{"aws:SourceIp":"192.0.2.0/24"}`), 0.5},
		"another action":                 {`{"Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:TagSession"}`, 0},
		"another provider":               {webStatement("Allow", "accounts.google.com", `{}`), 0},
		"everyone, Cognito is not named": {`{"Effect":"Allow","Principal":"*","Action":"sts:*"}`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := poolTrust(t, tc.statements, false, identityPool(poolID, nil))
			if tc.want == 0 {
				assert.Empty(t, got)
				return
			}
			assert.Equal(t, map[string]float64{poolID + "/guest": tc.want}, got)
		})
	}
}

// A role can accept a pool that is not among the collected ones.
func TestCollectIdentityPoolTrust_OtherPools(t *testing.T) {
	aud := func(operator, value string) string {
		return poolStatement("Allow", `"`+operator+`":{"cognito-identity.amazonaws.com:aud":"`+value+`"}`)
	}
	closed := identityPool(poolID, map[string]any{"AllowUnauthenticatedIdentities": false})
	for name, tc := range map[string]struct {
		statements string
		unread     bool
		want       map[string]float64
	}{
		"a pool that was not collected":         {aud("StringEquals", otherPoolID), false, map[string]float64{otherPoolID: 0.5}},
		"the same, but the role denies all":     {aud("StringEquals", otherPoolID) + "," + poolStatement("Deny", ""), false, map[string]float64{}},
		"the same, for one identity":            {poolStatement("Allow", `"StringEquals":{"cognito-identity.amazonaws.com:aud":"`+otherPoolID+`","cognito-identity.amazonaws.com:sub":"us-east-1:1"}`), false, map[string]float64{}},
		"any pool, an attacker can create one":  {aud("StringLike", "*"), false, map[string]float64{"any-pool": 1}},
		"any pool of a region":                  {aud("StringLike", "eu-west-1:*"), false, map[string]float64{"any-pool": 1}},
		"any pool, for one provider's users":    {poolStatement("Allow", `"StringLike":{"cognito-identity.amazonaws.com:aud":"*"},"ForAnyValue:StringLike":{"cognito-identity.amazonaws.com:amr":"graph.facebook.com"}`), false, map[string]float64{"any-pool": 0.5}},
		"any pool, for signed-in users":         {poolStatement("Allow", `"StringLike":{"cognito-identity.amazonaws.com:aud":"*"},`+usersOnly), false, map[string]float64{"any-pool": 1}},
		"every pool but one":                    {aud("StringNotEquals", poolID), false, map[string]float64{"any-pool": 0.5}},
		"pools with a prefix":                   {aud("StringLike", "us-east-1:9999*"), false, map[string]float64{"any-pool": 0.5}},
		"a wildcard is literal in StringEquals": {aud("StringEquals", "us-east-1:*"), false, map[string]float64{}},
		// AWS accepts no pool of another account if the audience is not checked.
		"no audience condition":                          {poolStatement("Allow", ""), false, map[string]float64{}},
		"no audience condition, pools could not be read": {poolStatement("Allow", ""), true, map[string]float64{"unread-pool": 0.5}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, poolTrust(t, tc.statements, tc.unread, closed))
		})
	}
}

func TestAssemble_IdentityPoolOutsider(t *testing.T) {
	var list types.PolicyStatementList
	require.NoError(t, json.Unmarshal([]byte("["+poolStatement("Allow", poolIs)+"]"), &list))
	role := func(name string) types.RoleDetail {
		return types.RoleDetail{Arn: "arn:aws:iam::111111111111:role/" + name, RoleName: name, AssumeRolePolicyDocument: types.Policy{Statement: &list}}
	}
	resources := store.NewMap[output.AWSResource]()
	resources.Set("pool", identityPool(poolID, nil))
	m, err := Assemble(AssembleInput{
		GAAD:      types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{role("A"), role("B")}, nil),
		Resources: resources,
	})
	require.NoError(t, err)

	outsider := Principal{ARN: poolOutsider + poolID + "/guest", Account: "external", Type: PrincipalTypeWebIdentity}
	assert.Len(t, m.Principals, 3, "one outsider per pool")
	assert.Contains(t, m.Principals, outsider)
	for _, name := range []string{"A", "B"} {
		assert.Contains(t, m.StructuralFacts, StructuralFact{Type: FactWebIdentityTrust, From: outsider.ARN, To: role(name).Arn, Confidence: 1})
	}
}
