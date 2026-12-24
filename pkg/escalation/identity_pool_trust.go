package escalation

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// A Cognito identity pool issues web identity tokens to its users and, if it
// allows guests, to anyone. There are two ways from a token to a role:
//
//   - In the classic flow the token holder calls AssumeRoleWithWebIdentity and
//     picks any role whose trust policy accepts the token.
//   - In the enhanced flow Cognito makes that call and picks the role. It limits
//     the session of a guest to a list of services, which does not contain IAM.
//
// https://docs.aws.amazon.com/cognito/latest/developerguide/role-trust-and-permissions.html
// https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flow.html

const cognitoIssuer = "cognito-identity.amazonaws.com"

// identityPoolID is the format of an identity pool ID, which is random after the region.
var identityPoolID = regexp.MustCompile(`^[\w-]+:[0-9a-f-]+$`)

// poolToken describes the claims of a token that an outsider gets from a pool.
type poolToken struct {
	// pool is the audience. It is empty for a pool whose ID is not known.
	pool string
	// attackerPool is set for a pool that the outsider created in another account.
	attackerPool bool
	// amr says whether the holder is a guest or signed in. The token of a
	// signed-in user also names the login provider, which is not known here.
	amr string
}

const (
	amrGuest    = "unauthenticated"
	amrSignedIn = "authenticated"
)

// CollectIdentityPoolTrust returns the outsiders who can get a role from a Cognito
// identity pool, and a web_identity_trust fact for each such role. unread tells
// that the account can have pools that are missing in resources.
func CollectIdentityPoolTrust(gaad *types.AuthorizationAccountDetails, resources store.Map[output.AWSResource], unread bool) ([]Principal, []StructuralFact) {
	pools := map[string]output.AWSResource{}
	resources.Range(func(_ string, r output.AWSResource) bool {
		if id, _ := extractProperty(r, "IdentityPoolId"); r.ResourceType == "AWS::Cognito::IdentityPool" && id != "" {
			pools[id] = r
		}
		return true
	})

	var outsiders []Principal
	var facts []StructuralFact
	seen := map[string]bool{}
	gaad.Roles.Range(func(_ string, role types.RoleDetail) bool {
		if !namesCognito(role) {
			return true
		}
		add := func(name string, confidence float64) {
			if confidence == trustNever {
				return
			}
			arn := fmt.Sprintf("arn:aurelian:oidc::%s:web-identity/%s/%s", gaad.AccountID, cognitoIssuer, name)
			if !seen[arn] {
				seen[arn] = true
				outsiders = append(outsiders, Principal{ARN: arn, Account: "external", Type: PrincipalTypeWebIdentity})
			}
			facts = append(facts, StructuralFact{Type: FactWebIdentityTrust, From: arn, To: role.Arn, Confidence: confidence})
		}

		anyPool := eitherTokenTrust(role, poolToken{attackerPool: true})
		add("any-pool", anyPool)
		if anyPool == trustAlways {
			return true // the pools of the account add nothing
		}
		for id, pool := range pools {
			guest, user := guestTrust(role, id, pool), signedInTrust(role, id, pool)
			add(id+"/guest", guest)
			if user > guest {
				add(id+"/user", user)
			}
		}
		// It is not known whether these pools let an attacker in.
		for _, id := range namedPools(role) {
			if _, ok := pools[id]; !ok {
				add(id, min(trustUnconfirmed, eitherTokenTrust(role, poolToken{pool: id})))
			}
		}
		if unread {
			add("unread-pool", min(trustUnconfirmed, eitherTokenTrust(role, poolToken{})))
		}
		return true
	})

	slices.SortFunc(outsiders, func(a, b Principal) int { return cmp.Compare(a.ARN, b.ARN) })
	slices.SortFunc(facts, func(a, b StructuralFact) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
	})
	return outsiders, facts
}

// guestTrust is how sure it is that anyone can get the role as a guest of the pool.
func guestTrust(role types.RoleDetail, id string, pool output.AWSResource) float64 {
	if property(pool, "AllowUnauthenticatedIdentities") == trustNever {
		return trustNever
	}
	flow := classicFlow(pool)
	if bound, _ := extractProperty(pool, "unauthenticatedRole"); bound == role.Arn {
		// The limits of an enhanced session can block the paths from the role.
		flow = max(flow, trustUnconfirmed)
	}
	return min(flow, property(pool, "AllowUnauthenticatedIdentities"), tokenTrust(role, poolToken{pool: id, amr: amrGuest}))
}

// signedInTrust is how sure it is that an attacker can get the role as a user of
// the pool. It is certain only if anyone can sign up for one of its user pools.
func signedInTrust(role types.RoleDetail, id string, pool output.AWSResource) float64 {
	signUp, _ := extractProperty(pool, "UserSignUp")
	if property(pool, "HasLoginProviders") == trustNever || signUp == "closed" {
		return trustNever
	}
	mapped := property(pool, "HasRoleMappings")
	// Role mappings can give a user any role that trusts the pool.
	flow := max(classicFlow(pool), min(mapped, trustUnconfirmed))
	if bound, _ := extractProperty(pool, "authenticatedRole"); bound == role.Arn {
		// Unlike a guest, a user gets the full permissions of the role.
		flow = max(flow, trustAlways-mapped)
	}
	if signUp != "open" {
		flow = min(flow, trustUnconfirmed)
	}
	return min(flow, tokenTrust(role, poolToken{pool: id, amr: amrSignedIn}))
}

// classicFlow is how sure it is that the pool supports the classic flow. AWS
// refuses it for a pool with role mappings.
func classicFlow(pool output.AWSResource) float64 {
	return min(property(pool, "AllowClassicFlow"), trustAlways-property(pool, "HasRoleMappings"))
}

// property reads a yes-or-no property of a pool, which can be missing.
func property(pool output.AWSResource, name string) float64 {
	value, ok := pool.Properties[name].(bool)
	switch {
	case !ok:
		return trustUnconfirmed
	case value:
		return trustAlways
	}
	return trustNever
}

// namesCognito reports whether the role is meant for identity pools.
func namesCognito(role types.RoleDetail) bool {
	return slices.ContainsFunc(trustStatements(role), func(statement types.PolicyStatement) bool {
		return strings.EqualFold(statement.Effect, "Allow") && statement.Principal != nil && statement.Principal.Federated != nil &&
			slices.Contains(*statement.Principal.Federated, cognitoIssuer)
	})
}

// namedPools lists the pool IDs that the conditions of the trust policy name.
func namedPools(role types.RoleDetail) []string {
	var ids []string
	for _, statement := range trustStatements(role) {
		if !strings.EqualFold(statement.Effect, "Allow") {
			continue
		}
		forEachCondition(statement, func(_, key string, values []string) {
			if strings.EqualFold(key, cognitoIssuer+":aud") {
				ids = append(ids, values...)
			}
		})
	}
	slices.Sort(ids)
	return slices.DeleteFunc(slices.Compact(ids), func(id string) bool { return !identityPoolID.MatchString(id) })
}

func trustStatements(role types.RoleDetail) []types.PolicyStatement {
	if role.AssumeRolePolicyDocument.Statement == nil {
		return nil
	}
	return *role.AssumeRolePolicyDocument.Statement
}

// eitherTokenTrust is for a pool of which it is not known who can get a token.
func eitherTokenTrust(role types.RoleDetail, token poolToken) float64 {
	guest, user := token, token
	guest.amr, user.amr = amrGuest, amrSignedIn
	return max(tokenTrust(role, guest), tokenTrust(role, user))
}

// tokenTrust is how sure it is that the trust policy accepts the token.
func tokenTrust(role types.RoleDetail, token poolToken) float64 {
	best, limit := trustNever, trustAlways
	for _, statement := range trustStatements(role) {
		if !coversWebIdentity(statement, cognitoIssuer) {
			continue
		}
		matches := token.matches(statement)
		switch {
		case strings.EqualFold(statement.Effect, "Allow"):
			if token.pool == "" {
				matches = min(matches, unknownPoolLimit(statement, token.attackerPool))
			}
			best = max(best, matches)
		case strings.EqualFold(statement.Effect, "Deny"):
			if matches == trustAlways {
				return trustNever
			}
			if matches == trustUnconfirmed {
				limit = trustUnconfirmed
			}
		}
	}
	return min(best, limit)
}

// unknownPoolLimit applies a rule of AWS to pools whose ID is not known: a pool of
// another account is accepted only by a statement that checks the audience.
func unknownPoolLimit(statement types.PolicyStatement, attackerPool bool) float64 {
	checked := trustNever
	forEachCondition(statement, func(operator, key string, _ []string) {
		if !strings.EqualFold(key, cognitoIssuer+":aud") {
			return
		}
		if strings.HasPrefix(operator, "stringnot") {
			checked = max(checked, trustUnconfirmed) // AWS does not say whether this counts
		} else {
			checked = trustAlways
		}
	})
	if attackerPool {
		return checked
	}
	// The pools that an audience condition can name are looked at separately.
	if checked == trustNever {
		return trustAlways
	}
	return trustNever
}

// matches is how sure it is that the token meets every condition of the statement.
func (t poolToken) matches(statement types.PolicyStatement) float64 {
	result := trustAlways
	if statement.Condition == nil {
		return result
	}
	for operator, conditions := range *statement.Condition {
		for key, values := range conditions {
			result = min(result, t.meets(strings.ToLower(operator), strings.ToLower(key), values))
		}
	}
	return result
}

func (t poolToken) meets(operator, key string, patterns []string) float64 {
	operator = strings.TrimSuffix(operator, "ifexists") // the token has all three claims
	set, operator, hasSet := strings.Cut(operator, ":")
	if !hasSet {
		set, operator = "", set
	}
	positive := strings.Replace(operator, "stringnot", "string", 1)
	if !slices.Contains([]string{"stringequals", "stringequalsignorecase", "stringlike"}, positive) {
		return trustUnconfirmed
	}

	var claims []float64 // how sure it is that each value of the claim matches a pattern
	switch key {
	case cognitoIssuer + ":aud":
		switch {
		case t.pool != "":
			claims = []float64{matchValue(positive, patterns, t.pool)}
		case t.attackerPool:
			claims = []float64{matchRandomID(positive, patterns, "")}
		default:
			claims = []float64{trustUnconfirmed}
		}
	case cognitoIssuer + ":sub":
		region, _, _ := strings.Cut(t.pool, ":")
		claims = []float64{matchRandomID(positive, patterns, region)}
	case cognitoIssuer + ":amr":
		claims = []float64{matchValue(positive, patterns, t.amr)}
		if t.amr == amrSignedIn {
			claims = append(claims, matchLoginProvider(positive, patterns))
		}
	default:
		return trustUnconfirmed
	}
	if positive != operator {
		for i := range claims {
			claims[i] = trustAlways - claims[i]
		}
	}

	switch all, some := slices.Min(claims), slices.Max(claims); {
	case set == "forallvalues":
		return all
	case set == "foranyvalue", all == some:
		return some
	}
	return trustUnconfirmed // AWS does not define this for a claim with several values
}

func matchValue(operator string, patterns []string, value string) float64 {
	matched := false
	switch operator {
	case "stringlike":
		matched = anyPattern(patterns, value)
	case "stringequalsignorecase":
		matched = slices.ContainsFunc(patterns, func(pattern string) bool { return strings.EqualFold(pattern, value) })
	default:
		matched = slices.Contains(patterns, value)
	}
	if matched {
		return trustAlways
	}
	return trustNever
}

// matchRandomID compares patterns with an ID that AWS makes up: a region and a
// UUID. An empty region is one that the outsider picks.
func matchRandomID(operator string, patterns []string, region string) float64 {
	best := trustNever
	for _, pattern := range patterns {
		wildcard := strings.IndexAny(pattern, "*?")
		if operator != "stringlike" || wildcard < 0 {
			continue // one ID, which belongs to someone else
		}
		inRegion := region
		if inRegion == "" {
			inRegion = "us-east-1"
			if name, _, ok := strings.Cut(pattern[:wildcard], ":"); ok {
				inRegion = name
			}
		}
		low, high := inRegion+":00000000-0000-0000-0000-000000000000", inRegion+":ffffffff-ffff-ffff-ffff-ffffffffffff"
		fixed := pattern[:wildcard]
		switch {
		case anyPattern([]string{pattern}, low) && anyPattern([]string{pattern}, high):
			return trustAlways
		case region == "", strings.HasPrefix(fixed, region+":"), strings.HasPrefix(region+":", fixed):
			best = trustUnconfirmed // only some IDs match
		}
	}
	return best
}

// matchLoginProvider compares patterns with the name of a login provider that is
// not known.
func matchLoginProvider(operator string, patterns []string) float64 {
	best := trustNever
	for _, pattern := range patterns {
		switch {
		case operator == "stringlike" && pattern == "*":
			return trustAlways
		case pattern != amrGuest && pattern != amrSignedIn:
			best = trustUnconfirmed
		}
	}
	return best
}
