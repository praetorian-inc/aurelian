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
		if !namesIssuer(role, cognitoIssuer) {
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
		// A pool that was not found can belong to another account, and then an
		// attacker may get a token from it. If it was deleted, nobody can.
		for _, id := range namedPools(role) {
			if _, ok := pools[id]; !ok {
				add(id+"/not-found", min(trustUnconfirmed, eitherTokenTrust(role, poolToken{pool: id})))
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
// the pool. It is never certain, because it is not known who can sign in.
func signedInTrust(role types.RoleDetail, id string, pool output.AWSResource) float64 {
	if property(pool, "HasLoginProviders") == trustNever {
		return trustNever
	}
	bound, _ := extractProperty(pool, "authenticatedRole")
	// Role mappings can give a user any role that trusts the pool.
	if bound != role.Arn && classicFlow(pool) == trustNever && property(pool, "HasRoleMappings") == trustNever {
		return trustNever
	}
	return min(trustUnconfirmed, tokenTrust(role, poolToken{pool: id, amr: amrSignedIn}))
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

// namesIssuer reports whether the role is meant for users of the issuer.
func namesIssuer(role types.RoleDetail, issuer string) bool {
	return slices.ContainsFunc(trustStatements(role), func(statement types.PolicyStatement) bool {
		return strings.EqualFold(statement.Effect, "Allow") && statement.Principal != nil && statement.Principal.Federated != nil &&
			slices.Contains(*statement.Principal.Federated, issuer)
	})
}

// namedPools lists the pool IDs that the conditions of the trust policy name.
func namedPools(role types.RoleDetail) []string {
	return slices.DeleteFunc(namedValues(role, cognitoIssuer+":aud"), func(id string) bool { return !identityPoolID.MatchString(id) })
}

// namedValues lists the values that the trust policy compares a claim with.
func namedValues(role types.RoleDetail, claim string) []string {
	var values []string
	for _, statement := range trustStatements(role) {
		forEachCondition(statement, func(_, key string, named []string) {
			if strings.EqualFold(key, claim) {
				values = append(values, named...)
			}
		})
	}
	slices.Sort(values)
	return slices.Compact(values)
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
	return policyTrust(role, cognitoIssuer, func(statement types.PolicyStatement) float64 {
		matches := conditionsHold(statement, token.meets)
		if token.pool == "" && strings.EqualFold(statement.Effect, "Allow") {
			matches = min(matches, unknownPoolLimit(statement, token.attackerPool))
		}
		return matches
	})
}

// policyTrust is how sure it is that the trust policy accepts a token of the
// issuer. matches tells how sure it is that the token meets a statement.
func policyTrust(role types.RoleDetail, issuer string, matches func(types.PolicyStatement) float64) float64 {
	best, limit := trustNever, trustAlways
	for _, statement := range trustStatements(role) {
		if !coversWebIdentity(statement, issuer) {
			continue
		}
		switch {
		case strings.EqualFold(statement.Effect, "Allow"):
			best = max(best, matches(statement))
		case strings.EqualFold(statement.Effect, "Deny"):
			switch matches(statement) {
			case trustAlways:
				return trustNever
			case trustUnconfirmed:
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

// conditionsHold is how sure it is that a token meets every condition of the
// statement. meets decides one condition and gets the operator and key in lower case.
func conditionsHold(statement types.PolicyStatement, meets func(operator, key string, patterns []string) float64) float64 {
	result := trustAlways
	if statement.Condition == nil {
		return result
	}
	for operator, conditions := range *statement.Condition {
		for key, values := range conditions {
			result = min(result, meets(strings.ToLower(operator), strings.ToLower(key), values))
		}
	}
	return result
}

func (t poolToken) meets(operator, key string, patterns []string) float64 {
	return compareClaim(operator, func(operator string) []float64 {
		switch key {
		case cognitoIssuer + ":aud":
			switch {
			case t.pool != "":
				return []float64{matchValue(operator, patterns, t.pool)}
			case t.attackerPool:
				return []float64{matchRandomID(operator, patterns, "")}
			}
		case cognitoIssuer + ":sub":
			region, _, _ := strings.Cut(t.pool, ":")
			return []float64{matchRandomID(operator, patterns, region)}
		case cognitoIssuer + ":amr":
			claims := []float64{matchValue(operator, patterns, t.amr)}
			if t.amr == amrSignedIn {
				claims = append(claims, matchLoginProvider(operator, patterns))
			}
			return claims
		}
		return []float64{trustUnconfirmed}
	})
}

// compareClaim is how sure it is that a string condition holds for a claim that
// the token has. match gets the operator without its negation, and returns how
// sure it is that each value of the claim matches one of the patterns.
func compareClaim(operator string, match func(operator string) []float64) float64 {
	operator = strings.TrimSuffix(operator, "ifexists")
	set, operator, hasSet := strings.Cut(operator, ":")
	if !hasSet {
		set, operator = "", set
	}
	positive := strings.Replace(operator, "stringnot", "string", 1)
	if !slices.Contains([]string{"stringequals", "stringequalsignorecase", "stringlike"}, positive) {
		return trustUnconfirmed
	}
	claims := match(positive)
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
