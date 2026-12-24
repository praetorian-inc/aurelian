package escalation

import (
	"fmt"
	"log/slog"

	"github.com/praetorian-inc/aurelian/pkg/aws/iam/orgpolicies"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// AssembleInput holds the collected data for model assembly.
type AssembleInput struct {
	GAAD        *types.AuthorizationAccountDetails
	OrgPolicies *orgpolicies.OrgPolicies
	Resources   store.Map[output.AWSResource]
	Coverage    *CoverageTracker

	// Relationships holds the evaluated IAM permission edges from the analyzer.
	// Required when PermissionFormat is "evaluated_triples"; ignored otherwise.
	Relationships store.Map[output.AWSIAMRelationship]

	// PermissionFormat controls the permission_source type.
	// Supported: "policy_summary" (default), "evaluated_triples".
	PermissionFormat string

	// Attacker is the goal.attacker value. Default "*" means all non-admin
	// principals. A specific ARN pins the solver to one starting principal.
	Attacker string

	// OIDCProviders are the account's IAM OIDC providers. nil means that they
	// were not collected.
	OIDCProviders []types.OIDCProvider

	// SAMLProviders are the ARNs of the account's SAML providers. nil means that
	// they were not collected.
	SAMLProviders []string

	// IdentityPoolsUnread is set if not all Cognito identity pools could be read.
	IdentityPoolsUnread bool

	// CollectionCoverage and CollectionErrors are the serialized collector
	// results used by offline snapshot replay. Live collection uses Coverage
	// instead; setting both is an error.
	CollectionCoverage map[string]*CollectionCoverage
	CollectionErrors   []CollectionError
}

// Assemble builds a complete model-v1 Model from collected data.
// The returned model is ready for JSON serialization.
// Returns an error if the model would be invalid (e.g., no principals).
func Assemble(in AssembleInput) (*Model, error) {
	in.GAAD = withAccountRoots(in.GAAD)
	principals := CollectPrincipals(in.GAAD)
	if len(principals) == 0 {
		return nil, fmt.Errorf("no IAM principals found in GAAD (account: %s); cannot produce a valid model (schema requires at least one principal)", in.GAAD.AccountID)
	}

	outsiders, webIdentityTrust := CollectWebIdentityTrust(in.GAAD, in.OIDCProviders)
	poolOutsiders, poolTrust := CollectIdentityPoolTrust(in.GAAD, in.Resources, in.IdentityPoolsUnread)
	outsiders = append(outsiders, poolOutsiders...)
	webIdentityTrust = append(webIdentityTrust, poolTrust...)
	warnUnreadScps(in.GAAD.AccountID, in.OrgPolicies)

	m := &Model{
		Version:          ModelVersion,
		Principals:       append(principals, outsiders...),
		Resources:        CollectResources(in.Resources),
		StructuralFacts:  append(CollectStructuralFacts(in.GAAD, in.Resources), webIdentityTrust...),
		ManagedPolicies:  CollectManagedPolicies(in.GAAD, in.OrgPolicies),
		ResourcePolicies: CollectResourcePolicies(in.Resources),
		Accounts:         collectAccounts(in.GAAD),
		Goal: Goal{
			Type:     GoalReachAdmin,
			Attacker: resolveAttacker(in.Attacker),
		},
	}

	if in.SAMLProviders != nil {
		m.IdentitySources = []IdentitySources{{Account: in.GAAD.AccountID, SAMLProviders: in.SAMLProviders}}
	}

	if len(in.CollectionCoverage) > 0 {
		if in.Coverage != nil {
			return nil, fmt.Errorf("Assemble: Coverage and CollectionCoverage are mutually exclusive")
		}
		m.CollectionCoverage = in.CollectionCoverage
	}
	if len(in.CollectionErrors) > 0 {
		m.CollectionErrors = append(m.CollectionErrors, in.CollectionErrors...)
	}

	if in.Coverage != nil {
		if cov := in.Coverage.Build(); cov != nil {
			acctID := in.GAAD.AccountID
			if acctID == "" {
				return nil, fmt.Errorf("Assemble: cannot key collection_coverage without an account ID (GAAD.AccountID is empty)")
			}
			m.CollectionCoverage = map[string]*CollectionCoverage{acctID: cov}
		}
		if errs := in.Coverage.Errors(); len(errs) > 0 {
			m.CollectionErrors = append(m.CollectionErrors, errs...)
		}
	}

	m.CollectionErrors = append(m.CollectionErrors, unreadBoundaryErrors(in.GAAD)...)

	// All input is from one account. Name it, so that errors stay
	// distinguishable after MergeModels.
	for i := range m.CollectionErrors {
		m.CollectionErrors[i].Account = in.GAAD.AccountID
	}

	switch in.PermissionFormat {
	case "evaluated_triples":
		// The solver looks triples up by exact ARN. A resource that does not exist
		// yet has none, and finding a name that the policies allow needs the policies.
		slog.Warn("evaluated_triples does not cover resources that do not exist yet, so paths that create a resource, such as a new Lambda function, are missed. Use policy_summary to find them")
		m.PermissionSource = PermissionSource{
			Type:    PermSourceEvaluatedTriples,
			Triples: collectEvaluatedTriples(in.Relationships, in.GAAD),
		}
	default: // "policy_summary" is the default
		m.PermissionSource = PermissionSource{
			Type: PermSourcePolicySummary,
			Entries: CollectPolicySummary(PolicySummaryInput{
				GAAD:        in.GAAD,
				OrgPolicies: in.OrgPolicies,
				Resources:   in.Resources,
			}),
		}
	}

	m.StructuralFacts = limitExecFacts(m.StructuralFacts, in)
	return m, nil
}

// warnUnreadScps names the organization levels of the account whose SCPs were
// not all read. Paths that those SCPs block may be reported.
func warnUnreadScps(accountID string, orgPolicies *orgpolicies.OrgPolicies) {
	if orgPolicies == nil {
		return
	}
	for _, level := range orgPolicies.GetScpLevelsForTarget(accountID) {
		if len(level.Unread) > 0 {
			slog.Warn("Not all SCPs of an organization level could be read, so paths that they block may be reported", "account", accountID, "level", level.ID, "unread", level.Unread)
		}
	}
}

// collectAccounts extracts the unique account ID from GAAD.
func collectAccounts(gaad *types.AuthorizationAccountDetails) []Account {
	if gaad.AccountID == "" {
		return nil
	}
	return []Account{{ID: gaad.AccountID}}
}

// resolveAttacker returns the attacker value for the goal. Empty string
// defaults to "*" (all non-admin principals), per spec section 3.8.
func resolveAttacker(attacker string) string {
	if attacker == "" {
		return "*"
	}
	return attacker
}

// collectEvaluatedTriples converts the analyzer's AWSIAMRelationship edges
// into solver-format EvaluatedTriple entries. The analyzer ignores a permissions
// boundary that was not read, so such a principal gets a condition.
func collectEvaluatedTriples(relationships store.Map[output.AWSIAMRelationship], gaad *types.AuthorizationAccountDetails) []EvaluatedTriple {
	var triples []EvaluatedTriple
	marked := make(map[string]bool)
	relationships.Range(func(_ string, rel output.AWSIAMRelationship) bool {
		triple := EvaluatedTriple{
			Principal: rel.Principal.ARN,
			Action:    rel.Action,
			Target:    rel.Resource.ARN,
			Allowed:   true, // relationships are pre-filtered to allowed-only
		}
		if condition := UnreadBoundary(gaad, rel.Principal.ARN); condition != nil {
			triple.Conditions = []Condition{*condition}
			marked[rel.Principal.ARN] = true
		}
		triples = append(triples, triple)
		return true
	})
	return append(triples, unreadBoundaryTriples(gaad, marked)...)
}

// unreadBoundaryTriples names the unread boundary of each principal that is not
// marked yet, because no permission was found for it. The triple grants nothing.
func unreadBoundaryTriples(gaad *types.AuthorizationAccountDetails, marked map[string]bool) []EvaluatedTriple {
	var triples []EvaluatedTriple
	add := func(principal string) {
		if condition := UnreadBoundary(gaad, principal); condition != nil && !marked[principal] {
			triples = append(triples, EvaluatedTriple{Principal: principal, Action: "*", Target: "*", Allowed: false, Conditions: []Condition{*condition}})
		}
	}
	gaad.Users.Range(func(_ string, u types.UserDetail) bool { add(u.Arn); return true })
	gaad.Roles.Range(func(_ string, r types.RoleDetail) bool { add(r.Arn); return true })
	return triples
}
