package escalation

import (
	"slices"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

// policyVariable replaces the policy variables of a pattern, such as
// ${aws:username}. Their value is only known when a request is made.
const policyVariable = '\x00'

// subresourceSeparators has the types whose policy also covers what is inside
// the resource: the objects of a bucket, the indexes of a domain or a table, and
// the aliases and versions of a function.
var subresourceSeparators = map[string]string{
	"AWS::S3::Bucket":                "/",
	"AWS::OpenSearchService::Domain": "/",
	"AWS::Elasticsearch::Domain":     "/",
	"AWS::Lambda::Function":          ":",
	"AWS::DynamoDB::Table":           "/index/",
}

// scopedResource is a resource pattern that a statement of a resource policy
// covers. If doubt is set, the statement may not cover it.
type scopedResource struct {
	pattern string
	doubt   *Condition
}

// resourcePolicyScope returns what a statement in the policy of a resource
// covers. A resource policy applies only to the resource it is attached to, so
// "*" and other wide patterns are cut to that resource.
func resourcePolicyScope(resource output.AWSResource, stmt *types.PolicyStatement) []scopedResource {
	prefixes := []string{resource.ARN}
	if separator, ok := subresourceSeparators[resource.ResourceType]; ok {
		prefixes = append(prefixes, resource.ARN+separator)
	}
	var scope []scopedResource
	for i, prefix := range prefixes {
		inside := i > 0
		if stmt.Resource == nil && stmt.NotResource != nil {
			scope = append(scope, scopeWithout(prefix, inside, *stmt.NotResource)...)
			continue
		}
		patterns := types.DynaString{"*"}
		if stmt.Resource != nil {
			patterns = *stmt.Resource
		}
		scope = append(scope, scopeOf(prefix, inside, patterns)...)
	}
	return scope
}

// scopeOf returns the parts of prefix that the patterns of a Resource cover.
func scopeOf(prefix string, inside bool, patterns []string) []scopedResource {
	var certain, uncertain []scopedResource
	for _, pattern := range patterns {
		for _, rest := range remainders(pattern, prefix, inside) {
			covered := scopedResource{pattern: prefix + strings.ReplaceAll(rest, string(policyVariable), "*")}
			if strings.Contains(pattern, "${") {
				covered.doubt = &Condition{Key: "Resource", Operator: "Unknown", Values: []string{pattern}}
				uncertain = append(uncertain, covered)
			} else {
				certain = append(certain, covered)
			}
		}
	}
	var scope []scopedResource
	for _, covered := range append(certain, uncertain...) {
		if !slices.ContainsFunc(scope, func(s scopedResource) bool { return s.pattern == covered.pattern }) {
			scope = append(scope, covered)
		}
	}
	return scope
}

// scopeWithout returns prefix without the patterns of a NotResource. The solver
// input has no exclusions, so a partial exclusion leaves a doubt.
func scopeWithout(prefix string, inside bool, patterns []string) []scopedResource {
	covered := scopedResource{pattern: prefix}
	if inside {
		covered.pattern += "*"
	}
	var partial []string
	for _, pattern := range patterns {
		rests := remainders(pattern, prefix, inside)
		if len(rests) == 0 {
			continue
		}
		if !strings.Contains(pattern, "${") && (!inside || slices.ContainsFunc(rests, func(rest string) bool { return strings.Trim(rest, "*") == "" })) {
			return nil
		}
		partial = append(partial, pattern)
	}
	if partial != nil {
		covered.doubt = &Condition{Key: "NotResource", Operator: "Unknown", Values: partial}
	}
	return []scopedResource{covered}
}

// remainders matches the start of an ARN pattern with prefix and returns what
// can follow. A wildcard can match in several ways: "*/in/*" leaves "in/*" and
// "*/in/*" after "bucket/". With inside unset, nothing may follow, and the
// result is one empty remainder or none.
func remainders(pattern, prefix string, inside bool) []string {
	for {
		start := strings.Index(pattern, "${")
		if start < 0 {
			break
		}
		length := strings.IndexByte(pattern[start:], '}')
		if length < 0 {
			break
		}
		pattern = pattern[:start] + string(policyVariable) + pattern[start+length+1:]
	}
	isWildcard := func(c byte) bool { return c == '*' || c == policyVariable }

	// open adds the pattern and, because a wildcard can be empty, what is behind
	// each leading wildcard.
	open := func(rests []string, rest string) []string {
		for {
			if !slices.Contains(rests, rest) {
				rests = append(rests, rest)
			}
			if rest == "" || !isWildcard(rest[0]) {
				return rests
			}
			rest = rest[1:]
		}
	}
	rests := open(nil, pattern)
	for i := range len(prefix) {
		var next []string
		for _, rest := range rests {
			switch {
			case rest == "":
			case isWildcard(rest[0]):
				next = open(next, rest)
			case rest[0] == '?' || rest[0] == prefix[i]:
				next = open(next, rest[1:])
			}
		}
		rests = next
	}
	if !inside {
		if slices.Contains(rests, "") {
			return []string{""}
		}
		return nil
	}
	var result []string
	for _, rest := range rests {
		// The remainder with a leading wildcard includes the one without it.
		if rest != "" && !slices.Contains(rests, "*"+rest) && !slices.Contains(rests, string(policyVariable)+rest) {
			result = append(result, rest)
		}
	}
	return result
}
