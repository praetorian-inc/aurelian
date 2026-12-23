package escalation

import (
	"cmp"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
)

// terraformInstances are the planned instances of the resources with count or
// for_each.
type terraformInstances struct {
	// addresses has the address of each instance by its index. The key is the
	// address of the resource without an index, but with the indexes of the modules.
	addresses map[string]map[any]string
	// matched are the references that were resolved by equal keys. The key is the
	// address of the instance with the reference, and the field.
	matched map[[2]string]terraformMatch
}

type terraformMatch struct {
	address string
	byCount bool // count.index, not each.key or each.value
}

func newTerraformInstances() *terraformInstances {
	return &terraformInstances{addresses: make(map[string]map[any]string), matched: make(map[[2]string]terraformMatch)}
}

func (i *terraformInstances) add(resourceAddress string, resource terraformResource) {
	if i.addresses[resourceAddress] == nil {
		i.addresses[resourceAddress] = make(map[any]string)
	}
	i.addresses[resourceAddress][resource.Index] = resource.Address
}

// warnAboutMatches logs one warning for the whole plan if references were matched
// by equal keys. The ones with count.index come first, because an expression that
// swaps the instances is most likely there.
func (i *terraformInstances) warnAboutMatches() {
	if len(i.matched) == 0 {
		return
	}
	byCount := 0
	var addresses []string
	for _, match := range slices.SortedFunc(maps.Values(i.matched), func(a, b terraformMatch) int {
		if a.byCount != b.byCount {
			if a.byCount {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.address, b.address)
	}) {
		if match.byCount {
			byCount++
		}
		if !slices.Contains(addresses, match.address) {
			addresses = append(addresses, match.address)
		}
	}
	resources := strings.Join(addresses[:min(3, len(addresses))], ", ")
	if more := len(addresses) - 3; more > 0 {
		resources += fmt.Sprintf(", and %d more", more)
	}
	slog.Warn("the plan does not show full expressions, so references were matched by equal keys; an expression that swaps count.index gives a wrong link",
		"count_index", byCount, "each", len(i.matched)-byCount, "resources", resources)
}

// withValues returns the resource with the values of one of its nested blocks.
func (r terraformResource) withValues(values map[string]any) terraformResource {
	r.Values = values
	return r
}

// withExpressions returns the configuration with the expressions of one of its
// nested blocks.
func (c terraformConfigResource) withExpressions(expressions map[string]terraformExpression) terraformConfigResource {
	c.Expressions = expressions
	return c
}

// resolveTerraformInstance resolves a reference that depends on count.index,
// each.key or each.value to an attribute of one instance. values are the values
// of that attribute by address. A plan names only the parts of the expression:
// p[each.key], p[lower(each.key)] and p["${each.key}-x"] look the same. So the
// keys that the instances of resource use must be exactly the keys of the
// resource they refer to. With a prefix, a suffix or an offset, some key would be
// missing. A swap, such as p[(count.index + 1) % 2], cannot be seen in a plan and
// gives the wrong instance, so warnAboutMatches tells about these references.
func resolveTerraformInstance(resource terraformResource, config terraformConfigResource, field, attribute string, values map[string]string) (string, bool) {
	if _, planned := resource.Values[field]; planned || resource.Index == nil || config.Instances == nil {
		return "", false // null is a known value
	}
	target, iterator, ok := splitInstanceReferences(config.Expressions[field].References)
	if !ok {
		return "", false
	}

	keys := make(map[any]any) // of the target, by the index of the instance
	for index := range config.Instances.addresses[config.ModulePath+config.Address] {
		keys[index] = index
	}
	switch {
	case target == "" && (iterator == "each.value" || iterator == "each.value"+attribute) && len(config.ForEach.References) == 1:
		target = config.ForEach.References[0] // for_each goes over the instances of a resource
	case strings.HasPrefix(iterator, "each.value"):
		for index := range keys {
			if keys[index], ok = config.eachValue(index, strings.TrimPrefix(iterator, "each.value")); !ok {
				return "", false
			}
		}
	}

	candidates := config.Instances.addresses[config.ModulePath+target]
	used := make(map[any]bool)
	for _, key := range keys {
		if _, ok := candidates[key]; !ok {
			return "", false
		}
		used[key] = true
	}
	if len(used) != len(candidates) {
		return "", false
	}
	value, ok := values[candidates[keys[resource.Index]]]
	if ok && len(candidates) > 1 { // one candidate leaves no other choice
		config.Instances.matched[[2]string{resource.Address, field}] = terraformMatch{address: resource.Address, byCount: iterator == "count.index"}
	}
	return value, ok
}

// splitInstanceReferences separates the resource from what selects the instance.
// Both can occur only once, because a second one may be the value as well.
func splitInstanceReferences(references []string) (target, iterator string, ok bool) {
	for _, reference := range references {
		switch {
		case reference == "count.index", reference == "each.key", reference == "each.value", strings.HasPrefix(reference, "each.value."):
			// Terraform also lists each.value for each.value.name.
			if strings.HasPrefix(iterator, reference+".") {
				continue
			}
			if iterator != "" && iterator != reference {
				return "", "", false
			}
			iterator = reference
		case target == "" || target == reference:
			target = reference
		default:
			return "", "", false
		}
	}
	return target, iterator, iterator != ""
}

// eachValue returns each.value, or an attribute of it, for one instance. It is
// known if for_each is a literal or a variable of the root module.
func (c terraformConfigResource) eachValue(index any, path string) (string, bool) {
	source := c.ForEach.ConstantValue
	if references := c.ForEach.References; source == nil && len(references) == 1 {
		if name, isVariable := strings.CutPrefix(references[0], "var."); isVariable {
			source = c.RootVariables[name].Value
		}
	}
	var value any
	switch source := source.(type) {
	case map[string]any:
		key, _ := index.(string)
		value = source[key]
	case []any: // toset(var.names)
		for _, item := range source {
			if item == index {
				value = item
			}
		}
	}
	for _, name := range strings.Split(path, ".")[1:] {
		object, _ := value.(map[string]any)
		value = object[name]
	}
	text, ok := value.(string)
	return text, ok
}
