package escalation

import (
	"maps"
	"regexp"
	"strings"
)

var (
	// terraformIndex matches the index of a resource or module with count or
	// for_each. A key can contain any character.
	terraformIndex = `(?:\[(?:\d+|"(?:[^"\\]|\\.)*")\])`

	terraformIndexes    = regexp.MustCompile(terraformIndex)
	terraformModulePath = regexp.MustCompile(`^(?:module\.[^.\[]+` + terraformIndex + `?\.)*`)
)

// configurationOfPlannedResources returns the configuration of each planned
// resource by its address. Terraform configures a resource with count or
// for_each once, but plans each instance under its own address. References of an
// instance stay within its instance of the module. It also fills instances.
func configurationOfPlannedResources(root terraformConfigModule, planned []terraformResource, variables map[string]terraformVariable, instances *terraformInstances) map[string]terraformConfigResource {
	configured := flattenTerraformConfigResources(root, "")
	unknown := unknownTerraformVariables(root, "", nil)
	result := make(map[string]terraformConfigResource)
	for _, resource := range planned {
		if config, ok := configured[terraformIndexes.ReplaceAllString(resource.Address, "")]; ok {
			config.ModulePath = terraformModulePath.FindString(resource.Address)
			config.UnknownVariables = unknown[terraformIndexes.ReplaceAllString(config.ModulePath, "")]
			config.Instances = instances
			if config.ModulePath == "" {
				config.RootVariables = variables
			}
			result[resource.Address] = config
			if resource.Index != nil {
				instances.add(config.ModulePath+config.Address, resource)
			}
		}
	}
	return result
}

// unknownTerraformVariables returns, by module path, the variables whose value
// can depend on a resource. unknown are those of the module itself. The variables
// of the root module are inputs of the plan, so all of them are known.
func unknownTerraformVariables(module terraformConfigModule, path string, unknown map[string]bool) map[string]map[string]bool {
	result := map[string]map[string]bool{path: unknown}
	for name, call := range module.ModuleCalls {
		passed := make(map[string]bool)
		for variable, expression := range call.Expressions {
			passed[variable] = !knownAtPlan(expression, call.ForEach, unknown)
		}
		maps.Copy(result, unknownTerraformVariables(call.Module, path+"module."+name+".", passed))
	}
	return result
}

// knownAtPlan reports whether Terraform knows the value of an expression before
// it applies the plan. If the plan still leaves the value out, it is null.
// forEach is what each.key and each.value come from.
func knownAtPlan(expression, forEach terraformExpression, unknownVariables map[string]bool) bool {
	for _, reference := range expression.References {
		kind, name, _ := strings.Cut(reference, ".")
		if end := strings.IndexAny(name, ".["); end >= 0 {
			name = name[:end]
		}
		switch kind {
		case "count", "path", "terraform":
		case "var":
			if unknownVariables[name] {
				return false
			}
		case "each":
			if !knownAtPlan(forEach, terraformExpression{}, unknownVariables) {
				return false
			}
		default: // a resource, a data source, a module output or a local value
			return false
		}
	}
	return true
}
