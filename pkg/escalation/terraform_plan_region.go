package escalation

import (
	"encoding/json"
	"slices"
	"strings"
)

type terraformConfigProvider struct {
	Expressions map[string]json.RawMessage `json:"expressions"`
}

// inRegionOf returns the options with the region of a planned resource. It returns
// false after it reported a region that is unknown. Only newer versions of the AWS
// provider plan a region for each resource.
func (o TerraformPlanOptions) inRegionOf(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource) (TerraformPlanOptions, bool) {
	if config.UnknownRegion {
		appendTerraformUnknown(snapshot, resource.Address, "region", "region is unknown after plan")
		return o, false
	}
	if region := stringValue(resource.Values, "region"); region != "" {
		o.Region = region
	}
	return o, true
}

// providerRegions returns the region of each provider configuration by its key, if
// the plan shows it: as a constant, or as the region of the resources that have
// none in their configuration. A region from a variable is not read, because the
// plan does not show what the provider makes of the variable.
func (p terraformPlan) providerRegions(planned []terraformResource) map[string]string {
	result := make(map[string]string)
	configured := flattenTerraformConfigResources(p.Configuration.RootModule, "")
	for _, resource := range planned {
		config, ok := configured[terraformIndexes.ReplaceAllString(resource.Address, "")]
		region := stringValue(resource.Values, "region")
		if _, isConfigured := config.Expressions["region"]; !ok || isConfigured || region == "" {
			continue
		}
		if other, ok := result[config.ProviderKey]; ok && other != region {
			region = "" // the resources disagree
		}
		result[config.ProviderKey] = region
	}
	for key, provider := range p.Configuration.ProviderConfig {
		var region struct {
			Value string `json:"constant_value"`
		}
		if json.Unmarshal(provider.Expressions["region"], &region) == nil && region.Value != "" {
			result[key] = region.Value
		}
	}
	return result
}

// plannedValues are the planned values of the instances of each resource, by
// address without indexes. A data source is part of a plan only if Terraform
// reads it later, so its values are unknown.
type plannedValues map[string][]map[string]any

func newPlannedValues(planned []terraformResource) plannedValues {
	result := make(plannedValues)
	for _, resource := range planned {
		address := terraformIndexes.ReplaceAllString(resource.Address, "")
		result[address] = append(result[address], resource.Values)
	}
	return result
}

// knownRegion reports whether the plan has the region that an expression of a
// module gives. For an unknown one, the AWS provider plans its own region without a
// hint, so each planned resource that the expression refers to is checked. A plan
// does not say where a local value or a module output comes from. Those count as
// known, because they are common and seldom unknown.
func (p plannedValues) knownRegion(module string, expression, forEach terraformExpression, unknownVariables map[string]bool) bool {
	return allKnown(expression, forEach, unknownVariables, func(reference string, references []string) bool {
		// Terraform also lists the parts that a reference goes through.
		if slices.ContainsFunc(references, func(r string) bool {
			return strings.HasPrefix(r, reference+".") || strings.HasPrefix(r, reference+"[")
		}) {
			return true
		}
		parts := strings.Split(terraformIndexes.ReplaceAllString(reference, ""), ".")
		length := 2
		if parts[0] == "data" {
			length = 3
		}
		if len(parts) < length {
			return true
		}
		address, path := module+strings.Join(parts[:length], "."), parts[length:]
		if len(path) == 0 {
			// With each.key, the plan does not name the attribute.
			path = []string{"region"}
		}
		return !slices.ContainsFunc(p[address], func(values map[string]any) bool { return !hasValue(values, path) })
	})
}

func hasValue(values map[string]any, path []string) bool {
	value, ok := values[path[0]]
	if nested, isObject := value.(map[string]any); isObject && len(path) > 1 {
		return hasValue(nested, path[1:])
	}
	return ok
}
