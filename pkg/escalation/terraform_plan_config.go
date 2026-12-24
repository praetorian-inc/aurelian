package escalation

import "regexp"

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
// instance stay within its instance of the module.
func configurationOfPlannedResources(root terraformConfigModule, planned []terraformResource) map[string]terraformConfigResource {
	configured := flattenTerraformConfigResources(root, "")
	result := make(map[string]terraformConfigResource)
	for _, resource := range planned {
		if config, ok := configured[terraformIndexes.ReplaceAllString(resource.Address, "")]; ok {
			config.ModulePath = terraformModulePath.FindString(resource.Address)
			result[resource.Address] = config
		}
	}
	return result
}
