package enumeration

import (
	"maps"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

// WithoutEnvironmentValues returns an ECS task definition without the values of its
// container environment variables, which often hold secrets. The names stay. Other
// resources are returned unchanged. The input is not modified, because find-secrets
// needs the values.
func WithoutEnvironmentValues(r output.AWSResource) output.AWSResource {
	if r.ResourceType != "AWS::ECS::TaskDefinition" || r.Properties["ContainerDefinitions"] == nil {
		return r
	}

	definitions, _ := r.Properties["ContainerDefinitions"].([]any)
	containers := make([]any, 0, len(definitions))
	for _, definition := range definitions {
		original, ok := definition.(map[string]any)
		if !ok {
			continue
		}
		container := maps.Clone(original)
		if container["Environment"] != nil {
			container["Environment"] = environmentNames(container["Environment"])
		}
		containers = append(containers, container)
	}

	r.Properties = maps.Clone(r.Properties)
	r.Properties["ContainerDefinitions"] = containers
	return r
}

// environmentNames keeps only the names, so a variable in an unknown form is dropped.
func environmentNames(environment any) []any {
	variables, _ := environment.([]any)
	names := make([]any, 0, len(variables))
	for _, variable := range variables {
		entry, _ := variable.(map[string]any)
		if name, ok := entry["Name"].(string); ok {
			names = append(names, map[string]any{"Name": name})
		}
	}
	return names
}
