package enumeration

import (
	"maps"
	"strings"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

const removedValue = "[removed]"

// secretFields lists, per resource type, the properties whose values often hold
// secrets. A path goes through objects and through every element of a list.
var secretFields = map[string][]string{
	"AWS::AppRunner::Service": {
		"SourceConfiguration.CodeRepository.CodeConfiguration.CodeConfigurationValues.BuildCommand",
		"SourceConfiguration.CodeRepository.CodeConfiguration.CodeConfigurationValues.RuntimeEnvironmentVariables",
		"SourceConfiguration.CodeRepository.CodeConfiguration.CodeConfigurationValues.StartCommand",
		"SourceConfiguration.ImageRepository.ImageConfiguration.RuntimeEnvironmentVariables",
		"SourceConfiguration.ImageRepository.ImageConfiguration.StartCommand",
	},
	"AWS::AppSync::GraphQLApi": {
		"EnvironmentVariables",
	},
	"AWS::CloudFront::Distribution": {
		"DistributionConfig.Origins.OriginCustomHeaders",
	},
	"AWS::EC2::Instance": {
		"SsmAssociations.AssociationParameters",
		"UserData",
	},
	"AWS::ECS::TaskDefinition": {
		"ContainerDefinitions.Command",
		"ContainerDefinitions.DockerLabels",
		"ContainerDefinitions.EntryPoint",
		"ContainerDefinitions.Environment",
		"ContainerDefinitions.FirelensConfiguration.Options",
		"ContainerDefinitions.HealthCheck.Command",
		"ContainerDefinitions.LogConfiguration.Options",
		"Volumes.DockerVolumeConfiguration.DriverOpts",
		"Volumes.DockerVolumeConfiguration.Labels",
	},
}

// unparsedProperties holds the properties as one text if they are not valid JSON.
const unparsedProperties = "raw_properties"

// WithoutSecretValues returns the resource without the values of its secretFields.
// The names of variables, headers, labels and options stay. The input is not
// modified, because find-secrets needs the values.
func WithoutSecretValues(r output.AWSResource) output.AWSResource {
	for _, field := range append([]string{unparsedProperties}, secretFields[r.ResourceType]...) {
		r.Properties, _ = removeValues(r.Properties, strings.Split(field, ".")).(map[string]any)
	}
	return r
}

// removeValues returns a copy of value without the values at path. If value has an
// unexpected form, all of it is removed.
func removeValues(value any, path []string) any {
	if value == nil {
		return nil
	}
	if len(path) == 0 {
		return namesOf(value)
	}
	switch v := value.(type) {
	case map[string]any:
		if v[path[0]] == nil {
			return v
		}
		copied := maps.Clone(v)
		copied[path[0]] = removeValues(v[path[0]], path[1:])
		return copied
	case []any:
		copied := make([]any, len(v))
		for i, element := range v {
			copied[i] = removeValues(element, path)
		}
		return copied
	default:
		return removedValue
	}
}

// namesOf keeps the keys of an object, and the names in a list of name-value pairs.
func namesOf(value any) any {
	switch v := value.(type) {
	case map[string]any:
		names := make(map[string]any, len(v))
		for name := range v {
			names[name] = removedValue
		}
		return names
	case []any:
		names := []any{}
		for _, element := range v {
			pair, _ := element.(map[string]any)
			for _, key := range []string{"Name", "HeaderName", "Key"} {
				if name, ok := pair[key].(string); ok {
					names = append(names, map[string]any{key: name})
				}
			}
		}
		if len(names) == 0 && len(v) > 0 {
			return []any{removedValue}
		}
		return names
	default:
		return removedValue
	}
}
