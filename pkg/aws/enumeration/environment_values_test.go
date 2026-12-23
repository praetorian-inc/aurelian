package enumeration

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func taskDefinitionWith(containers any) output.AWSResource {
	return output.AWSResource{
		ResourceType: "AWS::ECS::TaskDefinition",
		Properties: map[string]any{
			"TaskRoleArn":          "arn:aws:iam::123456789012:role/task",
			"ContainerDefinitions": containers,
		},
	}
}

func TestWithoutEnvironmentValues(t *testing.T) {
	variable := func(value string) []any {
		return []any{map[string]any{"Name": "API_TOKEN", "Value": value}}
	}
	original := taskDefinitionWith([]any{
		map[string]any{"Name": "app", "Image": "nginx", "Environment": variable("first")},
		map[string]any{"Name": "sidecar", "Environment": variable("second")},
		map[string]any{"Name": "plain", "Environment": nil},
	})

	names := []any{map[string]any{"Name": "API_TOKEN"}}
	assert.Equal(t, taskDefinitionWith([]any{
		map[string]any{"Name": "app", "Image": "nginx", "Environment": names},
		map[string]any{"Name": "sidecar", "Environment": names},
		map[string]any{"Name": "plain", "Environment": nil},
	}), WithoutEnvironmentValues(original))

	first := original.Properties["ContainerDefinitions"].([]any)[0].(map[string]any)
	assert.Equal(t, variable("first"), first["Environment"], "the input must keep its values")
}

func TestWithoutEnvironmentValuesDropsUnknownForms(t *testing.T) {
	for name, containers := range map[string]any{
		"containers are no list":     "API_TOKEN=secret",
		"container is no object":     []any{"API_TOKEN=secret"},
		"environment is no list":     []any{map[string]any{"Environment": map[string]any{"API_TOKEN": "secret"}}},
		"variable is no object":      []any{map[string]any{"Environment": []any{"API_TOKEN=secret"}}},
		"variable has no name field": []any{map[string]any{"Environment": []any{map[string]any{"Value": "secret"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			got := WithoutEnvironmentValues(taskDefinitionWith(containers))
			data, err := json.Marshal(got.Properties)
			require.NoError(t, err)
			assert.NotContains(t, string(data), "secret")
		})
	}
}

func TestWithoutEnvironmentValuesKeepsOtherResources(t *testing.T) {
	for _, r := range []output.AWSResource{
		{ResourceType: "AWS::ECS::TaskDefinition"},
		{ResourceType: "AWS::ECS::Cluster", Properties: map[string]any{"ClusterName": "main"}},
	} {
		assert.Equal(t, r, WithoutEnvironmentValues(r))
	}
}
