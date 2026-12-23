package enumeration

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWithoutSecretValues(t *testing.T) {
	for name, tt := range map[string]struct{ resourceType, properties, want string }{
		"ECS task definition": {
			"AWS::ECS::TaskDefinition",
			`{"TaskRoleArn": "arn:aws:iam::123456789012:role/task",
			  "ContainerDefinitions": [
				{"Name": "app", "Image": "nginx",
				 "Environment": [{"Name": "API_TOKEN", "Value": "secret"}, {"Name": "MODE", "Value": "secret"}],
				 "Secrets": [{"Name": "DB", "ValueFrom": "arn:aws:ssm:us-east-1:123456789012:parameter/db"}],
				 "Command": ["serve", "--token=secret"], "EntryPoint": ["sh", "-c", "secret"],
				 "DockerLabels": {"traefik.auth": "secret"}, "HealthCheck": {"Command": ["CMD", "secret"], "Interval": 30},
				 "LogConfiguration": {"LogDriver": "splunk", "Options": {"splunk-token": "secret"}},
				 "FirelensConfiguration": {"Type": "fluentbit", "Options": {"key": "secret"}}},
				{"Name": "sidecar", "Environment": [], "Command": null, "LogConfiguration": null}],
			  "Volumes": [{"Name": "share", "DockerVolumeConfiguration":
				{"Driver": "local", "DriverOpts": {"o": "password=secret"}, "Labels": {"owner": "secret"}}}]}`,
			`{"TaskRoleArn": "arn:aws:iam::123456789012:role/task",
			  "ContainerDefinitions": [
				{"Name": "app", "Image": "nginx",
				 "Environment": [{"Name": "API_TOKEN"}, {"Name": "MODE"}],
				 "Secrets": [{"Name": "DB", "ValueFrom": "arn:aws:ssm:us-east-1:123456789012:parameter/db"}],
				 "Command": ["[removed]"], "EntryPoint": ["[removed]"],
				 "DockerLabels": {"traefik.auth": "[removed]"}, "HealthCheck": {"Command": ["[removed]"], "Interval": 30},
				 "LogConfiguration": {"LogDriver": "splunk", "Options": {"splunk-token": "[removed]"}},
				 "FirelensConfiguration": {"Type": "fluentbit", "Options": {"key": "[removed]"}}},
				{"Name": "sidecar", "Environment": [], "Command": null, "LogConfiguration": null}],
			  "Volumes": [{"Name": "share", "DockerVolumeConfiguration":
				{"Driver": "local", "DriverOpts": {"o": "[removed]"}, "Labels": {"owner": "[removed]"}}}]}`,
		},
		"App Runner service from an image": {
			"AWS::AppRunner::Service",
			`{"ServiceName": "web", "SourceConfiguration": {"ImageRepository": {"ImageIdentifier": "nginx", "ImageConfiguration": {
				"Port": "80", "StartCommand": "serve --token=secret",
				"RuntimeEnvironmentVariables": [{"Name": "DB_PASSWORD", "Value": "secret"}],
				"RuntimeEnvironmentSecrets": [{"Name": "KEY", "Value": "arn:aws:ssm:us-east-1:123456789012:parameter/key"}]}}}}`,
			`{"ServiceName": "web", "SourceConfiguration": {"ImageRepository": {"ImageIdentifier": "nginx", "ImageConfiguration": {
				"Port": "80", "StartCommand": "[removed]",
				"RuntimeEnvironmentVariables": [{"Name": "DB_PASSWORD"}],
				"RuntimeEnvironmentSecrets": [{"Name": "KEY", "Value": "arn:aws:ssm:us-east-1:123456789012:parameter/key"}]}}}}`,
		},
		"App Runner service from code": {
			"AWS::AppRunner::Service",
			`{"SourceConfiguration": {"CodeRepository": {"CodeConfiguration": {"CodeConfigurationValues": {"Runtime": "GO_1",
				"BuildCommand": "secret", "StartCommand": "secret", "RuntimeEnvironmentVariables": [{"Name": "DB_PASSWORD", "Value": "secret"}]}}}}}`,
			`{"SourceConfiguration": {"CodeRepository": {"CodeConfiguration": {"CodeConfigurationValues": {"Runtime": "GO_1",
				"BuildCommand": "[removed]", "StartCommand": "[removed]", "RuntimeEnvironmentVariables": [{"Name": "DB_PASSWORD"}]}}}}}`,
		},
		"AppSync API": {
			"AWS::AppSync::GraphQLApi",
			`{"Name": "api", "EnvironmentVariables": {"TOKEN": "secret"}}`,
			`{"Name": "api", "EnvironmentVariables": {"TOKEN": "[removed]"}}`,
		},
		"properties that are not JSON": {
			"AWS::S3::Bucket",
			`{"raw_properties": "password=secret"}`,
			`{"raw_properties": "[removed]"}`,
		},
		"EC2 instance": {
			"AWS::EC2::Instance",
			`{"InstanceId": "i-1", "UserData": "c2VjcmV0", "SsmAssociations": [{"DocumentName": "run",
				"AssociationParameters": [{"Key": "commands", "Value": ["echo secret"]}]}]}`,
			`{"InstanceId": "i-1", "UserData": "[removed]", "SsmAssociations": [{"DocumentName": "run",
				"AssociationParameters": [{"Key": "commands"}]}]}`,
		},
		"EC2 instance without user data": {"AWS::EC2::Instance", `{"InstanceId": "i-1"}`, `{"InstanceId": "i-1"}`},
		"CloudFront distribution": {
			"AWS::CloudFront::Distribution",
			`{"DistributionConfig": {"Enabled": true, "Origins": [
				{"DomainName": "a.example.com", "OriginCustomHeaders": [{"HeaderName": "X-Origin-Auth", "HeaderValue": "secret"}]},
				{"DomainName": "b.example.com"}]}}`,
			`{"DistributionConfig": {"Enabled": true, "Origins": [
				{"DomainName": "a.example.com", "OriginCustomHeaders": [{"HeaderName": "X-Origin-Auth"}]},
				{"DomainName": "b.example.com"}]}}`,
		},
		"another type": {"AWS::ECS::Cluster", `{"UserData": "kept"}`, `{"UserData": "kept"}`},
	} {
		t.Run(name, func(t *testing.T) {
			r := output.AWSResource{ResourceType: tt.resourceType, Properties: properties(t, tt.properties)}
			got, err := json.Marshal(WithoutSecretValues(r).Properties)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(got))
			assert.Equal(t, properties(t, tt.properties), r.Properties, "the input must keep its values")
		})
	}
	assert.Nil(t, WithoutSecretValues(output.AWSResource{ResourceType: "AWS::EC2::Instance"}).Properties)
}

func TestWithoutSecretValuesRemovesUnknownForms(t *testing.T) {
	for _, containers := range []string{
		`"API_TOKEN=secret"`,
		`["API_TOKEN=secret"]`,
		`[["API_TOKEN=secret"]]`,
		`[{"Environment": "API_TOKEN=secret"}]`,
		`[{"Environment": {"API_TOKEN": "secret"}}]`,
		`[{"Environment": ["API_TOKEN=secret"]}]`,
		`[{"Environment": [{"Value": "secret"}]}]`,
		`[{"LogConfiguration": "secret"}]`,
		`[{"LogConfiguration": {"Options": ["secret"]}}]`,
	} {
		r := output.AWSResource{
			ResourceType: "AWS::ECS::TaskDefinition",
			Properties:   properties(t, `{"ContainerDefinitions": `+containers+`}`),
		}
		got, err := json.Marshal(WithoutSecretValues(r).Properties)
		require.NoError(t, err)
		assert.NotContains(t, string(got), "secret", containers)
	}
}

func properties(t *testing.T, data string) map[string]any {
	t.Helper()
	var result map[string]any
	require.NoError(t, json.Unmarshal([]byte(data), &result))
	return result
}
