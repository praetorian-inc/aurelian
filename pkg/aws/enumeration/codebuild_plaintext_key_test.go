package enumeration

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	codebuildtypes "github.com/aws/aws-sdk-go-v2/service/codebuild/types"
	"github.com/stretchr/testify/assert"
)

func TestPlaintextAccessKeys(t *testing.T) {
	// The example keys of the AWS documentation.
	const (
		id      = "AKIAIOSFODNN7EXAMPLE"
		otherID = "AKIAI44QH8DHBEXAMPLE"
		secret  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	)
	variable := func(name, value string, kind codebuildtypes.EnvironmentVariableType) codebuildtypes.EnvironmentVariable {
		return codebuildtypes.EnvironmentVariable{Name: aws.String(name), Value: aws.String(value), Type: kind}
	}
	const (
		plain     = codebuildtypes.EnvironmentVariableTypePlaintext
		parameter = codebuildtypes.EnvironmentVariableTypeParameterStore
		stored    = codebuildtypes.EnvironmentVariableTypeSecretsManager
	)
	type variables = []codebuildtypes.EnvironmentVariable
	standard := []plaintextAccessKey{{id: id, standardNames: true}}
	prefixed := []plaintextAccessKey{{id: id}}

	for name, tt := range map[string]struct {
		variables variables
		want      []plaintextAccessKey
	}{
		"standard names": {variables{variable("AWS_ACCESS_KEY_ID", id, plain), variable("AWS_SECRET_ACCESS_KEY", secret, plain)}, standard},
		"default type":   {variables{variable("AWS_SECRET_ACCESS_KEY", secret, ""), variable("AWS_ACCESS_KEY_ID", id, "")}, standard},
		"same prefix":    {variables{variable("DEPLOY_AWS_ACCESS_KEY_ID", id, plain), variable("DEPLOY_AWS_SECRET_ACCESS_KEY", secret, plain)}, prefixed},
		"both names for one key": {variables{
			variable("AWS_ACCESS_KEY_ID", id, plain), variable("AWS_SECRET_ACCESS_KEY", secret, plain),
			variable("DEPLOY_AWS_ACCESS_KEY_ID", id, plain), variable("DEPLOY_AWS_SECRET_ACCESS_KEY", secret, plain),
		}, standard},
		"two keys": {variables{
			variable("AWS_ACCESS_KEY_ID", id, plain), variable("AWS_SECRET_ACCESS_KEY", secret, plain),
			variable("DEPLOY_AWS_ACCESS_KEY_ID", otherID, plain), variable("DEPLOY_AWS_SECRET_ACCESS_KEY", secret, plain),
		}, []plaintextAccessKey{{id: otherID}, {id: id, standardNames: true}}},

		"no variables":               {nil, nil},
		"key ID only":                {variables{variable("AWS_ACCESS_KEY_ID", id, plain)}, nil},
		"secret only":                {variables{variable("AWS_SECRET_ACCESS_KEY", secret, plain)}, nil},
		"different prefixes":         {variables{variable("A_AWS_ACCESS_KEY_ID", id, plain), variable("B_AWS_SECRET_ACCESS_KEY", secret, plain)}, nil},
		"secret in Secrets Manager":  {variables{variable("AWS_ACCESS_KEY_ID", id, plain), variable("AWS_SECRET_ACCESS_KEY", "deploy:secret", stored)}, nil},
		"secret in Parameter Store":  {variables{variable("AWS_ACCESS_KEY_ID", id, plain), variable("AWS_SECRET_ACCESS_KEY", "/deploy/secret", parameter)}, nil},
		"stored name looks like one": {variables{variable("AWS_ACCESS_KEY_ID", id, plain), variable("AWS_SECRET_ACCESS_KEY", secret, stored)}, nil},
		"key ID in Parameter Store":  {variables{variable("AWS_ACCESS_KEY_ID", id, parameter), variable("AWS_SECRET_ACCESS_KEY", secret, plain)}, nil},
		"placeholder":                {variables{variable("AWS_ACCESS_KEY_ID", id, plain), variable("AWS_SECRET_ACCESS_KEY", "changeme", plain)}, nil},
		"reference":                  {variables{variable("AWS_ACCESS_KEY_ID", id, plain), variable("AWS_SECRET_ACCESS_KEY", "$DEPLOY_SECRET", plain)}, nil},
		"temporary key":              {variables{variable("AWS_ACCESS_KEY_ID", "ASIAIOSFODNN7EXAMPLE", plain), variable("AWS_SECRET_ACCESS_KEY", secret, plain)}, nil},
		"unset name and value":       {variables{{Type: plain}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			assert.ElementsMatch(t, tt.want, plaintextAccessKeys(tt.variables))
		})
	}
}
