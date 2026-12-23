package enumeration

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	codebuildtypes "github.com/aws/aws-sdk-go-v2/service/codebuild/types"
)

const (
	accessKeyIDVariable     = "AWS_ACCESS_KEY_ID"
	secretAccessKeyVariable = "AWS_SECRET_ACCESS_KEY"
)

var (
	// Temporary keys (ASIA) are left out: they belong to a session, not to a user.
	longTermKeyID   = regexp.MustCompile(`^AKIA[A-Z0-9]{16}$`)
	secretAccessKey = regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)
)

// ProjectAccessKey is an access key in the plain text variables of a CodeBuild project.
type ProjectAccessKey struct {
	ProjectARN string
	plaintextAccessKey
}

// KeyID returns the ID of the key. Use it only to find the user.
func (k ProjectAccessKey) KeyID() string { return k.id }

// HasStandardNames tells whether the variables have the names that AWS tools read.
func (k ProjectAccessKey) HasStandardNames() bool { return k.standardNames }

// plaintextAccessKey is an access key that a project holds together with a value in
// the form of its secret. It never has the secret. The ID is only for finding the
// user, so do not log it or put it into a resource.
type plaintextAccessKey struct {
	id string
	// standardNames is true if the variables have the names that AWS tools read.
	standardNames bool
}

// plaintextAccessKeys finds the access keys in the environment variables of a
// CodeBuild project, sorted by key ID. A key ID and its secret belong together if
// their names have the same prefix, such as DEPLOY_AWS_ACCESS_KEY_ID.
func plaintextAccessKeys(variables []codebuildtypes.EnvironmentVariable) []plaintextAccessKey {
	ids := map[string]string{}
	hasSecret := map[string]bool{}
	for _, variable := range variables {
		// PLAINTEXT is the default type. The other types only name a stored secret.
		if variable.Type != "" && variable.Type != codebuildtypes.EnvironmentVariableTypePlaintext {
			continue
		}
		name, value := aws.ToString(variable.Name), aws.ToString(variable.Value)
		if prefix, ok := strings.CutSuffix(name, accessKeyIDVariable); ok && longTermKeyID.MatchString(value) {
			ids[prefix] = value
		}
		if prefix, ok := strings.CutSuffix(name, secretAccessKeyVariable); ok && secretAccessKey.MatchString(value) {
			hasSecret[prefix] = true
		}
	}

	standardNames := map[string]bool{}
	for prefix, id := range ids {
		if hasSecret[prefix] {
			standardNames[id] = standardNames[id] || prefix == ""
		}
	}
	keys := make([]plaintextAccessKey, 0, len(standardNames))
	for id, standard := range standardNames {
		keys = append(keys, plaintextAccessKey{id: id, standardNames: standard})
	}
	slices.SortFunc(keys, func(a, b plaintextAccessKey) int { return cmp.Compare(a.id, b.id) })
	return keys
}
