package escalation

import (
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCollectPolicySummary_ResourcePolicyScope(t *testing.T) {
	const (
		user     = "arn:aws:iam::111111111111:user/U"
		function = "arn:aws:lambda:us-east-1:111111111111:function:worker"
		queue    = "arn:aws:sqs:us-east-1:111111111111:jobs"
		bucket   = "arn:aws:s3:::data"
		domain   = "arn:aws:es:us-east-1:111111111111:domain/logs"
		table    = "arn:aws:dynamodb:us-east-1:111111111111:table/orders"
		secret   = "arn:aws:secretsmanager:us-east-1:111111111111:secret:db-AbCdEf"
	)
	list := func(patterns ...string) *types.DynaString { d := types.DynaString(patterns); return &d }
	unsure := func(element string, patterns ...string) []Condition {
		return []Condition{{Key: element, Operator: "Unknown", Values: patterns}}
	}
	type grant struct {
		resource   string
		conditions []Condition
		except     []string
	}

	for _, tt := range []struct {
		name         string
		resourceType string
		arn          string
		statement    types.PolicyStatement
		want         []grant
	}{
		{"function, any resource", "AWS::Lambda::Function", function, types.PolicyStatement{Resource: list("*")}, []grant{{function, nil, nil}, {function + ":*", nil, nil}}},
		{"function, itself", "AWS::Lambda::Function", function, types.PolicyStatement{Resource: list(function)}, []grant{{function, nil, nil}}},
		{"function, one alias", "AWS::Lambda::Function", function, types.PolicyStatement{Resource: list(function + ":live")}, []grant{{function + ":live", nil, nil}}},
		{"function, all functions", "AWS::Lambda::Function", function, types.PolicyStatement{Resource: list("arn:aws:lambda:us-east-1:111111111111:function:*")}, []grant{{function, nil, nil}, {function + ":*", nil, nil}}},
		{"function, another function", "AWS::Lambda::Function", function, types.PolicyStatement{Resource: list(function + "2")}, nil},
		{"alias, any resource", "AWS::Lambda::Alias", function + ":live", types.PolicyStatement{Resource: list("*")}, []grant{{function + ":live", nil, nil}}},
		{"queue, no resource", "AWS::SQS::Queue", queue, types.PolicyStatement{}, []grant{{queue, nil, nil}}},
		{"queue, wider pattern", "AWS::SQS::Queue", queue, types.PolicyStatement{Resource: list("arn:aws:sqs:*:111111111111:job?")}, []grant{{queue, nil, nil}}},
		{"queue, the same resource twice", "AWS::SQS::Queue", queue, types.PolicyStatement{Resource: list("*", queue)}, []grant{{queue, nil, nil}}},
		{"queue, policy variable", "AWS::SQS::Queue", queue, types.PolicyStatement{Resource: list("arn:aws:sqs:us-east-1:111111111111:${aws:PrincipalTag/queue}")}, []grant{{queue, unsure("Resource", "arn:aws:sqs:us-east-1:111111111111:${aws:PrincipalTag/queue}"), nil}}},
		{"queue, certain in spite of a policy variable", "AWS::SQS::Queue", queue, types.PolicyStatement{Resource: list("arn:aws:sqs:us-east-1:111111111111:${aws:username}", queue)}, []grant{{queue, nil, nil}}},
		{"queue, policy variable that cannot match", "AWS::SQS::Queue", queue, types.PolicyStatement{Resource: list("arn:aws:sqs:us-east-1:111111111111:x-${aws:username}")}, nil},
		{"bucket, any resource", "AWS::S3::Bucket", bucket, types.PolicyStatement{Resource: list("*")}, []grant{{bucket, nil, nil}, {bucket + "/*", nil, nil}}},
		{"bucket, all objects", "AWS::S3::Bucket", bucket, types.PolicyStatement{Resource: list(bucket + "/*")}, []grant{{bucket + "/*", nil, nil}}},
		{"bucket, one folder in every bucket", "AWS::S3::Bucket", bucket, types.PolicyStatement{Resource: list("arn:aws:s3:::*/in/*")}, []grant{{bucket + "/in/*", nil, nil}, {bucket + "/*/in/*", nil, nil}}},
		{"table, any resource", "AWS::DynamoDB::Table", table, types.PolicyStatement{Resource: list("*")}, []grant{{table, nil, nil}, {table + "/index/*", nil, nil}}},
		{"secret, any resource", "AWS::SecretsManager::Secret", secret, types.PolicyStatement{Resource: list("*")}, []grant{{secret, nil, nil}}},
		{"domain, its indexes", "AWS::OpenSearchService::Domain", domain, types.PolicyStatement{Resource: list(domain + "/*")}, []grant{{domain + "/*", nil, nil}}},
		{"not another queue", "AWS::SQS::Queue", queue, types.PolicyStatement{NotResource: list(queue + "2")}, []grant{{queue, nil, nil}}},
		{"not this queue", "AWS::SQS::Queue", queue, types.PolicyStatement{NotResource: list(queue+"2", "arn:aws:sqs:*:*:jobs")}, nil},
		{"not a policy variable", "AWS::SQS::Queue", queue, types.PolicyStatement{NotResource: list("arn:aws:sqs:us-east-1:111111111111:${aws:username}")}, []grant{{queue, nil, []string{"arn:aws:sqs:us-east-1:111111111111:${aws:username}"}}}},
		{"bucket, not its objects", "AWS::S3::Bucket", bucket, types.PolicyStatement{NotResource: list(bucket + "/*")}, []grant{{bucket, nil, nil}}},
		{"bucket, not one folder", "AWS::S3::Bucket", bucket, types.PolicyStatement{NotResource: list(bucket + "/private/*")}, []grant{{bucket, nil, nil}, {bucket + "/*", nil, []string{bucket + "/private/*"}}}},
		{"denied", "AWS::Lambda::Function", function, types.PolicyStatement{Effect: "Deny", Resource: list("*")}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stmt := tt.statement
			if stmt.Effect == "" {
				stmt.Effect = "Allow"
			}
			stmt.Principal = &types.Principal{AWS: list(user)}
			stmt.Action = list("*")
			resources := store.NewMap[output.AWSResource]()
			resources.Set(tt.arn, output.AWSResource{ResourceType: tt.resourceType, ARN: tt.arn, ResourcePolicy: &types.Policy{Statement: &types.PolicyStatementList{stmt}}})
			gaad := types.NewAuthorizationAccountDetails("111111111111", []types.UserDetail{{Arn: user, UserName: "U"}}, nil, nil, nil)

			entries := CollectPolicySummary(PolicySummaryInput{GAAD: gaad, Resources: resources})

			require.Len(t, entries, 1)
			var got []grant
			for _, s := range entries[0].EffectiveStatements {
				assert.Equal(t, "Allow", s.Effect)
				got = append(got, grant{s.Resource, s.Conditions, s.NotResources})
			}
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestResourcePolicyScopeKeepsConditions(t *testing.T) {
	cond := types.Condition{"Bool": {"aws:MultiFactorAuthPresent": {"true"}}}
	resources := store.NewMap[output.AWSResource]()
	resources.Set("q", output.AWSResource{ResourceType: "AWS::SQS::Queue", ARN: "arn:aws:sqs:us-east-1:111111111111:jobs", ResourcePolicy: &types.Policy{Statement: &types.PolicyStatementList{{
		Effect: "Allow", Principal: &types.Principal{AWS: &types.DynaString{"p"}}, Action: &types.DynaString{"sqs:*"},
		NotResource: &types.DynaString{"*${aws:username}"}, Condition: &cond,
	}}}})

	grants := indexResourcePolicyGrants(resources)["p"]

	require.Len(t, grants, 1)
	require.Len(t, grants[0].Conditions, 1)
	assert.Equal(t, "aws:MultiFactorAuthPresent", grants[0].Conditions[0].Key)
	assert.Equal(t, []string{"*${aws:username}"}, grants[0].NotResources)
}
