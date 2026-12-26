package escalation

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// plannedServiceKind is a resource type with a role that a plan is read for.
type plannedServiceKind struct {
	kind, trusted string
	named         string // the values of a resource with a known ARN
	unnamed       string // the same without its name
	noID          string // the same without its ID, or empty if it needs none
	existing      string // the values of a resource that exists with the ARN from + "-old"
	from          string // the ARN of the resource with the values named
	fact          StructuralFactType
	flag          func(*CollectionCoverage) bool
	role          func(value, expression string) (values, expressions string)
}

func plannedServiceKinds() []plannedServiceKind {
	field := func(name string) func(string, string) (string, string) {
		return func(value, expression string) (values, expressions string) {
			if value != "" {
				values = `,"` + name + `":` + value
			}
			if expression != "" {
				expressions = `"` + name + `":` + expression
			}
			return values, expressions
		}
	}
	const stack, service = "arn:aws:cloudformation:us-east-1:111111111111:stack/app/1a2b", "arn:aws:apprunner:us-east-1:111111111111:service/web/1a2b"
	const machine = "arn:aws:states:us-east-1:111111111111:stateMachine:flow"
	return []plannedServiceKind{
		{
			kind: "aws_sfn_state_machine", trusted: "states.amazonaws.com", from: machine,
			named: `"name":"flow"`, unnamed: `"type":"STANDARD"`, existing: `"name":"flow","arn":"` + machine + `-old"`,
			fact: FactStepFunctionsStateMachineRole, flag: func(c *CollectionCoverage) bool { return c.StateMachines }, role: field("role_arn"),
		},
		{
			kind: "aws_cloudformation_stack", trusted: "cloudformation.amazonaws.com", from: stack,
			named: `"name":"app","tags":{"aurelian:simulated-stack-id":"1a2b"}`, unnamed: `"tags":{"aurelian:simulated-stack-id":"1a2b"}`,
			noID: `"name":"app"`, existing: `"name":"app","id":"` + stack + `-old"`,
			fact: FactCloudFormationStackRole, flag: func(c *CollectionCoverage) bool { return c.CloudFormationStacks }, role: field("iam_role_arn"),
		},
		{
			kind: "aws_apprunner_service", trusted: "tasks.apprunner.amazonaws.com", from: service,
			named: `"service_name":"web","tags":{"aurelian:simulated-service-id":"1a2b"}`, unnamed: `"tags":{"aurelian:simulated-service-id":"1a2b"}`,
			noID: `"service_name":"web"`, existing: `"service_name":"web","arn":"` + service + `-old"`,
			fact: FactAppRunnerServiceRole, flag: func(c *CollectionCoverage) bool { return c.AppRunnerServices },
			role: func(value, expression string) (values, expressions string) {
				values = `,"instance_configuration":[{"cpu":"1024"}]`
				if value != "" {
					values = `,"instance_configuration":[{"cpu":"1024","instance_role_arn":` + value + `}]`
				}
				if expression != "" {
					expressions = `"instance_configuration":[{"instance_role_arn":` + expression + `}]`
				}
				return values, expressions
			},
		},
	}
}

// assemblePlannedServices converts and assembles a plan with these resources and
// roles that trust the service. It also returns the log.
func assemblePlannedServices(t *testing.T, trusted, planned, configured string) (*Model, string) {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	role := func(address, name, index string) string {
		return `{"address":"` + address + `","type":"aws_iam_role",` + index + `"values":{"name":"` + name + `","assume_role_policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRole\",\"Principal\":{\"Service\":\"` + trusted + `\"}}]}"}}`
	}
	snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2","planned_values":{"root_module":{"resources":[`+
		strings.Join([]string{planned, role("aws_iam_role.r", "service", ""), role("aws_iam_role.many[0]", "m0", `"index":0,`), role("aws_iam_role.many[1]", "m1", `"index":1,`)}, ",")+
		`]}},"configuration":{"root_module":{"resources":[`+strings.TrimPrefix(configured+`,{"address":"aws_iam_role.many","type":"aws_iam_role"}`, ",")+`]}}}`),
		TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
	require.NoError(t, err)
	model, err := snapshot.Assemble()
	require.NoError(t, err)
	return model, logs.String()
}

func TestTerraformPlanServiceRoles(t *testing.T) {
	const (
		roleARN   = "arn:aws:iam::111111111111:role/service"
		literal   = `"` + roleARN + `"`
		reference = `{"references":["aws_iam_role.r.arn","aws_iam_role.r"]}`
		unknown   = `{"references":["data.aws_iam_role.r.arn"]}`
	)
	for _, k := range plannedServiceKinds() {
		for name, tc := range map[string]struct {
			values, role, expression string
			trusted, provider        string
			from                     string // the start of the fact, or none
			leftOut                  string // part of the reason, or none if the flag is set
		}{
			"role ARN":            {values: k.named, role: literal, from: k.from},
			"role of the plan":    {values: k.named, expression: reference, from: k.from},
			"existing":            {values: k.existing, expression: reference, from: k.from + "-old"},
			"other trust":         {values: k.named, expression: reference, trusted: "ec2.amazonaws.com", from: k.from},
			"no role":             {values: k.named, role: "null"},
			"no role and no name": {values: k.unnamed, role: "null"},
			"no role and no ID":   {values: k.noID, role: "null"},
			"unknown role":        {values: k.named, expression: unknown, leftOut: "role_arn is unknown"},
			"dynamic role":        {values: k.named, leftOut: "role_arn is unknown"},
			"unknown name":        {values: k.unnamed, expression: reference, leftOut: "name is unknown"},
			"no ID":               {values: k.noID, expression: reference, from: strings.TrimSuffix(k.from, "1a2b") + madeUpTerraformID(k.kind+".x")},
			"unknown region":      {values: k.named, expression: reference, provider: `"region":{"references":["data.aws_region.r.name"]},`, leftOut: "region is unknown"},
		} {
			if tc.values == "" {
				continue // this kind needs no ID
			}
			t.Run(k.kind+" "+name, func(t *testing.T) {
				if tc.trusted == "" {
					tc.trusted = k.trusted
				}
				resource := func(name, content string) string {
					return `{"address":"` + k.kind + "." + name + `","type":"` + k.kind + `",` + content + `}`
				}
				values, expressions := k.role(tc.role, tc.expression)
				model, logs := assemblePlannedServices(t, tc.trusted,
					resource("x", `"values":{`+tc.values+values+`}`)+`,{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}}`,
					resource("x", `"expressions":{`+strings.TrimSuffix(tc.provider+expressions, ",")+`}`))

				var facts, want []StructuralFact
				for _, fact := range model.StructuralFacts {
					if fact.Type == k.fact {
						facts = append(facts, fact)
					}
				}
				if tc.from != "" {
					want = []StructuralFact{{Type: k.fact, From: tc.from, To: roleARN, Confidence: 1}}
				}
				assert.Equal(t, want, facts)
				// The role fact does not depend on the trust, so the trust must be there too.
				assert.Contains(t, model.StructuralFacts, StructuralFact{Type: FactServiceTrust, From: roleARN, To: tc.trusted, Confidence: 1})
				assert.Equal(t, tc.leftOut == "", k.flag(model.CollectionCoverage["111111111111"]))
				assert.Len(t, model.Principals, 4, "the rest of the plan is imported")
				if tc.leftOut == "" {
					assert.NotContains(t, logs, "left out")
					return
				}
				assert.Equal(t, 1, strings.Count(logs, "left out"), logs)
				assert.Contains(t, logs, "resource="+k.kind+".x ")
				assert.Contains(t, logs, tc.leftOut)
			})
		}
	}
}

// One resource whose role is not certain takes the flag away, also if others are
// complete. Otherwise the model would hide the real role.
func TestTerraformPlanServiceCoverage(t *testing.T) {
	for _, k := range plannedServiceKinds() {
		resource := func(name, content string) string {
			return `{"address":"` + k.kind + "." + name + `","type":"` + k.kind + `",` + content + `}`
		}
		for name, tc := range map[string]struct {
			expression string
			want       bool
		}{
			"all known":        {`{"references":["aws_iam_role.r.arn","aws_iam_role.r"]}`, true},
			"one unknown":      {`{"references":["data.aws_iam_role.r.arn"]}`, false},
			"matched by count": {`{"references":["aws_iam_role.many","count.index"]}`, false},
		} {
			t.Run(k.kind+" "+name, func(t *testing.T) {
				values, expressions := k.role("", tc.expression)
				knownValues, _ := k.role(`"arn:aws:iam::111111111111:role/service"`, "")
				second := strings.NewReplacer("app", "app2", "web", "web2", "flow", "flow2").Replace(k.named)
				model, logs := assemblePlannedServices(t, k.trusted,
					resource("a[0]", `"index":0,"values":{`+k.named+values+`}`)+`,`+resource("a[1]", `"index":1,"values":{`+second+values+`}`)+`,`+
						resource("b", `"values":{`+strings.NewReplacer("app", "app3", "web", "web3", "flow", "flow3").Replace(k.named)+knownValues+`}`),
					resource("a", `"expressions":{`+expressions+`}`))
				assert.Equal(t, name == "one unknown", strings.Contains(logs, "left out"), logs)
				assert.Equal(t, tc.want, k.flag(model.CollectionCoverage["111111111111"]))
			})
		}
		t.Run(k.kind+" none", func(t *testing.T) {
			model, _ := assemblePlannedServices(t, k.trusted, `{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}}`, "")
			assert.True(t, k.flag(model.CollectionCoverage["111111111111"]))
		})
	}
}

// A plan leaves out the block if it is not set, and also if it is a dynamic block
// that is unknown.
func TestTerraformPlanAppRunnerServiceWithoutBlock(t *testing.T) {
	model, logs := assemblePlannedServices(t, "tasks.apprunner.amazonaws.com",
		`{"address":"aws_apprunner_service.x","type":"aws_apprunner_service","values":{"service_name":"web","tags":{"aurelian:simulated-service-id":"1a2b"}}}`, "")
	assert.False(t, model.CollectionCoverage["111111111111"].AppRunnerServices)
	assert.Contains(t, logs, "resource=aws_apprunner_service.x ")
	assert.Contains(t, logs, "instance_configuration is not set")
}

// A resource without the tag gets a made-up ID, which is the same in every run and
// never that of another resource. The role stays certain, and so does the flag.
func TestTerraformPlanMadeUpIDs(t *testing.T) {
	for _, k := range plannedServiceKinds() {
		if k.noID == "" {
			continue
		}
		t.Run(k.kind, func(t *testing.T) {
			values, _ := k.role(`"arn:aws:iam::111111111111:role/service"`, "")
			// All have the same name, so only the ID tells them apart.
			resources := func(addresses ...string) string {
				var result []string
				for _, address := range addresses {
					result = append(result, `{"address":"`+address+`","type":"`+k.kind+`","values":{`+k.noID+values+`}}`)
				}
				return `"resources":[` + strings.Join(result, ",") + `]`
			}
			module := func(name string) string {
				return `{"address":"` + name + `",` + resources(name+"."+k.kind+".x") + `}`
			}
			convert := func() (*CollectionSnapshot, string) {
				var logs bytes.Buffer
				previous := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
				defer slog.SetDefault(previous)
				snapshot, err := CollectionSnapshotFromTerraformPlan([]byte(`{"format_version":"1.2","planned_values":{"root_module":{`+
					resources(k.kind+".x", k.kind+".y", k.kind+".c[0]", k.kind+".c[1]", k.kind+`.e[\"a\"]`, k.kind+`.e[\"b\"]`, k.kind+`.e[\"0\"]`)+
					`,"child_modules":[`+module("module.m")+`,`+module("module.n[0]")+`,`+module("module.n[1]")+`,`+module(`module.o[\"a\"]`)+`,{"address":"module.u","resources":[{"address":"aws_iam_user.u","type":"aws_iam_user","values":{"name":"u"}}]}]}}}`),
					TerraformPlanOptions{AccountID: "111111111111", Region: "us-east-1"})
				require.NoError(t, err)
				return snapshot, logs.String()
			}
			snapshot, logs := convert()
			var arns []string
			for _, resource := range snapshot.Resources {
				assert.True(t, strings.HasPrefix(resource.ARN, strings.TrimSuffix(k.from, "1a2b")+"planned-"), resource.ARN)
				assert.NotContains(t, arns, resource.ARN)
				assert.Contains(t, logs, resource.ARN)
				arns = append(arns, resource.ARN)
			}
			assert.Len(t, arns, 11)
			assert.True(t, k.flag(snapshot.CollectionCoverage["111111111111"]))
			assert.Equal(t, 11, strings.Count(logs, "made-up ID"), logs)

			_, err := snapshot.Assemble() // fails for two resources with the same ARN
			require.NoError(t, err)
			again, _ := convert()
			assert.Equal(t, snapshot.Resources, again.Resources)
		})
	}
}

// A condition in the trust policy can name the ARN of the resource. The role fact stays,
// and the trust fact shows the condition, in Allow or Deny.
func TestTerraformPlanMadeUpIDAndFixedARNInTrust(t *testing.T) {
	for _, k := range plannedServiceKinds() {
		if k.noID == "" {
			continue
		}
		statement := func(effect, condition string) string {
			return `{\"Effect\":\"` + effect + `\",\"Action\":\"sts:AssumeRole\",\"Principal\":{\"Service\":\"` + k.trusted + `\"}` + condition + `}`
		}
		condition := `,\"Condition\":{\"ArnLike\":{\"aws:SourceArn\":\"` + k.from + `\"}}`
		for name, tc := range map[string]struct {
			statements string
			trust      StructuralFactType // of the fact with the condition
		}{
			"Allow": {statement("Allow", condition), FactServiceTrust},
			"Deny":  {statement("Allow", "") + "," + statement("Deny", condition), FactTrustDenied},
		} {
			t.Run(k.kind+" "+name, func(t *testing.T) {
				const role = "arn:aws:iam::111111111111:role/conditional"
				values, _ := k.role(`"`+role+`"`, "")
				model, _ := assemblePlannedServices(t, k.trusted, `{"address":"`+k.kind+`.x","type":"`+k.kind+`","values":{`+k.noID+values+`}},
					{"address":"aws_iam_role.c","type":"aws_iam_role","values":{"name":"conditional","assume_role_policy":"{\"Statement\":[`+tc.statements+`]}"}}`, "")
				var confidence []float64
				var conditional []StructuralFactType
				for _, fact := range model.StructuralFacts {
					if fact.Type == k.fact {
						confidence = append(confidence, fact.Confidence)
					}
					if fact.From == role && fact.To == k.trusted && len(fact.Conditions) > 0 {
						conditional = append(conditional, fact.Type)
						assert.Equal(t, []string{k.from}, fact.Conditions[0].Values)
					}
				}
				assert.Equal(t, []float64{1}, confidence)
				assert.Equal(t, []StructuralFactType{tc.trust}, conditional)
			})
		}
	}
}
