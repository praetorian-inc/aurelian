package escalation

import (
	"fmt"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

// appendTerraformAthenaWorkgroup reads a planned workgroup with the role and the
// engine of its sessions. A plan writes an unset value as null and leaves out a
// value that is unknown until apply.
func appendTerraformAthenaWorkgroup(snapshot *CollectionSnapshot, resource terraformResource, configured map[string]terraformConfigResource, arns map[string]string, opts TerraformPlanOptions) {
	unknown := func(field string) {
		appendTerraformUnknown(snapshot, resource.Address, field, "value is unknown after plan")
	}
	opts, ok := opts.inRegionOf(snapshot, resource, configured[resource.Address])
	if !ok {
		return
	}
	name := stringValue(resource.Values, "name")
	if name == "" {
		unknown("name")
		return
	}
	config, hasConfig := configured[resource.Address]
	// mayBeSet is for blocks that are absent from the values: the plan leaves them
	// out if they are unknown, and also if AWS fills in a default.
	mayBeSet := func(expressions map[string]terraformExpression, field string) bool {
		_, set := expressions[field]
		return set || !hasConfig
	}

	if _, planned := resource.Values["configuration"]; !planned && mayBeSet(config.Expressions, "configuration") {
		unknown("configuration")
		return
	}
	block := firstBlock(resource.Values, "configuration")
	var expressions map[string]terraformExpression
	if blocks := config.Expressions["configuration"].Blocks; len(blocks) > 0 {
		expressions = blocks[0]
	}

	role := stringValue(block, "execution_role")
	if _, planned := block["execution_role"]; block != nil && !planned {
		var ok bool
		role, ok = resolveTerraformReference(
			terraformResource{Address: resource.Address, Values: block},
			terraformConfigResource{Address: resource.Address, Expressions: expressions, ModulePath: config.ModulePath},
			"execution_role", arns)
		if !ok {
			unknown("configuration.execution_role")
			return
		}
	}

	// The default engine runs SQL queries.
	engine := "AUTO"
	if version := firstBlock(block, "engine_version"); version != nil {
		if engine = stringValue(version, "selected_engine_version"); engine == "" {
			unknown("configuration.engine_version")
			return
		}
	} else if _, planned := block["engine_version"]; block != nil && !planned && mayBeSet(expressions, "engine_version") {
		unknown("configuration.engine_version")
		return
	}

	snapshot.Resources = append(snapshot.Resources, output.AWSResource{
		ResourceType: "AWS::Athena::WorkGroup", ResourceID: name, AccountRef: opts.AccountID, Region: opts.Region,
		ARN: fmt.Sprintf("arn:%s:athena:%s:%s:workgroup/%s", opts.Partition, opts.Region, opts.AccountID, name),
		Properties: map[string]any{
			"Name":          name,
			"State":         stringValue(resource.Values, "state"),
			"EngineVersion": engine,
			"ExecutionRole": role,
		},
	})
}

// firstBlock returns the only instance of a nested block, or nil without one.
func firstBlock(values map[string]any, field string) map[string]any {
	blocks, _ := values[field].([]any)
	if len(blocks) == 0 {
		return nil
	}
	block, _ := blocks[0].(map[string]any)
	return block
}
