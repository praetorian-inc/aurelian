package escalation

import (
	"fmt"

	"github.com/praetorian-inc/aurelian/pkg/output"
)

func appendTerraformECSCluster(snapshot *CollectionSnapshot, resource terraformResource, config terraformConfigResource, opts TerraformPlanOptions) {
	opts, ok := opts.inRegionOf(snapshot, resource, config)
	if !ok {
		return
	}
	name := stringValue(resource.Values, "name")
	if name == "" {
		// Without this cluster, the list of clusters would look complete.
		snapshot.Unknowns = append(snapshot.Unknowns, CollectionUnknown{
			Address: resource.Address, Field: "name",
			Reason: "cluster name is unknown after plan", SecurityCritical: true,
		})
		return
	}
	snapshot.Resources = append(snapshot.Resources, output.AWSResource{
		ResourceType: "AWS::ECS::Cluster", ResourceID: name, AccountRef: opts.AccountID, Region: opts.Region,
		ARN: fmt.Sprintf("arn:%s:ecs:%s:%s:cluster/%s", opts.Partition, opts.Region, opts.AccountID, name),
	})
}
