package recon

import (
	"io"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/escalation"
	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOnlyACompleteScanCoversRegionalSources(t *testing.T) {
	for _, allRegions := range []bool{true, false} {
		m := &AWSGraphModule{}
		m.AllRegions = allRegions
		m.log = plugin.NewLogger(io.Discard, true, true)
		m.attemptedTypes = []string{"AWS::CodeBuild::Project", "AWS::S3::Bucket"}
		m.resourcesWithPolicies = store.NewMap[output.AWSResource]()
		m.gaadData = types.NewAuthorizationAccountDetails("123456789012",
			[]types.UserDetail{{UserName: "user", Arn: "arn:aws:iam::123456789012:user/user"}}, nil, nil, nil)

		out := pipeline.New[model.AurelianModel]()
		done := make(chan error, 1)
		go func() {
			defer out.Close()
			done <- m.emitEscalationModel(out)
		}()
		results, err := out.Collect()
		require.NoError(t, err)
		require.NoError(t, <-done)
		require.Len(t, results, 1)

		coverage := results[0].(*escalation.Model).CollectionCoverage["123456789012"]
		assert.True(t, coverage.IAMGAAD)
		assert.Equal(t, allRegions, coverage.CodeBuildServiceRoles)
		assert.Equal(t, allRegions, coverage.S3BucketPolicies)
	}
}
