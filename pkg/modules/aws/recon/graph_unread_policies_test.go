package recon

import (
	"errors"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/aws/resourcepolicies"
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

func TestEmitEscalationModelReportsUnreadPolicies(t *testing.T) {
	m := &AWSGraphModule{}
	m.log = plugin.NewLogger(nil, true, true)
	m.gaadData = types.NewAuthorizationAccountDetails("111111111111", nil, nil, []types.RoleDetail{{Arn: "arn:aws:iam::111111111111:role/R", RoleName: "R"}}, nil)
	m.resourcesWithPolicies = store.NewMap[output.AWSResource]()
	m.unreadPolicies = []resourcepolicies.Failure{
		{Resource: output.AWSResource{ResourceType: "AWS::SNS::Topic", ARN: "arn:topic", Region: "us-east-1"}, Err: errors.New("denied")},
		{Resource: output.AWSResource{ResourceType: "AWS::EFS::FileSystem", ResourceID: "fs-1", Region: "eu-west-1"}, Err: errors.New("denied")},
		{Resource: output.AWSResource{ResourceType: "AWS::Backup::BackupVault", ARN: "arn:vault", Region: "us-east-1"}, Err: errors.New("denied")},
	}

	out := pipeline.New[model.AurelianModel]()
	var err error
	go func() {
		defer out.Close()
		err = m.emitEscalationModel(out)
	}()
	var got *escalation.Model
	for result := range out.Range() {
		got, _ = result.(*escalation.Model)
	}

	require.NoError(t, err)
	require.NotNil(t, got)
	require.Len(t, got.CollectionErrors, 3)
	assert.Equal(t, "AWS::Backup::BackupVault", got.CollectionErrors[0].Source, "a type without a coverage key")
	assert.Equal(t, "efs_file_system_policies", got.CollectionErrors[1].Source)
	assert.Equal(t, "denied (1 resource)", got.CollectionErrors[1].Error)
	assert.Equal(t, []string{"fs-1"}, got.CollectionErrors[1].Resources)
	assert.Equal(t, "sns_topic_policies", got.CollectionErrors[2].Source)
	assert.Equal(t, []string{"us-east-1"}, got.CollectionErrors[2].Regions)
	assert.Equal(t, []string{"arn:topic"}, got.CollectionErrors[2].Resources)
}
