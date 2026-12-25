package gaad

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/praetorian-inc/aurelian/pkg/ratelimit"
	iampkg "github.com/praetorian-inc/aurelian/pkg/types"
)

// policyClient is the subset of the IAM API that reads a managed policy.
type policyClient interface {
	GetPolicy(context.Context, *iam.GetPolicyInput, ...func(*iam.Options)) (*iam.GetPolicyOutput, error)
	GetPolicyVersion(context.Context, *iam.GetPolicyVersionInput, ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
}

// addMissingPolicies reads each attached policy and permissions boundary whose content
// is not in the authorization details. AWS does not document whether they have every
// policy that is only used as a boundary. A policy that cannot be read stays missing.
func addMissingPolicies(ctx context.Context, client policyClient, details *iampkg.AuthorizationAccountDetails) {
	missing := make(map[string]bool)
	check := func(policies ...iampkg.ManagedPolicy) {
		for _, policy := range policies {
			if policy.PolicyArn != "" && details.ResolveManagedPolicyStatements(policy.PolicyArn) == nil {
				missing[policy.PolicyArn] = true
			}
		}
	}
	details.Users.Range(func(_ string, u iampkg.UserDetail) bool {
		check(u.AttachedManagedPolicies...)
		check(u.PermissionsBoundary)
		return true
	})
	details.Roles.Range(func(_ string, r iampkg.RoleDetail) bool {
		check(r.AttachedManagedPolicies...)
		check(r.PermissionsBoundary)
		return true
	})
	details.Groups.Range(func(_ string, g iampkg.GroupDetail) bool { check(g.AttachedManagedPolicies...); return true })

	actor := ratelimit.NewCrossRegionActor(1)
	for _, policyARN := range slices.Sorted(maps.Keys(missing)) {
		err := actor.ActInRegion(iamGlobalRegion, func() error {
			policy, err := readPolicy(ctx, client, policyARN)
			if err == nil {
				details.Policies.Set(policyARN, policy)
			}
			return err
		})
		if err != nil {
			slog.Warn("gaad: the content of a managed policy could not be read, so it is not known what it allows or blocks",
				"policy", policyARN, "error", err)
		}
	}
}

// readPolicy returns a managed policy with its default version, in the form that
// GetAccountAuthorizationDetails has.
func readPolicy(ctx context.Context, client policyClient, policyARN string) (iampkg.ManagedPolicyDetail, error) {
	var none iampkg.ManagedPolicyDetail
	found, err := client.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: &policyARN})
	if err != nil {
		return none, fmt.Errorf("get policy: %w", err)
	}
	if found.Policy == nil || found.Policy.DefaultVersionId == nil {
		return none, fmt.Errorf("get policy: the answer names no default version")
	}
	version, err := client.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: &policyARN, VersionId: found.Policy.DefaultVersionId})
	if err != nil {
		return none, fmt.Errorf("get policy version: %w", err)
	}
	if version.PolicyVersion == nil || version.PolicyVersion.Document == nil {
		return none, fmt.Errorf("get policy version: the answer has no document")
	}
	policy, err := convertOne[iamtypes.ManagedPolicyDetail, iampkg.ManagedPolicyDetail](iamtypes.ManagedPolicyDetail{
		Arn: &policyARN, PolicyName: found.Policy.PolicyName, PolicyId: found.Policy.PolicyId, Path: found.Policy.Path,
		DefaultVersionId: found.Policy.DefaultVersionId, IsAttachable: found.Policy.IsAttachable,
		AttachmentCount: found.Policy.AttachmentCount, PermissionsBoundaryUsageCount: found.Policy.PermissionsBoundaryUsageCount,
		CreateDate: found.Policy.CreateDate, UpdateDate: found.Policy.UpdateDate,
		PolicyVersionList: []iamtypes.PolicyVersion{*version.PolicyVersion},
	})
	policy.OnlyDefaultVersion = true
	return policy, err
}
