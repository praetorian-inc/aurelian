package subprocess

import (
	"encoding/json"
	"testing"

	"github.com/praetorian-inc/aurelian/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func statementsFromJSON(t *testing.T, statements string) *types.PolicyStatementList {
	var policy types.Policy
	require.NoError(t, json.Unmarshal([]byte(`{"Statement": [`+statements+`]}`), &policy))
	return policy.Statement
}

// evaluatorForUser returns an evaluator for one user with an inline policy and,
// if boundary is set, a permissions boundary.
func evaluatorForUser(t *testing.T, statements, boundary string) (*Evaluator, string) {
	const user, policy = "arn:aws:iam::111111111111:user/u", "arn:aws:iam::111111111111:policy/b"
	detail := types.UserDetail{Arn: user, UserName: "u", UserPolicyList: []types.InlinePolicy{{PolicyName: "p", PolicyDocument: types.Policy{Statement: statementsFromJSON(t, statements)}}}}
	var policies []types.ManagedPolicyDetail
	if boundary != "" {
		detail.PermissionsBoundary = types.ManagedPolicy{PolicyArn: policy}
		policies = []types.ManagedPolicyDetail{{Arn: policy, PolicyVersionList: []types.PolicyVersion{{VersionId: "v1", IsDefaultVersion: true, Document: types.Policy{Statement: statementsFromJSON(t, boundary)}}}}}
	}
	return NewEvaluator(types.NewAuthorizationAccountDetails("111111111111", []types.UserDetail{detail}, nil, nil, policies), nil, nil), user
}

// Only what surely blocks every target may give "denied": the caller then never asks about a single one.
func TestCheckAnyTarget_WhatBlocksEveryTarget(t *testing.T) {
	const (
		all    = `{"Effect": "Allow", "Action": "*", "Resource": "*"}`
		notIAM = `{"Effect": "Allow", "NotAction": ["iam:*", "sts:*"], "Resource": "*"}`
		notS3  = `{"Effect": "Allow", "NotAction": ["s3:*", "sts:*"], "Resource": "*"}`
	)
	deny := func(rest string) string { return all + `, {"Effect": "Deny", ` + rest + `}` }
	for name, tc := range map[string]struct {
		statements, boundary, want string
	}{
		"allowed":                           {all, "", "allowed"},
		"Deny on everything":                {deny(`"Action": "iam:*", "Resource": "*"`), "", "denied"},
		"Deny on everything, NotAction":     {deny(`"NotAction": "s3:*", "Resource": "*"`), "", "denied"},
		"Deny of other actions, NotAction":  {deny(`"NotAction": ["iam:*", "s3:*"], "Resource": "*"`), "", "allowed"},
		"Deny on one resource":              {deny(`"Action": "iam:*", "Resource": "arn:aws:iam::111111111111:user/x"`), "", "allowed"},
		"Deny on all but some":              {deny(`"Action": "iam:*", "NotResource": "arn:aws:iam::111111111111:user/tmp-*"`), "", "allowed"},
		"Deny under a condition":            {deny(`"Action": "iam:*", "Resource": "*", "Condition": {"Bool": {"aws:ViaAWSService": "true"}}`), "", "allowed"},
		"Allow with NotAction":              {notS3, "", "allowed"},
		"Allow that excludes the action":    {notIAM, "", "denied"},
		"boundary":                          {all, `{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}`, "allowed"},
		"boundary with NotAction":           {all, notS3, "allowed"},
		"boundary that excludes the action": {all, notIAM, "denied"},
		"boundary that only denies":         {all, `{"Effect": "Deny", "Action": "s3:*", "Resource": "*"}`, "denied"},
	} {
		t.Run(name, func(t *testing.T) {
			evaluator, user := evaluatorForUser(t, tc.statements, tc.boundary)
			got, err := evaluator.CheckAnyTarget(user, "iam:CreateUser")
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.Result)
		})
	}
}
