//go:build integration

package recon

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	awsarn "github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/test/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// guardInvocationTimeout mirrors the 15 minutes Guard allows
// aurelian-aws-find-secrets in its moduleTimeouts table. The by-ARN runs below
// finish in seconds; the budget exists so a hung admission hook fails the test
// instead of the suite.
const guardInvocationTimeout = 15 * time.Minute

// TestAWSFindSecretsPartialFailure already covers Guard's *argument* shape:
// one region, one ARN, and what a denial at the lister or the extractor does
// to the run. This file covers the parts of Guard's invocation that arrived
// with request admission and are not exercised anywhere else — the fresh
// module instance, the admission hook, and the cancellable context that
// carries a rejection back out.
//
// guardRun is the shape of a single Guard invocation of an Aurelian module,
// kept deliberately close to AWSAurelianFactory.Invoke in
// backend/pkg/aurelian/aws/aws_invoke.go so that a change here is visible as a
// change to the contract Guard depends on.
//
// The pieces that matter, and why each is reproduced rather than simplified:
//
//   - NewInstance, so the run gets its own module rather than the shared
//     registry value every other caller is binding parameters into.
//   - A cancellable context carrying a cause, because Guard reads
//     context.Cause after the pipeline drains to recover a rejection that a
//     non-checkpointed module would otherwise swallow as a skip.
//   - AWSBeforeRequest wrapped so a rejection cancels the run, which is the
//     half of the contract that makes the hook a control rather than a
//     suggestion.
type guardRun struct {
	// admit gates every SDK attempt. Nil means Full Rate, where Guard leaves
	// AWSBeforeRequest unset rather than installing a hook that always admits.
	admit func(context.Context) error

	// admissions counts hook invocations across the run.
	admissions atomic.Int64

	// timeout overrides guardInvocationTimeout. The blocking tests set it to
	// seconds so a hook that never admits fails fast instead of holding the
	// suite for Guard's real 15 minutes.
	timeout time.Duration

	// elapsed records how long invoke took, so a test can assert that a
	// blocked run ends at its deadline rather than hanging.
	elapsed time.Duration

	// sawUncancellableCtx records whether the context the SDK handed the hook
	// had no Done channel at all, which is what makes the cancellation bridge
	// necessary rather than merely tidy.
	sawUncancellableCtx atomic.Bool
}

// guardResult separates the two ways a Guard invocation can learn that a run
// failed, because they are independent guarantees and a test that collapses
// them can pass while either one is broken.
//
// pipelineErr is what Run returned. causeErr is what the run context carries
// after draining, which is the only channel left when a module records an SDK
// failure as a skip and still completes.
type guardResult struct {
	results     []model.AurelianModel
	pipelineErr error
	causeErr    error
}

// err is what AWSAurelianFactory.Invoke would have returned: the pipeline
// error if there is one, otherwise the admission cause.
func (r guardResult) err() error {
	if r.pipelineErr != nil {
		return r.pipelineErr
	}
	return r.causeErr
}

// invoke runs the module the way Guard does.
func (g *guardRun) invoke(t *testing.T, mod plugin.Module, args map[string]any) guardResult {
	t.Helper()

	timeout := g.timeout
	if timeout == 0 {
		timeout = guardInvocationTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ctx, failAdmission := context.WithCancelCause(ctx)
	defer failAdmission(nil)

	started := time.Now()
	defer func() { g.elapsed = time.Since(started) }()

	cfg := plugin.Config{
		Args:    args,
		Context: ctx,
		Output:  io.Discard,
		Verbose: false,
	}

	if g.admit != nil {
		cfg.AWSBeforeRequest = func(requestCtx context.Context) error {
			g.admissions.Add(1)

			if err := ctx.Err(); err != nil {
				return err
			}

			// The bridge from Guard's newAWSRequestAdmission, and it is
			// load-bearing rather than defensive. Aurelian hands the SDK a
			// background context on this path (extractor.go:73 builds
			// extractContext{Context: context.Background()}), so requestCtx
			// is never cancelled by anything. Without this, a hook that
			// waits on requestCtx.Done() waits forever and neither the run
			// context nor Guard's timeout can reach it. Verified by removing
			// it: the blocking test below stops terminating.
			if requestCtx.Done() == nil || requestCtx.Err() == nil {
				g.sawUncancellableCtx.Store(requestCtx.Done() == nil)
			}
			requestCtx, cancel := context.WithCancel(requestCtx)
			stop := context.AfterFunc(ctx, cancel)
			defer stop()
			defer cancel()

			if err := g.admit(requestCtx); err != nil {
				// Non-checkpoint modules may otherwise swallow SDK
				// extraction errors, so cancel the run as Guard does.
				failAdmission(err)
				return err
			}
			return nil
		}
	}

	results, pipelineErr := testutil.RunAndCollect(t, mod, cfg)

	// context.Cause returns the deferred failAdmission(nil) sentinel on a
	// clean run, so only report a cause when the context actually ended.
	var causeErr error
	if ctx.Err() != nil {
		causeErr = context.Cause(ctx)
	}

	return guardResult{results: results, pipelineErr: pipelineErr, causeErr: causeErr}
}

// guardModule returns a fresh module instance the way Guard does, rather than
// the shared value plugin.Get hands out.
func guardModule(t *testing.T) plugin.Module {
	t.Helper()

	wrapped, ok := findSecretsModule(t).(*plugin.ModuleWrapper)
	require.True(t, ok, "plugin.Get must return a *ModuleWrapper for NewInstance to be reachable")

	instance, err := wrapped.NewInstance()
	require.NoError(t, err, "NewInstance must produce an unbound module")
	require.NotSame(t, wrapped, instance, "NewInstance must not return the registered wrapper")

	return instance
}

// guardArgs builds the argument map AWSAurelianFactory.buildAurelianArgs
// produces for a single AWS resource: one region, one ARN, and the ARN rule
// disabled so every finding is a real secret.
//
// profile and profile-dir are omitted. Guard always sets them because it
// writes a per-integration credential file; the integration suite runs on
// ambient credentials, and passing empty strings would select the default
// profile anyway.
//
// There is no db-path override either, for the same reason TestAWSFindSecrets
// has none: pointing Titus at a per-test temporary database makes the Lambda
// findings disappear. These runs use the default database like every other
// find-secrets test, and like Guard, which never sets the parameter.
func guardArgs(t *testing.T, resourceARN string) map[string]any {
	t.Helper()

	return map[string]any{
		"regions":              []string{findSecretsRegion},
		"resource-arn":         []string{resourceARN},
		"disabled-titus-rules": []string{"np.arn.1"},
	}
}

// guardLogGroupArgs is guardArgs plus the logs-since checkpoint that
// buildAurelianArgs adds only when the target's type is AWS::Logs::LogGroup.
//
// The value is what Guard's logsSince() returns before any checkpoint exists
// (`time.Time{}` in RFC3339Nano), which is its first-run shape. The value
// barely matters here; its presence does. A non-empty logs-since makes
// find-secrets set checkpointed, which flips FailOnError to true for both the
// extractor and the scanner (find_secrets.go:110 and :125). That is a
// different failure regime from the other by-ARN targets, and the one Guard
// advances a checkpoint from, so the admission hook has to be exercised on it.
func guardLogGroupArgs(t *testing.T, resourceARN string) map[string]any {
	t.Helper()

	args := guardArgs(t, resourceARN)
	args["logs-since"] = time.Time{}.UTC().Format(time.RFC3339Nano)
	return args
}

// TestAWSFindSecretsGuardInvocation runs find-secrets the way Guard does and
// asserts the request-admission contract end to end: the hook reaches the SDK,
// it is consulted, and the findings are the same ones the direct invocation in
// TestAWSFindSecrets produces for the same fixture resources.
//
// Two targets rather than the full fixture. The point is that the wiring
// survives — module instance, parameter binding, admission hook, context — not
// that every resource type still yields a secret, which TestAWSFindSecrets
// already covers against the same fixture.
func TestAWSFindSecretsGuardInvocation(t *testing.T) {
	fixture := findSecretsFixture(t)

	cases := []struct {
		label string
		arn   string
		// identifier is what the risk's ImpactedResourceID carries, which for
		// some types is the resource name rather than the ARN.
		identifier string
		// args builds the argument map, so the log group can carry the
		// logs-since checkpoint Guard sends only for that type.
		args func(*testing.T, string) map[string]any
	}{
		{
			label:      "SSM Parameter",
			arn:        fixture.Output("ssm_parameter_arn"),
			identifier: fixture.Output("ssm_parameter_name"),
			args:       guardArgs,
		},
		{
			// Reaches the scanner by downloading the function's code zip
			// rather than reading a value the lister already returned, so
			// the pair covers two different extraction paths.
			label:      "Lambda Function",
			arn:        fixture.Output("function_arn"),
			identifier: fixture.Output("function_name"),
			args:       guardArgs,
		},
		{
			// The only type Guard sends logs-since for, and therefore the
			// only one whose Guard runs scan with FailOnError true.
			//
			// The ARN is the one Aurelian itself emits, not the one AWS
			// publishes -- see guardLogGroupARN. Using Terraform's canonical
			// ARN here would test a shape Guard never sends.
			label:      "CloudWatch Logs (logs-since)",
			arn:        guardLogGroupARN(t, fixture),
			identifier: fixture.Output("log_group_name"),
			args:       guardLogGroupArgs,
		},
		{
			// Not Guard's shape: the ARN a user copies out of the console or
			// gets from Terraform. Covers requiresSpecialIdentifier's log
			// group entry, without which this returns
			// ResourceNotFoundException.
			label:      "CloudWatch Logs (canonical AWS ARN)",
			arn:        fixture.Output("log_group_arn"),
			identifier: fixture.Output("log_group_name"),
			args:       guardLogGroupArgs,
		},
	}

	// Step Functions is deliberately absent. Targeting a state machine by ARN
	// yields no risks even though enumeration and extraction both succeed and
	// hand the scanner the definition, while the by-type scan in
	// TestAWSFindSecrets finds the same fixture's secret. That gap predates
	// request admission; asserting it here would encode it as expected.

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			run := &guardRun{admit: func(context.Context) error { return nil }}

			res := run.invoke(t, guardModule(t), tc.args(t, tc.arn))
			require.NoError(t, res.pipelineErr)
			require.NoError(t, res.causeErr, "an admitting hook must not cancel the run")

			// The hook is installed through config.WithAPIOptions, so a
			// zero count means it never reached the SDK stack no matter how
			// many requests the run made.
			assert.Positive(t, run.admissions.Load(),
				"AWSBeforeRequest must be consulted for every SDK attempt")

			risks := risksFrom(res.results)
			require.NotEmpty(t, risks, "expected a secret risk for %s", tc.arn)
			assert.True(t, hasRiskForIdentifier(risks, tc.identifier),
				"expected a risk referencing %s (%s)", tc.label, tc.identifier)
			assertRiskShape(t, risks)
		})
	}
}

// TestAWSFindSecretsGuardAdmissionRejection asserts the half of the contract
// that silence would hide: when the hook refuses, the run must fail rather
// than report an empty, successful scan.
//
// Both delivery paths are asserted separately, and deliberately so. Today the
// by-ARN run also surfaces the rejection as a pipeline error, so an assertion
// on the combined result passes even with the context cancellation removed —
// verified by deleting failAdmission and watching this test still go green.
// That makes a single combined assertion worthless as protection for Guard,
// which cannot rely on the pipeline path: find-secrets without a checkpoint
// argument runs with FailOnError false, so other argument shapes record the
// same SDK failure as a skip and drain cleanly. The cause assertion is the one
// standing between a budget-exhausted scan and Guard recording zero risks for
// a resource that was never read.
func TestAWSFindSecretsGuardAdmissionRejection(t *testing.T) {
	fixture := findSecretsFixture(t)

	rejected := errors.New("request budget exhausted")
	run := &guardRun{admit: func(context.Context) error { return rejected }}

	res := run.invoke(t, guardModule(t), guardArgs(t, fixture.Output("ssm_parameter_arn")))

	assert.Positive(t, run.admissions.Load(), "the hook must be consulted before any request")

	// The channel Guard depends on: a rejection cancels the run and the cause
	// survives for Invoke to read after the pipeline drains.
	require.Error(t, res.causeErr, "a rejection must cancel the run context")
	assert.ErrorIs(t, res.causeErr, rejected, "the run context must carry the rejection as its cause")

	// The channel that happens to work for this argument shape. Asserted so a
	// regression is visible, not because Guard may rely on it.
	assert.ErrorIs(t, res.pipelineErr, rejected,
		"a by-ARN run currently also propagates the rejection through the pipeline")

	require.Error(t, res.err(), "a rejected run must not report success")
	assert.Empty(t, risksFrom(res.results), "a run that transmitted nothing cannot produce risks")
}

// guardBlockTimeout is the run budget for the two tests below. Guard allows
// find-secrets 15 minutes; these need only long enough for the run to reach
// its first SDK attempt and block there, so they use seconds. Nothing here
// waits for the real timeout.
const guardBlockTimeout = 5 * time.Second

// TestAWSFindSecretsGuardAdmissionBlocksUntilDeadline records what a run looks
// like when the hook never admits.
//
// This is the shape Guard produces under a real budget, not the instant
// rejection the other tests use. Guard's limiter calls rate.Limiter.Wait,
// which blocks rather than returning an error, and its floor is 1 req/s. A
// worker whose shared Redis budget is exhausted sits in that Wait.
//
// Two properties matter and neither is obvious from reading the code. First,
// the run must end at its deadline rather than hang: the admission middleware
// sits inside the SDK retry loop, so a hook that blocks forever blocks an
// attempt, and whether that attempt's context is the run context decides
// whether anything ever unsticks it. Second, the error Guard receives is the
// deadline, not an admission cause, because nothing called failAdmission --
// so a budget-starved job is indistinguishable from a slow one in Guard's
// logs unless Guard looks at the limiter itself.
func TestAWSFindSecretsGuardAdmissionBlocksUntilDeadline(t *testing.T) {
	fixture := findSecretsFixture(t)

	var blocked atomic.Int64
	run := &guardRun{
		timeout: guardBlockTimeout,
		admit: func(ctx context.Context) error {
			blocked.Add(1)
			// Mirrors limiter.Wait under an exhausted budget: block until the
			// caller's context ends, then report why.
			<-ctx.Done()
			return ctx.Err()
		},
	}

	res := run.invoke(t, guardModule(t), guardArgs(t, fixture.Output("ssm_parameter_arn")))

	t.Logf("blocked attempts=%d elapsed=%s uncancellableRequestCtx=%t pipelineErr=%v causeErr=%v",
		blocked.Load(), run.elapsed, run.sawUncancellableCtx.Load(), res.pipelineErr, res.causeErr)

	assert.Positive(t, blocked.Load(), "the hook must be reached before the first request")

	// The run ends at its deadline. The generous upper bound is deliberate:
	// this asserts the run is not hung, not that it is fast. It only holds
	// because invoke bridges run cancellation into the request context; drop
	// that bridge and this test runs until the go test timeout.
	assert.Less(t, run.elapsed, guardBlockTimeout*4,
		"a blocked run must end at its deadline, not hang")

	require.Error(t, res.err(), "a run that never admitted a request must not report success")

	// Guard reads context.Cause after draining. A budget-starved run reports
	// the deadline, not an admission reason, because nothing rejected --
	// the hook was still waiting when the run expired.
	require.Error(t, res.causeErr)
	assert.ErrorIs(t, res.causeErr, context.DeadlineExceeded,
		"a blocked run fails with the deadline, not an admission cause")
}

// TestAWSFindSecretsGuardAdmissionWaitsThenAdmits is the same mechanism with a
// bounded wait: a hook that delays every attempt, as Guard's limiter does at a
// low request rate, must still produce the same findings.
//
// The delay is small on purpose. The property under test is that a hook which
// blocks and then admits does not break the run or trip a per-attempt timeout
// inside the SDK, which a short delay demonstrates as well as a long one and
// without holding the suite.
func TestAWSFindSecretsGuardAdmissionWaitsThenAdmits(t *testing.T) {
	fixture := findSecretsFixture(t)

	const perAttemptDelay = 100 * time.Millisecond
	run := &guardRun{
		timeout: guardBlockTimeout,
		admit: func(ctx context.Context) error {
			select {
			case <-time.After(perAttemptDelay):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}

	res := run.invoke(t, guardModule(t), guardArgs(t, fixture.Output("ssm_parameter_arn")))
	require.NoError(t, res.pipelineErr)
	require.NoError(t, res.causeErr, "a hook that admits must not cancel the run")

	admissions := run.admissions.Load()
	require.Positive(t, admissions)
	t.Logf("admissions=%d elapsed=%s", admissions, run.elapsed)

	// Every attempt really did wait, which is what distinguishes this from
	// the instantly-admitting runs above.
	assert.GreaterOrEqual(t, run.elapsed, time.Duration(admissions)*perAttemptDelay,
		"the run must have waited on the hook once per attempt")

	risks := risksFrom(res.results)
	require.NotEmpty(t, risks, "a delayed run must still find the secret")
	assert.True(t, hasRiskForIdentifier(risks, fixture.Output("ssm_parameter_name")))
	assertRiskShape(t, risks)
}

// guardLogGroupARN returns the log group ARN in the form Guard actually sends,
// which is not the form AWS publishes.
//
// Guard stores an AWS asset's ARN as the Name it got from Aurelian's list-all
// and hands it straight back as resource-arn. types.BuildResourceARN has no
// case for AWS::Logs::LogGroup, so it falls through to the default branch:
// arn.Parse on the Cloud Control identifier (a bare log group name) fails, and
// the ARN is assembled with that name as the whole resource segment. The
// result has no "log-group:" prefix:
//
//	aurelian emits  arn:aws:logs:us-east-2:<acct>:/prefix/secret-logs
//	AWS publishes   arn:aws:logs:us-east-2:<acct>:log-group:/prefix/secret-logs
//
// Deriving it from Terraform's canonical ARN keeps that quirk documented in
// one place rather than hardcoding ARN grammar in the fixture.
func guardLogGroupARN(t *testing.T, fixture testutil.Fixture) string {
	t.Helper()

	canonical := fixture.Output("log_group_arn")
	parsed, err := awsarn.Parse(canonical)
	require.NoError(t, err, "fixture log_group_arn must be a valid ARN")

	name := strings.TrimSuffix(strings.TrimPrefix(parsed.Resource, "log-group:"), ":*")
	require.NotEqual(t, parsed.Resource, name,
		"fixture log_group_arn is expected to be the canonical AWS form")

	parsed.Resource = name
	return parsed.String()
}
