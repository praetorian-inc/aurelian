package recon

import (
	"fmt"
	"time"

	cclist "github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/aws/extraction"
	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/secrets"
)

func init() {
	plugin.Register(&AWSFindSecretsModule{})
}

// FindSecretsConfig holds the typed parameters for the find-secrets module.
type FindSecretsConfig struct {
	plugin.AWSCommonRecon
	secrets.ScannerConfig
	MaxEvents     int    `param:"max-events" desc:"Max log events per log group" default:"10000"`
	MaxStreams    int    `param:"max-streams" desc:"Max streams to sample per log group" default:"10"`
	ModifiedSince string `param:"modified-since" desc:"RFC3339 timestamp of the last successful scan; unchanged resources with reliable AWS modification metadata are skipped"`
	LogsSince     string `param:"logs-since" desc:"RFC3339 timestamp of the last successful scan; log events older than this time minus six hours are not read"`
}

// AWSFindSecretsModule scans AWS resources for hardcoded secrets using Titus.
type AWSFindSecretsModule struct {
	FindSecretsConfig
}

func (m *AWSFindSecretsModule) ID() string                { return "find-secrets" }
func (m *AWSFindSecretsModule) Name() string              { return "AWS Find Secrets" }
func (m *AWSFindSecretsModule) Platform() plugin.Platform { return plugin.PlatformAWS }
func (m *AWSFindSecretsModule) Category() plugin.Category { return plugin.CategoryRecon }
func (m *AWSFindSecretsModule) OpsecLevel() string        { return "moderate" }
func (m *AWSFindSecretsModule) Authors() []string         { return []string{"Praetorian"} }

func (m *AWSFindSecretsModule) Description() string {
	return "Enumerates AWS resources via Cloud Control, extracts content likely to contain " +
		"hardcoded secrets (EC2 user data, Lambda code, CloudFormation templates, CloudWatch logs, " +
		"ECS task definitions, SSM documents and Parameter Store parameters, Step Functions executions), and scans with Titus."
}

func (m *AWSFindSecretsModule) References() []string {
	return []string{
		"https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html",
	}
}

func (m *AWSFindSecretsModule) SupportedResourceTypes() []string {
	return []string{
		"AWS::EC2::Instance",
		"AWS::Lambda::Function",
		"AWS::CloudFormation::Stack",
		"AWS::Logs::LogGroup",
		"AWS::ECS::TaskDefinition",
		"AWS::SSM::Document",
		"AWS::SSM::Parameter",
		"AWS::StepFunctions::StateMachine",
		// TODO: AWS::ECR::Repository — container image scanning deferred to follow-up PR.
	}
}

func (m *AWSFindSecretsModule) Parameters() any {
	return &m.FindSecretsConfig
}

func (m *AWSFindSecretsModule) Run(cfg plugin.Config, out *pipeline.P[model.AurelianModel]) error {
	c := m.FindSecretsConfig
	if c.DBPath == "" {
		c.DBPath = secrets.DefaultDBPath(c.OutputDir)
	}

	var modifiedSince time.Time
	incremental := c.ModifiedSince != ""
	if incremental {
		var err error
		modifiedSince, err = time.Parse(time.RFC3339Nano, c.ModifiedSince)
		if err != nil {
			return fmt.Errorf("invalid modified-since timestamp %q: %w", c.ModifiedSince, err)
		}
	}

	var logsSince time.Time
	if c.LogsSince != "" {
		var err error
		logsSince, err = time.Parse(time.RFC3339Nano, c.LogsSince)
		if err != nil {
			return fmt.Errorf("invalid logs-since timestamp %q: %w", c.LogsSince, err)
		}
	}

	cfg.Info("scanning %d resource types for secrets", len(m.SupportedResourceTypes()))

	inputs, err := collectInputs(m.AWSCommonRecon, m.SupportedResourceTypes())
	if err != nil {
		return fmt.Errorf("failed to collect inputs: %w", err)
	}

	// Callers persisting either checkpoint must not accept partial scans.
	checkpointed := incremental || c.LogsSince != ""
	var s secrets.SecretScanner
	if err := s.Start(c.ScannerConfig); err != nil {
		return fmt.Errorf("failed to create Titus scanner: %w", err)
	}
	s.SetFailOnError(checkpointed)

	lister := cclist.NewEnumerator(c.AWSCommonRecon)
	defer func() { _ = lister.Close() }()
	inputPipeline := pipeline.From(inputs...)
	listed := pipeline.New[output.AWSResource]()
	pipeline.Pipe(inputPipeline, lister.List, listed, &pipeline.PipeOpts{
		Progress: cfg.Log.ProgressFunc("listing resources"),
	})

	extractor := extraction.NewAWSExtractor(c.AWSCommonRecon, extraction.Config{
		MaxEvents:     c.MaxEvents,
		MaxStreams:    c.MaxStreams,
		ModifiedSince: modifiedSince,
		LogsSince:     logsSince,
		FailOnError:   checkpointed,
		Skipped:       lister.Skipped,
	})

	extracted := pipeline.New[output.ScanInput]()
	pipeline.Pipe(listed, extractor.Extract, extracted, &pipeline.PipeOpts{
		Progress:    cfg.Log.ProgressFunc("extracting content"),
		Concurrency: m.Concurrency,
	})

	scanned := pipeline.New[secrets.SecretScanResult]()
	s.ScanFlushAndClose(extracted, scanned, &pipeline.PipeOpts{
		Progress: cfg.Log.ProgressFunc("scanning for secrets"),
	})
	// Forward through a pipeline this module owns and Send into `out`
	// ourselves. Handing the caller-owned `out` to an inner Pipe would let that
	// Pipe's deferred close consume out's closeOnce, which destroys the
	// happens-before edge the outer Pipe needs to publish any error Run returns
	// — the error would be silently dropped (ENG-8768).
	risks := pipeline.New[model.AurelianModel]()
	pipeline.Pipe(scanned, secrets.RiskFromScanResult, risks)
	for r := range risks.Range() {
		out.Send(r)
	}
	if err := risks.Wait(); err != nil {
		return err
	}
	if err := incompleteScanError(incremental, checkpointed, lister.Skipped); err != nil {
		return err
	}

	cfg.Success("secret scanning complete")
	return nil
}

// incompleteScanError fails a checkpointed run whose enumeration skipped
// something a retry could read. A caller that advances a checkpoint when Run
// succeeds must not move it past such a resource. Access denials (SCPs, IAM)
// and deleted resources are excluded: a retry reads them no better, so failing
// on them would fail every run for that resource without protecting the
// checkpoint (LAB-9019). They stay in the skip report, its log summary, and
// enumeration-skips.json; the extractor records its own tolerated errors there.
func incompleteScanError(incremental, checkpointed bool, skipped *cclist.SkipReport) error {
	if !checkpointed {
		return nil
	}
	retryable := skipped.Retryable()
	if retryable.Len() == 0 {
		return nil
	}
	if incremental {
		return fmt.Errorf("resource enumeration was incomplete: %s", retryable.Summary())
	}
	return fmt.Errorf("incomplete log scan: %s", retryable.Summary())
}
