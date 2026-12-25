package recon

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"golang.org/x/sync/errgroup"

	"github.com/praetorian-inc/aurelian/pkg/aws/enumeration"
	"github.com/praetorian-inc/aurelian/pkg/aws/gaad"
	iampkg "github.com/praetorian-inc/aurelian/pkg/aws/iam"
	gaadpkg "github.com/praetorian-inc/aurelian/pkg/aws/iam/gaad"
	"github.com/praetorian-inc/aurelian/pkg/aws/resourcepolicies"
	"github.com/praetorian-inc/aurelian/pkg/aws/structuralfacts"
	"github.com/praetorian-inc/aurelian/pkg/escalation"
	"github.com/praetorian-inc/aurelian/pkg/model"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/pipeline"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/store"
	"github.com/praetorian-inc/aurelian/pkg/types"
)

func init() {
	plugin.Register(&AWSGraphModule{})
}

type GraphConfig struct {
	plugin.AWSCommonRecon
	plugin.GraphOutputBase
	plugin.OrgPoliciesParam
	Format           string `param:"format" desc:"Output format: json (default) or escalation-solver-v1" default:"json"`
	PermissionFormat string `param:"permission-format" desc:"Permission source format: policy_summary (default) or evaluated_triples, which misses paths that create a resource" default:"policy_summary"`
	Attacker         string `param:"attacker" desc:"Attacker principal ARN for escalation-solver goal, or * for all principals" default:"*"`
	GAADFile         string `param:"gaad-file" desc:"Path to Aurelian or raw AWS GetAccountAuthorizationDetails JSON (skips the live GAAD call)"`
	Offline          bool   `param:"offline" desc:"Skip all AWS API calls; requires --gaad-file for local-only analysis" default:"false"`
}

// AWSGraphModule is a refactored version of AWSGraphModule.
type AWSGraphModule struct {
	GraphConfig

	log                   *plugin.Logger
	gaadData              *types.AuthorizationAccountDetails
	gaadIncomplete        bool // the GAAD file lacks pages of the AWS response
	resourcesWithPolicies store.Map[output.AWSResource]
	unreadPolicies        []resourcepolicies.Failure
	skippedCalls          []enumeration.SkippedOp
	ec2Instances          store.Map[output.AWSResource]
	cfnStacks             store.Map[output.AWSResource]
	cfnStackSets          store.Map[output.AWSResource]
	batchJobDefs          store.Map[output.AWSResource]
	batchJobQueues        store.Map[output.AWSResource]
	eventSourceMappings   store.Map[output.AWSResource]
	snsSubscriptions      store.Map[output.AWSResource]
	s3Notifications       store.Map[output.AWSResource]
	codeInterpreters      store.Map[output.AWSResource]
	bedrockRuntimes       store.Map[output.AWSResource]
	codeBuildProjects     store.Map[output.AWSResource]
	deploymentGroups      store.Map[output.AWSResource]
	glueJobs              store.Map[output.AWSResource]
	glueDevEndpoints      store.Map[output.AWSResource]
	emrClusters           store.Map[output.AWSResource]
	appRunnerServices     store.Map[output.AWSResource]
	ecsTaskDefinitions    store.Map[output.AWSResource]
	ecsClusters           store.Map[output.AWSResource]
	ecsExecTasks          store.Map[output.AWSResource]
	sfnStateMachines      store.Map[output.AWSResource]
	sageMakerNotebooks    store.Map[output.AWSResource]
	lambdaFunctions       store.Map[output.AWSResource]
	launchTemplates       store.Map[output.AWSResource]
	identityPools         store.Map[output.AWSResource]
	relationships         store.Map[output.AWSIAMRelationship]
	attemptedTypes        []string // resource types that were enumerated
	oidcProviders         []types.OIDCProvider
	oidcProvidersErr      error
	identityPoolsUnread   bool // some Cognito identity pools could not be read
}

func (m *AWSGraphModule) SkipAWSRegionDiscovery() bool { return m.Offline }

func (m *AWSGraphModule) ID() string                { return "graph" }
func (m *AWSGraphModule) Name() string              { return "AWS Graph Analysis" }
func (m *AWSGraphModule) Platform() plugin.Platform { return plugin.PlatformAWS }
func (m *AWSGraphModule) Category() plugin.Category { return plugin.CategoryRecon }
func (m *AWSGraphModule) OpsecLevel() string        { return "moderate" }
func (m *AWSGraphModule) Authors() []string         { return []string{"Praetorian"} }

func (m *AWSGraphModule) Description() string {
	return "Collects AWS IAM data (GAAD, resources, policies), evaluates permissions, " +
		"and detects privilege escalation paths. Outputs JSON by default; use --neo4j-uri " +
		"to populate graph database with relationships."
}

func (m *AWSGraphModule) References() []string {
	return []string{
		"https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html",
	}
}

func (m *AWSGraphModule) SupportedResourceTypes() []string {
	return []string{
		"AWS::Organizations::Account",
	}
}

func (m *AWSGraphModule) Parameters() any {
	return &m.GraphConfig
}

func (m *AWSGraphModule) Run(cfg plugin.Config, out *pipeline.P[model.AurelianModel]) error {
	m.log = cfg.Log

	if m.Offline && m.GAADFile == "" {
		return fmt.Errorf("--offline requires --gaad-file")
	}

	if err := m.collectInputs(); err != nil {
		return fmt.Errorf("collecting inputs: %w", err)
	}

	if m.Format == "escalation-solver-v1" {
		return m.emitEscalationModel(out)
	}

	if err := m.analyzeIAMPermissions(); err != nil {
		return fmt.Errorf("analyzing IAM permissions: %w", err)
	}

	m.emitOutputs(out)
	return nil
}

func (m *AWSGraphModule) collectInputs() error {
	if m.Offline {
		m.log.Warn("--offline: no AWS resources or resource policies are collected, so paths through them are missing")
		if m.OrgPoliciesFile == "" {
			m.log.Warn("--offline without --org-policies-file: SCPs and RCPs are not applied, so paths that they block may be reported")
		}
		return m.loadGAADFromFile(m.GAADFile)
	}

	var eg errgroup.Group
	m.collectAccountAuthorizationDetails(&eg, m.GraphConfig)

	policyCollector := resourcepolicies.New(m.AWSCommonRecon)
	policyCollector.EmitEmptyPolicies = m.Format == "escalation-solver-v1"
	regions := m.Regions

	// One AWSConfigProvider and one SkipReport are shared across every resource
	// enumerator below AND the resource-policy lister (via NewEnumeratorWithProvider).
	// Both are concurrency-safe (the provider guards its config cache with an
	// RWMutex+Once, the SkipReport its op slice with a mutex), so the parallel
	// enumerators can write the same instances without extra locking. This reuses a
	// single SDK config cache and yields ONE aggregated skip summary (logged below via
	// defer) instead of one per collector.
	provider := enumeration.NewAWSConfigProvider(m.AWSCommonRecon)
	skipReport := enumeration.NewSkipReport()
	// Log the aggregated summary on every exit path (including an early error return)
	// so the operator always sees which (region, service) pairs were skipped, matching
	// the prior per-collector defer behavior.
	defer skipReport.LogSummary()

	m.collectResourcesWithPolicies(&eg, m.GraphConfig, policyCollector, regions, provider, skipReport)
	m.collectEC2Instances(&eg, m.GraphConfig, provider, skipReport)
	m.collectCloudFormationStacks(&eg, m.GraphConfig, provider, skipReport)
	m.collectCloudFormationStackSets(&eg, m.GraphConfig, provider, skipReport)
	m.collectBatchJobDefinitions(&eg, m.GraphConfig, provider, skipReport)
	if m.Format == "escalation-solver-v1" {
		m.collectBatchJobQueues(&eg, m.GraphConfig, provider, skipReport)
		m.collectEventSourceMappings(&eg, m.GraphConfig, provider, skipReport)
		m.collectSNSSubscriptions(&eg, m.GraphConfig, provider, skipReport)
		m.collectS3Notifications(&eg, m.GraphConfig, provider, skipReport)
	}
	m.collectCodeInterpreters(&eg, m.GraphConfig, provider, skipReport)
	if m.Format == "escalation-solver-v1" {
		m.collectBedrockRuntimes(&eg, m.GraphConfig, provider, skipReport)
	}
	m.collectCodeBuildProjects(&eg, m.GraphConfig, provider, skipReport)
	if m.Format == "escalation-solver-v1" {
		m.collectDeploymentGroups(&eg, m.GraphConfig, provider, skipReport)
	}
	m.collectGlueJobs(&eg, m.GraphConfig, provider, skipReport)
	m.collectGlueDevEndpoints(&eg, m.GraphConfig, provider, skipReport)
	if m.Format == "escalation-solver-v1" {
		m.collectEMRClusters(&eg, m.GraphConfig, provider, skipReport)
	}
	m.collectAppRunnerServices(&eg, m.GraphConfig, provider, skipReport)
	m.collectECSTaskDefinitions(&eg, m.GraphConfig, provider, skipReport)
	m.collectECSClusters(&eg, m.GraphConfig, provider, skipReport)
	if m.Format == "escalation-solver-v1" {
		m.collectECSExecTasks(&eg, m.GraphConfig, provider, skipReport)
	}
	m.collectSFNStateMachines(&eg, m.GraphConfig, provider, skipReport)
	m.collectSageMakerNotebookInstances(&eg, m.GraphConfig, provider, skipReport)
	m.collectLambdaFunctions(&eg, m.GraphConfig, provider, skipReport)
	m.collectLaunchTemplates(&eg, m.GraphConfig, provider, skipReport)
	m.collectIdentityPools(&eg, m.GraphConfig, provider, skipReport)
	if err := eg.Wait(); err != nil {
		return err
	}
	m.identityPoolsUnread = slices.ContainsFunc(skipReport.Snapshot(), func(op enumeration.SkippedOp) bool {
		return op.Service == "cognito-identity" && op.ErrorCode != "RegionUnsupported" && op.ErrorCode != "OptInRequired"
	})

	// EC2 instances carry no resource policy, so they are collected separately from
	// the policy-bearing types. Merge them into the resource set the analyzer sees
	// so instance-scoped privesc actions (ec2:ReplaceIamInstanceProfileAssociation)
	// can resolve against a concrete instance ARN.
	m.ec2Instances.Range(func(key string, r output.AWSResource) bool {
		m.resourcesWithPolicies.Set(key, r)
		return true
	})

	// CloudFormation stacks carry no resource policy either; merge them in so the
	// resource_service_role enricher can link a stack to its service role (RoleARN)
	// and the cloudformation_changeset privesc method re-points at that role.
	m.cfnStacks.Range(func(key string, r output.AWSResource) bool {
		m.resourcesWithPolicies.Set(key, r)
		return true
	})

	// Batch job definitions carry no resource policy; merge them in so the
	// resource_service_role enricher can link a job definition to its JobRoleArn /
	// ExecutionRoleArn and the batch_submit_job privesc method re-points at that role.
	m.batchJobDefs.Range(func(key string, r output.AWSResource) bool {
		m.resourcesWithPolicies.Set(key, r)
		return true
	})

	// Bedrock AgentCore code interpreters carry no resource policy; merge them in so the
	// resource_service_role enricher can link an interpreter to its ExecutionRoleArn and
	// the bedrock_access_code_interpreter privesc method re-points at that role.
	m.codeInterpreters.Range(func(key string, r output.AWSResource) bool {
		m.resourcesWithPolicies.Set(key, r)
		return true
	})

	// These existing-compute resource types carry no resource policy; merge them in so the
	// resource_service_role enricher can link each to the service role it runs as (the role
	// ARN(s) captured in the resource's Properties) and the matching privesc method re-points
	// its CAN_PRIVESC edge at that role.
	//
	// Launch templates and Cognito identity pools also carry no resource policy: a launch
	// template links to the role its instances run as via an instance profile
	// (set_launch_template_role.yaml), and an identity pool links to its bound auth/unauth
	// role(s) (resource_service_role.yaml). Their privesc methods
	// (ec2_launch_template_version existing-template branch, cognito_set_identity_pool_roles)
	// re-point CAN_PRIVESC at those roles.
	//
	// ECS clusters are the exception: they carry NO IAM role and so emit NO HAS_ROLE edge.
	// They are merged here purely so the cluster node EXISTS as an IAM-evaluation candidate.
	// An attacker policy that scopes ecs:ExecuteCommand to a cluster ARN only yields a base
	// ECS_EXECUTECOMMAND edge when the evaluator can match that grant against a concrete
	// cluster resource; the ecs_execute_command privesc method then reaches the target via the
	// task definition's HAS_ROLE.
	for _, collected := range []store.Map[output.AWSResource]{
		m.bedrockRuntimes,
		m.cfnStackSets,
		m.codeBuildProjects,
		m.deploymentGroups,
		m.glueJobs,
		m.glueDevEndpoints,
		m.emrClusters,
		m.appRunnerServices,
		m.batchJobQueues,
		m.eventSourceMappings,
		m.snsSubscriptions,
		m.s3Notifications,
		m.ecsTaskDefinitions,
		m.ecsClusters,
		m.ecsExecTasks,
		m.sfnStateMachines,
		m.sageMakerNotebooks,
		m.launchTemplates,
		m.identityPools,
	} {
		collected.Range(func(key string, r output.AWSResource) bool {
			m.resourcesWithPolicies.Set(key, r)
			return true
		})
	}

	if m.Format == "escalation-solver-v1" {
		m.attemptedTypes = appendUnique(m.attemptedTypes, alwaysCollectedTypes...)
		if err := m.collectAgentRuntimePolicies(policyCollector); err != nil {
			return err
		}
	}
	m.unreadPolicies = policyCollector.Failures()
	m.skippedCalls = skipReport.Snapshot()

	// Lambda functions are collected independently of any resource policy so plain
	// functions (no function policy) still get a node + HAS_ROLE for the
	// lambda:UpdateFunctionCode / AddPermission takeover methods. The resource-policy
	// collector already merged any policy-BEARING functions into resourcesWithPolicies,
	// so only add a function the policy collector did NOT see — never clobber a
	// policy-bearing entry (which carries ResourcePolicy) with a policy-less one.
	m.lambdaFunctions.Range(func(key string, r output.AWSResource) bool {
		if _, ok := m.resourcesWithPolicies.Get(key); !ok {
			m.resourcesWithPolicies.Set(key, r)
		}
		return true
	})

	return nil
}

func (m *AWSGraphModule) collectAccountAuthorizationDetails(eg *errgroup.Group, c GraphConfig) {
	eg.Go(func() error {
		if c.GAADFile != "" {
			return m.loadGAADFromFile(c.GAADFile)
		}
		m.log.Info("collecting account authorization details")
		g := gaad.New(c.AWSReconBase)
		gaadData, err := g.Get()
		if err != nil {
			return fmt.Errorf("collecting GAAD: %w", err)
		}
		m.log.Success("GAAD collected (account: %s, users: %d, roles: %d, groups: %d)",
			gaadData.AccountID, gaadData.Users.Len(), gaadData.Roles.Len(), gaadData.Groups.Len())
		m.gaadData = gaadData

		// Only the solver format reads these. Without them, web identity trust is
		// still reported, as unconfirmed, so a failure does not stop the scan.
		if c.Format == "escalation-solver-v1" {
			m.oidcProviders, m.oidcProvidersErr = g.OIDCProviders()
			if m.oidcProvidersErr != nil {
				m.log.Warn("OIDC providers not collected: %v", m.oidcProvidersErr)
			}
		}
		return nil
	})
}

func (m *AWSGraphModule) loadGAADFromFile(path string) error {
	m.log.Info("loading GAAD from file: %s", path)
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading GAAD file %s: %w", path, err)
	}
	var gaadData types.AuthorizationAccountDetails
	if err := json.Unmarshal(data, &gaadData); err != nil {
		return fmt.Errorf("parsing GAAD file %s: %w", path, err)
	}
	if err := normalizeGAADAccountID(&gaadData); err != nil {
		return fmt.Errorf("validating GAAD file %s: %w", path, err)
	}
	m.log.Success("GAAD loaded from file (account: %s, users: %d, roles: %d, groups: %d)",
		gaadData.AccountID, gaadData.Users.Len(), gaadData.Roles.Len(), gaadData.Groups.Len())
	m.warnMissingFromGAADFile(data, &gaadData)
	m.gaadData = &gaadData
	return nil
}

// incompleteGAADFile says what is wrong with a GAAD file that lacks pages, and how
// to get a complete one.
const incompleteGAADFile = "the GAAD file does not have all pages of the AWS response, so principals and policies are missing; " +
	"export it again with `aws iam get-account-authorization-details`, without --no-paginate and --max-items"

// warnMissingFromGAADFile names what a GAAD file lacks compared with a live
// collection, which reads all pages and also looks up each user's console
// password and access keys.
func (m *AWSGraphModule) warnMissingFromGAADFile(data []byte, details *types.AuthorizationAccountDetails) {
	// The AWS CLI writes IsTruncated with --no-paginate, but only NextToken with --max-items.
	var response struct {
		IsTruncated bool
		NextToken   string
	}
	if err := json.Unmarshal(data, &response); err == nil && (response.IsTruncated || response.NextToken != "") {
		m.gaadIncomplete = true
		m.log.Warn("%s", incompleteGAADFile)
	}
	unknown := 0
	details.Users.Range(func(_ string, user types.UserDetail) bool {
		if user.HasLoginProfile == nil || user.AccessKeyCount == nil {
			unknown++
		}
		return true
	})
	if unknown > 0 {
		m.log.Warn("the GAAD file does not say whether %d of %d users have a console password or access keys, so paths that depend on that cannot be confirmed or ruled out. "+
			"The AWS API does not return this; a file written by the account-auth-details module has it", unknown, details.Users.Len())
	}
}

// normalizeGAADAccountID makes --gaad-file work with both Aurelian's enriched
// wire format and the unmodified AWS CLI get-account-authorization-details
// response, which has no accountId field. IAM principal ARNs are authoritative
// for this account-scoped command; rejecting mixed IDs avoids silently building
// a cross-account model under the wrong account.
func normalizeGAADAccountID(details *types.AuthorizationAccountDetails) error {
	discovered := map[string]struct{}{}
	add := func(principalARN string) {
		if parsed, err := arn.Parse(principalARN); err == nil && parsed.AccountID != "" {
			discovered[parsed.AccountID] = struct{}{}
		}
	}
	details.Users.Range(func(_ string, user types.UserDetail) bool {
		add(user.Arn)
		return true
	})
	details.Groups.Range(func(_ string, group types.GroupDetail) bool {
		add(group.Arn)
		return true
	})
	details.Roles.Range(func(_ string, role types.RoleDetail) bool {
		add(role.Arn)
		return true
	})

	if len(discovered) > 1 {
		accountIDs := make([]string, 0, len(discovered))
		for accountID := range discovered {
			accountIDs = append(accountIDs, accountID)
		}
		slices.Sort(accountIDs)
		return fmt.Errorf("principal ARNs contain multiple account IDs: %v", accountIDs)
	}
	if details.AccountID == "" {
		if len(discovered) == 0 {
			return fmt.Errorf("accountId is missing and cannot be inferred because the file contains no IAM principal ARN")
		}
		for accountID := range discovered {
			details.AccountID = accountID
		}
		return nil
	}
	if _, present := discovered[details.AccountID]; len(discovered) == 1 && !present {
		for principalAccountID := range discovered {
			return fmt.Errorf("accountId %q does not match the principal ARN account %q", details.AccountID, principalAccountID)
		}
	}
	return nil
}

// alwaysCollectedTypes are types with a coverage flag that every live scan lists,
// whatever types the user asks for.
var alwaysCollectedTypes = []string{
	"AWS::CloudFormation::Stack",
	"AWS::AppRunner::Service",
	"AWS::EC2::LaunchTemplate",
	"AWS::StepFunctions::StateMachine",
}

// escalationExtraResourceTypes are resource types needed by the escalation-solver
// format for structural facts (instance_profile, codebuild_service_role, ecs_task_role)
// that are not covered by the resource policy collector.
var escalationExtraResourceTypes = []string{
	"AWS::EC2::Instance",
	"AWS::CodeBuild::Project",
	"AWS::ECS::TaskDefinition",
	"AWS::Athena::WorkGroup",
	"AWS::SageMaker::Space",
}

func (m *AWSGraphModule) collectResourcesWithPolicies(eg *errgroup.Group, c GraphConfig, collector *resourcepolicies.ResourcePolicyCollector, resolvedRegions []string, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	eg.Go(func() error {
		supportedTypes := collector.SupportedResourceTypes()
		if c.Format == "escalation-solver-v1" {
			supportedTypes = appendUnique(supportedTypes, escalationExtraResourceTypes...)
		}

		m.log.Info("enumerating cloud resources and collecting policies (%d types, %d regions)",
			len(supportedTypes), len(resolvedRegions))

		// Share the run-wide provider and SkipReport so the lister's skipped ops fold
		// into the single aggregated summary collectInputs logs (the lister's Close
		// no longer logs its own summary when the report is shared; it still writes
		// the detail file).
		lister := enumeration.NewEnumeratorWithProvider(c.AWSCommonRecon, provider, skipReport)
		defer func() { _ = lister.Close() }()
		resourceTypes, err := resolveRequestedResourceTypes(c.ResourceType, supportedTypes)
		if err != nil {
			return fmt.Errorf("resolving resource types: %w", err)
		}
		m.attemptedTypes = resourceTypes

		resourceTypePipeline := pipeline.From(resourceTypes...)
		listed := pipeline.New[output.AWSResource]()
		pipeline.Pipe(resourceTypePipeline, lister.List, listed, &pipeline.PipeOpts{
			Progress: m.log.ProgressFunc("listing resources"),
		})

		// For escalation-solver format, keep ALL listed resources (not just
		// ones with policies) because EC2/CodeBuild/ECS are needed for
		// structural facts. Collection runs as streamed enrichment overlapping
		// listing: each resource is emitted as a base copy and, when a policy
		// exists, again as a policy-enriched copy that overwrites the base by
		// key in the single-threaded consumer loop below.
		if c.Format == "escalation-solver-v1" {
			collected := pipeline.New[output.AWSResource]()
			pipeline.Pipe(listed, keepAllAndCollect(collector), collected, &pipeline.PipeOpts{Concurrency: c.Concurrency})

			results := store.NewMap[output.AWSResource]()
			for r := range collected.Range() {
				key := r.ARN
				if key == "" {
					key = r.ResourceID
				}
				results.Set(key, enumeration.WithoutSecretValues(r)) // enriched copy arrives after its base, overwriting it
			}
			if err := collected.Wait(); err != nil {
				return fmt.Errorf("collecting resource policies: %w", err)
			}

			m.log.Success("resources collected (%d)", results.Len())
			m.resourcesWithPolicies = results
			return nil
		}

		collected := pipeline.New[output.AWSResource]()
		pipeline.Pipe(listed, collector.Collect, collected, &pipeline.PipeOpts{Concurrency: c.Concurrency})

		results := store.NewMap[output.AWSResource]()
		for r := range collected.Range() {
			key := r.ARN
			if key == "" {
				key = r.ResourceID
			}
			results.Set(key, enumeration.WithoutSecretValues(r))
		}
		if err := collected.Wait(); err != nil {
			return fmt.Errorf("collecting resources with policies: %w", err)
		}

		m.log.Success("resources with policies collected (%d)", results.Len())
		m.resourcesWithPolicies = results
		return nil
	})
}

// enumerateAller is the shared entry point of every resource enumerator the graph
// module drains (EC2, CloudFormation stacks/stack sets, Batch, Bedrock code
// interpreters, CodeBuild, Glue, App Runner, ECS, Step Functions, SageMaker). It lets
// collectResources drive any of them through one resilient drain.
type enumerateAller interface {
	EnumerateAll(out *pipeline.P[output.AWSResource]) error
}

// collectResources drains a single enumerator's EnumerateAll into a store keyed by ARN,
// reporting progress under label and storing the result into dst. It encapsulates the
// resilient enumerate-and-drain pattern shared by every resource collector below (each
// enumerator is per-region/per-resource resilient internally — a denied or unsupported
// region is skipped, never fatal). The shared provider and skipReport are threaded in
// from collectInputs so all collectors reuse one SDK config cache and one aggregated
// skip summary.
func (m *AWSGraphModule) collectResources(eg *errgroup.Group, c GraphConfig, label string, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport, newEnum func(plugin.AWSCommonRecon, *enumeration.AWSConfigProvider, *enumeration.SkipReport) enumerateAller, dst *store.Map[output.AWSResource]) {
	eg.Go(func() error {
		m.log.Info("enumerating %s", label)

		enum := newEnum(c.AWSCommonRecon, provider, skipReport)

		collected := pipeline.New[output.AWSResource]()
		var enumErr error
		go func() {
			defer collected.Close()
			enumErr = enum.EnumerateAll(collected)
		}()

		results := store.NewMap[output.AWSResource]()
		for r := range collected.Range() {
			// The store can be a file on disk, so remove the secrets first.
			results.Set(r.ARN, enumeration.WithoutSecretValues(r))
		}
		if enumErr != nil {
			return fmt.Errorf("enumerating %s: %w", label, enumErr)
		}

		m.log.Success("%s collected (%d)", label, results.Len())
		*dst = results
		return nil
	})
}

func (m *AWSGraphModule) collectEC2Instances(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "EC2 instances", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		instances := enumeration.NewEC2InstanceEnumerator(o, p, s)
		instances.ListManagedNodes = m.Format == "escalation-solver-v1"
		return instances
	}, &m.ec2Instances)
}

func (m *AWSGraphModule) collectCloudFormationStacks(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "CloudFormation stacks", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewCloudFormationStackEnumerator(o, p, s)
	}, &m.cfnStacks)
}

func (m *AWSGraphModule) collectBatchJobDefinitions(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "Batch job definitions", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewBatchJobDefinitionEnumerator(o, p, s)
	}, &m.batchJobDefs)
}

func (m *AWSGraphModule) collectBatchJobQueues(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "Batch job queues", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewBatchJobQueueEnumerator(o, p, s)
	}, &m.batchJobQueues)
}

func (m *AWSGraphModule) collectEventSourceMappings(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "Lambda event source mappings", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewEventSourceMappingEnumerator(o, p, s)
	}, &m.eventSourceMappings)
}

func (m *AWSGraphModule) collectSNSSubscriptions(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "SNS subscriptions", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewSNSSubscriptionEnumerator(o, p, s)
	}, &m.snsSubscriptions)
}

func (m *AWSGraphModule) collectS3Notifications(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "S3 bucket notifications", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewS3NotificationEnumerator(o, p, s)
	}, &m.s3Notifications)
}

func (m *AWSGraphModule) collectCodeInterpreters(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "Bedrock AgentCore code interpreters", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewBedrockCodeInterpreterEnumerator(o, p, s)
	}, &m.codeInterpreters)
}

func (m *AWSGraphModule) collectBedrockRuntimes(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "Bedrock AgentCore runtimes", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewBedrockRuntimeEnumerator(o, p, s)
	}, &m.bedrockRuntimes)
}

// collectAgentRuntimePolicies adds the resource policies of the AgentCore runtimes
// and their endpoints. A resource that is already listed keeps its properties.
func (m *AWSGraphModule) collectAgentRuntimePolicies(collector *resourcepolicies.ResourcePolicyCollector) error {
	m.attemptedTypes = appendUnique(m.attemptedTypes, "AWS::BedrockAgentCore::Runtime")
	var runtimes []output.AWSResource
	m.bedrockRuntimes.Range(func(_ string, r output.AWSResource) bool {
		if r.ResourceType == "AWS::BedrockAgentCore::Runtime" { // not its endpoints
			runtimes = append(runtimes, r)
		}
		return true
	})
	collected := pipeline.New[output.AWSResource]()
	pipeline.Pipe(pipeline.From(runtimes...), collector.CollectAgentRuntime, collected, &pipeline.PipeOpts{Concurrency: m.Concurrency})
	for r := range collected.Range() {
		if listed, ok := m.resourcesWithPolicies.Get(r.ARN); ok {
			listed.ResourcePolicy = r.ResourcePolicy
			r = listed
		}
		m.resourcesWithPolicies.Set(r.ARN, r)
	}
	if err := collected.Wait(); err != nil {
		return fmt.Errorf("collecting agent runtime policies: %w", err)
	}
	return nil
}

func (m *AWSGraphModule) collectCloudFormationStackSets(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "CloudFormation stack sets", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewCloudFormationStackSetEnumerator(o, p, s)
	}, &m.cfnStackSets)
}

func (m *AWSGraphModule) collectCodeBuildProjects(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "CodeBuild projects", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewCodeBuildProjectEnumerator(o, p, s)
	}, &m.codeBuildProjects)
}

func (m *AWSGraphModule) collectDeploymentGroups(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "CodeDeploy deployment groups", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewCodeDeployDeploymentGroupEnumerator(o, p, s)
	}, &m.deploymentGroups)
}

func (m *AWSGraphModule) collectGlueJobs(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "Glue jobs", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		jobs := enumeration.NewGlueJobEnumerator(o, p, s)
		jobs.ListTriggers = m.Format == "escalation-solver-v1"
		return jobs
	}, &m.glueJobs)
}

func (m *AWSGraphModule) collectGlueDevEndpoints(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "Glue dev endpoints", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewGlueDevEndpointEnumerator(o, p, s)
	}, &m.glueDevEndpoints)
}

func (m *AWSGraphModule) collectEMRClusters(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "EMR clusters", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewEMRClusterEnumerator(o, p, s)
	}, &m.emrClusters)
}

func (m *AWSGraphModule) collectAppRunnerServices(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "App Runner services", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewAppRunnerServiceEnumerator(o, p, s)
	}, &m.appRunnerServices)
}

func (m *AWSGraphModule) collectECSTaskDefinitions(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "ECS task definitions", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewECSTaskDefinitionEnumerator(o, p, s)
	}, &m.ecsTaskDefinitions)
}

func (m *AWSGraphModule) collectECSClusters(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "ECS clusters", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewECSClusterEnumerator(o, p, s)
	}, &m.ecsClusters)
}

func (m *AWSGraphModule) collectECSExecTasks(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "ECS tasks with ECS Exec", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewECSExecTaskEnumerator(o, p, s)
	}, &m.ecsExecTasks)
}

func (m *AWSGraphModule) collectSFNStateMachines(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "Step Functions state machines", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewSFNStateMachineEnumerator(o, p, s)
	}, &m.sfnStateMachines)
}

func (m *AWSGraphModule) collectSageMakerNotebookInstances(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "SageMaker notebook instances", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewSageMakerNotebookInstanceEnumerator(o, p, s)
	}, &m.sageMakerNotebooks)
}

func (m *AWSGraphModule) collectLambdaFunctions(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "Lambda functions", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		return enumeration.NewLambdaFunctionEnumerator(o, p, s)
	}, &m.lambdaFunctions)
}

func (m *AWSGraphModule) collectLaunchTemplates(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "EC2 launch templates", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		templates := enumeration.NewEC2LaunchTemplateEnumerator(o, p, s)
		templates.ListGroups = m.Format == "escalation-solver-v1"
		return templates
	}, &m.launchTemplates)
}

func (m *AWSGraphModule) collectIdentityPools(eg *errgroup.Group, c GraphConfig, provider *enumeration.AWSConfigProvider, skipReport *enumeration.SkipReport) {
	m.collectResources(eg, c, "Cognito identity pools", provider, skipReport, func(o plugin.AWSCommonRecon, p *enumeration.AWSConfigProvider, s *enumeration.SkipReport) enumerateAller {
		pools := enumeration.NewCognitoIdentityPoolEnumerator(o, p, s)
		if c.Format == "escalation-solver-v1" {
			pools.WithUserSignUp() // only the solver format uses it
		}
		return pools
	}, &m.identityPools)
}

func (m *AWSGraphModule) analyzeIAMPermissions() error {
	m.log.Info("analyzing IAM permissions")
	analyzer := gaadpkg.NewGaadAnalyzer()
	if m.Offline {
		analyzer = gaadpkg.NewGaadAnalyzerWithActions(iampkg.PrivEscActions())
	}
	relationships, err := analyzer.Analyze(m.gaadData, m.OrgPolicies, m.resourcesWithPolicies)
	if err != nil {
		return fmt.Errorf("analyzing permissions: %w", err)
	}

	m.log.Success("IAM analysis complete (%d relationships)", relationships.Len())
	m.relationships = relationships
	return nil
}

func (m *AWSGraphModule) emitEscalationModel(out *pipeline.P[model.AurelianModel]) error {
	m.log.Info("assembling escalation-solver model (format: %s)", m.PermissionFormat)

	// evaluated_triples requires the full IAM analysis to produce relationships.
	if m.PermissionFormat == "evaluated_triples" {
		if err := m.analyzeIAMPermissions(); err != nil {
			return fmt.Errorf("analyzing IAM permissions for evaluated_triples: %w", err)
		}
	}

	coverage := escalation.NewCoverageTracker()
	if !m.AllRegions {
		coverage.MarkPartialScan()
	}
	coverage.MarkIAMGAAD()
	if m.gaadIncomplete {
		coverage.RecordError("iam_gaad", incompleteGAADFile)
	}
	markManagedNodes(coverage, m.skippedCalls)

	for _, failure := range m.unreadPolicies {
		coverage.RecordUnreadPolicy(failure.Resource, failure.Err)
	}
	recordSkippedCalls(coverage, m.skippedCalls)
	// Mark all attempted resource types (even if zero results).
	for _, rt := range m.attemptedTypes {
		coverage.MarkAttempted(rt)
	}

	if m.oidcProvidersErr != nil {
		coverage.RecordError("oidc_providers", m.oidcProvidersErr.Error())
	}

	solverModel, err := escalation.Assemble(escalation.AssembleInput{
		GAAD:             m.gaadData,
		OrgPolicies:      m.OrgPolicies,
		Resources:        m.resourcesWithPolicies,
		Relationships:    m.relationships,
		Coverage:         coverage,
		PermissionFormat: m.PermissionFormat,
		Attacker:         m.Attacker,
		OIDCProviders:    m.oidcProviders,

		IdentityPoolsUnread: m.identityPoolsUnread,
	})
	if err != nil {
		return fmt.Errorf("assembling escalation model: %w", err)
	}

	m.log.Success("escalation-solver model assembled (principals: %d, resources: %d, structural_facts: %d)",
		len(solverModel.Principals), len(solverModel.Resources), len(solverModel.StructuralFacts))

	out.Send(solverModel)
	return nil
}

// markManagedNodes records that the SSM managed nodes were listed, with one error
// for each reason why regions could not be.
func markManagedNodes(coverage *escalation.CoverageTracker, skipped []enumeration.SkippedOp) {
	coverage.MarkSSMManagedInstances()
	regions := map[string][]string{}
	for _, op := range skipped {
		if op.Service == "ssm" && op.Operation == "DescribeInstanceInformation" {
			regions[op.ErrorCode] = append(regions[op.ErrorCode], op.Region)
		}
	}
	for _, code := range slices.Sorted(maps.Keys(regions)) {
		slices.Sort(regions[code])
		coverage.RecordError(escalation.SourceSSMManagedInstances, "ssm:DescribeInstanceInformation: "+code, regions[code]...)
	}
}

func (m *AWSGraphModule) emitOutputs(out *pipeline.P[model.AurelianModel]) {
	gaadpkg.EmitGAADEntities(m.gaadData, m.gaadData.AccountID, func(i output.AWSIAMResource) {
		out.Send(i)
	})

	// Emit collected resources as AWSIAMResource (with empty IAM fields). The live neo4j
	// load path (plugin.GraphFormatter.Format) type-switches results into nodes only on
	// `case output.AWSIAMResource`; a plain output.AWSResource does NOT match that case
	// (Go type switches are exact, not embedded-aware), so every collected compute
	// resource — AppRunner/Batch/Bedrock and the rest, each carrying its role ARN in
	// Properties — was silently dropped before CreateNodes, leaving resource_service_role /
	// resource_to_role with no node to attach a HAS_ROLE edge to. Wrapping here keeps the
	// JSON output identical (omitempty IAM fields) while ensuring the nodes load.
	m.resourcesWithPolicies.Range(func(_ string, r output.AWSResource) bool {
		out.Send(output.FromAWSResource(r))
		return true
	})

	m.relationships.Range(func(_ string, r output.AWSIAMRelationship) bool {
		out.Send(r)
		return true
	})

	// Emit structural facts: resource-to-role bindings extracted from the
	// collected resources. These feed the escalation solver's chain rules
	// (e.g. codebuild_start_build fires only when a CodeBuild project with a
	// privileged service role exists). The facts are extracted from the same
	// resource set the Neo4j enrichers read, so they carry the same role
	// references without requiring a graph database.
	ipIndex := structuralfacts.BuildInstanceProfileIndex(m.gaadData)
	facts := structuralfacts.Collect(m.resourcesWithPolicies, ipIndex)
	for _, f := range facts {
		out.Send(f)
	}
	m.log.Success("structural facts emitted (%d)", len(facts))
}

// keepAllAndCollect returns a pipeline stage that emits every listed resource
// as a base copy (so resources without a resource policy — e.g. EC2/CodeBuild/ECS,
// which the collector does not handle — still reach the result map), then runs
// policy collection, which emits a policy-enriched copy when one exists. The
// enriched copy is sent after its base by the same goroutine, so it overwrites
// the base by key in the consumer loop. The aliases and versions of a Lambda
// function follow as resources of their own if they have a policy.
func keepAllAndCollect(collector *resourcepolicies.ResourcePolicyCollector) func(output.AWSResource, *pipeline.P[output.AWSResource]) error {
	return func(r output.AWSResource, out *pipeline.P[output.AWSResource]) error {
		out.Send(r)
		if err := collector.Collect(r, out); err != nil {
			return err
		}
		return collector.CollectLambdaQualifiers(r, out)
	}
}

// appendUnique appends items to a slice, skipping duplicates.
func appendUnique(base []string, items ...string) []string {
	for _, s := range items {
		if !slices.Contains(base, s) {
			base = append(base, s)
		}
	}
	return base
}
