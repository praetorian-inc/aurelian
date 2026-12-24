package plugin

import (
	"context"
	"fmt"
	"os"
	"strings"

	helpers "github.com/praetorian-inc/aurelian/internal/helpers/aws"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam"
	"github.com/praetorian-inc/aurelian/pkg/aws/iam/orgpolicies"
	"github.com/praetorian-inc/aurelian/pkg/output"
)

type AWSReconBase struct {
	OutputDir     string                      `param:"output-dir"   desc:"Base output directory" default:"aurelian-output"`
	Profile       string                      `param:"profile"      desc:"AWS profile to use" shortcode:"p"`
	ProfileDir    string                      `param:"profile-dir"  desc:"Set to override the default AWS profile directory"`
	OpsecLevel    string                      `param:"opsec_level"  desc:"Operational security level for AWS operations" default:"none"`
	BeforeRequest func(context.Context) error `param:"-"`
}

func (c *AWSReconBase) PostBind(cfg Config, _ Module) error {
	c.BeforeRequest = cfg.AWSBeforeRequest
	return nil
}

type AWSCommonRecon struct {
	AWSReconBase
	Concurrency  int      `param:"concurrency"    desc:"Maximum concurrent API requests" default:"5"`
	Regions      []string `param:"regions"        desc:"AWS regions to scan" default:"all" shortcode:"r"`
	ResourceType []string `param:"resource-type"  desc:"AWS Cloud Control resource type" default:"all" shortcode:"t"`
	ResourceARN  []string `param:"resource-arn"   desc:"AWS target resource ARN" shortcode:"a"`

	// AllRegions is true if AWS returned Regions as all enabled regions of the account.
	// It is false for a list from the user and for the built-in list that is used if
	// AWS denies the lookup. Both may leave some out.
	AllRegions bool     `param:"-"`
	resolved   []string // the list that PostBind put into Regions
}

// AWSRegionDiscoveryControl lets a module opt out of the shared online region
// lookup through a typed module contract.
type AWSRegionDiscoveryControl interface {
	SkipAWSRegionDiscovery() bool
}

func (c *AWSCommonRecon) PostBind(cfg Config, m Module) error {
	if len(c.Regions) == 1 && strings.EqualFold(c.Regions[0], "all") {
		control, skipsDiscovery := m.(AWSRegionDiscoveryControl)
		if skipsDiscovery && control.SkipAWSRegionDiscovery() {
			c.Regions, c.AllRegions = nil, false
		} else {
			ctx := cfg.Context
			if ctx == nil {
				ctx = context.Background()
			}
			resolved, source, err := helpers.EnabledRegionsWithHook(ctx, c.Profile, c.ProfileDir, c.BeforeRequest)
			if err != nil {
				return fmt.Errorf("resolving regions: %w", err)
			}
			c.Regions, c.AllRegions = resolved, source != output.SourceStaticFallback
			c.resolved = resolved
		}
	} else if !isSameSlice(c.Regions, c.resolved) {
		// A module can run again with other regions.
		c.AllRegions = false
	}

	c.Concurrency = max(1, c.Concurrency)
	return nil
}

// isSameSlice reports whether both are the very same list. Equal contents are not
// enough, because a second run can name the same regions for another account.
// PostBind needs this, because it can run twice in a row for one module.
func isSameSlice(a, b []string) bool {
	return len(a) == len(b) && len(a) > 0 && &a[0] == &b[0]
}

type OrgPoliciesParam struct {
	OrgPoliciesFile string                   `param:"org-policies-file" desc:"Path to Org Policies JSON file"`
	OrgPolicies     *orgpolicies.OrgPolicies `param:"-"`
}

func (c *OrgPoliciesParam) PostBind(_ Config, _ Module) error {
	orgPoliciesPath := c.OrgPoliciesFile
	if orgPoliciesPath == "" {
		c.OrgPolicies = orgpolicies.NewDefaultOrgPolicies()
		return nil
	}

	fi, err := os.Stat(orgPoliciesPath)
	if err != nil {
		return fmt.Errorf("error reading org policies file %q: %w", orgPoliciesPath, err)
	}

	if fi.Size() == 0 {
		c.OrgPolicies = orgpolicies.NewDefaultOrgPolicies()
		return nil
	}

	op, err := iam.LoadJSONFile[orgpolicies.OrgPolicies](orgPoliciesPath)
	if err != nil {
		return fmt.Errorf("loading org policies: %w", err)
	}

	c.OrgPolicies = op
	return nil
}
