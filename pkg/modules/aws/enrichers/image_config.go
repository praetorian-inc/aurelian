package enrichers

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/software"
	"github.com/praetorian-inc/aurelian/pkg/software/imageconfig"
)

// imageConfigFetcher is process-wide on purpose.
//
// The enricher runs inside the shared concurrent pipeline stage
// (pipeline.Pipe with PipeOpts.Concurrency, see list_all_resources.go), so
// every worker enriching every resource shares this one cache. Fifty task
// definitions on one image are one fetch no matter which workers pick them
// up, and a reference that cannot be pulled is attempted once for the whole
// scan rather than once per resource that names it.
var imageConfigFetcher = imageconfig.New(nil)

// ecrRegistry matches a private ECR registry host, which is the only kind
// needing credentials. Public ECR and every other registry are read
// anonymously.
var ecrRegistry = regexp.MustCompile(`^([0-9]{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com$`)

// ecrAuthCache memoises one GetAuthorizationToken per scanned account and
// registry host. A scan of a thousand images in one account should make one
// call for them all, not a thousand.
//
// The scanned account is half the key because the token is not a property of
// the host: GetAuthorizationToken takes no registry argument and returns a
// token for whoever called it. Keyed on the host alone, one tenant's token is
// served to the next tenant that names that host.
var ecrAuthCache sync.Map // scanned account + "|" + registry host -> ecrAuthEntry

// Entries expire because this process outlives a token. ECR tokens are valid
// twelve hours; a failure is cached far more briefly, since a denial is
// usually transient and a permanent one costs a scan its image inventory.
const (
	ecrAuthTTL        = 6 * time.Hour
	ecrAuthFailureTTL = 5 * time.Minute
)

type ecrAuthEntry struct {
	auth    authn.Authenticator
	expires time.Time
}

var ecrAuthNow = time.Now

// newECRClient is a seam: the tests mint tokens without reaching AWS.
var newECRClient = func(cfg aws.Config) ecrAuthClient { return ecr.NewFromConfig(cfg) }

// imageConfigTechnologies reads the config blob of every image a resource
// references and returns the technologies identifiable from it.
//
// Returns nothing, never an error. An image that cannot be pulled contributes
// no technology; it is not a reason to fail a scan.
func imageConfigTechnologies(cfg plugin.EnricherConfig, r *output.AWSResource) []output.Technology {
	refs := software.ImageReferences(r.ResourceType, r.Properties)
	if len(refs) == 0 {
		return nil
	}

	ctx := cfg.Context
	if ctx == nil {
		ctx = context.Background()
	}

	var out []output.Technology
	for _, ref := range refs {
		auth := authFor(ctx, cfg, r.AccountRef, ref)
		conf := imageConfigFetcher.Fetch(ctx, r.AccountRef, ref, auth)
		if conf.Empty() {
			continue
		}
		out = append(out, software.TechnologiesFromImageConfig(conf)...)
	}
	return out
}

// authFor returns credentials for the scanned account's own private ECR
// registry, or nil for anything else. nil means anonymous, which is what
// public registries want.
//
// scannedAccount gates the whole thing. The image reference comes verbatim
// from a task definition, so whoever can register one chooses the host, and
// the token this would mint belongs to the account being scanned rather than
// to the account named in that host. Authenticating to a stranger's registry
// would send them that token and read their images into this scan's output.
// A cross-account reference is read anonymously, exactly as a non-ECR host is.
func authFor(ctx context.Context, cfg plugin.EnricherConfig, scannedAccount, ref string) authn.Authenticator {
	host, _, _ := strings.Cut(ref, "/")
	m := ecrRegistry.FindStringSubmatch(host)
	if m == nil {
		return nil
	}
	if registryAccount := m[1]; scannedAccount == "" || registryAccount != scannedAccount {
		slog.Debug("ECR registry belongs to another account; image config will be read anonymously",
			"registry", host, "scanned_account", scannedAccount)
		return nil
	}

	key := scannedAccount + "|" + host
	if cached, ok := ecrAuthCache.Load(key); ok {
		if e, ok := cached.(ecrAuthEntry); ok && ecrAuthNow().Before(e.expires) {
			return e.auth
		}
	}

	// The reference names its own region, which is not always the region the
	// resource lives in — a task definition can pull from anywhere.
	awsCfg := cfg.AWSConfig.Copy()
	awsCfg.Region = m[2]

	auth, err := ecrAuth(ctx, newECRClient(awsCfg))
	if err != nil {
		slog.Debug("ECR authorization failed; image config will not be read",
			"registry", host, "error", err)
		ecrAuthCache.Store(key, ecrAuthEntry{expires: ecrAuthNow().Add(ecrAuthFailureTTL)})
		return nil
	}
	ecrAuthCache.Store(key, ecrAuthEntry{auth: auth, expires: ecrAuthNow().Add(ecrAuthTTL)})
	return auth
}

type ecrAuthClient interface {
	GetAuthorizationToken(ctx context.Context, in *ecr.GetAuthorizationTokenInput, opts ...func(*ecr.Options)) (*ecr.GetAuthorizationTokenOutput, error)
}

func ecrAuth(ctx context.Context, client ecrAuthClient) (authn.Authenticator, error) {
	resp, err := client.GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
	if err != nil {
		return nil, fmt.Errorf("GetAuthorizationToken: %w", err)
	}
	if len(resp.AuthorizationData) == 0 {
		return nil, fmt.Errorf("no authorization data returned")
	}

	decoded, err := base64.StdEncoding.DecodeString(aws.ToString(resp.AuthorizationData[0].AuthorizationToken))
	if err != nil {
		return nil, fmt.Errorf("decoding auth token: %w", err)
	}

	// The token decodes to "AWS:<password>".
	user, pass, found := strings.Cut(string(decoded), ":")
	if !found {
		return nil, fmt.Errorf("unexpected auth token format")
	}
	return authn.FromConfig(authn.AuthConfig{Username: user, Password: pass}), nil
}
