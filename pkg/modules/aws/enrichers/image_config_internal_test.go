package enrichers

import (
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/praetorian-inc/aurelian/pkg/output"
	"github.com/praetorian-inc/aurelian/pkg/plugin"
	"github.com/praetorian-inc/aurelian/pkg/software/imageconfig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withFetcher swaps the package-level fetcher for one backed by env. The
// registry transport is the only thing faked; the real one is exercised
// against live ECR and live Docker Hub by the AWS integration test.
func withFetcher(t *testing.T, env map[string][]string, err error) *int {
	t.Helper()
	original := imageConfigFetcher
	t.Cleanup(func() { imageConfigFetcher = original })

	var mu sync.Mutex
	calls := 0
	imageConfigFetcher = imageconfig.New(func(_ context.Context, ref string, _ authn.Authenticator) (*v1.ConfigFile, string, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		if err != nil {
			return nil, "", err
		}
		e, ok := env[ref]
		if !ok {
			return nil, "", errors.New("not found")
		}
		return &v1.ConfigFile{Config: v1.Config{Env: e}}, "sha256:" + ref, nil
	})
	return &calls
}

func taskDef(images ...string) *output.AWSResource {
	containers := make([]any, 0, len(images))
	for _, img := range images {
		containers = append(containers, map[string]any{"Image": img})
	}
	return &output.AWSResource{
		ResourceType: "AWS::ECS::TaskDefinition",
		ResourceID:   "task",
		Properties:   map[string]any{"ContainerDefinitions": containers},
	}
}

func cpeSet(r *output.AWSResource) []string {
	out := make([]string, 0, len(r.Technologies))
	for _, t := range r.Technologies {
		out = append(out, t.CPE)
	}
	return out
}

func TestEnrichTechnologies_ReadsTheConfigOfAPrivateImage(t *testing.T) {
	// The phase's reason to exist: a private image whose tag says nothing,
	// identified from the marker its base image left in the environment.
	calls := withFetcher(t, map[string][]string{"myorg/app:v1": {"PYTHON_VERSION=3.11.18"}}, nil)

	r := taskDef("myorg/app:v1")
	cfg := plugin.EnricherConfig{Context: t.Context()}
	require.NoError(t, enrichTechnologies(cfg, r))

	assert.Equal(t, 1, *calls)
	// The observed version, verbatim. Never rewritten to find a dictionary
	// entry — NVD matches CVEs on version ranges, so a version the dictionary
	// does not list still matches, and rewriting it only loses precision.
	assert.Contains(t, cpeSet(r), "cpe:2.3:a:python:python:3.11.18:*:*:*:*:*:*:*")
	for _, tech := range r.Technologies {
		assert.Equal(t, "image-config-env", tech.Source)
		assert.Contains(t, tech.CPE, ":3.11.18:")
	}
}

func TestEnrichTechnologies_TagAndConfigAgreeingIsOneTechnology(t *testing.T) {
	// nginx:1.25.5 yields f5:nginx:1.25.5 from the tag AND from the marker.
	// Emitting it twice would double every finding guard derives from it.
	withFetcher(t, map[string][]string{"nginx:1.25.5": {"NGINX_VERSION=1.25.5"}}, nil)

	r := taskDef("nginx:1.25.5")
	cfg := plugin.EnricherConfig{Context: t.Context()}
	require.NoError(t, enrichTechnologies(cfg, r))

	assert.Equal(t, []string{
		"cpe:2.3:a:f5:nginx:1.25.5:*:*:*:*:*:*:*",
		"cpe:2.3:a:nginx:nginx:1.25.5:*:*:*:*:*:*:*",
	}, cpeSet(r),
		"each CPE appears once, though the tag and the marker both produced it")
	assert.Equal(t, "ecs-image-tag", r.Technologies[0].Source,
		"the tag observed it first; its provenance is the more precise one")
}

func TestEnrichTechnologies_ConfigAddsToWhatTheTagFound(t *testing.T) {
	// tomcat:10's tag gives Tomcat. Its config also gives the JDK underneath,
	// which no tag could have revealed.
	withFetcher(t, map[string][]string{"tomcat:10.1.62": {"TOMCAT_VERSION=10.1.62", "JAVA_VERSION=jdk-25.0.5.1+2"}}, nil)

	r := taskDef("tomcat:10.1.62")
	cfg := plugin.EnricherConfig{Context: t.Context()}
	require.NoError(t, enrichTechnologies(cfg, r))

	assert.Subset(t, cpeSet(r), []string{
		"cpe:2.3:a:apache:tomcat:10.1.62:*:*:*:*:*:*:*",
		"cpe:2.3:a:oracle:openjdk:25.0.5.1:*:*:*:*:*:*:*",
	})
}

func TestEnrichTechnologies_UnreachableRegistryKeepsWhatTheTagFound(t *testing.T) {
	// Fail soft. A denied pull must never cost the emission the tag already
	// earned, and must never fail the enricher.
	withFetcher(t, nil, errors.New("denied"))

	r := taskDef("nginx:1.25.5")
	cfg := plugin.EnricherConfig{Context: t.Context()}
	require.NoError(t, enrichTechnologies(cfg, r))

	assert.Equal(t, []string{
		"cpe:2.3:a:f5:nginx:1.25.5:*:*:*:*:*:*:*",
		"cpe:2.3:a:nginx:nginx:1.25.5:*:*:*:*:*:*:*",
	}, cpeSet(r))
}

func TestEnrichTechnologies_RunningTwiceDoesNotDoubleTheField(t *testing.T) {
	withFetcher(t, map[string][]string{"tomcat:10.1.62": {"JAVA_VERSION=jdk-25.0.5.1+2"}}, nil)

	r := taskDef("tomcat:10.1.62")
	cfg := plugin.EnricherConfig{Context: t.Context()}
	require.NoError(t, enrichTechnologies(cfg, r))
	first := cpeSet(r)
	require.NoError(t, enrichTechnologies(cfg, r))

	assert.Equal(t, first, cpeSet(r))
}

func TestEnrichTechnologies_OneImageAcrossManyResourcesIsFetchedOnce(t *testing.T) {
	// Fifty task definitions on one image are one fetch. The enricher runs
	// inside the shared concurrent pipeline stage, so this also has to hold
	// when those resources are enriched in parallel.
	calls := withFetcher(t, map[string][]string{"myorg/app:v1": {"RUBY_VERSION=3.3.14"}}, nil)
	cfg := plugin.EnricherConfig{Context: t.Context()}

	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			_ = enrichTechnologies(cfg, taskDef("myorg/app:v1"))
		})
	}
	wg.Wait()

	assert.Equal(t, 1, *calls)
}

func TestEnrichTechnologies_ResourcesWithNoImageMakeNoCall(t *testing.T) {
	calls := withFetcher(t, map[string][]string{}, nil)
	cfg := plugin.EnricherConfig{Context: t.Context()}

	r := &output.AWSResource{
		ResourceType: "AWS::RDS::DBInstance",
		Properties:   map[string]any{"Engine": "postgres", "EngineVersion": "15.4"},
	}
	require.NoError(t, enrichTechnologies(cfg, r))

	assert.Zero(t, *calls)
	assert.Contains(t, cpeSet(r), "cpe:2.3:a:postgresql:postgresql:15.4:*:*:*:*:*:*:*")
}

// --- ECR authentication ---
//
// ecr:GetAuthorizationToken takes no registry argument: it returns a token for
// whoever calls it. The fake mirrors that, minting a token that names the
// credentials it was called with, so a token crossing accounts is visible.

type fakeECR struct {
	mu    *sync.Mutex
	calls *int
	token string
	err   error
}

func (f *fakeECR) GetAuthorizationToken(context.Context, *ecr.GetAuthorizationTokenInput, ...func(*ecr.Options)) (*ecr.GetAuthorizationTokenOutput, error) {
	f.mu.Lock()
	*f.calls++
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	encoded := base64.StdEncoding.EncodeToString([]byte("AWS:" + f.token))
	return &ecr.GetAuthorizationTokenOutput{
		AuthorizationData: []ecrtypes.AuthorizationData{{AuthorizationToken: aws.String(encoded)}},
	}, nil
}

// withECR swaps the ECR client constructor and empties the package-level auth
// cache, which otherwise carries one test's tokens into the next.
func withECR(t *testing.T, err error) *int {
	t.Helper()
	original := newECRClient
	t.Cleanup(func() {
		newECRClient = original
		ecrAuthCache.Clear()
	})
	ecrAuthCache.Clear()

	var mu sync.Mutex
	calls := 0
	newECRClient = func(cfg aws.Config) ecrAuthClient {
		creds, _ := cfg.Credentials.Retrieve(context.Background())
		return &fakeECR{mu: &mu, calls: &calls, token: "token-for-" + creds.AccessKeyID, err: err}
	}
	return &calls
}

// scanning returns the config for a scan running as account, whose credentials
// the fake ECR client reports back in the token it mints.
func scanning(t *testing.T, account string) plugin.EnricherConfig {
	t.Helper()
	return plugin.EnricherConfig{
		Context: t.Context(),
		AWSConfig: aws.Config{
			Region:      "us-east-1",
			Credentials: credentials.NewStaticCredentialsProvider(account, "secret", ""),
		},
	}
}

func passwordOf(t *testing.T, auth authn.Authenticator) string {
	t.Helper()
	require.NotNil(t, auth)
	ac, err := auth.Authorization()
	require.NoError(t, err)
	return ac.Password
}

func ecrRef(account string) string {
	return account + ".dkr.ecr.us-east-1.amazonaws.com/app:v1"
}

func TestAuthFor_SameAccountRegistryGetsTheScannersCredentials(t *testing.T) {
	calls := withECR(t, nil)

	auth := authFor(t.Context(), scanning(t, "111111111111"), "111111111111", ecrRef("111111111111"))

	assert.Equal(t, "token-for-111111111111", passwordOf(t, auth))
	assert.Equal(t, 1, *calls)
}

func TestAuthFor_CrossAccountReferenceAuthenticatesAnonymously(t *testing.T) {
	// A task definition names a registry belonging to someone else. The
	// scanner's token is valid for its own registry only, so sending it there
	// leaks it and buys nothing. Anonymous, exactly as a non-ECR host.
	calls := withECR(t, nil)

	auth := authFor(t.Context(), scanning(t, "111111111111"), "111111111111", ecrRef("222222222222"))

	assert.Nil(t, auth)
	assert.Zero(t, *calls, "no token may be minted for a registry we will not authenticate to")
}

func TestAuthFor_ATokenMintedForOneAccountIsNeverReturnedForAnother(t *testing.T) {
	// The cross-tenant case, in the order that defeats a host-keyed cache:
	// B is scanned first and its own registry is cached, then A names that
	// same host. A must not be handed B's token.
	withECR(t, nil)
	host := "222222222222.dkr.ecr.us-east-1.amazonaws.com"

	b := authFor(t.Context(), scanning(t, "222222222222"), "222222222222", ecrRef("222222222222"))
	require.Equal(t, "token-for-222222222222", passwordOf(t, b))

	a := authFor(t.Context(), scanning(t, "111111111111"), "111111111111", host+"/app:v1")

	assert.Nil(t, a, "account 111111111111 must not receive 222222222222's token")
}

func TestAuthFor_AnAccountsOwnTokenIsNotPoisonedByAnotherScan(t *testing.T) {
	// The denial direction: A names B's host first. Whatever that stores must
	// not be what B gets when B is scanned.
	withECR(t, nil)
	host := "222222222222.dkr.ecr.us-east-1.amazonaws.com"

	require.Nil(t, authFor(t.Context(), scanning(t, "111111111111"), "111111111111", host+"/seed:1"))

	b := authFor(t.Context(), scanning(t, "222222222222"), "222222222222", host+"/app:v1")

	assert.Equal(t, "token-for-222222222222", passwordOf(t, b))
}

func TestAuthFor_UnknownScannedAccountAuthenticatesAnonymously(t *testing.T) {
	calls := withECR(t, nil)

	auth := authFor(t.Context(), scanning(t, "111111111111"), "", ecrRef("111111111111"))

	assert.Nil(t, auth)
	assert.Zero(t, *calls)
}

func TestAuthFor_CachedTokenIsReusedUntilItExpires(t *testing.T) {
	calls := withECR(t, nil)
	cfg := scanning(t, "111111111111")

	for range 10 {
		require.Equal(t, "token-for-111111111111",
			passwordOf(t, authFor(t.Context(), cfg, "111111111111", ecrRef("111111111111"))))
	}

	assert.Equal(t, 1, *calls)
}

func TestAuthFor_ExpiredEntryIsRefetched(t *testing.T) {
	// An ECR token is valid twelve hours. A process outliving one must mint
	// another, not keep handing out the dead one.
	calls := withECR(t, nil)
	cfg := scanning(t, "111111111111")

	base := time.Now()
	ecrAuthNow = func() time.Time { return base }
	t.Cleanup(func() { ecrAuthNow = time.Now })

	require.NotNil(t, authFor(t.Context(), cfg, "111111111111", ecrRef("111111111111")))
	ecrAuthNow = func() time.Time { return base.Add(ecrAuthTTL + time.Minute) }
	require.NotNil(t, authFor(t.Context(), cfg, "111111111111", ecrRef("111111111111")))

	assert.Equal(t, 2, *calls)
}

func TestAuthFor_FailureIsCachedBrieflyThenRetried(t *testing.T) {
	calls := withECR(t, errors.New("denied"))
	cfg := scanning(t, "111111111111")

	base := time.Now()
	ecrAuthNow = func() time.Time { return base }
	t.Cleanup(func() { ecrAuthNow = time.Now })

	require.Nil(t, authFor(t.Context(), cfg, "111111111111", ecrRef("111111111111")))
	require.Nil(t, authFor(t.Context(), cfg, "111111111111", ecrRef("111111111111")))
	assert.Equal(t, 1, *calls, "a denied registry is not re-attempted per image")

	ecrAuthNow = func() time.Time { return base.Add(ecrAuthFailureTTL + time.Second) }
	require.Nil(t, authFor(t.Context(), cfg, "111111111111", ecrRef("111111111111")))
	assert.Equal(t, 2, *calls, "a transient denial must not be permanent in a long-lived process")
}

func TestAuthFor_NonECRHostIsAnonymous(t *testing.T) {
	calls := withECR(t, nil)

	assert.Nil(t, authFor(t.Context(), scanning(t, "111111111111"), "111111111111", "nginx:1.25.5"))
	assert.Nil(t, authFor(t.Context(), scanning(t, "111111111111"), "111111111111",
		"111111111111.dkr.ecr.us-east-1.amazonaws.com.evil.example/app:v1"))
	assert.Zero(t, *calls)
}

func taskDefIn(account string, images ...string) *output.AWSResource {
	r := taskDef(images...)
	r.AccountRef = account
	return r
}

func TestEnrichTechnologies_OneTenantsImageConfigIsNotServedToAnother(t *testing.T) {
	// The config cache is process-wide too. Keyed on the reference alone, a
	// private image read under one account's credentials would be handed to
	// the next account that names the same reference.
	ref := "222222222222.dkr.ecr.us-east-1.amazonaws.com/app:v1"
	calls := withFetcher(t, map[string][]string{ref: {"PYTHON_VERSION=3.11.18"}}, nil)
	withECR(t, nil)

	require.NoError(t, enrichTechnologies(scanning(t, "222222222222"), taskDefIn("222222222222", ref)))
	require.NoError(t, enrichTechnologies(scanning(t, "111111111111"), taskDefIn("111111111111", ref)))

	assert.Equal(t, 2, *calls, "each account's scan reads the registry with its own credentials")
}

func TestEnrichTechnologies_OneAccountStillFetchesEachReferenceOnce(t *testing.T) {
	calls := withFetcher(t, map[string][]string{"myorg/app:v1": {"RUBY_VERSION=3.3.14"}}, nil)
	cfg := plugin.EnricherConfig{Context: t.Context()}

	for range 50 {
		require.NoError(t, enrichTechnologies(cfg, taskDefIn("111111111111", "myorg/app:v1")))
	}

	assert.Equal(t, 1, *calls)
}
