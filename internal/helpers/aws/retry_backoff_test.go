package helpers

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Unlike request_admission_test.go, these tests do NOT replace the SDK backoff
// with zero delays. Observe the production retryer and the actual HTTP attempts.
func TestAWSRetryBackoff_RequestsWaitForSDKDelay(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var sent []time.Time
			admissions := 0
			client := defaultRetryTestClient(t, func(context.Context) error {
				admissions++ // No pacing: the SDK alone must supply the backoff.
				return nil
			}, func(req *http.Request) (*http.Response, error) {
				sent = append(sent, time.Now())
				assert.Equal(t, len(sent), admissions)
				return retryTestResponse(req, status), nil
			})
			retryer := observeDefaultRetryer(t, client)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			_, err := client.GetFunction(ctx, &lambda.GetFunctionInput{FunctionName: aws.String("example")}, func(o *lambda.Options) {
				o.Retryer = retryer
			})
			var exhausted *retry.MaxAttemptsError
			require.ErrorAs(t, err, &exhausted)
			require.Len(t, sent, 3)
			require.Equal(t, []int{1, 2}, retryer.attempts)
			require.Len(t, retryer.delays, 2)
			for i, delay := range retryer.delays {
				// Full jitter need not increase monotonically. These are loose
				// ceilings: under Retry Behavior 2.1 the window is
				// base * 2^i, with base 1s for a throttle and 50ms otherwise.
				assert.Positive(t, delay)
				assert.LessOrEqual(t, delay, time.Second*time.Duration(1<<(i+1)))
				elapsed := sent[i+1].Sub(sent[i])
				assert.GreaterOrEqual(t, elapsed+time.Millisecond, delay)
				t.Logf("retry %d: SDK delay=%s, actual attempt gap=%s", i+1, delay, elapsed)
			}
		})
	}
}

// The cap bounds the exponential term, and jitter is applied after it, so one
// delay is uniform over [0, 20s] rather than equal to 20s. Asserting the
// ceiling alone would also pass if the cap were ten seconds, so this samples
// enough draws that the maximum has to land near 20s: 500 draws miss 19s with
// probability 0.95^500, about one in 10^11.
func TestAWSRetryBackoff_CappedAtTwentySeconds(t *testing.T) {
	const (
		draws   = 500
		ceiling = 20 * time.Second
	)
	client := defaultRetryTestClient(t, nil, func(*http.Request) (*http.Response, error) {
		t.Fatal("delay calculation must not send requests")
		return nil, nil
	})
	retryer := observeDefaultRetryer(t, client)

	var highest time.Duration
	for range draws {
		// Attempt 30 is far past the point where the exponential term
		// saturates: uncapped it would be 2^29 seconds, about 17 years.
		delay, err := retryer.RetryDelay(30, nil)
		require.NoError(t, err)
		require.GreaterOrEqual(t, delay, time.Duration(0))
		require.LessOrEqual(t, delay, ceiling)
		highest = max(highest, delay)
	}
	assert.Greater(t, highest, ceiling-time.Second,
		"largest of %d delays was %s; the cap looks lower than %s", draws, highest, ceiling)
}

func TestAWSRetryBackoff_CancellationStopsRetries(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attempts := 0
	client := defaultRetryTestClient(t, nil, func(req *http.Request) (*http.Response, error) {
		attempts++
		return retryTestResponse(req, http.StatusInternalServerError), nil
	})
	retryer := observeDefaultRetryer(t, client)
	retryer.cancel = cancel // Cancel after the SDK chooses its delay, before sleeping.
	_, err := client.GetFunction(ctx, &lambda.GetFunctionInput{FunctionName: aws.String("example")}, func(o *lambda.Options) {
		o.Retryer = retryer
	})
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, attempts)
	assert.Len(t, retryer.delays, 1)
}

func TestAWSRetryBackoff_AccessDeniedIsNotRetried(t *testing.T) {
	attempts := 0
	client := defaultRetryTestClient(t, nil, func(req *http.Request) (*http.Response, error) {
		attempts++
		return retryTestResponse(req, http.StatusForbidden), nil
	})
	_, err := client.GetFunction(context.Background(), &lambda.GetFunctionInput{FunctionName: aws.String("example")})
	require.Error(t, err)
	assert.Equal(t, 1, attempts)
}

func defaultRetryTestClient(t *testing.T, hook func(context.Context) error, send admissionHTTPClient) *lambda.Client {
	t.Helper()
	t.Setenv("AWS_MAX_ATTEMPTS", "")
	t.Setenv("AWS_NEW_RETRIES_2026", "false")
	cfg, err := NewAWSConfig(AWSConfigInput{
		Region:        "us-east-1",
		BeforeRequest: hook,
		LoadOptionFns: []func(*config.LoadOptions) error{
			config.WithSharedConfigFiles([]string{}),
			config.WithSharedCredentialsFiles([]string{}),
			config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("test", "test", "")),
			config.WithHTTPClient(send),
		},
	})
	require.NoError(t, err)
	assert.Equal(t, aws.RetryModeAdaptive, cfg.RetryMode)
	return lambda.NewFromConfig(cfg)
}

func observeDefaultRetryer(t *testing.T, client *lambda.Client) *observedRetryer {
	t.Helper()
	r := client.Options().Retryer
	require.IsType(t, &retry.AdaptiveMode{}, r)
	assert.Equal(t, 3, r.MaxAttempts())
	return &observedRetryer{RetryerV2: r.(aws.RetryerV2)}
}

type observedRetryer struct {
	aws.RetryerV2
	attempts []int
	delays   []time.Duration
	cancel   context.CancelFunc
}

func (r *observedRetryer) RetryDelay(attempt int, err error) (time.Duration, error) {
	delay, delayErr := r.RetryerV2.RetryDelay(attempt, err)
	r.attempts = append(r.attempts, attempt)
	r.delays = append(r.delays, delay)
	if r.cancel != nil {
		r.cancel()
	}
	return delay, delayErr
}

func retryTestResponse(req *http.Request, status int) *http.Response {
	header := http.Header{}
	switch status {
	case http.StatusTooManyRequests:
		header.Set("X-Amzn-Errortype", "TooManyRequestsException")
	case http.StatusForbidden:
		header.Set("X-Amzn-Errortype", "AccessDeniedException")
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(`{"message":"test failure"}`)), Request: req}
}
