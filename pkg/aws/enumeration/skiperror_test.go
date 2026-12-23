package enumeration

import (
	"errors"
	"fmt"
	"testing"

	smithy "github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
)

// fakeAPIError implements smithy.APIError for tests.
type fakeAPIError struct {
	code string
	msg  string
}

func (e *fakeAPIError) Error() string                 { return fmt.Sprintf("%s: %s", e.code, e.msg) }
func (e *fakeAPIError) ErrorCode() string             { return e.code }
func (e *fakeAPIError) ErrorMessage() string          { return e.msg }
func (e *fakeAPIError) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

func TestIsSkippableAWSError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},

		// All smithy-coded AWS errors are skippable (except fatal ones).
		{"AccessDenied", &fakeAPIError{code: "AccessDenied"}, true},
		{"AccessDeniedException", &fakeAPIError{code: "AccessDeniedException"}, true},
		{"UnauthorizedOperation", &fakeAPIError{code: "UnauthorizedOperation"}, true},
		{"AuthFailure", &fakeAPIError{code: "AuthFailure"}, true},
		{"OptInRequired", &fakeAPIError{code: "OptInRequired"}, true},
		{"InvalidClientTokenId", &fakeAPIError{code: "InvalidClientTokenId"}, false},
		{"UnrecognizedClientException", &fakeAPIError{code: "UnrecognizedClientException"}, true},
		{"TypeNotFoundException", &fakeAPIError{code: "TypeNotFoundException"}, true},
		{"UnsupportedActionException", &fakeAPIError{code: "UnsupportedActionException"}, true},
		{"ThrottlingException", &fakeAPIError{code: "ThrottlingException"}, true},
		{"GeneralServiceException", &fakeAPIError{code: "GeneralServiceException", msg: "wrapping AccessDeniedException"}, true},
		{"ValidationException", &fakeAPIError{code: "ValidationException"}, true},

		// Wrapped smithy errors are also skippable.
		{"wrapped AccessDenied", fmt.Errorf("list amplify apps: %w", &fakeAPIError{code: "AccessDeniedException"}), true},

		// Fatal credential errors must NOT be skipped.
		{"ExpiredToken", &fakeAPIError{code: "ExpiredToken"}, false},
		{"ExpiredTokenException", &fakeAPIError{code: "ExpiredTokenException"}, false},
		{"RequestExpired", &fakeAPIError{code: "RequestExpired"}, false},
		{"SignatureDoesNotMatch", &fakeAPIError{code: "SignatureDoesNotMatch"}, false},
		{"IncompleteSignature", &fakeAPIError{code: "IncompleteSignature"}, false},
		{"MissingAuthenticationToken", &fakeAPIError{code: "MissingAuthenticationToken"}, false},

		// Region-unsupported (DNS).
		{"region unsupported - amazonaws no such host", errors.New("dial tcp: lookup amplify.eu-south-1.amazonaws.com: no such host"), true},
		{"region unsupported - resolve endpoint", errors.New("could not resolve endpoint"), true},
		{"region unsupported - EndpointNotFound", errors.New("EndpointNotFound for service in region"), true},

		// Non-smithy, non-DNS errors are not skippable.
		{"plain unrelated error", errors.New("network connection refused"), false},
		{"transient DNS - bare no such host", errors.New("dial tcp: lookup internal-proxy.corp.example.com: no such host"), false},
		{"transient DNS - no such host no domain", errors.New("no such host"), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, IsSkippableAWSError(tc.err))
		})
	}
}

func TestSkipReason(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"smithy code", &fakeAPIError{code: "AccessDeniedException"}, "AccessDeniedException"},
		{"wrapped smithy code", fmt.Errorf("ctx: %w", &fakeAPIError{code: "OptInRequired"}), "OptInRequired"},
		{"region unsupported", errors.New("dial tcp: lookup svc.us-west-2.amazonaws.com: no such host"), "RegionUnsupported"},
		{"unknown", errors.New("something else"), "Unknown"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SkipReason(tc.err))
		})
	}
}

// TestFatalErrorCodes_AllBlocked ensures every code in fatalErrorCodes
// is correctly blocked from being skipped.
func TestFatalErrorCodes_AllBlocked(t *testing.T) {
	for code := range fatalErrorCodes {
		t.Run(code, func(t *testing.T) {
			err := &fakeAPIError{code: code, msg: "test"}
			assert.False(t, IsSkippableAWSError(err), "fatal code %q must NOT be skippable", code)
		})
	}
}

// A denial or a missing resource is the same on every retry, so it must not
// count as an incomplete scan. Throttling and other transient failures would
// read differently on retry, so they must (LAB-9019).
func TestIsPermanentSkip(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"lambda SCP denial", &fakeAPIError{code: "AccessDeniedException"}, true},
		{"s3 denial", &fakeAPIError{code: "AccessDenied"}, true},
		{"ec2 denial", &fakeAPIError{code: "UnauthorizedOperation"}, true},
		{"sns denial", &fakeAPIError{code: "AuthorizationError"}, true},
		{"head bucket 403", &fakeAPIError{code: "Forbidden"}, true},
		{"wrapped denial", fmt.Errorf("get function: %w", &fakeAPIError{code: "AccessDeniedException"}), true},
		{"deleted resource", &fakeAPIError{code: "ResourceNotFoundException"}, true},
		{"deleted iam entity", &fakeAPIError{code: "NoSuchEntity"}, true},
		{"deleted bucket", &fakeAPIError{code: "NoSuchBucket"}, true},
		{"deleted parameter", &fakeAPIError{code: "ParameterNotFound"}, true},
		{"head bucket 404", &fakeAPIError{code: "NotFound"}, true},
		{"region not opted in", &fakeAPIError{code: "OptInRequired"}, true},
		{"region unsupported", errors.New("could not resolve endpoint"), true},
		// Some services use this for a rejected token, not a policy denial.
		{"unauthorized exception", &fakeAPIError{code: "UnauthorizedException"}, false},
		// A denied role assumption fails every call; it is a setup error, not a
		// resource the caller cannot read.
		{"assume role denied", &smithy.OperationError{ServiceID: "Lambda", OperationName: "GetFunction",
			Err: fmt.Errorf("failed to refresh cached credentials, %w", &smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole",
				Err: &fakeAPIError{code: "AccessDenied"}})}, false},
		{"throttling", &fakeAPIError{code: "ThrottlingException"}, false},
		{"cfn throttling", &fakeAPIError{code: "Throttling"}, false},
		{"ec2 throttling", &fakeAPIError{code: "RequestLimitExceeded"}, false},
		{"internal failure", &fakeAPIError{code: "InternalFailure"}, false},
		{"expired credentials", &fakeAPIError{code: "ExpiredToken"}, false},
		{"plain error", errors.New("boom"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, IsPermanentSkip(tt.err))
		})
	}
}
