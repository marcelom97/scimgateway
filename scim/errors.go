package scim

import (
	"errors"
	"fmt"
	"time"
)

// The errors of the store contract. The gateway chooses the response with
// errors.Is, so a store may wrap them:
//
//	return nil, fmt.Errorf("user %s: %w", id, scim.ErrNotFound)
//
// There is one rule and no fallback per endpoint: an error that is none of
// these is answered 500 with a fixed body, on every endpoint and in bulk,
// and logged. A connection refused is never "the user does not exist".
//
// Which one for a backend that is down? ErrUnavailable when trying again
// later can help and the client should be told so (503, with Retry-After
// when the store knows when); a plain error for anything else (500).
// ErrNotFound only when the store knows the resource is not there.
var (
	// ErrNotFound: no resource has this id. 404. A store never reports a
	// missing resource as a nil resource without an error.
	ErrNotFound = errors.New("scim: resource not found")
	// ErrUniqueness: the write would break a uniqueness rule. 409 uniqueness.
	ErrUniqueness = errors.New("scim: uniqueness violated")
	// ErrVersionMismatch: the stored version is not the expected one. A
	// write that returns it has changed nothing and caused nothing: no
	// partial write, no upstream call that changed state, no audit event of
	// a change. The gateway answers 412 when the client set the
	// precondition; when it set it for its own read-modify-write, it reads
	// again and retries, which is only correct if the failed write left no
	// trace.
	ErrVersionMismatch = errors.New("scim: version mismatch")
	// ErrInvalidFilter: the store cannot evaluate this filter. 400
	// invalidFilter, which RFC 7644 section 3.4.2.2 allows.
	ErrInvalidFilter = errors.New("scim: filter not valid or not supported")
	// ErrInvalidValue: the store refuses a value, or cannot sort by the
	// attribute that was asked for. 400 invalidValue.
	ErrInvalidValue = errors.New("scim: invalid value")
	// ErrTooMany: the query would read more than the store is willing to.
	// 400 tooMany.
	ErrTooMany = errors.New("scim: too many results")
	// ErrForbidden: this caller may not do this. 403. It is the same value
	// as auth.ErrForbidden, so an authenticator, a resolver and a store all
	// say "forbidden" with one error.
	ErrForbidden = errors.New("scim: forbidden")
	// ErrNotSupported: the store does not do this at all, such as a write to
	// a read-only directory. 501.
	ErrNotSupported = errors.New("scim: not supported")
	// ErrRateLimited: try again later. 429, with Retry-After when known.
	ErrRateLimited = errors.New("scim: rate limited")
	// ErrUnavailable: the backend cannot be reached. 503, with Retry-After
	// when known.
	ErrUnavailable = errors.New("scim: backend unavailable")
)

// ErrInvalidPath is what [ParsePath] returns. A store does not return it:
// it is one of the errors only the gateway produces, with noTarget,
// mutability, invalidSyntax and the limits, which live with the engine.
var ErrInvalidPath = errors.New("scim: invalid path")

// Error adds to one of the errors above what the gateway can use: a detail
// for the client, a time to retry after, and the cause.
//
// Kind alone decides the response. Err is for the log: it is not part of
// the error chain, so a cause that happens to wrap ErrNotFound cannot turn
// "the backend is unavailable" into "the user does not exist".
type Error struct {
	Kind       error         // one of the errors above
	Detail     string        // the only text of an error that reaches a client
	RetryAfter time.Duration // sent as Retry-After with ErrRateLimited and ErrUnavailable
	Err        error         // the cause; logged, never sent, never matched by errors.Is
}

func (e *Error) Error() string {
	s := "scim: an error without a kind"
	if e.Kind != nil {
		s = e.Kind.Error()
	}
	if e.Detail != "" {
		s += ": " + e.Detail
	}
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

// Unwrap returns the kind, and only the kind.
func (e *Error) Unwrap() error { return e.Kind }

// Errorf returns kind with a detail for the client.
func Errorf(kind error, format string, args ...any) *Error {
	return &Error{Kind: kind, Detail: fmt.Sprintf(format, args...)}
}

// RetryAfter returns ErrRateLimited or ErrUnavailable with the time after
// which the client may try again and the cause, which is only logged.
func RetryAfter(kind error, after time.Duration, cause error) *Error {
	return &Error{Kind: kind, RetryAfter: after, Err: cause}
}
