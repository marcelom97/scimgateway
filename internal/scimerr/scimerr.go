// Package scimerr holds the errors only the gateway produces and the one
// function that turns any error into a response. The HTTP handlers and the
// bulk processor both call Classify, so an operation cannot answer one
// status over HTTP and another in bulk.
//
// It imports no net/http: the service layer uses it, and nothing below the
// server may know HTTP.
package scimerr

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/marcelom97/scimgateway/v2/scim"
)

// Errors the engine produces. A store has no use for them, which is why
// they are not in package scim.
var (
	ErrInvalidSyntax = errors.New("scim: invalid syntax")             // 400 invalidSyntax
	ErrNoTarget      = errors.New("scim: no target")                  // 400 noTarget
	ErrMutability    = errors.New("scim: attribute is not writable")  // 400 mutability
	ErrTooLarge      = errors.New("scim: request too large")          // 413
	ErrReference     = errors.New("scim: unresolved bulkId")          // 409, RFC 7644 section 3.7.2
	ErrSlowBody      = errors.New("scim: request body took too long") // 408
	// ErrUnauthenticated is auth.ErrUnauthenticated, for code that may not
	// import auth
	ErrUnauthenticated = errors.New("auth: unauthenticated")
	// ErrContention: the gateway's own read-modify-write kept losing to
	// writers outside this process until Limits.WriteContentionTimeout ran out. 429
	// with Retry-After, the one status for "try again" that a client is
	// documented to honour (Okta); never 412, which belongs to a
	// precondition the client set (RFC 9110 section 15.5.13), and not a 5xx,
	// which clients and dashboards count as an outage.
	ErrContention = errors.New("scim: resource is being changed by other requests")
	// ErrContract: a store broke its contract, for example by returning a
	// resource without meta.version to a write. 500, and logged as a bug of
	// the backend.
	ErrContract = errors.New("scim: backend contract violation")
)

// Response is what a client is told about an error.
type Response struct {
	Status     int
	ScimType   string
	Detail     string
	RetryAfter time.Duration
}

// The table is ordered. When an error matches several kinds, which only a
// store that joins sentinels can cause, the first row wins: failures of the
// backend first, "the resource is not there" last. Goal 1 of the design is
// that a backend failure is never read as "not found"; this order is where
// that holds for an ambiguous error.
var table = []struct {
	kind     error
	status   int
	scimType string
	detail   string
}{
	{ErrContract, 500, "", "Internal server error"},
	{scim.ErrUnavailable, 503, "", "The service is unavailable"},
	{scim.ErrRateLimited, 429, "", "Too many requests"},
	{ErrContention, 429, "", "The resource is being changed; try again"},
	{ErrUnauthenticated, 401, "", "Authentication required"},
	{scim.ErrForbidden, 403, "", "Forbidden"},
	{scim.ErrNotSupported, 501, "", "Not supported"},
	{ErrTooLarge, 413, "", "The request is too large"},
	{ErrSlowBody, 408, "", "The request body took too long to arrive"},
	{scim.ErrVersionMismatch, 412, "", "The resource has changed"},
	{ErrReference, 409, "", "A bulkId names no resource"},
	{scim.ErrUniqueness, 409, "uniqueness", "A resource with this value already exists"},
	{scim.ErrInvalidFilter, 400, "invalidFilter", "The filter is not valid or not supported"},
	{scim.ErrInvalidPath, 400, "invalidPath", "The path is not valid"},
	{scim.ErrInvalidValue, 400, "invalidValue", "A value is not valid"},
	{scim.ErrTooMany, 400, "tooMany", "The query matches too many resources"},
	{ErrInvalidSyntax, 400, "invalidSyntax", "The request is not valid"},
	{ErrNoTarget, 400, "noTarget", "The path matches no value"},
	{ErrMutability, 400, "mutability", "The attribute cannot be changed"},
	{scim.ErrNotFound, 404, "", "Resource not found"},
}

// Refusals are the kinds an authenticator can answer with besides 401. Of
// several authenticators, the one whose kind comes first here is answered.
var Refusals = []error{scim.ErrForbidden, scim.ErrUnavailable, scim.ErrRateLimited}

// Is reports whether an error is of a kind, and of none that comes before it
// in the table. Code that acts on what a store returned asks this and not
// errors.Is, which would find "not found" in an outage that mentions it.
func Is(err, kind error) bool {
	i, _ := find(err)
	return i >= 0 && table[i].kind == kind
}

// find returns the row of the table for an error, or -1. The kind is the
// Kind of the outermost *scim.Error in the chain, or else the first row that
// errors.Is matches. The cause inside a *scim.Error is never consulted.
func find(err error) (int, *scim.Error) {
	var typed *scim.Error
	kind := err
	if errors.As(err, &typed) {
		kind = typed.Kind
	}
	for i, row := range table {
		if errors.Is(kind, row.kind) {
			return i, typed
		}
	}
	return -1, typed
}

// Classify is the one rule: the status and scimType come from the kind of
// the error. Anything without a known kind, including a context deadline,
// is a 500 with a fixed body. Only the Detail of a *scim.Error reaches the
// client; the text of the error itself never does.
func Classify(err error) Response {
	if i, typed := find(err); i >= 0 {
		row := table[i]
		r := Response{Status: row.status, ScimType: row.scimType, Detail: row.detail}
		if typed != nil {
			if typed.Detail != "" {
				r.Detail = typed.Detail
			}
			if row.status == 429 || row.status == 503 {
				r.RetryAfter = typed.RetryAfter
			}
		}
		if row.kind == ErrContention {
			r.RetryAfter = time.Second
		}
		return r
	}
	return Response{Status: 500, Detail: "Internal server error"}
}

// Internal reports whether an error is the backend's or the gateway's
// fault and should be logged at error level with its text. A request the
// client gave up on is neither.
func Internal(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	s := Classify(err).Status
	return s >= 500 && s != 501
}

// Contract returns a contract violation of a backend. The text is logged;
// the client sees a fixed 500.
func Contract(format string, args ...any) error {
	return &scim.Error{Kind: ErrContract, Err: fmt.Errorf(format, args...)}
}
