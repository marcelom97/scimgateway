package scim

import (
	"fmt"
	"net/http"
)

// SCIM error types as defined in RFC 7644
const (
	ScimTypeInvalidFilter = "invalidFilter"
	ScimTypeInvalidPath   = "invalidPath"
	ScimTypeInvalidSyntax = "invalidSyntax"
	ScimTypeInvalidValue  = "invalidValue"
	ScimTypeInvalidVers   = "invalidVers"
	ScimTypeMutability    = "mutability"
	ScimTypeNoTarget      = "noTarget"
	ScimTypeSensitive     = "sensitive"
	ScimTypeTooMany       = "tooMany"
	ScimTypeUniqueness    = "uniqueness"
)

// SCIMError represents a SCIM error
type SCIMError struct {
	Status   int
	Detail   string
	ScimType string
}

// Error implements the error interface
func (e *SCIMError) Error() string {
	return e.Detail
}

// Is reports whether target is a *SCIMError with the same status and, when
// the target has one, the same scimType. errors.Is(err, scim.ErrNotFound("",
// "")) therefore matches any not-found error, also when wrapped, and
// errors.Is(err, scim.ErrUniqueness("")) any 409 uniqueness error.
func (e *SCIMError) Is(target error) bool {
	t, ok := target.(*SCIMError)
	return ok && e != nil && t != nil && e.Status == t.Status &&
		(t.ScimType == "" || e.ScimType == t.ScimType)
}

// IsNotFound reports whether err, or an error it wraps, is a SCIM error with
// status 404
func IsNotFound(err error) bool {
	scimErr, ok := asSCIMError(err)
	return ok && scimErr.Status == http.StatusNotFound
}

// IsUniqueness reports whether err, or an error it wraps, is a SCIM error
// with status 409 and scimType uniqueness
func IsUniqueness(err error) bool {
	scimErr, ok := asSCIMError(err)
	return ok && scimErr.Status == http.StatusConflict && scimErr.ScimType == ScimTypeUniqueness
}

// NewSCIMError creates a new SCIM error
func NewSCIMError(status int, detail, scimType string) *SCIMError {
	return &SCIMError{
		Status:   status,
		Detail:   detail,
		ScimType: scimType,
	}
}

// Common SCIM errors
var (
	ErrInvalidFilter = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusBadRequest, detail, ScimTypeInvalidFilter)
	}

	ErrInvalidPath = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusBadRequest, detail, ScimTypeInvalidPath)
	}

	ErrInvalidSyntax = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusBadRequest, detail, ScimTypeInvalidSyntax)
	}

	ErrInvalidValue = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusBadRequest, detail, ScimTypeInvalidValue)
	}

	// ErrInvalidVersion is a 400 with scimType invalidVers.
	//
	// Deprecated: a version that does not match If-Match is 412 Precondition
	// Failed, which the gateway sends itself; use
	// NewSCIMError(http.StatusPreconditionFailed, detail, "") for it.
	// ErrInvalidVersion will be removed in v2.
	ErrInvalidVersion = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusBadRequest, detail, ScimTypeInvalidVers)
	}

	ErrMutability = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusBadRequest, detail, ScimTypeMutability)
	}

	ErrNoTarget = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusBadRequest, detail, ScimTypeNoTarget)
	}

	ErrSensitive = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusBadRequest, detail, ScimTypeSensitive)
	}

	ErrTooMany = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusBadRequest, detail, ScimTypeTooMany)
	}

	ErrUniqueness = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusConflict, detail, ScimTypeUniqueness)
	}

	ErrNotFound = func(resourceType, id string) *SCIMError {
		return NewSCIMError(http.StatusNotFound, fmt.Sprintf("%s %s not found", resourceType, id), "")
	}

	ErrUnauthorized = func() *SCIMError {
		return NewSCIMError(http.StatusUnauthorized, "Unauthorized", "")
	}

	ErrForbidden = func() *SCIMError {
		return NewSCIMError(http.StatusForbidden, "Forbidden", "")
	}

	ErrMethodNotAllowed = func(method string) *SCIMError {
		return NewSCIMError(http.StatusMethodNotAllowed, fmt.Sprintf("Method %s not allowed", method), "")
	}

	ErrConflict = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusConflict, detail, "")
	}

	ErrInternalServer = func(detail string) *SCIMError {
		return NewSCIMError(http.StatusInternalServerError, detail, "")
	}

	ErrNotImplemented = func(feature string) *SCIMError {
		return NewSCIMError(http.StatusNotImplemented, fmt.Sprintf("%s not implemented", feature), "")
	}
)

// WriteSCIMError writes a SCIM error response
func (h *Handler) WriteSCIMError(w http.ResponseWriter, err *SCIMError) {
	// A nil error or one without an error status is a bug in the code that
	// built it; WriteHeader would panic on an invalid status
	if err == nil || err.Status < 400 || err.Status > 599 {
		h.WriteError(w, http.StatusInternalServerError, http.StatusText(http.StatusInternalServerError), "")
		return
	}
	h.WriteError(w, err.Status, err.Detail, err.ScimType)
}
