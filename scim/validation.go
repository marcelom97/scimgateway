package scim

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// Validator validates SCIM resources
type Validator struct{}

// NewValidator creates a new validator
func NewValidator() *Validator {
	return &Validator{}
}

// ValidateUser validates a User resource
func (v *Validator) ValidateUser(user *User) error {
	if user == nil {
		return ErrInvalidValue("user cannot be nil")
	}

	// userName is required. RFC 7643 places no character rule on it: e-mail
	// addresses with "+", apostrophes, spaces, non-ASCII names and Microsoft
	// Entra ID guest UPNs ("#EXT#") are all valid.
	if strings.TrimSpace(user.UserName) == "" {
		return ErrInvalidValue("userName is required")
	}
	if strings.IndexFunc(user.UserName, unicode.IsControl) >= 0 {
		return ErrInvalidValue("userName cannot contain control characters")
	}

	// Validate schemas
	if len(user.Schemas) == 0 {
		user.Schemas = []string{SchemaUser}
	}

	return nil
}

// ValidateGroup validates a Group resource
func (v *Validator) ValidateGroup(group *Group) error {
	if group == nil {
		return ErrInvalidValue("group cannot be nil")
	}

	// displayName is required
	if strings.TrimSpace(group.DisplayName) == "" {
		return ErrInvalidValue("displayName is required")
	}

	// Validate schemas
	if len(group.Schemas) == 0 {
		group.Schemas = []string{SchemaGroup}
	}

	return nil
}

// ValidatePatchOp validates a PATCH operation
func (v *Validator) ValidatePatchOp(patch *PatchOp) error {
	if patch == nil {
		return ErrInvalidSyntax("patch operation cannot be nil")
	}

	// Validate schemas
	validSchema := slices.Contains(patch.Schemas, SchemaPatchOp)
	if !validSchema {
		return ErrInvalidValue(fmt.Sprintf("invalid schema, expected %s", SchemaPatchOp))
	}

	// Validate operations
	if len(patch.Operations) == 0 {
		return ErrInvalidValue("at least one operation is required")
	}

	for i, op := range patch.Operations {
		if err := v.validatePatchOperation(op); err != nil {
			return fmt.Errorf("operation %d: %w", i, err)
		}
	}

	return nil
}

// validatePatchOperation validates a single patch operation
func (v *Validator) validatePatchOperation(op PatchOperation) error {
	// Validate op
	opLower := strings.ToLower(op.Op)
	if opLower != "add" && opLower != "remove" && opLower != "replace" {
		return ErrInvalidValue(fmt.Sprintf("invalid op: %s", op.Op))
	}

	// Remove requires a path
	if opLower == "remove" && op.Path == "" {
		return ErrNoTarget("path is required for remove operation")
	}

	// Add requires a value (RFC 7644 section 3.5.2.1), and so does replace
	// without a path (section 3.5.2.3). A replace with a path and a null value
	// unassigns the attribute (RFC 7643 section 2.5).
	if (opLower == "add" && op.Value == nil) || (opLower == "replace" && op.Value == nil && op.Path == "") {
		return ErrInvalidValue(fmt.Sprintf("value is required for %s operation", op.Op))
	}

	return nil
}

// SanitizeInput sanitizes user input to prevent injection attacks
//
// Deprecated: the gateway does not use it, and stripping characters does not
// prevent injection; use parameterised queries in plugins. It will be removed
// in v2.
func SanitizeInput(input string) string {
	// Remove null bytes
	input = strings.ReplaceAll(input, "\x00", "")

	// Trim whitespace
	input = strings.TrimSpace(input)

	return input
}

// ValidateQueryParams validates query parameters
//
// Deprecated: the gateway does not use it, and its fixed limits ignore Limits;
// the server normalises query parameters itself. It will be removed in v2.
func ValidateQueryParams(params *QueryParams) error {
	// Validate startIndex
	if params.StartIndex < 1 {
		params.StartIndex = 1
	}

	// Validate count
	if params.Count < 1 {
		params.Count = 100
	}
	if params.Count > 1000 {
		params.Count = 1000 // Max limit
	}

	// Validate sortOrder
	if params.SortOrder != "" {
		sortOrder := strings.ToLower(params.SortOrder)
		if sortOrder != "ascending" && sortOrder != "descending" {
			return ErrInvalidValue(fmt.Sprintf("invalid sortOrder: %s", params.SortOrder))
		}
		params.SortOrder = sortOrder
	}

	return nil
}
