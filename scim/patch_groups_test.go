package scim

import (
	"errors"
	"testing"
)

// groups is read-only (RFC 7643 section 4.1.2): membership is set on
// groups. POST and PUT ignored it, but PATCH wrote it.
func TestPatchCannotWriteUserGroups(t *testing.T) {
	newUser := func() *User {
		return &User{ID: "1", UserName: "alice", Groups: []GroupRef{{Value: "g1"}}}
	}
	for _, op := range []PatchOperation{
		{Op: "add", Path: "groups", Value: []any{map[string]any{"value": "g2"}}},
		{Op: "replace", Path: "groups", Value: []any{}},
		{Op: "remove", Path: "groups"},
		{Op: "remove", Path: `groups[value eq "g1"]`},
		{Op: "replace", Path: SchemaUser + ":groups", Value: []any{}},
	} {
		user := newUser()
		err := NewPatchProcessor().ApplyPatch(user, &PatchOp{Operations: []PatchOperation{op}})
		var scimErr *SCIMError
		if !errors.As(err, &scimErr) || scimErr.ScimType != "mutability" {
			t.Errorf("%s %s: err %v, want mutability", op.Op, op.Path, err)
		}
		if len(user.Groups) != 1 || user.Groups[0].Value != "g1" {
			t.Errorf("%s %s: groups = %v", op.Op, op.Path, user.Groups)
		}
	}

	// In a value without a path, groups is ignored, as id is
	user := newUser()
	err := NewPatchProcessor().ApplyPatch(user, &PatchOp{Operations: []PatchOperation{
		{Op: "replace", Value: map[string]any{"displayName": "Alice", "groups": []any{}}},
	}})
	if err != nil || user.DisplayName != "Alice" || len(user.Groups) != 1 {
		t.Errorf("value with groups: err %v, displayName %q, groups %v", err, user.DisplayName, user.Groups)
	}
}
