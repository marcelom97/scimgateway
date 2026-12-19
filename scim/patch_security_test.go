package scim

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func patchSecurityUser() *User {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return &User{
		ID:          "user-1",
		Schemas:     []string{SchemaUser},
		UserName:    "first.last@example.com",
		DisplayName: "First Last",
		Meta:        &Meta{ResourceType: "User", Created: &now, LastModified: &now},
		Emails: []Email{
			{Value: "first.last@example.com", Type: "work", Primary: true},
			{Value: "home@example.com", Type: "home"},
		},
	}
}

func applyPatchOp(t *testing.T, resource any, op PatchOperation) (err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("%s %q panicked: %v", op.Op, op.Path, r)
		}
	}()
	return NewPatchProcessor().ApplyPatch(resource, &PatchOp{Operations: []PatchOperation{op}})
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func wantSCIMError(t *testing.T, err error, scimType string) {
	t.Helper()
	var scimErr *SCIMError
	if !errors.As(err, &scimErr) {
		t.Fatalf("got error %v (%T), want *SCIMError with scimType %q", err, err, scimType)
	}
	if scimErr.Status != 400 || scimErr.ScimType != scimType {
		t.Errorf("got status %d scimType %q, want 400 %q", scimErr.Status, scimErr.ScimType, scimType)
	}
}

// The path was split on every dot, including the dots inside the quoted filter
// value, and the resulting fragment was sliced with a closing index of -1.
func TestPatchPathWithDotInsideFilterValue(t *testing.T) {
	user := patchSecurityUser()
	err := applyPatchOp(t, user, PatchOperation{
		Op:    "replace",
		Path:  `emails[value eq "first.last@example.com"].type`,
		Value: "other",
	})
	if err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
	if user.Emails[0].Type != "other" {
		t.Errorf("emails[0].type = %q, want %q", user.Emails[0].Type, "other")
	}
}

// Malformed paths must be rejected and leave the resource as it was. Before,
// some panicked and an unparseable or compound filter was dropped, so remove
// cleared every value of the attribute.
func TestPatchMalformedPathIsRejected(t *testing.T) {
	cases := []struct {
		op       string
		path     string
		scimType string
	}{
		{"remove", `emails[type eq "work"`, ScimTypeInvalidPath},
		{"remove", `emails[type eq "work"]]`, ScimTypeInvalidPath},
		{"remove", `emails[type eq "work"]x`, ScimTypeInvalidPath},
		{"remove", `[type eq "work"]`, ScimTypeInvalidPath},
		{"remove", `emails..value`, ScimTypeInvalidPath},
		{"remove", `emails[]`, ScimTypeInvalidFilter},
		{"remove", `emails[type eq]`, ScimTypeInvalidFilter},
		{"remove", `emails[type eq "work" and primary eq true]`, ScimTypeInvalidFilter},
		{"remove", `emails[value eq "home@example.com" or value eq "x"]`, ScimTypeInvalidFilter},
		{"remove", `userName[value eq "x"]`, ScimTypeInvalidPath},
		{"replace", `emails[type eq "work"`, ScimTypeInvalidPath},
		{"replace", `userName[value eq "x"]`, ScimTypeInvalidPath},
		{"add", `emails[type eq "work" or type eq "home"].value`, ScimTypeInvalidFilter},
	}

	for _, tc := range cases {
		t.Run(tc.op+" "+tc.path, func(t *testing.T) {
			user := patchSecurityUser()
			before := mustJSON(t, user)

			err := applyPatchOp(t, user, PatchOperation{Op: tc.op, Path: tc.path, Value: "x"})
			wantSCIMError(t, err, tc.scimType)

			if after := mustJSON(t, user); after != before {
				t.Errorf("resource changed:\nbefore %s\nafter  %s", before, after)
			}
		})
	}
}

// Paths that navigate into a slice or a string must not panic
func TestPatchPathIntoNonStructDoesNotPanic(t *testing.T) {
	for _, op := range []string{"add", "replace", "remove"} {
		for _, path := range []string{"emails.value", "userName.foo", "name.givenName.x"} {
			user := patchSecurityUser()
			err := applyPatchOp(t, user, PatchOperation{Op: op, Path: path, Value: "x"})
			var scimErr *SCIMError
			if err != nil && !errors.As(err, &scimErr) {
				t.Errorf("%s %q: got non-SCIM error %v", op, path, err)
			}
		}
	}
}

// RFC 7643 section 3.1: id and meta are readOnly. A client could replace the id,
// which made the SQL example plugins overwrite another user's row, or remove meta,
// which made every reference plugin dereference nil on the next write.
func TestPatchReadOnlyAttributesAreRejected(t *testing.T) {
	cases := []PatchOperation{
		{Op: "replace", Path: "id", Value: "user-2"},
		{Op: "add", Path: "id", Value: "user-2"},
		{Op: "remove", Path: "id"},
		{Op: "remove", Path: "meta"},
		{Op: "replace", Path: "meta", Value: map[string]any{}},
		{Op: "replace", Path: "meta.lastModified", Value: "2000-01-01T00:00:00Z"},
		{Op: "Replace", Path: "ID", Value: "user-2"},
	}

	for _, op := range cases {
		t.Run(op.Op+" "+op.Path, func(t *testing.T) {
			user := patchSecurityUser()
			before := mustJSON(t, user)

			wantSCIMError(t, applyPatchOp(t, user, op), ScimTypeMutability)

			if after := mustJSON(t, user); after != before {
				t.Errorf("resource changed:\nbefore %s\nafter  %s", before, after)
			}
		})
	}

	group := &Group{ID: "group-1", DisplayName: "Admins"}
	wantSCIMError(t, applyPatchOp(t, group, PatchOperation{Op: "replace", Path: "id", Value: "x"}), ScimTypeMutability)
}

// Without a path the value is a set of attributes. Okta sends the id along with
// the attributes it changes, so read-only attributes are ignored, not rejected.
func TestPatchWithoutPathIgnoresReadOnlyAttributes(t *testing.T) {
	for _, op := range []string{"add", "replace"} {
		t.Run(op, func(t *testing.T) {
			user := patchSecurityUser()
			err := applyPatchOp(t, user, PatchOperation{Op: op, Value: map[string]any{
				"id":          "user-2",
				"meta":        nil,
				"displayName": "New Name",
			}})
			if err != nil {
				t.Fatalf("got %v, want nil", err)
			}
			if user.ID != "user-1" {
				t.Errorf("id = %q, want unchanged %q", user.ID, "user-1")
			}
			if user.Meta == nil {
				t.Error("meta was removed")
			}
			if user.DisplayName != "New Name" {
				t.Errorf("displayName = %q, want %q", user.DisplayName, "New Name")
			}
		})
	}
}

// A value of the wrong type is the client's mistake: 400 invalidValue, not a
// plain error that the server reported as 404 with the decoder's message.
func TestPatchWrongValueTypeIsInvalidValue(t *testing.T) {
	cases := []PatchOperation{
		{Op: "replace", Path: "active", Value: "False"},
		{Op: "replace", Path: "name", Value: "not-an-object"},
		{Op: "add", Path: "emails", Value: 42},
		{Op: "replace", Value: "not-an-object"},
		{Op: "replace", Value: map[string]any{"active": "nope"}},
	}
	for _, op := range cases {
		t.Run(op.Op+" "+op.Path, func(t *testing.T) {
			wantSCIMError(t, applyPatchOp(t, patchSecurityUser(), op), ScimTypeInvalidValue)
		})
	}
}
