package scim

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const patchSchema = `"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"]`

// groups is read-only for clients (RFC 7643 section 4.1.2): membership is
// set on groups. POST and PUT ignored it, but a client's PATCH wrote it.
func TestClientPatchCannotWriteUserGroups(t *testing.T) {
	mock := newMockPlugin()
	mock.users["1"] = &User{ID: "1", UserName: "alice", Groups: []GroupRef{{Value: "g1"}}}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	patch := func(ops string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("PATCH", "/test/Users/1", strings.NewReader(`{`+patchSchema+`,"Operations":[`+ops+`]}`)))
		return w
	}

	for _, op := range []string{
		`{"op":"add","path":"groups","value":[{"value":"g2"}]}`,
		`{"op":"replace","path":"groups","value":[]}`,
		`{"op":"remove","path":"groups"}`,
		`{"op":"remove","path":"groups[value eq \"g1\"]"}`,
		`{"op":"replace","path":"` + SchemaUser + `:groups","value":[]}`,
	} {
		if w := patch(op); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "mutability") {
			t.Errorf("%s: %d %s, want 400 mutability", op, w.Code, w.Body.String())
		}
		if groups := mock.users["1"].Groups; len(groups) != 1 || groups[0].Value != "g1" {
			t.Errorf("%s: groups = %v", op, groups)
		}
	}

	// In a value without a path, groups is ignored, as id is
	if w := patch(`{"op":"replace","value":{"displayName":"Alice","groups":[]}}`); w.Code != http.StatusOK {
		t.Errorf("value with groups: %d %s", w.Code, w.Body.String())
	}
	if u := mock.users["1"]; u.DisplayName != "Alice" || len(u.Groups) != 1 {
		t.Errorf("value with groups: displayName %q, groups %v", u.DisplayName, u.Groups)
	}
}

// A backend keeps a user's groups up to date with ApplyPatch, as before
// v1.3.1: the rule is for clients only
func TestApplyPatchStillWritesGroupsForBackends(t *testing.T) {
	user := &User{ID: "1", UserName: "alice"}
	err := NewPatchProcessor().ApplyPatch(user, &PatchOp{Operations: []PatchOperation{
		{Op: "add", Path: "groups", Value: []any{map[string]any{"value": "g1"}}},
	}})
	if err != nil || len(user.Groups) != 1 {
		t.Errorf("err %v, groups %v", err, user.Groups)
	}
	err = NewPatchProcessor().ApplyPatch(user, &PatchOp{Operations: []PatchOperation{
		{Op: "replace", Value: map[string]any{"groups": []any{map[string]any{"value": "g2"}}}},
	}})
	if err != nil || len(user.Groups) != 1 || user.Groups[0].Value != "g2" {
		t.Errorf("path-less: err %v, groups %v", err, user.Groups)
	}
}

// groups is not an attribute of a Group, and a PATCH on a group answers as
// it did before v1.3.1 rather than with mutability
func TestGroupPatchOnGroupsPathIsNotMutability(t *testing.T) {
	mock := newMockPlugin()
	mock.groups["g"] = &Group{ID: "g", DisplayName: "G"}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("PATCH", "/test/Groups/g", strings.NewReader(`{`+patchSchema+`,"Operations":[{"op":"remove","path":"groups"}]}`)))
	if strings.Contains(w.Body.String(), "mutability") {
		t.Errorf("group PATCH on groups: %d %s", w.Code, w.Body.String())
	}
	_ = context.Background()
}
