package scim

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// readOnlySpellings are ways to write a path to id or meta. Whatever the
// parser accepts, none of them may change id or meta, and the gateway must
// not pass them to a plugin that applies PATCH itself.
var readOnlySpellings = []string{
	"id", "ID", " id", "meta", "Meta.Created",
	SchemaUser + ":id",
	"urn:ietf:params:scim:schemas:core:2.0:user:ID",
	SchemaUser + " :id",
	SchemaUser + "\t:id",
	SchemaUser + "\u00a0:id",
	"urn:ietf:paramſ:scim:schemas:core:2.0:User:id",
	SchemaUser + " :meta",
	SchemaUser + " :meta.created",
	"URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:USER:META.resourceType",
	SchemaGroup + " :id",
}

func TestReadOnlyAttributesCannotBeChangedInAnySpelling(t *testing.T) {
	for _, spelling := range readOnlySpellings {
		for _, op := range []string{"add", "replace", "remove"} {
			ops := []PatchOperation{{Op: op, Path: spelling, Value: "attacker"}}
			if op != "remove" {
				ops = append(ops, PatchOperation{Op: op, Value: map[string]any{spelling: "attacker"}})
			}
			for _, patchOp := range ops {
				name := fmt.Sprintf("%s path=%q value=%v", op, patchOp.Path, patchOp.Value)

				user := patchSecurityUser()
				id, meta := user.ID, mustJSON(t, user.Meta)
				_ = NewPatchProcessor().ApplyPatch(user, &PatchOp{Operations: []PatchOperation{patchOp}})
				if user.ID != id || mustJSON(t, user.Meta) != meta {
					t.Errorf("%s changed id or meta: %q %s", name, user.ID, mustJSON(t, user.Meta))
				}

				// The gateway check: a path is rejected, and a value keeps no
				// key that a plugin could resolve to id or meta
				patch := &PatchOp{Operations: []PatchOperation{patchOp}}
				if err := checkPatchOperations(patch, readOnlyAttributes); err == nil {
					if patchOp.Path != "" {
						t.Errorf("%s: gateway accepted the path", name)
					} else if values, _ := patch.Operations[0].Value.(map[string]any); len(values) != 0 {
						t.Errorf("%s: gateway passed %v to the plugin", name, values)
					}
				}
			}
		}
	}
}

// Adding values scanned the list once per value with reflect.DeepEqual
func TestAddingManyValuesIsNotQuadratic(t *testing.T) {
	g := groupWithMembers()
	for i := range 30000 {
		g.Members = append(g.Members, MemberRef{Value: fmt.Sprintf("existing-%d", i)})
	}
	add := make([]any, 30000)
	for i := range add {
		add[i] = map[string]any{"value": fmt.Sprintf("new-%d", i)}
	}

	start := time.Now()
	mustApply(t, g, PatchOperation{Op: "add", Path: "members", Value: add})
	mustApply(t, g, PatchOperation{Op: "remove", Path: "members", Value: add[:15000]})
	// Quadratic code took over 3 minutes here; linear code well under a second
	if elapsed := time.Since(start); elapsed > 30*time.Second {
		t.Errorf("adding and removing 30,000 members took %v", elapsed)
	}
	if len(g.Members) != 45000 {
		t.Errorf("members = %d, want 45000", len(g.Members))
	}
}

// Group members are the same member when their value is; other complex values
// are the same only when they are equal
func TestAddDeduplicatesMembersByValueOnly(t *testing.T) {
	g := groupWithMembers("1")
	mustApply(t, g, PatchOperation{Op: "add", Path: "members", Value: []any{map[string]any{"value": "1", "display": "One"}}})
	wantStrings(t, "members", memberValues(g), "1")

	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "add", Path: "emails", Value: []any{map[string]any{"value": "home@example.com", "type": "other"}}})
	wantStrings(t, "emails", emailsOf(u), "first.last@example.com/work", "home@example.com/home", "home@example.com/other")
}

// v1.1.1 ignored unknown attributes in a path-less value; a key with an
// unknown schema made the whole operation fail with 400
func TestPathlessUnknownAttributesAreIgnored(t *testing.T) {
	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "replace", Value: map[string]any{
		"title": "Engineer",
		"urn:ietf:params:scim:schemas:extension:CustomExtensionName:2.0:User:CustomAttribute": "x",
		"urn:ietf:params:scim:schemas:extension:CustomExtensionName:2.0:User":                 map[string]any{"a": 1},
		"custom.attribute": "y",
	}})
	if u.Title != "Engineer" {
		t.Errorf("title = %q, want Engineer", u.Title)
	}
}

func TestPatchPathWithTrailingFilterInputIsRejected(t *testing.T) {
	for _, path := range []string{
		`emails[type eq "work"][primary eq true]`,
		`emails[type eq "work" garbage]`,
	} {
		u := patchSecurityUser()
		before := mustJSON(t, u)
		if err := NewPatchProcessor().ApplyPatch(u, &PatchOp{Operations: []PatchOperation{{Op: "remove", Path: path}}}); err == nil {
			t.Errorf("%q: accepted", path)
		}
		if mustJSON(t, u) != before {
			t.Errorf("%q changed the user", path)
		}
	}
}

// RFC 7644 section 3.5.2.1: add MUST have a value
func TestAddRequiresAValue(t *testing.T) {
	if err := NewValidator().ValidatePatchOp(&PatchOp{
		Schemas:    []string{SchemaPatchOp},
		Operations: []PatchOperation{{Op: "add", Path: "members"}},
	}); err == nil {
		t.Error("add with a path and no value: accepted")
	}
}

// RFC 7643 section 2.5: assigning null unassigns an attribute, and RFC 7644
// section 3.5.2.3 requires a value for replace only without a path
func TestReplaceWithNullUnassigns(t *testing.T) {
	patch := &PatchOp{Schemas: []string{SchemaPatchOp}, Operations: []PatchOperation{{Op: "replace", Path: "displayName", Value: nil}}}
	if err := NewValidator().ValidatePatchOp(patch); err != nil {
		t.Fatalf("replace with a path and a null value rejected: %v", err)
	}
	u := patchSecurityUser()
	mustApply(t, u, patch.Operations...)
	if u.DisplayName != "" {
		t.Errorf("displayName = %q, want unassigned", u.DisplayName)
	}
}

// RFC 7644's filter grammar allows any JSON string as a comparison value,
// brackets included
func TestPathFilterValueMayContainBrackets(t *testing.T) {
	g := groupWithMembers("team[eu]-42", "2")
	mustApply(t, g, PatchOperation{Op: "remove", Path: `members[value eq "team[eu]-42"]`})
	wantStrings(t, "members", memberValues(g), "2")
}

// v1.1.1 ignored path-less keys it could not resolve; a key that does not
// parse, such as a URN that ends in a version, failed the whole operation
func TestPathlessKeysThatDoNotParseAreIgnored(t *testing.T) {
	value := map[string]any{
		"title": "Engineer",
		"urn:scim:schemas:extension:enterprise:1.0":    map[string]any{"a": 1},
		"urn:acme:schemas:extension:hr:1.0:costCenter": "x",
		"name.unknownSubAttribute":                     "y",
	}

	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "replace", Value: value})
	if u.Title != "Engineer" {
		t.Errorf("title = %q, want Engineer", u.Title)
	}

	patch := &PatchOp{Operations: []PatchOperation{{Op: "replace", Value: value}}}
	if err := checkPatchOperations(patch, readOnlyAttributes); err != nil {
		t.Errorf("gateway rejected the value: %v", err)
	}
}

// nilPlugin returns no resource and no error
type nilPlugin struct{ *mockPlugin }

func (p *nilPlugin) CreateUser(context.Context, *User) (*User, error) { return nil, nil }
func (p *nilPlugin) ReplaceUser(context.Context, string, *User) (*User, error) {
	return nil, nil
}

func TestPluginReturningNoResourceDoesNotPanic(t *testing.T) {
	mock := newMockPlugin()
	mock.users["1"] = &User{ID: "1", UserName: "alice", Meta: &Meta{ResourceType: "User"}}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: &nilPlugin{mock}})

	for _, req := range []*http.Request{
		httptest.NewRequest("POST", "/test/Users", strings.NewReader(`{"userName":"bob"}`)),
		httptest.NewRequest("PUT", "/test/Users/1", strings.NewReader(`{"userName":"alice"}`)),
	} {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusInternalServerError {
			t.Errorf("%s %s: status %d, want 500", req.Method, req.URL.Path, w.Code)
		}
	}
}

// RFC 7643 section 2.5: null unassigns. A replace with null on a value filter
// wrote the null as a value: it left {"value":""}, and with no match it
// appended one on every request.
func TestReplaceWithNullUnassignsWhateverThePath(t *testing.T) {
	g := groupWithMembers("u1", "u2")
	mustApply(t, g, PatchOperation{Op: "replace", Path: `members[value eq "u1"]`, Value: nil})
	wantStrings(t, "members", memberValues(g), "u2")
	mustApply(t, g, PatchOperation{Op: "replace", Path: `members[value eq "nobody"]`, Value: nil})
	wantStrings(t, "members", memberValues(g), "u2")

	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "replace", Path: `emails[type eq "work"].display`, Value: "Work"})
	mustApply(t, u, PatchOperation{Op: "replace", Path: `emails[type eq "work"].display`, Value: nil})
	if u.Emails[0].Display != "" {
		t.Errorf("emails[work].display = %q, want unassigned", u.Emails[0].Display)
	}

	u.EnterpriseUser = map[string]any{"department": "Eng", "costCenter": "42"}
	mustApply(t, u, PatchOperation{Op: "replace", Path: enterpriseURN + ":department", Value: nil})
	if _, ok := u.EnterpriseUser["department"]; ok {
		t.Errorf("department kept as %v, want removed", u.EnterpriseUser["department"])
	}
	mustApply(t, u, PatchOperation{Op: "replace", Path: enterpriseURN, Value: nil})
	if u.EnterpriseUser != nil {
		t.Errorf("enterprise extension = %v, want removed", u.EnterpriseUser)
	}
}
