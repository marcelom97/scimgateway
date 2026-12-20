package scim

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const enterpriseURN = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

// A path that starts with the enterprise extension URN reached the User's own
// meta: the map segment did not move the target, so "meta" resolved on the User.
func TestPatchURNPrefixedPathsCannotReachReadOnlyAttributes(t *testing.T) {
	cases := []struct {
		op       PatchOperation
		scimType string // empty: any error, or no error with the resource unchanged
	}{
		{PatchOperation{Op: "replace", Path: enterpriseURN + ":meta.resourceType", Value: "Group"}, ""},
		{PatchOperation{Op: "replace", Path: enterpriseURN + ":meta.created", Value: "1999-01-01T00:00:00Z"}, ""},
		{PatchOperation{Op: "add", Path: enterpriseURN + ":id.x", Value: "other"}, ""},
		{PatchOperation{Op: "remove", Path: enterpriseURN + ":meta.resourceType"}, ""},
		{PatchOperation{Op: "replace", Path: SchemaUser + ":id", Value: "other"}, ScimTypeMutability},
		{PatchOperation{Op: "remove", Path: SchemaUser + ":meta"}, ScimTypeMutability},
		{PatchOperation{Op: "replace", Path: SchemaUser + ":meta.created", Value: "1999-01-01T00:00:00Z"}, ScimTypeMutability},
	}

	for _, tc := range cases {
		t.Run(tc.op.Op+" "+tc.op.Path, func(t *testing.T) {
			user := patchSecurityUser()
			user.EnterpriseUser = map[string]any{"department": "Eng"}
			id, meta := user.ID, mustJSON(t, user.Meta)

			err := applyPatchOp(t, user, tc.op)
			if tc.scimType != "" {
				wantSCIMError(t, err, tc.scimType)
			}
			if user.ID != id || mustJSON(t, user.Meta) != meta {
				t.Errorf("id or meta changed: id %q, meta %s", user.ID, mustJSON(t, user.Meta))
			}
		})
	}
}

// Plugins that compute ETags with the exported helper must not leak the password
func TestETagGeneratorIgnoresPassword(t *testing.T) {
	gen := NewETagGenerator()
	first, err := gen.Generate(&User{ID: "1", UserName: "alice", Password: "one"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := gen.Generate(&User{ID: "1", UserName: "alice", Password: "two"})
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Errorf("ETag depends on the password: %s vs %s", first, second)
	}
}

// Each comparison is evaluated against every resource, so the number of
// comparisons bounds the CPU one request can use
func TestFilterComparisonsAreLimited(t *testing.T) {
	terms := func(n int, term string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = term
		}
		return strings.Join(parts, " or ")
	}

	if _, err := NewFilterParser(terms(maxFilterComparisons, "userName pr")).Parse(); err != nil {
		t.Errorf("%d comparisons rejected: %v", maxFilterComparisons, err)
	}
	if _, err := NewFilterParser(terms(maxFilterComparisons+1, "userName pr")).Parse(); err == nil {
		t.Errorf("%d comparisons accepted", maxFilterComparisons+1)
	}

	// Comparisons inside a value path count too
	inner := "emails[" + terms(maxFilterComparisons, `type eq "work"`) + "] pr"
	if _, err := NewFilterParser(inner).Parse(); err == nil {
		t.Errorf("value path with %d inner comparisons plus one outer accepted", maxFilterComparisons)
	}
}

func TestWriteSCIMErrorWithInvalidErrorDoesNotPanic(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	for name, err := range map[string]error{
		"typed nil":   (*SCIMError)(nil),
		"zero status": &SCIMError{Detail: "x"},
		"bad status":  &SCIMError{Status: 42, Detail: "x"},
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			srv.handlePluginError(w, httptest.NewRequest("GET", "/test/Users/1", nil), err, http.StatusNotFound, "")
			if w.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", w.Code)
			}
		})
	}
}

// recordingPlugin is a PluginGetter that implements filters itself
type recordingPlugin struct {
	*mockPlugin
	filters []string
}

func (p *recordingPlugin) GetUsers(ctx context.Context, params QueryParams) (*ListResponse[*User], error) {
	p.filters = append(p.filters, params.Filter)
	return &ListResponse[*User]{Schemas: []string{SchemaListResponse}, Resources: []*User{}}, nil
}

// A PluginGetter can support filters the built-in parser cannot read, such as
// URN-qualified attribute names. The server must not reject them, except when
// they target the password.
func TestUnparseableFilterReachesPluginUnlessItTargetsPassword(t *testing.T) {
	plugin := &recordingPlugin{mockPlugin: newMockPlugin()}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: plugin})

	get := func(filter string) int {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("GET", "/test/Users?filter="+url.QueryEscape(filter), nil))
		return w.Code
	}

	custom := SchemaUser + `:userName eq "alice"`
	if code := get(custom); code != http.StatusOK {
		t.Errorf("%q -> %d, want 200", custom, code)
	}
	if len(plugin.filters) != 1 || plugin.filters[0] != custom {
		t.Errorf("plugin received filters %q, want [%q]", plugin.filters, custom)
	}

	for _, filter := range []string{
		SchemaUser + `:password sw "S"`,
		`password[x] sw "S"`,
		`(PASSWORD co "a"`,
	} {
		if code := get(filter); code != http.StatusBadRequest {
			t.Errorf("%q -> %d, want 400", filter, code)
		}
	}
	if len(plugin.filters) != 1 {
		t.Errorf("password filters reached the plugin: %q", plugin.filters[1:])
	}
}

// Only POST /{plugin}/Bulk has the bulk payload limit
func TestBulkBodyLimitAppliesOnlyToBulkEndpoint(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	body := `{"userName":"` + strings.Repeat("x", 2<<20) + `"}`

	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("PUT", "/test/Users/Bulk", strings.NewReader(body)))
	if w.Code == http.StatusRequestEntityTooLarge {
		t.Errorf("PUT /test/Users/Bulk with a 2 MiB body got 413; the bulk limit applies only to /{plugin}/Bulk")
	}
}

// RFC 7644 section 3.10: every facet of an attribute name is case-insensitive.
// The gateway check exists for plugins that apply PATCH themselves, so it must
// recognise every spelling such a plugin would resolve to id or meta.
func TestCheckPatchOperationsRecognisesAllSpellingsOfReadOnlyAttributes(t *testing.T) {
	for _, path := range []string{
		"id", "ID", " id ", "meta", "Meta.Created", "id[value pr]",
		"URN:ietf:params:scim:schemas:core:2.0:User:id",
		"urn:ietf:params:scim:schemas:core:2.0:user:id",
		"urn:ietf:params:scim:schemas:core:2.0:USER:ID",
		"urn:ietf:params:scim:schemas:core:2.0:user:meta",
		"urn:ietf:params:scim:schemas:core:2.0:Group:meta.lastModified",
	} {
		patch := &PatchOp{Operations: []PatchOperation{{Op: "replace", Path: path, Value: "x"}}}
		if err := checkPatchOperations(patch, readOnlyAttributes); err == nil || err.ScimType != ScimTypeMutability {
			t.Errorf("path %q: got %v, want 400 mutability", path, err)
		}
	}

	containers := []PatchOperation{
		{Op: "replace", Value: map[string]any{"ID": "x", "urn:ietf:params:scim:schemas:core:2.0:User:id": "x", "displayName": "kept"}},
		{Op: "replace", Value: map[string]any{"urn:ietf:params:scim:schemas:core:2.0:User": map[string]any{"id": "x", "meta": nil, "displayName": "kept"}}},
		{Op: "replace", Path: "urn:ietf:params:scim:schemas:core:2.0:user", Value: map[string]any{"Id": "x", "META": nil, "displayName": "kept"}},
	}
	for _, op := range containers {
		patch := &PatchOp{Operations: []PatchOperation{op}}
		if err := checkPatchOperations(patch, readOnlyAttributes); err != nil {
			t.Errorf("%+v: got %v, want nil", op, err)
			continue
		}
		if got := mustJSON(t, patch.Operations[0].Value); strings.Contains(strings.ToLower(got), `"id"`) ||
			strings.Contains(strings.ToLower(got), `"meta"`) || strings.Contains(got, `:id"`) || !strings.Contains(got, "kept") {
			t.Errorf("%+v: value after the check = %s, want id and meta removed and displayName kept", op, got)
		}
	}

	// The extension's own attributes are not the resource's id or meta
	ext := &PatchOp{Operations: []PatchOperation{{Op: "replace", Path: enterpriseURN + ":department", Value: "Eng"}}}
	if err := checkPatchOperations(ext, readOnlyAttributes); err != nil {
		t.Errorf("extension attribute rejected: %v", err)
	}
}

// The checks must see every spelling a plugin with its own filter or sort
// engine might resolve to the password, including what the built-in parser
// leaves unread at the end of a filter
func TestPasswordQueryChecksCoverAllSpellings(t *testing.T) {
	rejected := []QueryParams{
		{SortBy: "password"},
		{SortBy: "urn:ietf:params:scim:schemas:core:2.0:User:password"},
		{SortBy: "PASSWORD"},
		{Filter: "userName eq \"a\"\ror password sw \"S\""},
		{Filter: "userName eq \"a\"\u00a0or password sw \"S\""},
		{Filter: `userName eq "a" || password sw "S"`},
	}
	for _, params := range rejected {
		if err := checkQueryAttributes(params); err == nil {
			t.Errorf("%+v: accepted, want 400", params)
		}
	}

	// A fully parsed filter is judged by its attributes, not its values
	if err := checkQueryAttributes(QueryParams{Filter: `displayName co "password"`}); err != nil {
		t.Errorf("filter with password only in a value rejected: %v", err)
	}
}

// nilUserPlugin returns no user and no error from GetUser
type nilUserPlugin struct{ *mockPlugin }

func (p *nilUserPlugin) GetUser(context.Context, string, []string) (*User, error) { return nil, nil }

func TestReplaceUserWithNilCurrentUserDoesNotPanic(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: &nilUserPlugin{newMockPlugin()}})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("PUT", "/test/Users/1", strings.NewReader(`{"userName":"alice"}`)))
	if w.Code >= 500 && w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d", w.Code)
	}
}
