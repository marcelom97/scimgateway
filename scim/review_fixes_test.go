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
