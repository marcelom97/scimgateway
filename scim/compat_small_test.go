package scim

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// RFC 7643 places no character rule on userName. The rule refused e-mail
// addresses with "+", names with apostrophes or spaces, non-ASCII names,
// DOMAIN\user and Microsoft Entra ID guest UPNs.
func TestUserNameAcceptsAnyNonEmptyValue(t *testing.T) {
	for _, name := range []string{
		"john+test@example.com",
		"o'brien@example.com",
		"guest_contoso.com#EXT#@fabrikam.onmicrosoft.com",
		"jürgen@example.de",
		"John Smith",
		`CORP\jdoe`,
	} {
		if err := NewValidator().ValidateUser(&User{UserName: name}); err != nil {
			t.Errorf("%q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"", "   "} {
		if err := NewValidator().ValidateUser(&User{UserName: name}); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

// A base URL ending in "/" produced locations such as http://host//plugin/Users/1
func TestLocationWithTrailingSlashInBaseURL(t *testing.T) {
	srv := NewServer("http://localhost:8080/", &mockPluginManager{plugin: newMockPlugin()})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("POST", "/test/Users", strings.NewReader(`{"userName":"alice"}`)))
	if location := w.Header().Get("Location"); strings.Contains(strings.TrimPrefix(location, "http://"), "//") {
		t.Errorf("Location = %q", location)
	}
}

// active defaulted to true unless the request had the key "active" in exactly
// that case, so {"Active": false} created an active user
func TestCreateUserHonoursActiveInAnyCase(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("POST", "/test/Users", strings.NewReader(`{"userName":"alice","Active":false}`)))

	var created map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created["active"] != false {
		t.Errorf("active = %v, want false", created["active"])
	}
}

// An empty list was encoded as "Resources": null
func TestEmptyListHasEmptyResources(t *testing.T) {
	list, err := ProcessListQuery([]*User(nil), QueryParams{StartIndex: 1, Count: 10})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(list)
	if !strings.Contains(string(data), `"Resources":[]`) {
		t.Errorf("empty list encoded as %s", data)
	}
}

// RFC 7644 section 3.10: attributes and excludedAttributes take fully
// qualified names too. They were split on the first dot, inside "2.0".
func TestAttributeSelectionAcceptsSchemaQualifiedNames(t *testing.T) {
	user := &User{
		ID: "1", UserName: "alice", Title: "Engineer",
		EnterpriseUser: map[string]any{"employeeNumber": "42", "department": "Eng"},
	}

	selected, err := NewAttributeSelector([]string{
		SchemaUser + ":userName",
		enterpriseURN + ":employeeNumber",
	}, nil).FilterResource(user)
	if err != nil {
		t.Fatal(err)
	}
	got := selected.(map[string]any)
	if got["userName"] != "alice" || got["title"] != nil {
		t.Errorf("selected %v, want userName without title", got)
	}
	ext, _ := got[enterpriseURN].(map[string]any)
	if ext["employeeNumber"] != "42" || ext["department"] != nil {
		t.Errorf("enterprise extension = %v, want only employeeNumber", got[enterpriseURN])
	}

	excluded, err := NewAttributeSelector(nil, []string{SchemaUser + ":title", enterpriseURN}).FilterResource(user)
	if err != nil {
		t.Fatal(err)
	}
	if got := excluded.(map[string]any); got["title"] != nil || got[enterpriseURN] != nil || got["userName"] != "alice" {
		t.Errorf("excluded selection = %v", got)
	}
}
