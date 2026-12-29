package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// This is the whole test a backend needs to begin with. It asks only for
// what employeeType says is stored.
func TestContract(t *testing.T) {
	scimtest.TestBackend(t, func(*testing.T) scim.Backend { return NewEmployees().Backend() })
}

// What Microsoft Entra ID, Okta and OneLogin send, replayed. Those for groups
// are skipped by themselves. These look for an attribute that employeeType
// says is not stored.
func TestClients(t *testing.T) {
	skip := map[string]string{}
	for _, name := range []string{
		"microsoft-entra/captured-user-lifecycle.json",
		"microsoft-entra/user-custom-extension-representation.json",
		"microsoft-entra/user-patch-add-single-value.json",
		"microsoft-entra/user-patch-multivalued-and-name.json",
		"microsoft-entra/user-patch-replace-multiple-flag.json",
		"microsoft-entra/user-patch-replace-multiple-legacy.json",
		"microsoft-entra/user-roles-patch.json",
		"microsoft-entra/validation-template-manager-patch.json",
		"okta/captured-user-and-group-lifecycle.json",
		"okta/user-update-put.json",
	} {
		skip[name] = "looks for an attribute that is not stored here"
	}
	scimtest.RunClientFixtures(t, func(t *testing.T) http.Handler {
		h, err := scimgateway.NewHandler(NewEmployees().Backend(), auth.None(), scimgateway.Options{BaseURL: "https://scim.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}, scimtest.ClientOptions{Skip: skip})
}

// What an identity provider does with an employee: it sends more than the
// application keeps, finds them by name, moves them and disables them
func TestAnIdentityProvider(t *testing.T) {
	employees := NewEmployees()
	h, err := scimgateway.NewHandler(employees.Backend(), auth.Bearer("a-token-for-tests"), scimgateway.Options{BaseURL: "https://hr.example.com/scim"})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string, status int, has ...string) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer a-token-for-tests")
		r.Header.Set("Content-Type", "application/scim+json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		for _, part := range has {
			if !strings.Contains(w.Body.String(), part) {
				t.Errorf("%s %s: no %s in %s", method, path, part, w.Body)
			}
		}
	}
	do("POST", "/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bjensen@example.com","externalId":"42","title":"Tour guide","active":true,
		"name":{"givenName":"Barbara","familyName":"Jensen","honorificPrefix":"Ms."},"emails":[{"value":"bjensen@example.com","type":"work"}]}`, http.StatusCreated)
	do("GET", "/Users?filter=userName+eq+%22BJensen@example.com%22", "", http.StatusOK, `"totalResults":1`, `"familyName":"Jensen"`)
	var id string
	for id = range employees.byID {
	}
	do("PATCH", "/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[
		{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"Tours"},
		{"op":"Replace","path":"title","value":"Manager"},
		{"op":"Replace","path":"active","value":"False"}]}`, http.StatusOK, `"active":false`, `"department":"Tours"`)
	e := employees.byID[id]
	if e.Login != "bjensen@example.com" || e.FirstName != "Barbara" || e.LastName != "Jensen" || e.Department != "Tours" || !e.Suspended || e.ExternalID != "42" || e.Revision != 2 {
		t.Errorf("the application has %+v", e)
	}
	do("GET", "/Schemas/urn:ietf:params:scim:schemas:core:2.0:User", "", http.StatusOK, `"familyName"`)
}
