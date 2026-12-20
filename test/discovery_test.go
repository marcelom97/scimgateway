package test

import (
	"net/http"
	"testing"

	"github.com/marcelom97/scimgateway"
	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/internal/testutil"
	"github.com/marcelom97/scimgateway/scim"
)

const enterpriseSchema = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

func resourcesOf(t *testing.T, body map[string]any) []map[string]any {
	t.Helper()
	list, ok := body["Resources"].([]any)
	if !ok {
		t.Fatalf("no Resources in %v", body)
	}
	out := make([]map[string]any, len(list))
	for i, r := range list {
		out[i] = r.(map[string]any)
	}
	return out
}

// RFC 7644 section 4: /Schemas and /ResourceTypes return a ListResponse, and
// a schema or resource type can be read by id. /Schemas returned a bare array.
func TestDiscoveryEndpointsFollowRFC7644(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)

	schemas := decodeBody(t, send(t, h, "GET", "/sec/Schemas", nil))
	if schemas["totalResults"] != float64(3) {
		t.Errorf("/Schemas totalResults = %v, want 3", schemas["totalResults"])
	}
	ids := map[string]map[string]any{}
	for _, s := range resourcesOf(t, schemas) {
		ids[s["id"].(string)] = s
		meta, _ := s["meta"].(map[string]any)
		if meta["resourceType"] != "Schema" || meta["location"] == nil {
			t.Errorf("schema %v has meta %v", s["id"], meta)
		}
	}
	for _, id := range []string{scim.SchemaUser, scim.SchemaGroup, enterpriseSchema} {
		if ids[id] == nil {
			t.Errorf("/Schemas does not list %s", id)
		}
	}

	// The User schema describes the password as write-only, never returned
	user := ids[scim.SchemaUser]
	attrs := map[string]map[string]any{}
	for _, a := range user["attributes"].([]any) {
		attr := a.(map[string]any)
		attrs[attr["name"].(string)] = attr
	}
	if p := attrs["password"]; p == nil || p["mutability"] != "writeOnly" || p["returned"] != "never" {
		t.Errorf("password attribute = %v", attrs["password"])
	}
	for _, name := range []string{"phoneNumbers", "addresses", "groups", "title", "locale"} {
		if attrs[name] == nil {
			t.Errorf("User schema has no %s", name)
		}
	}

	got := send(t, h, "GET", "/sec/Schemas/"+enterpriseSchema, nil)
	wantStatus(t, got, http.StatusOK)
	if decodeBody(t, got)["id"] != enterpriseSchema {
		t.Errorf("/Schemas/{id} returned %s", got.Body.String())
	}
	wantStatus(t, send(t, h, "GET", "/sec/Schemas/urn:nope", nil), http.StatusNotFound)

	types := decodeBody(t, send(t, h, "GET", "/sec/ResourceTypes", nil))
	if types["totalResults"] != float64(2) || len(resourcesOf(t, types)) != 2 {
		t.Errorf("/ResourceTypes = %v", types)
	}
	got = send(t, h, "GET", "/sec/ResourceTypes/User", nil)
	wantStatus(t, got, http.StatusOK)
	if decodeBody(t, got)["endpoint"] != "/Users" {
		t.Errorf("/ResourceTypes/User returned %s", got.Body.String())
	}
	wantStatus(t, send(t, h, "GET", "/sec/ResourceTypes/Nope", nil), http.StatusNotFound)
}

// Discovery is public, also by id, while the plugin's resources need credentials
func TestDiscoveryByIDIsPublic(t *testing.T) {
	gw := scimgateway.New(&config.Config{
		Gateway: config.GatewayConfig{BaseURL: "http://localhost:8080"},
		Plugins: []config.PluginConfig{{Name: "sec", Auth: &config.AuthConfig{Type: "bearer", Bearer: &config.BearerAuth{Token: "t"}}}},
	})
	gw.RegisterPlugin(testutil.NewMemoryPlugin("sec"))
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	h, _ := gw.Handler()

	for _, path := range []string{"/sec/Schemas/" + scim.SchemaUser, "/sec/ResourceTypes/User"} {
		wantStatus(t, send(t, h, "GET", path, nil), http.StatusOK)
	}
	wantStatus(t, send(t, h, "GET", "/sec/Users", nil), http.StatusUnauthorized)
	wantStatus(t, send(t, h, "GET", "/sec/Schemas/x/Users", nil), http.StatusUnauthorized)
}
