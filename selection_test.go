package scimgateway_test

import (
	"context"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// asks records which of a list of attributes a store was asked for
type asks struct {
	scim.Store[scim.User]
	last *scim.Projection
}

func (a asks) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	*a.last = o.Attributes
	return a.Store.Get(ctx, id, o)
}

const badgeURN = "urn:acme:params:scim:schemas:extension:badge:2.0:User"

// attributes and excludedAttributes (RFC 7644 section 3.9) take the same
// paths a filter takes: sub-attributes, names in any case, names under a
// schema URN. The store learns which top-level attributes that needs.
func TestAttributeSelection(t *testing.T) {
	var last scim.Projection
	backend := scimtest.NewMemoryBackend().Backend()
	backend.Users = asks{backend.Users, &last}
	gw := newGateway(t, nil)
	if err := gw.Mount("hr", backend, auth.None()); err != nil {
		t.Fatal(err)
	}
	created := call(gw, "POST", "/hr/Users", `{"userName":"alice","displayName":"Alice","name":{"givenName":"A","familyName":"B"},
		"emails":[{"value":"a@x.com","type":"work","primary":true},{"value":"b@x.com"}],
		"`+scim.SchemaEnterpriseUser+`":{"department":"Eng","manager":{"value":"m1"}},
		"`+badgeURN+`":{"number":7,"colour":"red"},"urn:odd:one:2.0":{"x":1}}`)
	if created.Code != 201 {
		t.Fatalf("%d %s", created.Code, created.Body)
	}
	const everything = `"userName":"alice","active":true,"displayName":"Alice","name":{"givenName":"A","familyName":"B"},"emails":[{"value":"a@x.com","type":"work","primary":true},{"value":"b@x.com"}],
		"` + scim.SchemaEnterpriseUser + `":{"department":"Eng","manager":{"value":"m1"}},"` + badgeURN + `":{"number":7,"colour":"red"},"urn:odd:one:2.0":{"x":1}`
	for _, c := range []struct {
		query string
		want  string // the members of the response besides id, meta and schemas
		store string // which of userName, name, emails, the extensions the store is asked for
	}{
		{"", everything, "userName name emails enterprise badge"},
		{"attributes=userName", `"userName":"alice"`, "userName"},
		{"attributes= USERNAME , displayname,", `"userName":"alice","displayName":"Alice"`, "userName"},
		{"attributes=name.givenName", `"name":{"givenName":"A"}`, "name"},
		{"attributes=name.givenName,name", `"name":{"givenName":"A","familyName":"B"}`, "name"},
		{"attributes=emails.type", `"emails":[{"type":"work"}]`, "emails"},
		{"attributes=emails.value,emails.primary,userName", `"userName":"alice","emails":[{"value":"a@x.com","primary":true},{"value":"b@x.com"}]`, "userName emails"},
		{"attributes=" + scim.SchemaUser + ":name.familyName", `"name":{"familyName":"B"}`, "name"},
		{"attributes=" + scim.SchemaEnterpriseUser, `"` + scim.SchemaEnterpriseUser + `":{"department":"Eng","manager":{"value":"m1"}}`, "enterprise"},
		{"attributes=" + scim.SchemaEnterpriseUser + ":DEPARTMENT", `"` + scim.SchemaEnterpriseUser + `":{"department":"Eng"}`, "enterprise"},
		{"attributes=" + scim.SchemaEnterpriseUser + ":manager.value", `"` + scim.SchemaEnterpriseUser + `":{"manager":{"value":"m1"}}`, "enterprise"},
		{"attributes=" + badgeURN, `"` + badgeURN + `":{"number":7,"colour":"red"}`, "badge"},
		{"attributes=" + badgeURN + ":colour", `"` + badgeURN + `":{"colour":"red"}`, "badge"},
		{"attributes=urn:odd:one:2.0", `"urn:odd:one:2.0":{"x":1}`, ""},
		{"attributes=doesNotExist", ``, ""},
		{"attributes=id", ``, ""},
		{"attributes=", everything, "userName name emails enterprise badge"},
		{"attributes=,", ``, ""}, // a list that names nothing selects nothing, as in v1
		{"excludedAttributes=,", everything, "userName name emails enterprise badge"},
		{"excludedAttributes=emails,name,displayName,id,schemas," + badgeURN + ",urn:odd:one:2.0",
			`"userName":"alice","active":true,"` + scim.SchemaEnterpriseUser + `":{"department":"Eng","manager":{"value":"m1"}}`, "userName enterprise"},
		{"excludedAttributes=" + scim.SchemaEnterpriseUser + ":manager," + badgeURN + ":number,urn:odd:one:2.0,emails.value,name.givenName,name.familyName",
			`"userName":"alice","active":true,"displayName":"Alice","emails":[{"type":"work","primary":true}],"` + scim.SchemaEnterpriseUser + `":{"department":"Eng"},"` + badgeURN + `":{"colour":"red"}`,
			"userName name emails enterprise badge"},
		{"attributes=password", ``, ""},
	} {
		param, value, _ := strings.Cut(c.query, "=")
		query := "?" + param + "=" + url.QueryEscape(value)
		got := call(gw, "GET", "/hr/Users/"+created.body["id"].(string)+query, "")
		var want map[string]any
		if err := json.Unmarshal([]byte("{"+c.want+"}"), &want); err != nil {
			t.Fatal(err)
		}
		if got.Code != 200 || got.body["id"] == nil || got.body["meta"] == nil || got.body["schemas"] == nil {
			t.Errorf("%s: %d %s: id, meta and schemas are always returned", c.query, got.Code, got.Body)
			continue
		}
		maps.DeleteFunc(got.body, func(k string, _ any) bool { return k == "id" || k == "meta" || k == "schemas" })
		g, _ := json.Marshal(got.body)
		if w, _ := json.Marshal(want); string(g) != string(w) {
			t.Errorf("%s:\n got  %s\n want %s", c.query, g, w)
		}
		var asked []string
		for name, attr := range map[string]string{"userName": "userName", "name": "name", "emails": "emails", "enterprise": scim.SchemaEnterpriseUser, "badge": badgeURN} {
			if last.Wants(attr) {
				asked = append(asked, name)
			}
		}
		wanted := strings.Fields(c.store)
		slices.Sort(asked)
		slices.Sort(wanted)
		if !slices.Equal(asked, wanted) {
			t.Errorf("%s: the store was asked for %v, want %v", c.query, asked, wanted)
		}
	}
	for _, malformed := range []string{"emails[type eq \"work\"]", "display name", "a..b", "emails[[["} {
		for _, param := range []string{"attributes", "excludedAttributes"} {
			if got := call(gw, "GET", "/hr/Users?"+param+"="+url.QueryEscape(malformed), ""); got.Code != 400 || got.body["scimType"] != "invalidPath" {
				t.Errorf("%s=%s: %d %s, want 400 invalidPath", param, malformed, got.Code, got.Body)
			}
		}
	}
	if got := call(gw, "GET", "/hr/Users?attributes=userName&excludedAttributes=name", ""); got.Code != 400 {
		t.Errorf("both parameters: %d %s; they are mutually exclusive", got.Code, got.Body)
	}
	// The same selection in the body of a search
	got := call(gw, "POST", "/hr/Users/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"attributes":["name.givenName"],"excludedAttributes":[]}`)
	list, _ := got.body["Resources"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["userName"] != nil || len(list[0].(map[string]any)["name"].(map[string]any)) != 1 {
		t.Errorf("a search with attributes: %d %s", got.Code, got.Body)
	}
}

// An attribute that is returned on request (RFC 7643 section 7) is left out
// unless attributes names it, and the store is not asked for it: a backend
// can so keep a costly attribute out of ordinary reads. One that is always
// returned stays, whatever the client asks for.
func TestReturnedOnRequestAndAlways(t *testing.T) {
	var last scim.Projection
	backend := scimtest.NewMemoryBackend().Backend()
	backend.Users = asks{backend.Users, &last}
	backend.UserType = scim.UserType()
	backend.UserType.Attr("emails").Returned = scim.ReturnedRequest
	backend.UserType.Attr("displayName").Returned = scim.ReturnedAlways
	backend.UserType.Extensions = append(backend.UserType.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: badgeURN, Name: "Badge", Attributes: []*scim.Attribute{
		{Name: "number", Type: scim.String, Returned: scim.ReturnedAlways},
		{Name: "photo", Type: scim.String, Returned: scim.ReturnedRequest},
		{Name: "colour", Type: scim.String},
	}}})
	gw := newGateway(t, nil)
	if err := gw.Mount("hr", backend, auth.None()); err != nil {
		t.Fatal(err)
	}
	created := call(gw, "POST", "/hr/Users", `{"userName":"alice","displayName":"Alice","emails":[{"value":"a@x.com"}],"`+badgeURN+`":{"number":"7","photo":"p","colour":"red"}}`)
	path := "/hr/Users/" + created.body["id"].(string)
	for query, want := range map[string]string{
		"":                                   `{"active":true,"displayName":"Alice","userName":"alice","` + badgeURN + `":{"colour":"red","number":"7"}}`,
		"?attributes=emails":                 `{"displayName":"Alice","emails":[{"value":"a@x.com"}],"` + badgeURN + `":{"number":"7"}}`,
		"?attributes=" + badgeURN + ":photo": `{"displayName":"Alice","` + badgeURN + `":{"number":"7","photo":"p"}}`,
		"?excludedAttributes=displayName,active,userName," + badgeURN: `{"displayName":"Alice","` + badgeURN + `":{"number":"7"}}`,
	} {
		got := call(gw, "GET", path+query, "")
		maps.DeleteFunc(got.body, func(k string, _ any) bool { return k == "id" || k == "meta" || k == "schemas" })
		g, _ := json.Marshal(got.body)
		var wanted any
		_ = json.Unmarshal([]byte(want), &wanted)
		if w, _ := json.Marshal(wanted); string(g) != string(w) {
			t.Errorf("%s:\n got  %s\n want %s", query, g, w)
		}
		if asked := last.Wants("emails"); asked != (query == "?attributes=emails") {
			t.Errorf("%s: the store was asked for emails: %v", query, asked)
		}
		if !last.Wants("displayName") || !last.Wants(badgeURN) {
			t.Errorf("%s: the store was not asked for what is always returned", query)
		}
	}
}
