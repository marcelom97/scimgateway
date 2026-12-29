package scimgateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

func filterUsers(all []*scim.User, q scim.Query) (scim.Page[scim.User], error) {
	return inmem.List(all, q)
}

// versioned wraps a user store and rewrites the versions it returns, and
// what it declares
type versioned struct {
	scim.Store[scim.User]
	rewrite  func(string) string
	sort     bool
	maxCount int
}

func (v versioned) Capabilities() scim.Capabilities {
	return scim.Capabilities{Sort: v.sort, MaxCount: v.maxCount}
}

func (v versioned) out(u *scim.User, err error) (*scim.User, error) {
	if u != nil && u.Meta != nil && v.rewrite != nil {
		u.Meta.Version = v.rewrite(u.Meta.Version)
	}
	return u, err
}
func (v versioned) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	return v.out(v.Store.Get(ctx, id, o))
}
func (v versioned) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	return v.out(v.Store.Create(ctx, u, o))
}
func (v versioned) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	return v.out(v.Store.Replace(ctx, id, u, o))
}

// A version that cannot be an ETag is a bug of the store, found at its first
// response and named in the log. One that is missing is found when the
// gateway needs it.
func TestVersionsAreValidated(t *testing.T) {
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"A"}]}`
	for name, rewrite := range map[string]func(string) string{
		"an upstream ETag with its quotes": func(v string) string { return `W/"` + v + `"` },
		"a version with a comma":           func(v string) string { return v + ",b" },
		"a version with a space":           func(v string) string { return v + " b" },
	} {
		var logs bytes.Buffer
		gw := newGateway(t, &logs)
		if err := gw.Mount("hr", scim.Backend{Users: versioned{Store: scimtest.NewMemoryBackend().Users, rewrite: rewrite}}, auth.None()); err != nil {
			t.Fatal(err)
		}
		if got := call(gw, "POST", "/hr/Users", `{"userName":"a"}`); got.Code != 500 || !strings.Contains(logs.String(), "meta.version") {
			t.Errorf("%s: %d; want 500 and a log line that names meta.version: %s", name, got.Code, logs.String())
		}
	}

	var logs bytes.Buffer
	gw := newGateway(t, &logs)
	none := func(string) string { return "" }
	if err := gw.Mount("hr", scim.Backend{Users: versioned{Store: scimtest.NewMemoryBackend().Users, rewrite: none}}, auth.None()); err != nil {
		t.Fatal(err)
	}
	path := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"a"}`).body["id"].(string)
	if got := call(gw, "PATCH", path, patch); got.Code != 500 || !strings.Contains(logs.String(), "inmem.ContentVersion") {
		t.Errorf("no version: %d; want 500 and a log line that says where to get one: %s", got.Code, logs.String())
	}
}

// TestDiscoveryDescribesTheMount: /Schemas, /ResourceTypes and
// ServiceProviderConfig are rendered from the mount's own tables and from
// what its stores declared. v1 served the same documents for every plugin.
func TestDiscoveryDescribesTheMount(t *testing.T) {
	gw := newGateway(t, nil)
	narrow := scim.UserType()
	narrow.Remove("x509Certificates")
	narrow.Attr("title").Mutability = scim.ReadOnly
	narrow.Extensions = append(narrow.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: "urn:acme:params:scim:schemas:extension:hr:2.0:User", Name: "HR", Attributes: []*scim.Attribute{{Name: "badge"}}}})
	if err := gw.Mount("proxy", scim.Backend{Users: versioned{Store: scimtest.NewMemoryBackend().Users, maxCount: 50}, UserType: narrow}, auth.Bearer("t")); err != nil {
		t.Fatal(err)
	}
	if err := gw.Mount("full", scimtest.NewMemoryBackend().Backend(), auth.AnyOf(auth.Bearer("t"), auth.Basic("u", "p"))); err != nil {
		t.Fatal(err)
	}
	schemas := func(mount string) map[string]map[string]map[string]any {
		out := map[string]map[string]map[string]any{}
		for _, s := range call(gw, "GET", "/"+mount+"/Schemas", "").body["Resources"].([]any) {
			rows := map[string]map[string]any{}
			for _, a := range s.(map[string]any)["attributes"].([]any) {
				rows[a.(map[string]any)["name"].(string)] = a.(map[string]any)
			}
			out[s.(map[string]any)["id"].(string)] = rows
		}
		return out
	}
	proxy, full := schemas("proxy"), schemas("full")
	if len(proxy) != 3 || len(full) != 3 || proxy[scim.SchemaGroup] != nil || full[scim.SchemaGroup] == nil || proxy["urn:acme:params:scim:schemas:extension:hr:2.0:User"]["badge"] == nil {
		t.Errorf("schemas: proxy %d, full %d", len(proxy), len(full))
	}
	user := proxy[scim.SchemaUser]
	if user["x509Certificates"] != nil || user["title"]["mutability"] != "readOnly" || full[scim.SchemaUser]["title"]["mutability"] != "readWrite" ||
		user["password"]["returned"] != "never" || user["userName"]["uniqueness"] != "server" || user["emails"]["subAttributes"] == nil {
		t.Errorf("the User schema of the narrowed mount: %v", user["title"])
	}
	// What the engine enforces is what /Schemas says: title is read-only here
	created := call(gw, "POST", "/proxy/Users", `{"userName":"a","title":"Chief","x509Certificates":[{"value":"AAAA"}]}`, bearer("t"))
	if created.Code != 201 || created.body["title"] != nil || created.body["x509Certificates"] != nil {
		t.Errorf("a read-only and a removed attribute in a POST: %d %s", created.Code, created.Body)
	}
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Chief"}]}`
	if got := call(gw, "PATCH", "/proxy/Users/"+created.body["id"].(string), patch, bearer("t")); got.Code != 400 || got.body["scimType"] != "mutability" {
		t.Errorf("PATCH of an attribute the backend owns: %d %v", got.Code, got.body["scimType"])
	}

	config := call(gw, "GET", "/proxy/ServiceProviderConfig", "").body
	if config["sort"].(map[string]any)["supported"] != false || config["filter"].(map[string]any)["maxResults"] != float64(50) ||
		config["etag"].(map[string]any)["supported"] != true || len(config["authenticationSchemes"].([]any)) != 1 {
		t.Errorf("ServiceProviderConfig of the proxy: %v", config)
	}
	if config := call(gw, "GET", "/full/ServiceProviderConfig", "").body; config["sort"].(map[string]any)["supported"] != true || len(config["authenticationSchemes"].([]any)) != 2 {
		t.Errorf("ServiceProviderConfig of the full mount: %v", config)
	}
	// and what it says, it does: no sorting, pages of at most 50
	if got := call(gw, "GET", "/proxy/Users?sortBy=userName", "", bearer("t")); got.Code != 400 {
		t.Errorf("sortBy on a store that cannot sort: %d", got.Code)
	}
	if got := call(gw, "GET", "/full/Users?sortBy=userName&sortOrder=descending", "", bearer("t")); got.Code != 200 {
		t.Errorf("sortBy on a store that can: %d", got.Code)
	}
	if got := call(gw, "GET", "/proxy/ResourceTypes/User", ""); got.Code != 200 || len(got.body["schemaExtensions"].([]any)) != 2 {
		t.Errorf("/ResourceTypes/User: %d %s", got.Code, got.Body)
	}
	if got := call(gw, "GET", "/proxy/ResourceTypes/Group", ""); got.Code != 404 {
		t.Errorf("a type the mount does not serve: %d", got.Code)
	}
}

// otherLimit is a user store whose capabilities are not the declared ones
type otherLimit struct{ scim.Store[scim.User] }

func (otherLimit) Capabilities() scim.Capabilities { return scim.Capabilities{MaxCount: 7} }

// TestPerCallerMounts: the shape is data, an empty tenant never reaches a
// resolver unless the mount asks for it, a resolver may refuse with either
// package's error, and a backend that does not have the declared shape is
// a 500, not a surprise.
func TestPerCallerMounts(t *testing.T) {
	tenants := map[string]*scimtest.MemoryBackend{"acme": scimtest.NewMemoryBackend(), "globex": scimtest.NewMemoryBackend()}
	tokens := auth.Tokens(
		auth.Token{Value: "t-acme", Principal: auth.Principal{Subject: "idp", Tenant: "acme"}}, auth.Token{Value: "t-globex", Principal: auth.Principal{Subject: "idp", Tenant: "globex"}},
		auth.Token{Value: "t-none", Principal: auth.Principal{Subject: "stray"}}, auth.Token{Value: "t-suspended", Principal: auth.Principal{Subject: "idp", Tenant: "suspended"}}, auth.Token{Value: "t-odd", Principal: auth.Principal{Subject: "idp", Tenant: "odd"}},
		auth.Token{Value: "t-expired", Principal: auth.Principal{Subject: "idp", Tenant: "expired"}}, auth.Token{Value: "t-limit", Principal: auth.Principal{Subject: "idp", Tenant: "limit"}},
	)
	calls := 0
	resolve := func(_ context.Context, caller auth.Principal) (scim.Backend, error) {
		calls++
		switch caller.Tenant {
		case "suspended":
			return scim.Backend{}, auth.ErrForbidden // the auth package's name for it
		case "expired":
			return scim.Backend{}, auth.ErrUnauthenticated
		case "odd": // not the declared shape: it has no groups
			return scim.Backend{Users: scimtest.NewMemoryBackend().Users}, nil
		case "limit": // it has both, and discovery promised something else about one
			return scim.Backend{Users: otherLimit{scimtest.NewMemoryBackend().Users}, Groups: scimtest.NewMemoryBackend().Groups}, nil
		case "":
			return scim.Backend{Users: scimtest.NewMemoryBackend().Users, Groups: scimtest.NewMemoryBackend().Groups}, nil
		}
		return tenants[caller.Tenant].Backend(), nil
	}
	gw := newGateway(t, nil)
	shape := scim.ShapeOf(scimtest.NewMemoryBackend().Backend())
	if err := gw.MountPerCaller("scim", scimgateway.PerCaller{Shape: shape, Resolve: resolve}, tokens); err != nil {
		t.Fatal(err)
	}
	if err := gw.MountPerCaller("open", scimgateway.PerCaller{Shape: shape, Resolve: resolve, AllowNoTenant: true}, tokens); err != nil {
		t.Fatal(err)
	}
	if got := call(gw, "POST", "/scim/Users", `{"userName":"a"}`, bearer("t-acme")); got.Code != 201 {
		t.Fatalf("%d %s", got.Code, got.Body)
	}
	for name, c := range map[string]struct {
		mount, token string
		status       int
		resolved     bool
	}{
		"the owner":                              {"scim", "t-acme", 200, true},
		"another tenant sees none of it":         {"scim", "t-globex", 200, true},
		"no tenant: refused before the resolver": {"scim", "t-none", 403, false},
		"no tenant, on a mount that allows it":   {"open", "t-none", 200, true},
		"the resolver says forbidden":            {"scim", "t-suspended", 403, true},
		"the resolver says unauthenticated":      {"scim", "t-expired", 401, true},
		"a backend that is not the shape":        {"scim", "t-odd", 500, true},
		"capabilities that are not the shape's":  {"scim", "t-limit", 500, true},
		"no credentials":                         {"scim", "", 401, false},
	} {
		before := calls
		var got reply
		if c.token == "" {
			got = call(gw, "GET", "/"+c.mount+"/Users", "")
		} else {
			got = call(gw, "GET", "/"+c.mount+"/Users", "", bearer(c.token))
		}
		if got.Code != c.status || (calls > before) != c.resolved {
			t.Errorf("%s: %d, resolver called %v; want %d, %v", name, got.Code, calls > before, c.status, c.resolved)
		}
		if name == "another tenant sees none of it" && got.body["totalResults"] != float64(0) || name == "the owner" && got.body["totalResults"] != float64(1) {
			t.Errorf("%s: %v users", name, got.body["totalResults"])
		}
	}
	// Discovery is answered from the shape: no caller, no resolver
	before := calls
	if got := call(gw, "GET", "/scim/ResourceTypes", ""); got.Code != 200 || got.body["totalResults"] != float64(2) || calls != before {
		t.Errorf("discovery: %d %v, resolver called %v", got.Code, got.body["totalResults"], calls != before)
	}
	// An authenticator may say forbidden with the store contract's error too
	other := newGateway(t, nil)
	_ = other.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.Func(nil, func(*http.Request) (auth.Principal, error) { return auth.Principal{}, scim.ErrForbidden }))
	if got := call(other, "GET", "/hr/Users", ""); got.Code != 403 {
		t.Errorf("an authenticator that returns scim.ErrForbidden: %d, want 403", got.Code)
	}
}

// TestV1StoredUsersCanBeUpdated: the users the real v1.4.1 left behind,
// with whatever JSON types clients put into the enterprise extension, are
// not only readable. Every one of them takes a PATCH to that extension, and
// the PATCH that repairs the odd value.
//
// Decoding them is not enough: an early version decoded all of them and then
// answered
// 400 "employeeNumber must be a string" to any PATCH that touched the
// extension, also to the one that set employeeNumber to a string. Such a
// user could be read and never again updated by its identity provider.
func TestV1StoredUsersCanBeUpdated(t *testing.T) {
	const ent = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	raw, err := os.ReadFile("scim/testdata/v1stored/users.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	patch := func(ops string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + ops + `]}`
	}
	// what the odd value reads as once the extension has been written to,
	// and the request that repairs what has no reading
	after := map[string]struct {
		attr   string
		want   any
		repair string
	}{
		"odd1": {"employeeNumber", "701984", ""},
		"odd2": {"manager", map[string]any{"value": "26118915-6090-4610-87e4-49d8ca9f808d"}, ""},
		"odd3": {"manager", map[string]any{"value": "42"}, ""},
		"odd4": {"costCenter", "true", ""},
		"odd5": {"department", map[string]any{"code": "R&D", "floor": float64(3)}, `{"op":"replace","path":"` + ent + `:department","value":"R&D"}`},
		"odd6": {"organization", "1.5", ""},
		"odd7": {"manager", []any{map[string]any{"value": "a"}}, `{"op":"replace","path":"` + ent + `:manager","value":{"value":"a"}}`},
		"odd8": {"employeeNumber", "9007199254740992", ""},
		"odd9": {"manager", map[string]any{"value": "26118915-6090-4610-87e4-49d8ca9f808d"}, ""},
	}
	odd := 0
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var u scim.User
		if err := json.Unmarshal(line, &u); err != nil {
			t.Fatal(err)
		}
		// one store per document: the corpus is what 39 separate runs left
		backend := scimtest.NewMemoryBackend()
		gw := newGateway(t, nil)
		if err := gw.Mount("hr", backend.Backend(), auth.None()); err != nil {
			t.Fatal(err)
		}
		created, err := backend.Users.Create(context.Background(), &u, scim.CreateOptions{})
		if err != nil {
			t.Fatalf("%s: %v", u.UserName, err)
		}
		path := "/hr/Users/" + created.ID
		// Every stored user takes a PATCH outside the extension and one inside it
		if got := call(gw, "PATCH", path, patch(`{"op":"replace","path":"nickName","value":"N"}`)); got.Code != 200 {
			t.Errorf("%s: a PATCH of nickName: %d %s", u.UserName, got.Code, got.Body)
		}
		got := call(gw, "PATCH", path, patch(`{"op":"Add","path":"`+ent+`:division","value":"Kit"}`))
		ext, _ := got.body[ent].(map[string]any)
		if got.Code != 200 || ext["division"] != "Kit" {
			t.Errorf("%s: a PATCH of an enterprise attribute: %d %s", u.UserName, got.Code, got.Body)
			continue
		}
		c, isOdd := after[u.UserName]
		if !isOdd {
			continue
		}
		odd++
		if !reflect.DeepEqual(ext[c.attr], c.want) {
			t.Errorf("%s: %s is %#v after the extension was written, want %#v", u.UserName, c.attr, ext[c.attr], c.want)
		}
		if u.UserName == "odd6" && ext["badgeColour"] != "red" {
			t.Errorf("odd6: a member the schema does not describe was lost from stored data: %v", ext)
		}
		if c.repair != "" {
			if got := call(gw, "PATCH", path, patch(c.repair)); got.Code != 200 {
				t.Errorf("%s: the PATCH that repairs %s: %d %s", u.UserName, c.attr, got.Code, got.Body)
			}
		}
	}
	if odd != 9 {
		t.Errorf("%d odd users in the corpus, want 9", odd)
	}
	// A lookup by a value that is stored as a number finds the user, before
	// and after anything wrote to the extension: the row says string
	fresh := scimtest.NewMemoryBackend()
	gw2 := newGateway(t, nil)
	if err := gw2.Mount("hr", fresh.Backend(), auth.None()); err != nil {
		t.Fatal(err)
	}
	u := scim.User{UserName: "n", Extensions: map[string]json.RawMessage{ent: json.RawMessage(`{"employeeNumber":701984}`)}}
	if _, err := fresh.Users.Create(context.Background(), &u, scim.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := call(gw2, "GET", "/hr/Users?filter="+url.QueryEscape(ent+`:employeeNumber eq "701984"`), ""); got.body["totalResults"] != float64(1) {
		t.Errorf("a filter on a number stored for a string attribute: %s", got.Body)
	}
	// A number in a request is accepted, as v1 did, and is text from then on
	if got := call(gw2, "POST", "/hr/Users", `{"userName":"m","`+ent+`":{"employeeNumber":701984}}`); got.Code != 201 || !strings.Contains(got.Body.String(), `"employeeNumber":"701984"`) {
		t.Errorf("a number for employeeNumber in a request: %d %s", got.Code, got.Body)
	}
}

// manager.displayName is the backend's to set (RFC 7643 section 4.3). A
// client that sends the whole user back without it, as Okta's PUT does,
// does not delete it; a client that names another manager does not leave
// the first one's name behind.
func TestManagerNameThroughWrites(t *testing.T) {
	ctx := context.Background()
	const patchHead = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`
	for name, c := range map[string]struct{ method, body, want string }{
		"PUT, the same manager":   {"PUT", `{"userName":"alice","title":"t","` + scim.SchemaEnterpriseUser + `":{"manager":{"value":"m1"}}}`, `{"displayName":"Bob","value":"m1"}`},
		"PUT, another manager":    {"PUT", `{"userName":"alice","` + scim.SchemaEnterpriseUser + `":{"manager":{"value":"m2"}}}`, `{"value":"m2"}`},
		"PUT, no manager":         {"PUT", `{"userName":"alice"}`, `null`},
		"PATCH, another manager":  {"PATCH", patchHead + `{"op":"replace","path":"` + scim.SchemaEnterpriseUser + `:manager","value":{"value":"m2"}}]}`, `{"value":"m2"}`},
		"PATCH, manager.value":    {"PATCH", patchHead + `{"op":"replace","path":"` + scim.SchemaEnterpriseUser + `:manager.value","value":"m2"}]}`, `{"value":"m2"}`},
		"PUT, an empty manager":   {"PUT", `{"userName":"alice","` + scim.SchemaEnterpriseUser + `":{"manager":""}}`, `null`},
		"PUT, an empty value":     {"PUT", `{"userName":"alice","` + scim.SchemaEnterpriseUser + `":{"manager":{"value":""}}}`, `null`},
		"PATCH, an empty manager": {"PATCH", patchHead + `{"op":"Replace","path":"` + scim.SchemaEnterpriseUser + `:manager","value":""}]}`, `null`},
		"PATCH, the same manager": {"PATCH", patchHead + `{"op":"replace","path":"title","value":"t"},{"op":"replace","path":"` + scim.SchemaEnterpriseUser + `:manager","value":"m1"}]}`, `{"displayName":"Bob","value":"m1"}`},
	} {
		backend := scimtest.NewMemoryBackend().Backend()
		stored, err := backend.Users.Create(ctx, &scim.User{UserName: "alice", Extensions: map[string]json.RawMessage{
			scim.SchemaEnterpriseUser: json.RawMessage(`{"manager":{"value":"m1","displayName":"Bob"}}`)}}, scim.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		gw := newGateway(t, nil)
		if err := gw.Mount("hr", backend, auth.None()); err != nil {
			t.Fatal(err)
		}
		got := call(gw, c.method, "/hr/Users/"+stored.ID, c.body)
		after, _ := backend.Users.Get(ctx, stored.ID, scim.GetOptions{})
		var extension struct {
			Manager map[string]any `json:"manager"`
		}
		_ = json.Unmarshal(after.Extensions[scim.SchemaEnterpriseUser], &extension)
		if manager, _ := json.Marshal(extension.Manager); got.Code != 200 || string(manager) != c.want {
			t.Errorf("%s: %d, stored manager %s, want %s", name, got.Code, manager, c.want)
		}
	}
}

// TestAnEmptyManagerIsNone: Entra ID empties a manager with an empty text.
// v2.0.0-beta.2 stored it, {"manager":{"value":""}}, and a backend with a
// foreign key had to refuse that or look for a user without an id.
func TestAnEmptyManagerIsNone(t *testing.T) {
	backend := scimtest.NewMemoryBackend().Backend()
	gw := newGateway(t, nil)
	if err := gw.Mount("hr", backend, auth.None()); err != nil {
		t.Fatal(err)
	}
	for _, manager := range []string{`""`, `{"value":""}`, `[{"value":""}]`, `{"value":"","$ref":"","displayName":""}`, `{"value":"","$ref":"../Users/7"}`} {
		got := call(gw, "POST", "/hr/Users", `{"userName":`+strconv.Quote("u"+manager)+`,"`+scim.SchemaEnterpriseUser+`":{"department":"Sales","manager":`+manager+`}}`)
		if body := got.Body.String(); got.Code != 201 || strings.Contains(body, "manager\"") || !strings.Contains(body, `"department":"Sales"`) {
			t.Errorf("manager %s: %d %s", manager, got.Code, body)
		}
	}
}

// TestAManagerGoesAsAWhole: with its id a manager loses the $ref too, which is
// the client's text about it. What was left had an empty id for a backend.
func TestAManagerGoesAsAWhole(t *testing.T) {
	const at = scim.SchemaEnterpriseUser + `:manager`
	for op, want := range map[string]string{
		`{"op":"replace","path":"` + at + `.value","value":""}`:                         `null`,
		`{"op":"replace","path":"` + at + `.value","value":null}`:                       `null`,
		`{"op":"remove","path":"` + at + `.value"}`:                                     `null`,
		`{"op":"replace","path":"` + at + `","value":{"value":""}}`:                     `null`,
		`{"op":"add","path":"` + at + `","value":{"value":"","$ref":""}}`:               `null`,
		`{"op":"replace","path":"` + at + `","value":{"value":null}}`:                   `null`,
		`{"op":"replace","value":{"` + scim.SchemaEnterpriseUser + `":{"manager":""}}}`: `null`,
		`{"op":"replace","path":"` + at + `","value":{"value":null,"displayName":"J"}}`: `null`,          // a client cannot write the name
		`{"op":"replace","path":"` + at + `","value":{"value":null,"$ref":"r2"}}`:       `{"$ref":"r2"}`, // it names somebody
		`{"op":"remove","path":"` + at + `.$ref"}`:                                      `{"value":"m1"}`,
		`{"op":"replace","path":"` + at + `.value","value":"m2"}`:                       `{"$ref":"r1","value":"m2"}`,
	} {
		backend := scimtest.NewMemoryBackend().Backend()
		gw := newGateway(t, nil)
		if err := gw.Mount("hr", backend, auth.None()); err != nil {
			t.Fatal(err)
		}
		created := call(gw, "POST", "/hr/Users", `{"userName":"alice","`+scim.SchemaEnterpriseUser+`":{"department":"Sales","manager":{"value":"m1","$ref":"r1"}}}`)
		var user scim.User
		if err := json.Unmarshal(created.Body.Bytes(), &user); err != nil || created.Code != 201 {
			t.Fatalf("%d %s", created.Code, created.Body)
		}
		got := call(gw, "PATCH", "/hr/Users/"+user.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+op+`]}`)
		after, err := backend.Users.Get(context.Background(), user.ID, scim.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var extension struct {
			Department string         `json:"department"`
			Manager    map[string]any `json:"manager"`
		}
		_ = json.Unmarshal(after.Extensions[scim.SchemaEnterpriseUser], &extension)
		if manager, _ := json.Marshal(extension.Manager); got.Code != 200 || string(manager) != want || extension.Department != "Sales" {
			t.Errorf("%s: %d, stored manager %s in %q, want %s", op, got.Code, manager, extension.Department, want)
		}
	}
}

// TestAnEmptyEntryIsNone: Okta clears a phone number and an address with an
// entry whose texts are all empty. v2.0.0-beta.3 stored it, and a backend was
// handed a phone number that is none.
func TestAnEmptyEntryIsNone(t *testing.T) {
	const (
		phone   = `"phoneNumbers":[{"primary":true,"type":"","value":""}]`
		address = `"addresses":[{"country":"","locality":"","postalCode":"","primary":true,"region":"","streetAddress":"","type":""}]`
	)
	gw := newGateway(t, nil)
	if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.None()); err != nil {
		t.Fatal(err)
	}
	created := call(gw, "POST", "/hr/Users", `{"userName":"new",`+phone+`,`+address+`}`)
	if body := created.Body.String(); created.Code != 201 || strings.Contains(body, "phoneNumbers") || strings.Contains(body, "addresses") {
		t.Errorf("POST: %d %s", created.Code, body)
	}

	created = call(gw, "POST", "/hr/Users", `{"userName":"alice","phoneNumbers":[{"primary":true,"type":"work","value":"1"}],"addresses":[{"type":"work","locality":"Athens"}]}`)
	var user scim.User
	if err := json.Unmarshal(created.Body.Bytes(), &user); err != nil || created.Code != 201 {
		t.Fatalf("%d %s", created.Code, created.Body)
	}
	got := call(gw, "PUT", "/hr/Users/"+user.ID, `{"userName":"alice",`+phone+`,`+address+`}`)
	if body := got.Body.String(); got.Code != 200 || strings.Contains(body, "phoneNumbers") || strings.Contains(body, "addresses") {
		t.Errorf("PUT: %d %s", got.Code, body)
	}

	for sent, want := range map[string]string{
		`[{"primary":true,"type":"","value":""},{"primary":true,"type":"work","value":"1"}]`: `[{"primary":true,"type":"work","value":"1"}]`,
		`[{"primary":true,"type":"work","value":"1"},{"Primary":"True","value":""}]`:         `[{"primary":true,"type":"work","value":"1"}]`, // it does not take the flag
		`[{"type":"work","value":"1"},{"type":null,"value":""}]`:                             `[{"type":"work","value":"1"}]`,
		`[{"type":"work","value":"1","primary":true},{"primary":true}]`:                      `[{"primary":true,"type":"work","value":"1"}]`,
		`[{"type":"work","value":"1"},{"bogus":"x","value":"","primary":true}]`:              `[{"type":"work","value":"1"}]`, // nobody knows the name
		`[{"type":"work","value":""}]`:                                                       `[{"type":"work","value":""}]`,  // it says something
	} {
		got := call(gw, "PUT", "/hr/Users/"+user.ID, `{"userName":"alice","phoneNumbers":`+sent+`}`)
		var body map[string]any
		var numbers any
		if err := errors.Join(json.Unmarshal(got.Body.Bytes(), &body), json.Unmarshal([]byte(want), &numbers)); err != nil {
			t.Fatal(err)
		}
		if got.Code != 200 || !reflect.DeepEqual(body["phoneNumbers"], numbers) {
			t.Errorf("%s: %d %v, want %s", sent, got.Code, body["phoneNumbers"], want)
		}
	}
}

// TestAPatchLeavesNoEmptyEntry: what a PATCH stores can be sent back with a
// PUT and changes nothing. An entry whose texts it emptied is taken away, or
// that PUT would do it.
func TestAPatchLeavesNoEmptyEntry(t *testing.T) {
	const (
		stored = `[{"type":"work","value":"1"},{"value":"2","primary":true}]`
		one    = `{"op":"replace","path":"phoneNumbers","value":[{"value":"1"}]},`
	)
	for op, want := range map[string]string{
		`{"op":"replace","path":"phoneNumbers[type eq \"work\"]","value":{"type":"","value":""}}`:                `[{"value":"2","primary":true}]`,
		`{"op":"replace","path":"phoneNumbers[type eq \"work\"]","value":{"type":"","value":"","primary":true}}`: `[{"value":"2","primary":true}]`, // it does not take the flag
		`{"op":"add","path":"phoneNumbers[type eq \"work\"]","value":{"type":"","value":""}}`:                    `[{"value":"2","primary":true}]`,
		`{"op":"replace","path":"phoneNumbers[value eq \"2\"].value","value":""}`:                                `[{"type":"work","value":"1"}]`,
		`{"op":"replace","path":"phoneNumbers.value","value":""}`:                                                `[{"type":"work","value":""}]`,
		`{"op":"replace","path":"phoneNumbers.value","value":""},{"op":"remove","path":"phoneNumbers.type"}`:     `null`,
		`{"op":"replace","path":"phoneNumbers[display eq \"\"].value","value":""}`:                               stored,
		`{"op":"add","path":"phoneNumbers","value":[{"primary":true}]}`:                                          stored,
		`{"op":"replace","path":"phoneNumbers[type eq \"work\"]","value":{"primary":true}}`:                      `[{"value":"2","primary":true}]`,
		`{"op":"remove","path":"phoneNumbers[value eq \"2\"].value"}`:                                            `[{"type":"work","value":"1"}]`,
		`{"op":"add","path":"phoneNumbers","value":[{"primary":true,"bogus":"x"}]}`:                              stored,
		`{"op":"replace","path":"phoneNumbers","value":[{"primary":true,"bogus":"x"}]}`:                          stored, // nothing to put, and nothing is lost for a name nobody knows
		`{"op":"add","path":"phoneNumbers[type eq \"home\"].value","value":""}`:                                  `[{"type":"work","value":"1"},{"value":"2","primary":true},{"type":"home","value":""}]`,
		// The last thing in an entry goes, and the entry with it
		one + `{"op":"remove","path":"phoneNumbers[value eq \"1\"].value"}`:                 `null`,
		one + `{"op":"replace","path":"phoneNumbers.value","value":null}`:                   `null`,
		one + `{"op":"replace","path":"phoneNumbers[value eq \"1\"]","value":{"value":""}}`: `null`,
		// A list of nothing clears, as it does in a PUT. A name that nobody knows is no reason to keep what is stored
		`{"op":"replace","path":"phoneNumbers","value":[{"value":"","bogus":"x"}]}`:   `null`,
		`{"op":"replace","path":"phoneNumbers","value":[{"value":null,"type":null}]}`: `null`,
		`{"op":"replace","path":"phoneNumbers","value":{"value":"","type":null}}`:     `null`,
		`{"op":"add","path":"phoneNumbers","value":[{"value":"","bogus":"x"}]}`:       stored,
		`{"op":"add","path":"phoneNumbers","value":[{"value":null,"type":null}]}`:     stored,
		`{"op":"replace","path":"phoneNumbers","value":{}}`:                           `null`,
		`{"op":"remove","path":"phoneNumbers","value":[{"value":null}]}`:              stored,
	} {
		gw := newGateway(t, nil)
		if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.None()); err != nil {
			t.Fatal(err)
		}
		created := call(gw, "POST", "/hr/Users", `{"userName":"alice","phoneNumbers":`+stored+`}`)
		var user scim.User
		if err := json.Unmarshal(created.Body.Bytes(), &user); err != nil || created.Code != 201 {
			t.Fatalf("%d %s", created.Code, created.Body)
		}
		patched := call(gw, "PATCH", "/hr/Users/"+user.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+op+`]}`)
		read := call(gw, "GET", "/hr/Users/"+user.ID, "")
		var body map[string]any
		var numbers any
		if err := errors.Join(json.Unmarshal(read.Body.Bytes(), &body), json.Unmarshal([]byte(want), &numbers)); err != nil {
			t.Fatal(err)
		}
		if patched.Code != 200 || !reflect.DeepEqual(body["phoneNumbers"], numbers) {
			t.Errorf("%s: %d, stored %v, want %s", op, patched.Code, body["phoneNumbers"], want)
		}
		if again := call(gw, "PUT", "/hr/Users/"+user.ID, read.Body.String()); again.Code != 200 || again.Header().Get("ETag") != read.Header().Get("ETag") {
			t.Errorf("%s: PUT of what GET returned: %d, ETag %s after %s", op, again.Code, again.Header().Get("ETag"), read.Header().Get("ETag"))
		}
	}
}

// TestWhatAClientCannotWriteKeepsNoEntry: the type of a phone number is the
// backend's here. Beside it, an empty number is still none.
func TestWhatAClientCannotWriteKeepsNoEntry(t *testing.T) {
	typ := scim.UserType()
	for _, sub := range typ.Attr("phoneNumbers").SubAttributes {
		if sub.Name == "type" {
			sub.Mutability = scim.ReadOnly
		}
	}
	for _, op := range []string{
		`{"op":"replace","path":"phoneNumbers","value":[{"primary":true,"type":"work","value":""}]}`,
		`{"op":"replace","path":"phoneNumbers[value eq \"1\"].value","value":""}`,
		`{"op":"remove","path":"phoneNumbers.value"}`,
	} {
		backend := scimtest.NewMemoryBackend(typ).Backend()
		stored, err := backend.Users.Create(context.Background(), &scim.User{UserName: "alice", PhoneNumbers: []scim.PhoneNumber{{Value: "1", Type: "work"}}}, scim.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		gw := newGateway(t, nil)
		if err := gw.Mount("hr", backend, auth.None()); err != nil {
			t.Fatal(err)
		}
		got := call(gw, "PATCH", "/hr/Users/"+stored.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+op+`]}`)
		if after, err := backend.Users.Get(context.Background(), stored.ID, scim.GetOptions{}); err != nil || got.Code != 200 || len(after.PhoneNumbers) != 0 {
			t.Errorf("%s: %d, stored %v (%v)", op, got.Code, after.PhoneNumbers, err)
		}
	}
}

// TestAWrongPrimaryIsRefused: an entry that is none still has to be one that
// can be read
func TestAWrongPrimaryIsRefused(t *testing.T) {
	gw := newGateway(t, nil)
	if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.None()); err != nil {
		t.Fatal(err)
	}
	created := call(gw, "POST", "/hr/Users", `{"userName":"alice"}`)
	var user scim.User
	if err := json.Unmarshal(created.Body.Bytes(), &user); err != nil || created.Code != 201 {
		t.Fatalf("%d %s", created.Code, created.Body)
	}
	for _, primary := range []string{`"maybe"`, `1`, `{"a":1}`, `""`} {
		numbers := `[{"primary":` + primary + `,"value":""}]`
		if got := call(gw, "PUT", "/hr/Users/"+user.ID, `{"userName":"alice","phoneNumbers":`+numbers+`}`); got.Code != 400 {
			t.Errorf("PUT, primary %s: %d %s", primary, got.Code, got.Body)
		}
		if got := call(gw, "PATCH", "/hr/Users/"+user.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"phoneNumbers","value":`+numbers+`}]}`); got.Code != 400 {
			t.Errorf("PATCH, primary %s: %d %s", primary, got.Code, got.Body)
		}
	}
}

// TestAMemberWithoutAnIDIsRefused: an empty text is no manager, but it never
// is a member.
func TestAMemberWithoutAnIDIsRefused(t *testing.T) {
	gw := newGateway(t, nil)
	if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.None()); err != nil {
		t.Fatal(err)
	}
	if got := call(gw, "POST", "/hr/Groups", `{"displayName":"G","members":[{"value":""}]}`); got.Code != 400 {
		t.Errorf("POST: %d %s", got.Code, got.Body)
	}
	created := call(gw, "POST", "/hr/Groups", `{"displayName":"G","members":[{"value":"a"}]}`)
	var group scim.Group
	if err := json.Unmarshal(created.Body.Bytes(), &group); err != nil || created.Code != 201 {
		t.Fatalf("%d %s", created.Code, created.Body)
	}
	for _, op := range []string{
		`{"op":"add","path":"members","value":""}`,
		`{"op":"add","path":"members","value":[{"value":""}]}`,
		`{"op":"replace","path":"members[value eq \"a\"]","value":""}`,
		`{"op":"replace","path":"members[value eq \"a\"]","value":{"value":""}}`,
		`{"op":"replace","path":"members[value eq \"a\"].value","value":""}`,
		`{"op":"remove","path":"members[value eq \"a\"].value"}`,
		`{"op":"add","path":"members[value eq \"a\"]","value":{"value":null}}`,
		`{"op":"add","path":"members[value pr]","value":{"VALUE":null,"display":null}}`,
		`{"op":"remove","path":"urn:ietf:params:scim:schemas:core:2.0:Group:members[value eq \"a\"].value"}`,
	} {
		got := call(gw, "PATCH", "/hr/Groups/"+group.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+op+`]}`)
		if after := call(gw, "GET", "/hr/Groups/"+group.ID, ""); got.Code != 400 || !strings.Contains(after.Body.String(), `"value":"a"`) {
			t.Errorf("%s: %d %s, stored %s", op, got.Code, got.Body, after.Body)
		}
	}
}

// TestSchemasListTheTypeValues: /Schemas names the values of "type" that RFC
// 7643 section 8.7.1 names. Microsoft's SCIM Validator builds its requests
// from them, and v2.0.0-beta.1 had lost them.
func TestSchemasListTheTypeValues(t *testing.T) {
	gw := newGateway(t, nil)
	if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.None()); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		scim.SchemaUser + " emails":           "work home other",
		scim.SchemaUser + " phoneNumbers":     "work home mobile fax pager other",
		scim.SchemaUser + " ims":              "aim gtalk icq xmpp msn skype qq yahoo",
		scim.SchemaUser + " photos":           "photo thumbnail",
		scim.SchemaUser + " addresses":        "work home other",
		scim.SchemaUser + " groups":           "direct indirect",
		scim.SchemaGroup + " members":         "User Group",
		scim.SchemaUser + " roles":            "",
		scim.SchemaUser + " entitlements":     "",
		scim.SchemaUser + " x509Certificates": "",
	}
	got := map[string]string{}
	for _, s := range call(gw, "GET", "/hr/Schemas", "").body["Resources"].([]any) {
		schema := s.(map[string]any)
		for _, a := range schema["attributes"].([]any) {
			attribute := a.(map[string]any)
			subs, _ := attribute["subAttributes"].([]any)
			for _, x := range subs {
				if row := x.(map[string]any); row["name"] == "type" {
					values, _ := row["canonicalValues"].([]any)
					got[fmt.Sprint(schema["id"], " ", attribute["name"])] = strings.Trim(fmt.Sprint(values), "[]")
				}
			}
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("the values of type:\n got %v\nwant %v", got, want)
	}
}

// TestRefIsWrittenLast: Newtonsoft.Json, which .NET clients use, refuses an
// object that starts with $ref and has more in it: to it, that is a pointer
// to another object. A $ref further back is a property like any other.
// Sorted by name, $ref would always be the first.
func TestRefIsWrittenLast(t *testing.T) {
	gw := newGateway(t, nil)
	if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.None()); err != nil {
		t.Fatal(err)
	}
	boss, _ := call(gw, "POST", "/hr/Users", `{"userName":"boss"}`).body["id"].(string)
	user := call(gw, "POST", "/hr/Users", `{"userName":"u","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"","costCenter":"12345678901234567890","manager":{"$ref":"https://x.example/Users/`+boss+`","value":"`+boss+`"}}}`)
	id, _ := user.body["id"].(string)
	members := `"members":[{"value":"` + id + `","display":"<U & Co>","type":"User"},{"value":"` + boss + `"}]`
	group := call(gw, "POST", "/hr/Groups", `{"displayName":"g",`+members+`}`)
	self := "/hr/Groups/" + fmt.Sprint(group.body["id"])
	answers := map[string]reply{
		"the user created":         user,
		"the group created":        group,
		"GET of the group":         call(gw, "GET", self, ""),
		"the list of groups":       call(gw, "GET", "/hr/Groups", ""),
		"a search":                 call(gw, "POST", "/hr/Groups/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]}`),
		"attributes=members":       call(gw, "GET", self+"?attributes=members", ""),
		"PUT of the group":         call(gw, "PUT", self, `{"displayName":"h",`+members+`}`),
		"PATCH of the group":       call(gw, "PATCH", self, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"i"}]}`),
		"GET of the group's user":  call(gw, "GET", "/hr/Users/"+id, ""),
		"the user, with a manager": call(gw, "GET", "/hr/Users/"+id+"?attributes=urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager", ""),
	}
	for name, a := range answers {
		raw := a.Body.String()
		if a.Code/100 != 2 || !strings.Contains(raw, `"$ref"`) {
			t.Errorf("%s: %d, and there should be a $ref in %s", name, a.Code, raw)
		}
		if strings.Contains(raw, `{"$ref"`) {
			t.Errorf("%s starts an object with $ref: %s", name, raw)
		}
	}
	first, _ := answers["GET of the group"].body["members"].([]any)[0].(map[string]any)
	if first["value"] != id || first["display"] != "<U & Co>" || first["type"] != "User" || !strings.HasSuffix(fmt.Sprint(first["$ref"]), "/hr/Users/"+id) {
		t.Errorf("the member is %v", first)
	}
}
