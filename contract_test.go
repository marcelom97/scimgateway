package scimgateway_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/internal/sqlish"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

const secretsURN = "urn:acme:params:scim:schemas:extension:secrets:2.0:User"

// secretsType is a user type with an extension that holds values which are
// never returned
func secretsType() *scim.ResourceType {
	never := func(name string) *scim.Attribute {
		return &scim.Attribute{Name: name, Type: scim.String, Mutability: scim.WriteOnly, Returned: scim.ReturnedNever}
	}
	pin := never("pin")
	pin.Mutability = scim.ReadWrite
	t := scim.UserType()
	t.Extensions = append(t.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: secretsURN, Name: "Secrets", Attributes: []*scim.Attribute{
		never("apiKey"), pin,
		{Name: "hint", Type: scim.String},
		{Name: "door", Type: scim.Complex, SubAttributes: []*scim.Attribute{{Name: "floor", Type: scim.String}, never("code")}},
	}}})
	return t
}

// seesReplace records what Replace is given
type seesReplace struct {
	scim.Store[scim.User]
	mu   sync.Mutex
	last json.RawMessage
}

func (s *seesReplace) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	s.mu.Lock()
	for urn, raw := range u.Extensions {
		if strings.EqualFold(urn, secretsURN) {
			s.last = raw
		}
	}
	s.mu.Unlock()
	return s.Store.Replace(ctx, id, u, o)
}

// A value that is never returned cannot be written back by the gateway,
// which never sees it. A store keeps it when a Replace does not have it, as
// it does with the password, and scim.KeepNeverReturned does it for a store
// that holds an extension as one document.
func TestNeverReturnedValuesSurviveOtherWrites(t *testing.T) {
	memory := scimtest.NewMemoryBackend(secretsType())
	backend := memory.Backend()
	store := &seesReplace{Store: backend.Users}
	backend.Users = store
	gw := openGateway(t, backend, scimgateway.Limits{})

	created := call(gw, "POST", "/hr/Users", `{"userName":"u","`+secretsURN+`":{"apiKey":"s3cr3t","pin":"1234","hint":"blue",
		"door":{"floor":"2","code":"d00r"}}}`)
	id, _ := created.body["id"].(string)
	stored := func() string {
		u, err := memory.Users.Get(context.Background(), id, scim.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		ext, _, _ := scim.Extension[map[string]any](u.Extensions, secretsURN)
		data, _ := json.Marshal(ext)
		return string(data)
	}
	secrets := []string{`"apiKey":"s3cr3t"`, `"pin":"1234"`, `"code":"d00r"`}
	check := func(what string, code int, body string, wantSecrets []string) {
		t.Helper()
		if code != 200 && code != 201 {
			t.Errorf("%s: %d %s", what, code, body)
		}
		for _, secret := range secrets {
			if strings.Contains(body, secret) {
				t.Errorf("%s returned %s", what, secret)
			}
		}
		now := stored()
		for _, secret := range wantSecrets {
			if !strings.Contains(now, secret) {
				t.Errorf("%s: %s is no longer stored: %s", what, secret, now)
			}
		}
	}
	check("POST", created.Code, created.Body.String(), secrets)
	patch := func(op string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + op + `]}`
	}
	for _, r := range []struct{ method, body string }{
		{"PATCH", patch(`{"op":"replace","path":"title","value":"t"}`)},
		{"PATCH", patch(`{"op":"replace","path":"` + secretsURN + `:hint","value":"red"}`)},
		{"PATCH", patch(`{"op":"replace","path":"` + secretsURN + `:door.floor","value":"3"}`)},
		{"PUT", `{"userName":"u","` + secretsURN + `":{"hint":"green","door":{"floor":"4"}}}`},
	} {
		got := call(gw, r.method, "/hr/Users/"+id, r.body)
		check(r.method+" "+r.body, got.Code, got.Body.String(), secrets)
		if strings.Contains(string(store.last), "s3cr3t") {
			t.Errorf("Replace was given the stored secret back: %s", store.last)
		}
	}
	// a client that does not know the extension
	got := call(gw, "PUT", "/hr/Users/"+id, `{"userName":"u"}`)
	check("PUT without the extension", got.Code, got.Body.String(), secrets)

	// what is left of the extension is not returned, so there is none
	for _, path := range []string{"/hr/Users/" + id, "/hr/Users"} {
		if body := call(gw, "GET", path, "").Body.String(); strings.Contains(body, secretsURN) {
			t.Errorf("GET %s shows that the user has values that are never returned: %s", path, body)
		}
	}

	// A new value replaces the stored one, and nothing removes one: an
	// absent value means "keep", so a remove is refused and not ignored
	got = call(gw, "PATCH", "/hr/Users/"+id, patch(`{"op":"replace","path":"`+secretsURN+`:apiKey","value":"n3w"}`))
	check("PATCH apiKey", got.Code, got.Body.String(), []string{`"apiKey":"n3w"`, `"pin":"1234"`})
	for _, name := range []string{"apiKey", "pin"} {
		if got := call(gw, "PATCH", "/hr/Users/"+id, patch(`{"op":"remove","path":"`+secretsURN+`:`+name+`"}`)); got.Code != 400 {
			t.Errorf("remove %s: %d, want 400", name, got.Code)
		}
	}
}

// A PUT that leaves an extension out that no schema describes does not know
// it, and does not clear it. One that names it and has nothing for it does.
func TestPutAndUnregisteredExtensions(t *testing.T) {
	const urn = "urn:okta:custom:1.0:user"
	for sent, kept := range map[string]bool{
		``: true, `,"` + urn + `":{}`: false, `,"` + urn + `":null`: false, `,"` + urn + `":{"badge":null}`: false, `,"` + strings.ToUpper(urn) + `":null`: false,
	} {
		gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
		path := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"u","`+urn+`":{"badge":"red"}}`).body["id"].(string)
		got := call(gw, "PUT", path, `{"userName":"u"`+sent+`}`)
		if got.Code != 200 || (got.body[urn] != nil) != kept {
			t.Errorf("PUT with %q: %d %s; want the extension kept: %v", sent, got.Code, got.Body, kept)
		}
	}
}

// A PUT answers with the members that are stored: each once
func TestPutWithAMemberTwice(t *testing.T) {
	gw := openGateway(t, sqlish.Open().For("acme"), scimgateway.Limits{})
	path := "/hr/Groups/" + call(gw, "POST", "/hr/Groups", `{"displayName":"g"}`).body["id"].(string)
	got := call(gw, "PUT", path, `{"displayName":"g","members":[{"value":"b"},{"value":"b"},{"value":"c"}]}`)
	members, _ := got.body["members"].([]any)
	if stored := call(gw, "GET", path, "").body["members"].([]any); got.Code != 200 || len(members) != 2 || len(stored) != 2 {
		t.Errorf("%d: answered with %v, stored %v", got.Code, members, stored)
	}
}

// However a client spells the members attribute, a backend with a member
// store and one without end up with the same members
func TestMemberSpellings(t *testing.T) {
	core := scim.SchemaGroup
	for _, op := range []string{
		`{"op":"add","path":"members","value":%s}`, `{"op":"add","path":" Members ","value":%s}`, `{"op":"add","path":"` + core + `:members","value":%s}`,
		`{"op":"add","value":{"members":%s}}`, `{"op":"add","value":{" MEMBERS":%s}}`, `{"op":"add","value":{"` + core + `:members":%s}}`,
		`{"op":"add","value":{"` + core + `":{"members":%s}}}`, `{"op":"add","value":{"` + core + `":{" members ":%s}}}`,
		`{"op":"add","value":{"` + core + `":{"` + core + `:members":%s}}}`, `{"op":"add","value":{"` + core + `":{"` + strings.ToUpper(core) + `":{"members":%s}}}}`,
		`{"op":"add","path":"` + core + `","value":{"` + core + `":{"` + core + `":{"members":%s}}}}`,
	} {
		for name, backend := range map[string]scim.Backend{"memory": scimtest.NewMemoryBackend().Backend(), "member store": sqlish.Open().For("acme")} {
			gw := openGateway(t, backend, scimgateway.Limits{})
			id := call(gw, "POST", "/hr/Groups", `{"displayName":"g","members":[{"value":"u0"}]}`).body["id"].(string)
			got := call(gw, "PATCH", "/hr/Groups/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+fmt.Sprintf(op, `[{"value":"u1"}]`)+`]}`)
			members, _ := call(gw, "GET", "/hr/Groups/"+id, "").body["members"].([]any)
			if got.Code >= 300 || len(members) != 2 {
				t.Errorf("%s: %s: %d, members %v", name, op, got.Code, members)
			}
			// and in bulk no spelling carries a bulkId to a store
			r := bulk(t, gw, `{"method":"PATCH","path":"/Groups/`+id+`","data":{"Operations":[`+fmt.Sprintf(op, `[{"value":"bulkId:none"}]`)+`]}}`)[0]
			if r["status"] != "409" {
				t.Errorf("%s: %s with an unknown bulkId: %v, want 409", name, op, r)
			}
		}
	}
	for _, data := range []string{
		`{"displayName":"x"," members":[{"value":"bulkId:none"}]}`, `{"displayName":"x","` + core + `":{"members":[{"value":"bulkId:none"}]}}`,
		`{"displayName":"x","` + core + `":{"` + core + `":{"members":[{"value":"bulkId:none"}]}}}`, `{"displayName":"x","` + core + `:members":[{"value":"bulkId:none"}]}`,
	} {
		gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
		r := bulk(t, gw, `{"method":"POST","path":"/Groups","data":`+data+`}`)[0]
		if list := call(gw, "GET", "/hr/Groups", "").Body.String(); strings.Contains(list, "bulkId:") {
			t.Errorf("POST %s: %v; the store holds a bulkId: %s", data, r["status"], list)
		}
	}
}

// asked records the filters a store is asked
type asked struct {
	scim.Store[scim.User]
	filters []string
}

func (s *asked) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	if q.Filter != nil {
		s.filters = append(s.filters, fmt.Sprint(q.Filter))
	}
	return s.Store.List(ctx, q)
}

// What the gateway owns, and what no schema describes, is answered by the
// gateway: a store is not asked about it, wherever it stands in a filter
func TestFiltersOnWhatNoStoreKeeps(t *testing.T) {
	store := &asked{Store: scimtest.NewMemoryBackend().Users}
	gw := openGateway(t, scim.Backend{Users: store}, scimgateway.Limits{})
	for _, user := range []string{
		`{"userName":"plain"}`,
		`{"userName":"mail","emails":[{"value":"m@x","type":"work"}]}`,
		`{"userName":"ent","` + scim.SchemaEnterpriseUser + `":{"department":"d"}}`,
		`{"userName":"own","urn:acme:hr:1.0":{"badge":"1"},"urn:acme:hr:2.0:User":{"badge":"1"}}`,
	} {
		if got := call(gw, "POST", "/hr/Users", user); got.Code != 201 {
			t.Fatal(got.Code, got.Body)
		}
	}
	for _, c := range []struct {
		filter, want string
		names        string // what the store must not be asked about
	}{
		{`emails[secret eq "x"]`, "", "secret"},
		{`emails[secret ne "x"]`, "mail", "secret"},
		{`emails[secret eq null]`, "mail", "secret"},
		{`emails[not (secret pr)]`, "mail", "secret"},
		{`not (emails[secret ne "x"])`, "ent own plain", "secret"},
		{`emails[type eq "work" and secret eq null]`, "mail", "secret"},
		{`emails[type eq "home" and secret eq null]`, "", "secret"},
		{`emails[type eq "home" or secret eq null]`, "mail", "secret"},
		{`emails[type eq "work" or secret pr]`, "mail", "secret"},
		{`emails[type eq "work"].secret pr`, "", "secret"},
		{`emails[type eq "work"].secret ne "x"`, "mail", "secret"},
		{`schemas co "enterprise"`, "ent", "schemas "},
		{`schemas ew "enterprise:2.0:USER"`, "ent", "schemas "},
		{`not (schemas co "enterprise")`, "mail own plain", "schemas "},
		{`schemas co "core"`, "ent mail own plain", "schemas "},
		{`schemas sw "urn:nothing"`, "", "schemas "},
		{`schemas eq "` + scim.SchemaEnterpriseUser + `"`, "ent", "schemas "},
		{`schemas ne "` + scim.SchemaEnterpriseUser + `"`, "mail own plain", "schemas "},
		{`schemas ne "` + scim.SchemaUser + `"`, "", "schemas "},
		{`schemas eq "urn:acme:hr:2.0:User"`, "own", "schemas "},
		{`schemas ne "urn:acme:hr:2.0:User"`, "ent mail plain", "schemas "},
		{`schemas eq "urn:acme:hr:1.0"`, "own", "schemas "},
		{`schemas eq "x"`, "", "schemas "}, {`schemas ne "x"`, "ent mail own plain", "schemas "}, {`schemas eq null`, "", "schemas "}, {`schemas ne null`, "ent mail own plain", "schemas "},
		{`urn:acme:hr:1.0 pr`, "own", ""}, {`not (urn:acme:hr:1.0 pr)`, "ent mail plain", ""}, {`URN:ACME:hr:1.0 pr and userName eq "own"`, "own", ""}, {`urn:acme:hr:2.0:User pr`, "own", ""},
	} {
		store.filters = nil
		got := call(gw, "GET", "/hr/Users?sortBy=userName&filter="+url.QueryEscape(c.filter), "")
		var names []string
		for _, u := range got.body["Resources"].([]any) {
			names = append(names, u.(map[string]any)["userName"].(string))
		}
		if have := strings.Join(names, " "); got.Code != 200 || have != c.want {
			t.Errorf("%s: %d %q, want %q", c.filter, got.Code, have, c.want)
		}
		if filters := strings.Join(store.filters, "; "); c.names != "" && strings.Contains(filters, c.names) {
			t.Errorf("%s: the store was asked %s", c.filter, filters)
		}
	}
	if got := call(gw, "GET", "/hr/Users?filter="+url.QueryEscape(`urn:acme:hr:1.0 eq "x"`), ""); got.Code != 400 {
		t.Errorf("a schema compared with a value: %d, want 400", got.Code)
	}
}

// The core schema's URN is no extension. What a store returns under it, in
// any spelling, is nothing the gateway wrote, and could hold a password.
func TestNothingIsReturnedUnderTheCoreURN(t *testing.T) {
	store := &smuggles{scimtest.NewMemoryBackend().Users}
	gw := openGateway(t, scim.Backend{Users: store}, scimgateway.Limits{})
	created := call(gw, "POST", "/hr/Users", `{"userName":"u"}`)
	id, _ := created.body["id"].(string)
	patched := call(gw, "PATCH", "/hr/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"title","value":"t"}]}`)
	for what, got := range map[string]reply{
		"POST": created, "PATCH": patched, "GET": call(gw, "GET", "/hr/Users/"+id, ""), "list": call(gw, "GET", "/hr/Users", ""),
	} {
		if got.Code >= 300 || strings.Contains(got.Body.String(), "h4sh") {
			t.Errorf("%s: %d %s", what, got.Code, got.Body)
		}
	}
}

type smuggles struct{ scim.Store[scim.User] }

func (s smuggles) add(u *scim.User) *scim.User {
	if u != nil {
		u.Extensions = map[string]json.RawMessage{scim.SchemaUser: json.RawMessage(`{"password":"h4sh"}`), strings.ToLower(scim.SchemaUser): json.RawMessage(`{"password":"h4sh"}`)}
	}
	return u
}
func (s smuggles) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	u, err := s.Store.Get(ctx, id, o)
	return s.add(u), err
}
func (s smuggles) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	u, err := s.Store.Create(ctx, u, o)
	return s.add(u), err
}
func (s smuggles) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	u, err := s.Store.Replace(ctx, id, u, o)
	return s.add(u), err
}
func (s smuggles) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	page, err := s.Store.List(ctx, q)
	for _, u := range page.Resources {
		s.add(u)
	}
	return page, err
}

// "Keep" is all an absent value can say, so a request that wants one gone is
// refused, however it says so
func TestNeverReturnedValuesCannotBeCleared(t *testing.T) {
	memory := scimtest.NewMemoryBackend(secretsType())
	gw := openGateway(t, memory.Backend(), scimgateway.Limits{})
	created := call(gw, "POST", "/hr/Users", `{"userName":"u","password":"p4ss","`+secretsURN+`":{"apiKey":"s3cr3t","door":{"floor":"2","code":"d00r"}}}`)
	id, _ := created.body["id"].(string)
	for _, path := range []string{"password", secretsURN + ":apiKey", secretsURN + ":door.code"} {
		for _, op := range []string{`"op":"remove"`, `"op":"replace","value":null`, `"op":"replace","value":""`, `"op":"add","value":""`, `"op":"replace"`} {
			got := call(gw, "PATCH", "/hr/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"path":"`+path+`",`+op+`}]}`)
			if got.Code != 400 || got.body["scimType"] != "invalidValue" {
				t.Errorf("%s of %s: %d %s", op, path, got.Code, got.Body)
			}
		}
	}
}

// A value that is required and never returned is required of a new resource.
// Of a stored one the gateway cannot tell, and a write that leaves it alone
// is not at fault.
func TestRequiredAndNeverReturned(t *testing.T) {
	typ := secretsType()
	typ.Attr("password").Required = true
	secrets := &typ.Extensions[len(typ.Extensions)-1]
	secrets.Required = true
	for _, a := range secrets.Schema.Attributes {
		a.Required = a.Name == "apiKey"
	}
	memory := scimtest.NewMemoryBackend(typ)
	gw := openGateway(t, memory.Backend(), scimgateway.Limits{})
	for _, body := range []string{`{"userName":"u","password":"p"}`, `{"userName":"u","password":"p","` + secretsURN + `":{"hint":"h"}}`, `{"userName":"u","` + secretsURN + `":{"apiKey":"k"}}`} {
		if got := call(gw, "POST", "/hr/Users", body); got.Code != 400 {
			t.Errorf("POST %s: %d %s", body, got.Code, got.Body)
		}
	}
	created := call(gw, "POST", "/hr/Users", `{"userName":"u","password":"p","`+secretsURN+`":{"apiKey":"k"}}`)
	if created.Code != 201 {
		t.Fatalf("%d %s", created.Code, created.Body)
	}
	id, _ := created.body["id"].(string)
	for _, r := range [][2]string{
		{"PATCH", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"t"}]}`},
		{"PATCH", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"` + secretsURN + `:hint","value":"h"}]}`},
		{"PUT", `{"userName":"u","` + secretsURN + `":{"hint":"i"}}`},
	} {
		if got := call(gw, r[0], "/hr/Users/"+id, r[1]); got.Code != 200 {
			t.Errorf("%s %s: %d %s", r[0], r[1], got.Code, got.Body)
		}
	}
	// It holds a hint now, which the gateway can see: to leave it out is to remove it
	if got := call(gw, "PUT", "/hr/Users/"+id, `{"userName":"u"}`); got.Code != 400 {
		t.Errorf("PUT without the required extension: %d %s", got.Code, got.Body)
	}
}

// Names compare without case, so a body can name one attribute twice. The
// schema's own spelling wins, and one request has one outcome.
func TestCollidingNamesHaveOneOutcome(t *testing.T) {
	const enterprise = scim.SchemaEnterpriseUser
	for _, c := range []struct{ body, path, want string }{
		{`"displayName":"a","DisplayName":"b"`, "displayName", "a"},
		{`"DISPLAYNAME":"b","displayName":"a","displayname":"c"`, "displayName", "a"},
		{`"displayName":"a","` + scim.SchemaUser + `":{"displayName":"b"}`, "displayName", "a"},
		{`"name":{"givenName":"a","GivenName":"b"}`, "name.givenName", "a"},
		{`"` + enterprise + `":{"department":"a","Department":"b"}`, enterprise + " department", "a"},
		{`"` + enterprise + `":{"costCenter":"a","costcenter":"b"}`, enterprise + " costCenter", "a"},
		{`"emails":[{"value":"a@x.example","VALUE":"b@x.example"}]`, "emails", "[map[value:a@x.example]]"},
	} {
		for range 25 {
			gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
			check := func(how string, got reply) {
				t.Helper()
				v := any(got.body)
				keys := strings.Split(c.path, ".")
				if strings.HasPrefix(c.path, "urn:") {
					keys = strings.Split(c.path, " ")
				}
				for _, key := range keys {
					object, _ := v.(map[string]any)
					v = object[key]
				}
				if fmt.Sprint(v) != c.want {
					t.Fatalf("%s %s: %v, want %s (%d)", how, c.body, v, c.want, got.Code)
				}
			}
			check("POST", call(gw, "POST", "/hr/Users", `{"userName":"u",`+c.body+`}`))
			other := call(gw, "POST", "/hr/Users", `{"userName":"v"}`)
			id, _ := other.body["id"].(string)
			check("PATCH", call(gw, "PATCH", "/hr/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{`+c.body+`}}]}`))
			check("PUT", call(gw, "PUT", "/hr/Users/"+id, `{"userName":"v",`+c.body+`}`))
		}
	}
	// A path as a key, beside the attribute it is a part of, is applied after it
	for range 25 {
		gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
		created := call(gw, "POST", "/hr/Users", `{"userName":"u"}`)
		id, _ := created.body["id"].(string)
		got := call(gw, "PATCH", "/hr/Users/"+id, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":{"name.givenName":"b","name":{"givenName":"a","familyName":"f"}}}]}`)
		if name := fmt.Sprint(got.body["name"]); name != "map[familyName:f givenName:b]" {
			t.Fatalf("%s", name)
		}
	}
}

// The time a PUT takes grows with what the body holds, not with its square:
// a body within the limits can name half a million members. Four times the
// body takes about four times as long; it would be sixteen times. A limit in
// seconds would depend on the machine and on the race detector.
func TestLargePut(t *testing.T) {
	list := func(n int, each string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, ","+each, i)
		}
		return b.String()[1:]
	}
	for name, c := range map[string]struct {
		n       int
		backend func() scim.Backend
		path    string
		bodies  func(n int) (seed, body string)
	}{
		"members of a member store": {15_000, func() scim.Backend { return sqlish.Open().For("acme") }, "/hr/Groups", func(n int) (string, string) {
			return `{"displayName":"g"}`, `{"displayName":"g","members":[` + list(n, `{"value":"m%d"}`) + `]}`
		}},
		"extensions": {5_000, func() scim.Backend { return scimtest.NewMemoryBackend().Backend() }, "/hr/Users", func(n int) (string, string) {
			return `{"userName":"u",` + list(n, `"urn:x%d:User":{"a":"b"}`) + `}`, `{"userName":"u",` + list(n, `"urn:x%d:User":{"a":"c"}`) + `}`
		}},
	} {
		put := func(n int) time.Duration {
			gw := openGateway(t, c.backend(), scimgateway.Limits{})
			seed, body := c.bodies(n)
			id := call(gw, "POST", c.path, seed).body["id"].(string)
			start := time.Now()
			if got := call(gw, "PUT", c.path+"/"+id, body); got.Code != 200 {
				t.Fatalf("a PUT with %d %s: %d", n, name, got.Code)
			}
			return time.Since(start)
		}
		small, large := put(c.n), put(4*c.n)
		if large > 9*small { // the machine may have been busy
			small, large = put(c.n), put(4*c.n)
		}
		if large > 9*small {
			t.Errorf("a PUT with %d %s took %s, and one with %d took %s", c.n, name, small, 4*c.n, large)
		}
		t.Logf("%s: %d in %s, %d in %s", name, c.n, small, 4*c.n, large)
	}
}
