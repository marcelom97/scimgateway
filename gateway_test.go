package scimgateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/internal/memstore"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

func newGateway(t *testing.T, logs *bytes.Buffer) *scimgateway.Gateway {
	t.Helper()
	o := scimgateway.Options{BaseURL: "https://id.example.com/scim/"}
	if logs != nil {
		o.Logger = slog.New(slog.NewTextHandler(logs, nil))
	}
	gw, err := scimgateway.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return gw
}

type reply struct {
	*httptest.ResponseRecorder
	body map[string]any
}

func call(h http.Handler, method, path, body string, set ...func(*http.Request)) reply {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for _, f := range set {
		f(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	out := reply{ResponseRecorder: w}
	_ = json.Unmarshal(w.Body.Bytes(), &out.body)
	return out
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

type fakeMembers struct{}

func (fakeMembers) ChangeMembers(context.Context, string, scim.MemberChange) (*scim.Group, error) {
	return nil, scim.ErrNotSupported
}

// hides registers an extension with these attributes
func hides(rows ...*scim.Attribute) func(*scim.ResourceType) {
	return func(t *scim.ResourceType) {
		t.Extensions = append(t.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: "urn:acme:params:scim:schemas:extension:x:2.0:User", Name: "X", Attributes: rows}})
	}
}

// Mounting fails closed. Each of these was, in v1 or in the first version
// of this design, a way to serve a backend by accident: without
// authentication, with empty credentials, under another backend's name, or
// with a schema that switches a protection off.
func TestMountFailsClosed(t *testing.T) {
	gw := newGateway(t, nil)
	good := scimtest.NewMemoryBackend().Backend()
	var nilUsers *memstore.Table[scim.User]
	var nilAuth auth.Authenticator
	withType := func(edit func(*scim.ResourceType)) scim.Backend {
		b := scimtest.NewMemoryBackend().Backend()
		b.UserType = scim.UserType()
		edit(b.UserType)
		return b
	}

	for name, mount := range map[string]func() error{
		"no authenticator":          func() error { return gw.Mount("a", good, nil) },
		"a nil authenticator value": func() error { return gw.Mount("a", good, nilAuth) },
		// v1 refused empty credentials when the configuration was loaded;
		// auth.Basic(os.Getenv("U"), os.Getenv("P")) with nothing set must not mount
		"Basic with nothing":          func() error { return gw.Mount("a", good, auth.Basic("", "")) },
		"Basic without a password":    func() error { return gw.Mount("a", good, auth.Basic("admin", "")) },
		"Bearer with an empty token":  func() error { return gw.Mount("a", good, auth.Bearer("")) },
		"Bearer with one empty token": func() error { return gw.Mount("a", good, auth.Bearer("good", " ")) },
		"Tokens with no token":        func() error { return gw.Mount("a", good, auth.Tokens()) },
		// Two tenants with one token: the last would get what the first sends
		"Tokens with one token twice": func() error {
			return gw.Mount("a", good, auth.Tokens(auth.Token{Value: "placeholder", Principal: auth.Principal{Tenant: "acme"}}, auth.Token{Value: "placeholder", Principal: auth.Principal{Tenant: "globex"}}))
		},
		"ForTenant without a tenant": func() error { return gw.Mount("a", good, auth.ForTenant("", auth.Bearer("t"))) },
		"AnyOf with nothing":         func() error { return gw.Mount("a", good, auth.AnyOf()) },
		"AnyOf with an empty Basic":  func() error { return gw.Mount("a", good, auth.AnyOf(auth.Bearer("t"), auth.Basic("", ""))) },
		"an empty name":              func() error { return gw.Mount("", good, auth.None()) },
		"a name with a slash":        func() error { return gw.Mount("a/b", good, auth.None()) },
		"an empty backend":           func() error { return gw.Mount("a", scim.Backend{}, auth.None()) },
		"a nil pointer as the store": func() error { return gw.Mount("a", scim.Backend{Users: nilUsers}, auth.None()) },
		"members without groups": func() error {
			return gw.Mount("a", scim.Backend{Users: good.Users, Members: fakeMembers{}}, auth.None())
		},
		"a per-caller mount, no resolver": func() error {
			return gw.MountPerCaller("a", scimgateway.PerCaller{Shape: scim.ShapeOf(good)}, auth.None())
		},
		"a per-caller mount, empty shape": func() error {
			return gw.MountPerCaller("a", scimgateway.PerCaller{Resolve: func(context.Context, auth.Principal) (scim.Backend, error) { return good, nil }}, auth.None())
		},
		// A backend narrows the built-in schema; it does not relax it
		"password made returnable": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Attr("password").Returned = scim.ReturnedDefault }), auth.None())
		},
		"password returned on request": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Attr("password").Returned = scim.ReturnedRequest }), auth.None())
		},
		"password made readable": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Attr("password").Mutability = scim.ReadWrite }), auth.None())
		},
		"id made writable": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Attr("id").Mutability = scim.ReadWrite }), auth.None())
		},
		// The gateway never sees such a value, so it can only leave one out
		// when it writes the rest back. That says "keep" of a single value;
		// of a list, or of a part of an object, it would say something else.
		"a never-returned value in a list": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "keys", Type: scim.Complex, MultiValued: true, SubAttributes: []*scim.Attribute{{Name: "value", Type: scim.String}, {Name: "pin", Type: scim.String, Returned: scim.ReturnedNever}}})), auth.None())
		},
		"a list that is never returned": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "pins", Type: scim.String, MultiValued: true, Returned: scim.ReturnedNever})), auth.None())
		},
		"an object that is never returned": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "secret", Type: scim.Complex, Returned: scim.ReturnedNever, SubAttributes: []*scim.Attribute{{Name: "key", Type: scim.String}}})), auth.None())
		},
		// "Nobody may read it" is Returned; without it the value comes back
		"a write-only value that is returned": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "pin", Type: scim.String, Mutability: scim.WriteOnly})), auth.None())
		},
		"a write-only value in an object that is returned": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "door", Type: scim.Complex, SubAttributes: []*scim.Attribute{{Name: "pin", Type: scim.String, Mutability: scim.WriteOnly, Returned: scim.ReturnedRequest}}})), auth.None())
		},
		"an attribute without a name": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Type: scim.String})), auth.None())
		},
		"a name with a dot": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "a.b", Type: scim.String})), auth.None())
		},
		"a name with a space": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "a b", Type: scim.String})), auth.None())
		},
		"a name that starts with a digit": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "1st", Type: scim.String})), auth.None())
		},
		"one name twice": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "badge", Type: scim.String}, &scim.Attribute{Name: "Badge", Type: scim.String})), auth.None())
		},
		"one name twice in an object": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "door", Type: scim.Complex, SubAttributes: []*scim.Attribute{{Name: "pin", Type: scim.String}, {Name: "PIN", Type: scim.String}}})), auth.None())
		},
		"no attribute": func() error {
			return gw.Mount("a", withType(hides(nil)), auth.None())
		},
		"an unknown type": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "x", Type: 99})), auth.None())
		},
		"an unknown mutability": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "x", Type: scim.String, Mutability: 99})), auth.None())
		},
		"an unknown returned rule": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "x", Type: scim.String, Returned: 99})), auth.None())
		},
		"an unknown uniqueness": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "x", Type: scim.String, Uniqueness: 99})), auth.None())
		},
		"a string with sub-attributes": func() error {
			return gw.Mount("a", withType(hides(&scim.Attribute{Name: "x", Type: scim.String, SubAttributes: []*scim.Attribute{{Name: "y", Type: scim.String}}})), auth.None())
		},
		"a core attribute twice": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) {
				t.Schema.Attributes = append(t.Schema.Attributes, t.Attr("title"))
			}), auth.None())
		},
		// Every new user would share the one list, with each other and with
		// whoever made it
		"a default that is a list": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) {
				t.Attr("emails").Default = []any{map[string]any{"value": "a@example.com"}}
			}), auth.None())
		},
		"a default that is an object": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Attr("name").Default = map[string]any{"givenName": "a"} }), auth.None())
		},
		"groups made writable": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Attr("groups").Mutability = scim.ReadWrite }), auth.None())
		},
		"id compared without case": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Attr("id").CaseExact = false }), auth.None())
		},
		"a type changed": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Attr("active").Type = scim.String }), auth.None())
		},
		"a core attribute the struct has no field for": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) {
				t.Schema.Attributes = append(t.Schema.Attributes, &scim.Attribute{Name: "shoeSize", Type: scim.Integer, Required: true})
			}), auth.None())
		},
		"a sub-attribute the struct has no field for": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) {
				name := t.Attr("name")
				name.SubAttributes = append(name.SubAttributes, &scim.Attribute{Name: "nickname"})
			}), auth.None())
		},
		"an extension without a URN": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) {
				t.Extensions = append(t.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: "acme"}})
			}), auth.None())
		},
		"a required attribute made optional": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Attr("userName").Required = false }), auth.None())
		},
		"a required attribute removed": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Remove("userName") }), auth.None())
		},
		"a default of the wrong type": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Attr("active").Default = "yes" }), auth.None())
		},
		"a default of the wrong type in an extension": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Extensions[0].Schema.Attr("department").Default = 7 }), auth.None())
		},
		"a member store without the members attribute": func() error {
			b := scimtest.NewMemoryBackend().Backend()
			b.Members, b.GroupType = fakeMembers{}, scim.GroupType()
			b.GroupType.Remove("members")
			return gw.Mount("a", b, auth.None())
		},
		"a member store and members that clients cannot change": func() error {
			b := scimtest.NewMemoryBackend().Backend()
			b.Members, b.GroupType = fakeMembers{}, scim.GroupType()
			b.GroupType.Attr("members").Mutability = scim.ReadOnly
			return gw.Mount("a", b, auth.None())
		},
		"a member store and members that are set once": func() error {
			b := scimtest.NewMemoryBackend().Backend()
			b.Members, b.GroupType = fakeMembers{}, scim.GroupType()
			b.GroupType.Attr("members").Mutability = scim.Immutable
			return gw.Mount("a", b, auth.None())
		},
		"a member store and members that are required": func() error {
			b := scimtest.NewMemoryBackend().Backend()
			b.Members, b.GroupType = fakeMembers{}, scim.GroupType()
			b.GroupType.Attr("members").Required = true
			return gw.Mount("a", b, auth.None())
		},
		// The request's token is trimmed, so these could never match
		"Bearer with a line end":     func() error { return gw.Mount("a", good, auth.Bearer("token\n")) },
		"Bearer with a space before": func() error { return gw.Mount("a", good, auth.Bearer(" token")) },
		"Func without a function":    func() error { return gw.Mount("a", good, auth.Func(nil, nil)) },
		"another endpoint": func() error {
			return gw.Mount("a", withType(func(t *scim.ResourceType) { t.Endpoint = "/Schemas" }), auth.None())
		},
	} {
		// "taken" would be the name of a bad mount that went through before
		if err := mount(); err == nil || strings.Contains(err.Error(), "is taken") {
			t.Errorf("%s: not refused (%v)", name, err)
		}
	}
	// What a backend may do: remove, tighten, require, extend
	narrowed := withType(func(t *scim.ResourceType) {
		t.Remove("password")
		t.Remove("externalId")
		t.Remove("x509Certificates")
		t.Attr("title").Mutability = scim.ReadOnly
		t.Attr("displayName").Required = true
		t.Extensions = append(t.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: "urn:acme:params:scim:schemas:extension:hr:2.0:User", Name: "HR",
			Attributes: []*scim.Attribute{{Name: "badge", Type: scim.String}, {Name: "pin", Type: scim.String, Mutability: scim.WriteOnly, Returned: scim.ReturnedNever}}}})
	})
	if err := gw.Mount("narrowed", narrowed, auth.Bearer("secret")); err != nil {
		t.Errorf("a narrowed schema: %v", err)
	}
	if err := gw.Mount("narrowed", good, auth.Bearer("other")); err == nil {
		t.Error("a second backend took a name that was in use")
	}
	// Nothing of the failed mounts is served
	if got := call(gw, "GET", "/a/Users/1", ""); got.Code != 404 || !strings.Contains(got.Body.String(), "urn:ietf:params:scim:api:messages:2.0:Error") {
		t.Errorf("a mount that failed answers %d %s", got.Code, got.Body)
	}
}

// The message about an object that is write-only says what to do, whatever its
// returned is: neither is possible.
func TestAWriteOnlyObjectIsRefusedOnce(t *testing.T) {
	for _, returned := range []scim.Returned{scim.ReturnedDefault, scim.ReturnedNever} {
		b := scimtest.NewMemoryBackend().Backend()
		b.UserType = scim.UserType()
		b.UserType.Extensions = append(b.UserType.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: "urn:acme:door", Attributes: []*scim.Attribute{
			{Name: "door", Type: scim.Complex, Mutability: scim.WriteOnly, Returned: returned, SubAttributes: []*scim.Attribute{{Name: "pin", Mutability: scim.WriteOnly, Returned: scim.ReturnedNever}}},
		}}})
		if err := newGateway(t, nil).Mount("a", b, auth.None()); err == nil || !strings.Contains(err.Error(), "say so of its sub-attributes") {
			t.Errorf("returned %v: %v", returned, err)
		}
	}
}

// An authenticator built from empty credentials refuses every request, so
// it fails closed even where nothing checks it: behind a wrapper of the
// application's own, which Mount cannot look into.
func TestEmptyCredentialsNeverAuthenticate(t *testing.T) {
	type wrapped struct{ auth.Authenticator }
	for name, a := range map[string]auth.Authenticator{
		"Basic":     auth.Basic("", ""),
		"Bearer":    auth.Bearer(""),
		"ForTenant": auth.ForTenant("", auth.Bearer("t")),
	} {
		gw := newGateway(t, nil)
		if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), wrapped{a}); err != nil {
			t.Fatalf("%s behind a wrapper: %v", name, err)
		}
		for _, header := range []string{"", "Basic Og==", "Bearer ", "Bearer t", "Basic " + "YWRtaW46"} {
			got := call(gw, "POST", "/hr/Users", `{"userName":"intruder"}`, func(r *http.Request) {
				if header != "" {
					r.Header.Set("Authorization", header)
				}
			})
			if got.Code != 401 && got.Code != 403 {
				t.Errorf("%s with Authorization %q: %d, want a refusal", name, header, got.Code)
			}
		}
	}
}

// failing is a user store whose Get returns a given error
type failing struct {
	scim.Store[scim.User]
	err error
}

func (f failing) Get(context.Context, string, scim.GetOptions) (*scim.User, error) { return nil, f.err }

// TestOneErrorContract: the status comes from the kind of the error, on
// every method; anything else is a 500 with a fixed body. The text of a
// backend's error is logged and never sent. And the kind decides, not the
// cause: an error that says "unavailable" is not a 404 because something
// inside it once failed to find something.
func TestOneErrorContract(t *testing.T) {
	secret := errors.New("pq: connection refused at 10.0.0.5:5432 (password=hunter2)")
	lookup := fmt.Errorf("tenant config: %w", scim.ErrNotFound)
	for name, c := range map[string]struct {
		err        error
		status     int
		scimType   string
		retryAfter string
		detail     string
	}{
		"a plain error is a 500, not a 404": {secret, 500, "", "", "Internal server error"},
		"a wrapped sentinel":                {fmt.Errorf("lookup: %w", scim.ErrNotFound), 404, "", "", "Resource not found"},
		"a detail for the client":           {scim.Errorf(scim.ErrForbidden, "tenant suspended"), 403, "", "", "tenant suspended"},
		"rate limited with a time":          {scim.RetryAfter(scim.ErrRateLimited, 1500*time.Millisecond, secret), 429, "", "2", "Too many requests"},
		"unavailable with a time":           {scim.RetryAfter(scim.ErrUnavailable, 30*time.Second, secret), 503, "", "30", "The service is unavailable"},
		"an unsupported filter":             {scim.ErrInvalidFilter, 400, "invalidFilter", "", ""},
		"a deadline is a 500":               {context.DeadlineExceeded, 500, "", "", "Internal server error"},
		"a nil resource without an error":   {nil, 500, "", "", "Internal server error"},
		// the kind decides, not the cause: each of these was once answered 404
		"unavailable, caused by a not-found":   {scim.RetryAfter(scim.ErrUnavailable, 5*time.Second, lookup), 503, "", "5", "The service is unavailable"},
		"invalid value, caused by a not-found": {&scim.Error{Kind: scim.ErrInvalidValue, Detail: "bad manager", Err: lookup}, 400, "invalidValue", "", "bad manager"},
		"two sentinels joined":                 {errors.Join(scim.ErrUnavailable, scim.ErrNotFound), 503, "", "", "The service is unavailable"},
	} {
		var logs bytes.Buffer
		gw := newGateway(t, &logs)
		if err := gw.Mount("hr", scim.Backend{Users: failing{scimtest.NewMemoryBackend().Users, c.err}}, auth.None()); err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{"GET", "PATCH", "PUT"} {
			body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"nickName","value":"x"}],"userName":"u"}`
			got := call(gw, method, "/hr/Users/1", body)
			if got.Code != c.status || got.body["status"] != strconv.Itoa(c.status) || got.Header().Get("Retry-After") != c.retryAfter {
				t.Errorf("%s, %s: status %d %v, Retry-After %q; want %d and %q", name, method, got.Code, got.body["status"], got.Header().Get("Retry-After"), c.status, c.retryAfter)
			}
			if c.scimType != "" && got.body["scimType"] != c.scimType || c.detail != "" && got.body["detail"] != c.detail {
				t.Errorf("%s, %s: scimType %v, detail %v", name, method, got.body["scimType"], got.body["detail"])
			}
			if strings.Contains(got.Body.String(), "hunter2") || strings.Contains(got.Body.String(), "10.0.0.5") || strings.Contains(got.Body.String(), "tenant config") {
				t.Errorf("%s, %s: the backend's error text reached the client: %s", name, method, got.Body)
			}
		}
		if c.status >= 500 && c.status != 501 && !strings.Contains(logs.String(), "level=ERROR") {
			t.Errorf("%s: a server error was not logged", name)
		}
	}
}

// leaky is a store as a v1 plugin often is: it returns what it stores,
// password included, and records what Replace is given
type leaky struct {
	*memstore.Table[scim.User]
	replaced *string
}

func newLeaky() leaky {
	return leaky{memstore.NewTable(memstore.Config[scim.User]{
		Head:   func(u *scim.User) (*string, **scim.Meta) { return &u.ID, &u.Meta },
		Unique: func(u *scim.User) string { return strings.ToLower(u.UserName) },
	}), new(string)}
}

func (l leaky) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	*l.replaced = u.Password
	return l.Table.Replace(ctx, id, u, o)
}

// TestThePasswordStopsAtTheBoundary: "password never returned, filtered or
// sorted on" holds whatever the store returns and whatever the backend did
// to its schema. In the first version of this design the rule was a row of
// the schema table, and a backend that removed the row, which is the honest
// thing for a backend without passwords, switched the rule off: GET
// returned the password and a filter on it worked as an oracle.
func TestThePasswordStopsAtTheBoundary(t *testing.T) {
	for name, edit := range map[string]func(*scim.ResourceType){
		"the built-in schema":        nil,
		"the password row removed":   func(t *scim.ResourceType) { t.Remove("password") },
		"every optional row removed": func(t *scim.ResourceType) { t.Schema.Attributes = t.Schema.Attributes[:1]; t.Extensions = nil },
	} {
		store := newLeaky()
		backend := scim.Backend{Users: store}
		if edit != nil {
			backend.UserType = scim.UserType()
			edit(backend.UserType)
		}
		gw := newGateway(t, nil)
		if err := gw.Mount("hr", backend, auth.None()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// the store holds a hash, as if v1 had put it there
		stored, _ := store.Create(context.Background(), &scim.User{UserName: "alice", Password: "$2a$10$storedBcryptHash"}, scim.CreateOptions{})
		path := "/hr/Users/" + stored.ID

		for _, request := range [][3]string{
			{"GET", path, ""},
			{"GET", path + "?attributes=password,userName", ""},
			{"GET", "/hr/Users", ""},
			{"GET", "/hr/Users?filter=" + url.QueryEscape(`userName eq "alice"`) + "&attributes=password", ""},
			{"POST", "/hr/Users/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"attributes":["password"]}`},
			{"PATCH", path, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"alice2"}]}`},
			{"PUT", path, `{"userName":"alice3"}`},
		} {
			if got := call(gw, request[0], request[1], request[2]); got.Code >= 300 || strings.Contains(got.Body.String(), "storedBcryptHash") || strings.Contains(got.Body.String(), `"password"`) {
				t.Errorf("%s, %s %s: %d %s", name, request[0], request[1], got.Code, got.Body)
			}
		}
		// A write that does not name the password hands the store none: the
		// store's own hash never comes back to it as "new clear text"
		if *store.replaced != "" {
			t.Errorf("%s: Replace received Password=%q after a PUT that named none", name, *store.replaced)
		}
		// No oracle: a filter on the password is refused, or, when the
		// backend has no password row, names an attribute that does not
		// exist and so matches nothing. Either way it cannot tell a prefix.
		for _, f := range []string{`password sw "$2a"`, `password pr`, `userName eq "alice3" and password co "Bcrypt"`} {
			got := call(gw, "GET", "/hr/Users?filter="+url.QueryEscape(f), "")
			if total, _ := got.body["totalResults"].(float64); got.Code != 400 && (got.Code != 200 || total != 0) {
				t.Errorf("%s, filter %s: %d with %v results; it must be refused or match nothing", name, f, got.Code, got.body["totalResults"])
			}
		}
		// A sort by it is refused, or has nothing to sort by: the engine
		// holds no password to order the page with
		if got := call(gw, "GET", "/hr/Users?sortBy=password", ""); got.Code != 400 && got.Code != 200 {
			t.Errorf("%s, sortBy=password: %d", name, got.Code)
		}
	}
}

func TestAuthenticationAndRepresentation(t *testing.T) {
	gw := newGateway(t, nil)
	backend := scimtest.NewMemoryBackend()
	if err := gw.Mount("hr", backend.Backend(), auth.AnyOf(auth.Bearer("secret"), auth.Basic("idp", "pw"))); err != nil {
		t.Fatal(err)
	}
	token := func(r *http.Request) { r.Header.Set("Authorization", "bearer secret") } // the scheme is case-insensitive

	// 401 with every challenge the mount's authenticators stand for
	if got := call(gw, "GET", "/hr/Users/1", ""); got.Code != 401 || len(got.Header().Values("WWW-Authenticate")) != 2 {
		t.Errorf("no credentials: %d, challenges %v", got.Code, got.Header().Values("WWW-Authenticate"))
	}
	for name, set := range map[string]func(*http.Request){
		"a wrong token":    bearer("wrong"),
		"an empty token":   bearer(""),
		"a wrong password": func(r *http.Request) { r.SetBasicAuth("idp", "nope") },
		"an empty Basic":   func(r *http.Request) { r.Header.Set("Authorization", "Basic Og==") },
	} {
		for _, target := range [][2]string{{"GET", "/hr/Users"}, {"POST", "/hr/Users"}, {"GET", "/hr/Users/1"}, {"PUT", "/hr/Users/1"}, {"PATCH", "/hr/Users/1"},
			{"DELETE", "/hr/Users/1"}, {"POST", "/hr/Users/.search"}, {"POST", "/hr/Bulk"}, {"POST", "/hr/.search"}, {"POST", "/hr/Schemas"}, {"DELETE", "/hr/ResourceTypes/User"}} {
			if got := call(gw, target[0], target[1], "{}", set); got.Code != 401 {
				t.Errorf("%s, %s %s: %d", name, target[0], target[1], got.Code)
			}
		}
	}
	// only GET and HEAD on discovery are public
	for _, path := range []string{"/hr/ResourceTypes", "/hr/ResourceTypes/User", "/hr/Schemas", "/hr/Schemas/" + scim.SchemaUser, "/hr/ServiceProviderConfig"} {
		if got := call(gw, "GET", path, ""); got.Code != 200 {
			t.Errorf("GET %s without credentials: %d", path, got.Code)
		}
		if got := call(gw, "HEAD", path, ""); got.Code != 200 || got.Body.Len() != 0 {
			t.Errorf("HEAD %s: %d with %d bytes", path, got.Code, got.Body.Len())
		}
	}

	created := call(gw, "POST", "/hr/Users", `{"userName":"alice","password":"s3cret","id":"chosen-by-client","meta":{"version":"99"},"groups":[{"value":"g"}]}`, token)
	if created.Code != 201 || created.body["id"] == "chosen-by-client" || created.body["password"] != nil || created.body["groups"] != nil ||
		created.Header().Get("ETag") != `W/"1"` || created.Header().Get("Content-Type") != "application/scim+json" || created.body["active"] != true {
		t.Fatalf("create: %d %s %v", created.Code, created.Body, created.Header())
	}
	id := created.body["id"].(string)
	if created.body["meta"].(map[string]any)["location"] != "https://id.example.com/scim/hr/Users/"+id || created.Header().Get("Location") == "" {
		t.Errorf("location: %v", created.body["meta"])
	}
	// the password is write-only: stored, never returned, not even when asked for
	if !backend.CheckPassword(id, "s3cret") {
		t.Error("the password did not reach the store")
	}
	// a PUT that leaves the password out keeps it, and ignores the read-only attributes it carries (Okta sends them)
	if got := call(gw, "PUT", "/hr/Users/"+id, `{"id":"other","userName":"alice","displayName":"Alice","meta":{"version":"99"},"groups":[]}`, token); got.Code != 200 || got.body["id"] != id || got.body["displayName"] != "Alice" || !backend.CheckPassword(id, "s3cret") {
		t.Errorf("put: %d %s", got.Code, got.Body)
	}
	// HEAD of a resource is its GET without the body
	if got := call(gw, "HEAD", "/hr/Users/"+id, "", token); got.Code != 200 || got.Body.Len() != 0 || got.Header().Get("ETag") == "" {
		t.Errorf("HEAD: %d, %d bytes, ETag %q", got.Code, got.Body.Len(), got.Header().Get("ETag"))
	}
	// $ref is the gateway's: a member gets one, by its type
	group := call(gw, "POST", "/hr/Groups", `{"displayName":"G","members":[{"value":"`+id+`"},{"value":"g2","type":"Group","$ref":"https://evil.example.com/x"}]}`, token)
	members, _ := group.body["members"].([]any)
	if group.Code != 201 || len(members) != 2 || members[0].(map[string]any)["$ref"] != "https://id.example.com/scim/hr/Users/"+id ||
		members[1].(map[string]any)["$ref"] != "https://id.example.com/scim/hr/Groups/g2" {
		t.Errorf("members: %d %s", group.Code, group.Body)
	}
}

// What the v1 CHANGELOG records about requests, kept. A lookup that stops
// matching makes an identity provider create a duplicate.
func TestRequestsAsV1ReadThem(t *testing.T) {
	gw := newGateway(t, nil)
	if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.None()); err != nil {
		t.Fatal(err)
	}
	if got := call(gw, "POST", "/hr/Users", `{"userName":"CORP\\jdoe","externalId":"AbC-1","displayName":"J"}`); got.Code != 201 {
		t.Fatal(got.Body)
	}
	total := func(query string) any {
		t.Helper()
		got := call(gw, "GET", "/hr/Users?"+query, "")
		if got.Code != 200 {
			return fmt.Sprint(got.Code, " ", got.body["scimType"])
		}
		return got.body["totalResults"]
	}
	filter := func(f string) string { return "filter=" + url.QueryEscape(f) }
	for query, want := range map[string]any{
		filter(`externalId eq "AbC-1"`):          float64(1),
		filter(`externalId eq "abc-1"`):          float64(0), // RFC 7643 section 3.1: case-exact; v1 compared without case
		filter(`userName eq "corp\jdoe"`):        float64(1), // v1.3.0: a backslash that starts no escape is kept
		filter(`userName eq "CORP\\jdoe"`):       float64(1),
		filter(`userName Eq "corp\\JDOE"`):       float64(1),
		filter(`meta.resourceType eq "User"`):    float64(1), // RFC 7644 section 3.4.2.1
		filter(`meta.resourceType eq "Group"`):   float64(0),
		filter(`userName eq "nobody"`):           float64(0), // 200 with nothing, never an error
		"count=0":                                float64(1), // the total alone
		"startIndex=-5&count=-1":                 float64(1), // below the minimum is the minimum
		"count=abc":                              "400 invalidValue",
		"startIndex=x":                           "400 invalidValue",
		"sortBy=" + url.QueryEscape("emails[[["): "400 invalidPath",
		filter(`userName eq`):                    "400 invalidFilter",
	} {
		if got := total(query); got != want {
			t.Errorf("GET /Users?%s: %v, want %v", query, got, want)
		}
	}
	for name, c := range map[string]struct {
		method, path, body string
		status             int
		scimType           string
	}{
		"content after the JSON document (v1.1.1)": {"POST", "/hr/Users", `{"userName":"a"} {"userName":"b"}`, 400, "invalidSyntax"},
		"userName as a number":                     {"POST", "/hr/Users", `{"userName":123}`, 400, "invalidValue"},
		"emails as a string":                       {"POST", "/hr/Users", `{"userName":"a","emails":"a@b.c"}`, 400, "invalidValue"},
		"a control character in userName (v1.3.0)": {"POST", "/hr/Users", `{"userName":"a\u0007b"}`, 400, "invalidValue"},
		"a blank userName":                         {"POST", "/hr/Users", `{"userName":"  "}`, 400, "invalidValue"},
		"a filter on a discovery list is ignored":  {"GET", "/hr/Schemas?filter=" + url.QueryEscape(`name eq "User"`), "", 200, ""},
	} {
		if got := call(gw, c.method, c.path, c.body); got.Code != c.status || c.scimType != "" && got.body["scimType"] != c.scimType {
			t.Errorf("%s: %d %v, want %d %s", name, got.Code, got.body["scimType"], c.status, c.scimType)
		}
	}
	// "active": "true" in a POST body is accepted as it is in a PATCH: one rule
	if got := call(gw, "POST", "/hr/Users", `{"userName":"b","active":"False","emails":[{"value":"b@x.y","primary":"True"}]}`); got.Code != 201 || got.body["active"] != false {
		t.Errorf("a boolean as a string in a POST: %d %s", got.Code, got.Body)
	}
}

// An id is data, not a path: a directory name as an id survives the URL
// in both directions.
func TestIdentifiersAreEscaped(t *testing.T) {
	gw := newGateway(t, nil)
	table := scimtest.NewMemoryBackend().Users
	if err := gw.Mount("dir", scim.Backend{Users: fixedID{table, "cn=John Doe,ou=a/b?c#d"}}, auth.None()); err != nil {
		t.Fatal(err)
	}
	created := call(gw, "POST", "/dir/Users", `{"userName":"john"}`)
	location := created.Header().Get("Location")
	if created.Code != 201 || location != "https://id.example.com/scim/dir/Users/cn=John%20Doe%2Cou=a%2Fb%3Fc%23d" {
		t.Fatalf("%d, Location %q", created.Code, location)
	}
	if got := call(gw, "GET", strings.TrimPrefix(location, "https://id.example.com/scim"), ""); got.Code != 200 {
		t.Errorf("following the Location: %d %s", got.Code, got.Body)
	}
	if got := call(gw, "GET", "/dir/Users?filter="+url.QueryEscape(`meta.location eq "`+location+`"`), ""); got.body["totalResults"] != float64(1) {
		t.Errorf("a filter on meta.location: %s", got.Body)
	}
}

// An id comes from the client. What no resource is called is answered
// before a store sees it: a store that builds an upstream URL from an id is
// one forgotten escape away from another resource.
func TestIdentifiersAreOnePathSegment(t *testing.T) {
	for id, reaches := range map[string]bool{
		"a": true, "a%2Fb": true, "a%2F..b": true, "a%20b": true, "a:b": true, "...": true, "J%C3%B6rg": true,
		"a/b": false, "../../admin/keys": false, "a//b": false, "a/.search": false, "%00": false, "a%0Ab": false, "%7F": false, "..": false, "%2E%2E": false, ".": false, "..%2F..%2Fadmin%2Fkeys": false, "a%2F..%2Fb": false, "a%2F.": false, "%FF": false,
	} {
		seen := false
		backend := scimtest.NewMemoryBackend().Backend()
		backend.Users = looks{backend.Users, func() { seen = true }}
		gw := openGateway(t, backend, scimgateway.Limits{})
		for _, method := range []string{"GET", "PUT", "PATCH", "DELETE"} {
			seen = false
			body := map[string]string{"PUT": `{"userName":"u"}`, "PATCH": patchHead + `{"op":"replace","path":"title","value":"t"}]}`}[method]
			if got := call(gw, method, "/hr/Users/"+id, body); got.Code != 404 || seen != reaches {
				t.Errorf("%s %q: %d, the store was asked: %v; want 404 and %v", method, id, got.Code, seen, reaches)
			}
			if method == "GET" {
				continue
			}
			seen = false
			op := `{"method":"` + method + `","path":"/Users/` + id + `"`
			if body != "" {
				op += `,"data":` + body
			}
			if got := bulk(t, gw, op+`}`)[0]; fmt.Sprint(got["status"])[0] != '4' || seen != reaches {
				t.Errorf("bulk %s %q: %v, the store was asked: %v; want an error and %v", method, id, got, seen, reaches)
			}
		}
	}
}

// looks tells when a store is asked for one resource
type looks struct {
	scim.Store[scim.User]
	asked func()
}

func (l looks) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	l.asked()
	return l.Store.Get(ctx, id, o)
}

func (l looks) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	l.asked()
	return l.Store.Delete(ctx, id, o)
}

// fixedID is a store whose backend chooses ids that are not URL-safe
type fixedID struct {
	scim.Store[scim.User]
	id string
}

func (f fixedID) rename(u *scim.User, err error) (*scim.User, error) {
	if u != nil {
		u.ID = f.id
	}
	return u, err
}

func (f fixedID) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	return f.rename(f.Store.Create(ctx, u, o))
}

func (f fixedID) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	page, err := f.List(ctx, scim.Query{StartIndex: 1, Count: 1})
	if id != f.id || err != nil || len(page.Resources) == 0 {
		return nil, scim.ErrNotFound
	}
	return page.Resources[0], nil
}

func (f fixedID) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	all, err := f.Store.List(ctx, scim.Query{StartIndex: 1, Count: 10})
	for _, u := range all.Resources {
		u.ID = f.id
	}
	if err != nil {
		return all, err
	}
	// the stored ids differ from the ones this store shows, so the filter
	// is applied to what it shows
	return filterUsers(all.Resources, q)
}
