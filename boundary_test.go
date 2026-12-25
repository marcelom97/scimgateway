package scimgateway_test

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

const vaultURN = "urn:acme:params:scim:schemas:extension:vault:2.0:User"

// vaultStore returns every user with extension data spelled as it likes
type vaultStore struct {
	scim.Store[scim.User]
	extensions map[string]json.RawMessage
}

func (s vaultStore) with(u *scim.User) *scim.User {
	if u != nil {
		u.Extensions = map[string]json.RawMessage{}
		for k, v := range s.extensions {
			u.Extensions[k] = v
		}
	}
	return u
}

func (s vaultStore) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	u, err := s.Store.Create(ctx, u, o)
	return s.with(u), err
}

func (s vaultStore) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	u, err := s.Store.Get(ctx, id, o)
	return s.with(u), err
}

func (s vaultStore) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	page, err := s.Store.List(ctx, scim.Query{StartIndex: 1, Count: 100})
	if err != nil {
		return page, err
	}
	for _, u := range page.Resources {
		s.with(u)
	}
	return inmem.List(page.Resources, q)
}

// Attribute names and schema URNs compare without case (RFC 7643 section
// 2.1), so what is never returned is not returned however a store spells it.
func TestNeverReturnedInAnySpelling(t *testing.T) {
	lower := strings.ToLower(vaultURN)
	for name, extensions := range map[string]map[string]json.RawMessage{
		"as the schema has it":    {vaultURN: json.RawMessage(`{"apiKey":"s3cr3t","hint":"blue","login":{"pin":"s3cr3t","user":"b"}}`)},
		"lower case":              {vaultURN: json.RawMessage(`{"apikey":"s3cr3t","hint":"blue","login":{"pin":"s3cr3t"}}`)},
		"upper case":              {vaultURN: json.RawMessage(`{"APIKEY":"s3cr3t","hint":"blue"}`)},
		"two spellings at once":   {vaultURN: json.RawMessage(`{"apiKey":"x","ApiKey":"s3cr3t","hint":"blue"}`)},
		"a sub-attribute":         {vaultURN: json.RawMessage(`{"hint":"blue","Login":{"PIN":"s3cr3t","user":"b"}}`)},
		"a list for the object":   {vaultURN: json.RawMessage(`{"hint":"blue","Login":[{"Pin":"s3cr3t","user":"b"}]}`)},
		"a text for the object":   {vaultURN: json.RawMessage(`{"hint":"blue","login":"s3cr3t"}`)},
		"the URN in another case": {lower: json.RawMessage(`{"apiKey":"s3cr3t","hint":"blue"}`)},
		"the URN in two cases":    {vaultURN: json.RawMessage(`{"hint":"blue"}`), lower: json.RawMessage(`{"apiKey":"s3cr3t","hint":"blue"}`)},
	} {
		userType := scim.UserType()
		pin := &scim.Attribute{Name: "pin", Type: scim.String, Mutability: scim.WriteOnly, Returned: scim.ReturnedNever}
		userType.Extensions = append(userType.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: vaultURN, Name: "Vault", Attributes: []*scim.Attribute{
			{Name: "apiKey", Type: scim.String, Mutability: scim.WriteOnly, Returned: scim.ReturnedNever},
			{Name: "hint", Type: scim.String},
			{Name: "login", Type: scim.Complex, SubAttributes: []*scim.Attribute{pin, {Name: "user", Type: scim.String}}},
		}}})
		gw := newGateway(t, nil)
		store := vaultStore{scimtest.NewMemoryBackend().Users, extensions}
		if err := gw.Mount("hr", scim.Backend{Users: store, UserType: userType}, auth.None()); err != nil {
			t.Fatal(err)
		}
		created := call(gw, "POST", "/hr/Users", `{"userName":"bjensen"}`)
		id, _ := created.body["id"].(string)
		for request, got := range map[string]reply{
			"POST": created,
			"GET":  call(gw, "GET", "/hr/Users/"+id, ""),
			"list": call(gw, "GET", "/hr/Users", ""),
		} {
			if got.Code >= 300 || strings.Contains(got.Body.String(), "s3cr3t") || !strings.Contains(got.Body.String(), "blue") {
				t.Errorf("%s, %s: %d %s", name, request, got.Code, got.Body)
			}
		}
	}
}

// recording keeps the queries that reach the store
type recording struct {
	scim.Store[scim.User]
	seen *[]string
}

func (r recording) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	text := ""
	if q.Filter != nil {
		text = q.Filter.String()
	}
	if q.Sort != nil {
		text += " sortBy " + q.Sort.By.String()
	}
	*r.seen = append(*r.seen, text)
	return r.Store.List(ctx, q)
}

// A core attribute that no schema row describes has no value, for the
// gateway and so for the store: a store that searches its stored JSON must
// not be asked about it. With the password row removed, a filter or a sort
// on password would otherwise answer from a hash that v1 stored there.
func TestUnknownCoreAttributesDoNotReachTheStore(t *testing.T) {
	var seen []string
	userType := scim.UserType()
	userType.Remove("password")
	gw := newGateway(t, nil)
	if err := gw.Mount("hr", scim.Backend{Users: recording{scimtest.NewMemoryBackend().Users, &seen}, UserType: userType}, auth.None()); err != nil {
		t.Fatal(err)
	}
	call(gw, "POST", "/hr/Users", `{"userName":"alice"}`)
	call(gw, "POST", "/hr/Users", `{"userName":"bob"}`)
	for query, want := range map[string]float64{
		"filter=" + url.QueryEscape(`password sw "$2a"`):                         0,
		"filter=" + url.QueryEscape(`password pr`):                               0,
		"filter=" + url.QueryEscape(`password eq null`):                          2,
		"filter=" + url.QueryEscape(`password ne "x"`):                           2,
		"filter=" + url.QueryEscape(`not (password pr)`):                         2,
		"filter=" + url.QueryEscape(`userName eq "alice" and not (password pr)`): 1,
		"filter=" + url.QueryEscape(`userName eq "alice" or password co "x"`):    1,
		"filter=" + url.QueryEscape(`password[value eq "x"]`):                    0,
		"filter=" + url.QueryEscape(`name.secret sw "x"`):                        0,
		"sortBy=password": 2,
		"sortBy=password&sortOrder=descending&filter=" + url.QueryEscape(`userName pr`): 2,
	} {
		got := call(gw, "GET", "/hr/Users?"+query, "")
		if got.Code != 200 || got.body["totalResults"] != want {
			t.Errorf("%s: %d, total %v, want %v", query, got.Code, got.body["totalResults"], want)
		}
	}
	for _, q := range seen {
		if strings.Contains(q, "password") || strings.Contains(q, "secret") {
			t.Errorf("the store was asked for %q", q)
		}
	}
}

// rounds counts how many read-modify-writes are open at once
type rounds struct {
	scim.Store[scim.User]
	open, most *atomic.Int64
}

func (r rounds) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	n := r.open.Add(1)
	for m := r.most.Load(); n > m && !r.most.CompareAndSwap(m, n); m = r.most.Load() {
	}
	time.Sleep(5 * time.Millisecond)
	return r.Store.Get(ctx, id, o)
}

func (r rounds) Replace(ctx context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	defer r.open.Add(-1)
	return r.Store.Replace(ctx, id, u, o)
}

// Writes to one resource take turns whichever credential of its tenant they
// come with: the resource belongs to the tenant, not to the caller.
func TestCredentialsOfOneTenantShareTheQueue(t *testing.T) {
	users := scimtest.NewMemoryBackend().Users
	var open, most atomic.Int64
	backend := scim.Backend{Users: rounds{users, &open, &most}}
	gw := newGateway(t, nil)
	tokens := auth.Tokens(
		auth.Token{Value: "one", Principal: auth.Principal{Subject: "idp-one", Tenant: "acme"}},
		auth.Token{Value: "two", Principal: auth.Principal{Subject: "idp-two", Tenant: "acme"}},
	)
	if err := gw.MountPerCaller("hr", scimgateway.PerCaller{
		Shape:   scim.ShapeOf(backend),
		Resolve: func(context.Context, auth.Principal) (scim.Backend, error) { return backend, nil },
	}, tokens); err != nil {
		t.Fatal(err)
	}
	created, err := users.Create(context.Background(), &scim.User{UserName: "alice"}, scim.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"` + strings.Repeat("x", i+1) + `"}]}`
			if got := call(gw, "PATCH", "/hr/Users/"+created.ID, body, bearer([]string{"one", "two"}[i%2])); got.Code != 200 {
				t.Errorf("PATCH: %d %s", got.Code, got.Body)
			}
		}()
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Errorf("%d writes to one user were open at once, want 1", most.Load())
	}
}
