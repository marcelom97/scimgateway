package scimgateway_test

import (
	"context"
	"slices"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/internal/sqlish"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// audit writes down who called which method of a store
type audit struct{ calls *[]string }

func (a audit) note(ctx context.Context, method string) {
	caller, ok := auth.FromContext(ctx)
	if !ok {
		caller.Subject = "nobody"
	}
	*a.calls = append(*a.calls, method+" "+caller.Subject+"@"+caller.Tenant)
}

type audited[T any] struct {
	scim.Store[T]
	audit
}

func (s audited[T]) Get(ctx context.Context, id string, o scim.GetOptions) (*T, error) {
	s.note(ctx, "Get")
	return s.Store.Get(ctx, id, o)
}

func (s audited[T]) List(ctx context.Context, q scim.Query) (scim.Page[T], error) {
	s.note(ctx, "List")
	return s.Store.List(ctx, q)
}

func (s audited[T]) Create(ctx context.Context, r *T, o scim.CreateOptions) (*T, error) {
	s.note(ctx, "Create")
	return s.Store.Create(ctx, r, o)
}

func (s audited[T]) Replace(ctx context.Context, id string, r *T, o scim.ReplaceOptions) (*T, error) {
	s.note(ctx, "Replace")
	return s.Store.Replace(ctx, id, r, o)
}

func (s audited[T]) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	s.note(ctx, "Delete")
	return s.Store.Delete(ctx, id, o)
}

type auditedMembers struct {
	scim.MemberStore
	audit
}

func (s auditedMembers) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (*scim.Group, error) {
	s.note(ctx, "ChangeMembers")
	return s.MemberStore.ChangeMembers(ctx, id, c)
}

// Every method of a store can ask who is calling, on every way to it
func TestAStoreSeesItsCaller(t *testing.T) {
	var calls []string
	a := audit{&calls}
	b := sqlish.Open().For("acme")
	b.Users, b.Groups, b.Members = audited[scim.User]{b.Users, a}, audited[scim.Group]{b.Groups, a}, auditedMembers{b.Members, a}
	tokens := auth.Tokens(auth.Token{Value: "token-one", Principal: auth.Principal{Subject: "entra", Tenant: "acme"}}, auth.Token{Value: "token-two", Principal: auth.Principal{Subject: "okta", Tenant: "acme"}})

	gw := newGateway(t, nil)
	if err := gw.Mount("hr", b, tokens); err != nil {
		t.Fatal(err)
	}
	perCaller := scimgateway.PerCaller{Shape: scim.ShapeOf(b), Resolve: func(ctx context.Context, caller auth.Principal) (scim.Backend, error) {
		a.note(ctx, "Resolve")
		return b, nil
	}}
	if err := gw.MountPerCaller("tenants", perCaller, tokens); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i, c := range []struct{ mount, token, caller string }{
		{"/hr", "token-one", " entra@acme"}, {"/hr", "token-two", " okta@acme"}, {"/tenants", "token-two", " okta@acme"},
	} {
		calls = nil
		as := bearer(c.token)
		name := string(rune('a' + i))
		user := c.mount + "/Users/" + call(gw, "POST", c.mount+"/Users", `{"userName":"`+name+`"}`, as).body["id"].(string)
		group := c.mount + "/Groups/" + call(gw, "POST", c.mount+"/Groups", `{"displayName":"`+name+`"}`, as).body["id"].(string)
		for _, r := range [][3]string{
			{"GET", user, ""},
			{"GET", c.mount + "/Users?filter=userName+pr", ""},
			{"POST", c.mount + "/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]}`},
			{"PUT", user, `{"userName":"` + name + `","title":"x"}`},
			{"PATCH", user, patchHead + `{"op":"replace","path":"title","value":"y"}]}`},
			{"PATCH", group, patchHead + `{"op":"add","path":"members","value":[{"value":"m"}]}]}`},
			{"POST", c.mount + "/Bulk", bulkHead + `"Operations":[{"method":"POST","path":"/Users","bulkId":"1","data":{"userName":"bulk-` + name + `"}},{"method":"DELETE","path":"` + group[len(c.mount):] + `"}]}`},
			{"DELETE", user, ""},
		} {
			if got := call(gw, r[0], r[1], r[2], as); got.Code >= 300 {
				t.Errorf("%s %s: %d %s", r[0], r[1], got.Code, got.Body)
			}
		}
		for _, got := range calls {
			method := got[:len(got)-min(len(got), len(c.caller))]
			if method+c.caller != got {
				t.Errorf("%s with %s: a store was called as %q", c.mount, c.token, got)
			}
			seen[method] = true
		}
	}
	for _, method := range []string{"Get", "List", "Create", "Replace", "Delete", "ChangeMembers", "Resolve"} {
		if !seen[method] {
			t.Errorf("%s was not called", method)
		}
	}
}

// Tenants with a URL each and one set of tokens: a token opens its own
// tenant's URL and no other, and what is refused never reaches a store
func TestOneTenantsTokenUnderAnothersURL(t *testing.T) {
	tokens := auth.Tokens(auth.Token{Value: "token-acme", Principal: auth.Principal{Tenant: "acme"}}, auth.Token{Value: "token-globex", Principal: auth.Principal{Tenant: "globex"}}, auth.Token{Value: "token-none", Principal: auth.Principal{}})
	gw := newGateway(t, nil)
	calls := map[string]*[]string{}
	for _, tenant := range []string{"acme", "globex"} {
		calls[tenant] = &[]string{}
		a := audit{calls[tenant]}
		b := scimtest.NewMemoryBackend().Backend()
		b.Users, b.Groups = audited[scim.User]{b.Users, a}, audited[scim.Group]{b.Groups, a}
		if err := gw.Mount(tenant, b, auth.ForTenant(tenant, tokens)); err != nil {
			t.Fatal(err)
		}
	}
	requests := [][3]string{
		{"GET", "/Users", ""}, {"POST", "/Users", `{"userName":"a"}`}, {"GET", "/Users/1", ""}, {"PUT", "/Users/1", `{"userName":"a"}`},
		{"PATCH", "/Users/1", patchHead + `{"op":"replace","path":"title","value":"y"}]}`}, {"DELETE", "/Users/1", ""}, {"GET", "/Groups", ""},
		{"POST", "/.search", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]}`},
		{"POST", "/Bulk", bulkHead + `"Operations":[{"method":"DELETE","path":"/Users/1"}]}`},
	}
	for _, c := range []struct {
		url, token string
		status     int
	}{
		{"acme", "token-globex", 403}, {"globex", "token-acme", 403}, {"acme", "token-none", 403}, {"acme", "token-unknown", 401},
	} {
		for _, r := range requests {
			if got := call(gw, r[0], "/"+c.url+r[1], r[2], bearer(c.token)); got.Code != c.status {
				t.Errorf("%s %s%s with %s: %d, want %d", r[0], c.url, r[1], c.token, got.Code, c.status)
			}
		}
		if len(*calls[c.url]) > 0 {
			t.Errorf("%s with %s reached the store: %v", c.url, c.token, slices.Compact(*calls[c.url]))
		}
	}
	for _, tenant := range []string{"acme", "globex"} {
		if got := call(gw, "GET", "/"+tenant+"/Users", "", bearer("token-"+tenant)); got.Code != 200 || len(*calls[tenant]) == 0 {
			t.Errorf("%s with its own token: %d", tenant, got.Code)
		}
	}
}
