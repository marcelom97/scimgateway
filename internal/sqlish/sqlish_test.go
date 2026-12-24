package sqlish_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/internal/sqlish"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// The contract check against one tenant's backend. A tenant's backend
// needs no identity to be tested: it was bound to its tenant when it was
// built. It has a member store, so the kit checks that too, runs the
// gateway's write path over it, and replays the client fixtures, whose
// group PATCH requests are then answered 204.
func TestContract(t *testing.T) {
	var store *sqlish.Store
	scimtest.TestBackend(t,
		func(*testing.T) scim.Backend { store = sqlish.Open(); return store.For("acme") },
		scimtest.VerifyPassword(func(id, password string) bool { return store.CheckPassword("acme", id, password) }))
}

func gateway(t *testing.T, store *sqlish.Store) http.Handler {
	t.Helper()
	gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com/scim"})
	if err != nil {
		t.Fatal(err)
	}
	tokens := auth.Tokens(
		auth.Token{Value: "token-acme", Principal: auth.Principal{Subject: "acme-idp", Tenant: "acme"}},
		auth.Token{Value: "token-globex", Principal: auth.Principal{Subject: "globex-idp", Tenant: "globex"}},
		auth.Token{Value: "token-nobody", Principal: auth.Principal{Subject: "stray"}},
	)
	if err := gw.MountPerCaller("scim", scimgateway.PerCaller{Shape: store.Shape(), Resolve: store.Resolve}, tokens); err != nil {
		t.Fatal(err)
	}
	return gw
}

type reply struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
}

func do(t *testing.T, h http.Handler, token, method, path, body string, headers ...string) reply {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	out := reply{status: w.Code, header: w.Header()}
	if data, _ := io.ReadAll(w.Body); len(bytes.TrimSpace(data)) > 0 {
		out.raw = string(data)
		if err := json.Unmarshal(data, &out.body); err != nil {
			t.Fatalf("%s %s: body is not JSON: %s", method, path, data)
		}
	}
	return out
}

// TestTenantsShareOneURL: the tenant comes from the credential, through
// the resolver. The stores have no tenant code beyond their WHERE clause,
// and a request without a tenant never reaches one.
func TestTenantsShareOneURL(t *testing.T) {
	h := gateway(t, sqlish.Open())
	body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"alice@example.com"}`

	acme := do(t, h, "token-acme", "POST", "/scim/Users", body)
	globex := do(t, h, "token-globex", "POST", "/scim/Users", body) // the same userName, another tenant
	if acme.status != 201 || globex.status != 201 {
		t.Fatalf("create: %d and %d, want 201 twice", acme.status, globex.status)
	}
	id := acme.body["id"].(string)
	if got := do(t, h, "token-acme", "GET", "/scim/Users/"+id, ""); got.status != 200 {
		t.Errorf("the owner reads its user: %d", got.status)
	}
	if got := do(t, h, "token-globex", "GET", "/scim/Users/"+id, ""); got.status != 404 {
		t.Errorf("another tenant reads the user: %d, want 404", got.status)
	}
	if got := do(t, h, "token-acme", "POST", "/scim/Users", body); got.status != 409 || got.body["scimType"] != "uniqueness" {
		t.Errorf("a duplicate in one tenant: %d %v, want 409 uniqueness", got.status, got.body["scimType"])
	}
	if got := do(t, h, "", "GET", "/scim/Users/"+id, ""); got.status != 401 || got.header.Get("WWW-Authenticate") == "" {
		t.Errorf("no credentials: %d with challenge %q, want 401 with a Bearer challenge", got.status, got.header.Get("WWW-Authenticate"))
	}
	// A credential that names no tenant is refused by the gateway, before
	// the resolver: this backend's Resolve has no line for it
	if got := do(t, h, "token-nobody", "GET", "/scim/Users/"+id, ""); got.status != 403 {
		t.Errorf("a credential without a tenant: %d, want 403", got.status)
	}
	if got := do(t, h, "", "GET", "/scim/ResourceTypes", ""); got.status != 200 || got.body["totalResults"] != float64(2) {
		t.Errorf("discovery is public and comes from the shape: %d %v", got.status, got.body["totalResults"])
	}
}

func largeGroup(t *testing.T, store *sqlish.Store, members int) *scim.Group {
	t.Helper()
	group := &scim.Group{DisplayName: "Everyone"}
	for i := range members {
		group.Members = append(group.Members, scim.MemberRef{Value: fmt.Sprintf("user-%05d", i)})
	}
	created, err := store.For("acme").Groups.Create(context.Background(), group)
	if err != nil {
		t.Fatal(err)
	}
	store.Stats()
	return created
}

// TestLargeGroupCost measures what the requests clients send to a group of
// 20,000 members cost this backend, in rows read. In v1.4.0 each of these
// read the 20,000 member rows at least once (40,004 rows
// for the first, 20,003 for the third).
func TestLargeGroupCost(t *testing.T) {
	const size = 20000
	store := sqlish.Open()
	h := gateway(t, store)
	group := largeGroup(t, store, size)
	path := "/scim/Groups/" + group.ID
	patch := func(ops string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + ops + `]}`
	}
	cases := []struct {
		name, method, body string
		status             int
		maxGroupRows       int
		maxMemberRows      int
		maxTransactions    int
	}{
		{"Entra: add one member", "PATCH", patch(`{"op":"Add","path":"members","value":[{"$ref":null,"value":"new-1"}]}`), 204, 1, 0, 1},
		{"Entra: remove one member, value list", "PATCH", patch(`{"op":"Remove","path":"members","value":[{"value":"user-00007"}]}`), 204, 1, 0, 1},
		{"Okta: remove one and add one", "PATCH", patch(`{"op":"remove","path":"members[value eq \"user-00008\"]"},{"op":"add","path":"members","value":[{"value":"new-2","display":"n"}]}`), 204, 1, 0, 1},
		{"Okta: rename", "PATCH", patch(`{"op":"replace","value":{"id":"` + group.ID + `","displayName":"All staff"}}`), 204, 2, 0, 2},
		{"rename and add a member in one PATCH", "PATCH", patch(`{"op":"replace","path":"displayName","value":"Everybody"},{"op":"add","path":"members","value":[{"value":"new-3"}]}`), 204, 2, 0, 2},
		{"Entra: read without members", "GET", "", 200, 1, 0, 1},
	}
	for _, c := range cases {
		target := path
		if c.method == "GET" { // how Entra ID reads a group
			target += "?excludedAttributes=members"
		}
		got := do(t, h, "token-acme", c.method, target, c.body)
		stats := store.Stats()
		if _, has := got.body["members"]; has {
			t.Errorf("%s: the response holds the members", c.name)
		}
		if got.status != c.status {
			t.Errorf("%s: status %d, want %d (%v)", c.name, got.status, c.status, got.body)
		}
		if stats.GroupRowsRead > c.maxGroupRows || stats.MemberRowsRead > c.maxMemberRows || stats.Transactions > c.maxTransactions {
			t.Errorf("%s: %+v, want at most %d group rows, %d member rows, %d transactions", c.name, stats, c.maxGroupRows, c.maxMemberRows, c.maxTransactions)
		}
		t.Logf("%-40s %d: group rows read %d, member rows read %d, member rows written %d, transactions %d",
			c.name, got.status, stats.GroupRowsRead, stats.MemberRowsRead, stats.MemberRowsWritten, stats.Transactions)
	}
	// The result: two removed, three added, and the last name
	final, err := store.For("acme").Groups.Get(context.Background(), group.ID, scim.GetOptions{})
	if err != nil || len(final.Members) != size+1 || final.DisplayName != "Everybody" {
		t.Fatalf("the group has %d members and is called %q (%v); want %d and Everybody", len(final.Members), final.DisplayName, err, size+1)
	}
}

// TestAttributesAndMembersAreOneWrite: a PATCH that changes attributes of a
// group and adds a member is one atomic call to the member store. When the
// external id is taken, the member is not added either (RFC 7644 section
// 3.5.2: a PATCH is atomic). With two store calls, one for the attributes
// and one for the members, the second could fail after the first was stored.
func TestAttributesAndMembersAreOneWrite(t *testing.T) {
	store := sqlish.Open()
	h := gateway(t, store)
	group := largeGroup(t, store, 3)
	if _, err := store.For("acme").Groups.Create(context.Background(), &scim.Group{DisplayName: "Everyone", ExternalID: "taken"}); err != nil {
		t.Fatal(err)
	}
	body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[
		{"op":"add","path":"members","value":[{"value":"new-1"}]},
		{"op":"replace","value":{"displayName":"New","externalId":"taken"}}]}`
	got := do(t, h, "token-acme", "PATCH", "/scim/Groups/"+group.ID, body)
	if got.status != 409 {
		t.Fatalf("status %d, want 409", got.status)
	}
	after, _ := store.For("acme").Groups.Get(context.Background(), group.ID, scim.GetOptions{})
	if len(after.Members) != 3 || after.DisplayName != "Everyone" || after.Meta.Version != group.Meta.Version {
		t.Errorf("after the refused PATCH: %d members, name %q, version %s; want the group untouched", len(after.Members), after.DisplayName, after.Meta.Version)
	}
}

// TestConcurrentMemberAddsThroughTheMemberStore: with a member store a
// membership change is a set of row inserts and deletes, not a
// read-modify-write, so concurrent adds need no retry at all.
func TestConcurrentMemberAddsThroughTheMemberStore(t *testing.T) {
	const writers = 32
	store := sqlish.Open()
	h := gateway(t, store)
	group := largeGroup(t, store, 0)
	var wg sync.WaitGroup
	statuses := make([]int, writers)
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"members","value":[{"value":"user-%d"}]}]}`, i)
			statuses[i] = do(t, h, "token-acme", "PATCH", "/scim/Groups/"+group.ID, body).status
		}()
	}
	wg.Wait()
	stats := store.Stats()
	for i, status := range statuses {
		if status != 204 {
			t.Errorf("writer %d: %d", i, status)
		}
	}
	final, _ := store.For("acme").Groups.Get(context.Background(), group.ID, scim.GetOptions{})
	if len(final.Members) != writers {
		t.Errorf("%d members, want %d", len(final.Members), writers)
	}
	if stats.Transactions != writers || stats.MemberRowsRead != 0 {
		t.Errorf("%+v, want %d transactions and no member row read", stats, writers)
	}
}

// TestVersionsAndPreconditions follows the store's version column to the
// client and the client's If-Match back to the UPDATE.
func TestVersionsAndPreconditions(t *testing.T) {
	h := gateway(t, sqlish.Open())
	created := do(t, h, "token-acme", "POST", "/scim/Users", `{"userName":"bob@example.com","password":"s3cret","urn:example:params:scim:schemas:extension:acme:2.0:User":{"badge":9007199254740993}}`)
	if created.status != 201 || created.header.Get("ETag") != `W/"1"` {
		t.Fatalf("create: %d, ETag %q; want 201 and the version column as the ETag", created.status, created.header.Get("ETag"))
	}
	if _, has := created.body["password"]; has {
		t.Error("the password was returned")
	}
	path := "/scim/Users/" + created.body["id"].(string)
	replace := func(name string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"displayName","value":"` + name + `"}]}`
	}
	if got := do(t, h, "token-acme", "PATCH", path, replace("Bob"), "If-Match", `W/"1"`); got.status != 200 || got.header.Get("ETag") != `W/"2"` {
		t.Errorf("PATCH with the current version: %d, ETag %q", got.status, got.header.Get("ETag"))
	}
	if got := do(t, h, "token-acme", "PATCH", path, replace("Robert"), "If-Match", `W/"1"`); got.status != 412 {
		t.Errorf("PATCH with a stale version: %d, want 412", got.status)
	}
	if got := do(t, h, "token-acme", "PATCH", path, replace("Bob")); got.status != 200 || got.header.Get("ETag") != `W/"2"` {
		t.Errorf("a PATCH that changes nothing: %d, ETag %q; want 200 and the same ETag", got.status, got.header.Get("ETag"))
	}
	if got := do(t, h, "token-acme", "GET", path, "", "If-None-Match", `W/"2"`); got.status != 304 {
		t.Errorf("conditional GET: %d, want 304", got.status)
	}
	got := do(t, h, "token-acme", "GET", path, "")
	// The custom extension was never registered. It survives the store,
	// and its integer above 2^53 keeps every digit (v1.4.0 returned
	// 9007199254740993 as 9007199254740992).
	if got.body["displayName"] != "Bob" || !strings.Contains(got.raw, `"urn:example:params:scim:schemas:extension:acme:2.0:User":{"badge":9007199254740993}`) {
		t.Errorf("after the PATCH: %s", got.raw)
	}
	if got := do(t, h, "token-acme", "DELETE", path, "", "If-Match", `W/"1"`); got.status != 412 {
		t.Errorf("DELETE with a stale version: %d, want 412", got.status)
	}
	if got := do(t, h, "token-acme", "DELETE", path, "", "If-Match", `W/"2"`); got.status != 204 {
		t.Errorf("DELETE with the current version: %d, want 204", got.status)
	}
}

// TestPutOfAGroupIsOneWrite: a PUT sets the attributes and the whole
// member list in one atomic call, reads no member row, and answers with the
// resource, built from what the store returned and the members the request
// set. Okta's wizard integrations and PingFederate update groups this way.
func TestPutOfAGroupIsOneWrite(t *testing.T) {
	store := sqlish.Open()
	h := gateway(t, store)
	group := largeGroup(t, store, 20000)
	body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"ignored","displayName":"Core team","members":[{"value":"user-00001","display":"One"},{"value":"new-1"}]}`
	got := do(t, h, "token-acme", "PUT", "/scim/Groups/"+group.ID, body)
	stats := store.Stats()
	members, _ := got.body["members"].([]any)
	if got.status != 200 || got.body["displayName"] != "Core team" || got.body["id"] != group.ID || len(members) != 2 || got.header.Get("ETag") != `W/"2"` {
		t.Fatalf("%d %s", got.status, got.raw)
	}
	if stats.MemberRowsRead != 0 || stats.GroupRowsRead != 2 || stats.Transactions != 2 {
		t.Errorf("%+v, want 2 group rows, no member row read, 2 transactions", stats)
	}
	after, _ := store.For("acme").Groups.Get(context.Background(), group.ID, scim.GetOptions{})
	if len(after.Members) != 2 || after.DisplayName != "Core team" {
		t.Errorf("stored: %d members, %q", len(after.Members), after.DisplayName)
	}
}

// TestARepeatedMemberChangeKeepsTheETag: identity providers repeat
// requests. Adding a member that is there, or removing one that is not,
// writes no row and leaves the group's version, so the ETag stays, as it
// does for every other PATCH that changes nothing. In the first version of
// this backend every such request bumped the version.
func TestARepeatedMemberChangeKeepsTheETag(t *testing.T) {
	store := sqlish.Open()
	h := gateway(t, store)
	group := largeGroup(t, store, 3)
	path := "/scim/Groups/" + group.ID
	add := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"members","value":[{"value":"new-1","display":"First"}]}]}`
	again := strings.Replace(add, "First", "Second", 1)
	remove := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members[value eq \"nobody\"]"}]}`

	first := do(t, h, "token-acme", "PATCH", path, add)
	store.Stats()
	for name, body := range map[string]string{"adding a present member": again, "removing an absent member": remove} {
		got := do(t, h, "token-acme", "PATCH", path, body)
		if stats := store.Stats(); got.status != 204 || got.header.Get("ETag") != first.header.Get("ETag") || stats.MemberRowsWritten != 0 {
			t.Errorf("%s: %d, ETag %q (was %q), %d member rows written", name, got.status, got.header.Get("ETag"), first.header.Get("ETag"), stats.MemberRowsWritten)
		}
	}
	// and the stored member is as it was first stored, on this path as on
	// the path of a backend without a member store
	after, _ := store.For("acme").Groups.Get(context.Background(), group.ID, scim.GetOptions{})
	for _, m := range after.Members {
		if m.Value == "new-1" && m.Display != "First" {
			t.Errorf("a repeated add rewrote the member: display %q", m.Display)
		}
	}
	// With attributes named, a PATCH answers 200 with exactly those
	if got := do(t, h, "token-acme", "PATCH", path+"?attributes=displayName", remove); got.status != 200 || got.body["displayName"] != "Everyone" || got.body["members"] != nil {
		t.Errorf("PATCH with attributes: %d %s", got.status, got.raw)
	}
}

// TestAPerCallerRequestCopiesNoSchema: the backend a resolver returns is
// joined to the mount's frozen schema tables; nothing is cloned for a
// request. The first version cloned every table twice per request: 223
// allocations and 21 KB before any store call.
func TestAPerCallerRequestCopiesNoSchema(t *testing.T) {
	store := sqlish.Open()
	perCaller := gateway(t, store)
	fixed, _ := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com/scim"})
	if err := fixed.Mount("scim", store.For("acme"), auth.Bearer("token-acme")); err != nil {
		t.Fatal(err)
	}
	created := do(t, perCaller, "token-acme", "POST", "/scim/Users", `{"userName":"a"}`)
	path := "/scim/Users/" + created.body["id"].(string)
	measure := func(h http.Handler) float64 {
		return testing.AllocsPerRun(50, func() {
			r := httptest.NewRequest("GET", path, nil)
			r.Header.Set("Authorization", "Bearer token-acme")
			h.ServeHTTP(httptest.NewRecorder(), r)
		})
	}
	one, each := measure(fixed), measure(perCaller)
	if each > one+25 {
		t.Errorf("a GET costs %.0f allocations on a per-caller mount and %.0f on a fixed one; resolving a backend must not copy the schema", each, one)
	}
	t.Logf("allocations per GET: fixed mount %.0f, per-caller mount %.0f", one, each)
}

// TestLookupsArePushedDownAsTheSchemaSays: the store gives one term of a
// filter to its index and leaves the rest to inmem.List, and compares as
// the bound path says: userName without case, externalId with it. A lookup
// that is narrower than the rule finds nobody, which is how an identity
// provider comes to create a duplicate.
func TestLookupsArePushedDownAsTheSchemaSays(t *testing.T) {
	store := sqlish.Open()
	h := gateway(t, store)
	for i := range 50 {
		do(t, h, "token-acme", "POST", "/scim/Users", fmt.Sprintf(`{"userName":"user%d@example.com","externalId":"Ext-%d","active":%v}`, i, i, i%2 == 0))
	}
	store.Stats()
	for name, c := range map[string]struct {
		filter      string
		total, rows int
	}{
		"externalId":                         {`externalId eq "Ext-7"`, 1, 1},
		"externalId in another case":         {`externalId eq "EXT-7"`, 0, 0},
		"userName in another case":           {`userName eq "USER7@EXAMPLE.COM"`, 1, 1},
		"one term of two":                    {`userName eq "user7@example.com" and active eq false`, 1, 1},
		"one term of two, the other refuses": {`active eq true and userName eq "user7@example.com"`, 0, 1},
		"nothing to push down":               {`active eq true`, 25, 50},
		"an or is not pushed down":           {`userName eq "user7@example.com" or userName eq "user8@example.com"`, 2, 50},
	} {
		got := do(t, h, "token-acme", "GET", "/scim/Users?filter="+url.QueryEscape(c.filter), "")
		stats := store.Stats()
		if got.status != 200 || got.body["totalResults"] != float64(c.total) || stats.UserRowsRead != c.rows {
			t.Errorf("%s: %d, total %v (want %d), %d user rows read (want %d)", name, got.status, got.body["totalResults"], c.total, stats.UserRowsRead, c.rows)
		}
	}
}
