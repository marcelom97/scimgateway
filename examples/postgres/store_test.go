package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marcelom97/scimgateway/contrib/sqlfilter"
	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// These tests need a PostgreSQL database they may write to. Set
// SCIMGATEWAY_TEST_POSTGRES_DSN to run them, for example
// postgres://postgres@127.0.0.1:5432/scimtest?sslmode=disable
func open(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("SCIMGATEWAY_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SCIMGATEWAY_TEST_POSTGRES_DSN is not set")
	}
	passwordRounds = 1 // a test needs no slow hash
	s, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// tenant returns a new tenant: an empty directory, in the same tables
func tenant() string { return "test-" + rand.Text() }

func TestContract(t *testing.T) {
	store, name := open(t), ""
	scimtest.TestBackend(t,
		func(*testing.T) scim.Backend { name = tenant(); return store.For(name) },
		scimtest.VerifyPassword(func(id, password string) bool { return store.CheckPassword(context.Background(), name, id, password) }))
}

// What Microsoft Entra ID, Okta and OneLogin send, replayed
func TestClients(t *testing.T) {
	scimtest.RunClientFixtures(t, func(t *testing.T) http.Handler {
		h, err := scimgateway.NewHandler(open(t).For(tenant()), auth.None(), scimgateway.Options{BaseURL: "https://scim.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}, scimtest.ClientOptions{})
}

// Every filter of the shared corpus finds what the gateway's own engine
// finds, sorted and not, and SQL answers most of them by itself
func TestFilters(t *testing.T) {
	asked, inSQL := 0, 0
	for _, corpus := range [][2]string{{"users.json", "filters.txt"}, {"letters.json", "letters.txt"}} {
		a, s := compareFilters(t, corpus[0], corpus[1])
		asked, inSQL = asked+a, inSQL+s
	}
	t.Logf("%d filters, %d answered by SQL alone", asked, inSQL)
	if asked < 100 || inSQL*10 < asked*8 {
		t.Errorf("%d filters, only %d answered by SQL alone", asked, inSQL)
	}
}

const corpusDir = "../../contrib/sqlfilter/testdata/"

func compareFilters(t *testing.T, usersFile, filtersFile string) (asked, inSQL int) {
	ctx := context.Background()
	store := open(t)
	users := store.For(tenant()).Users
	data, err := os.ReadFile(corpusDir + usersFile)
	if err != nil {
		t.Fatal(err)
	}
	var list []*scim.User
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatal(err)
	}
	for _, u := range list {
		if _, err := users.Create(ctx, u, scim.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	page, err := users.List(ctx, scim.Query{StartIndex: 1, Count: 100})
	if err != nil || len(page.Resources) != len(list) {
		t.Fatalf("%d users: %v", len(page.Resources), err)
	}
	text, err := os.ReadFile(corpusDir + filtersFile)
	if err != nil {
		t.Fatal(err)
	}
	options := scim.ParseOptions{Type: scim.UserType(), StringBooleans: true}
	byName, _ := scim.ParsePath("userName", options)
	for line := range strings.Lines(string(text)) {
		f, err := scim.ParseFilter(strings.TrimSuffix(line, "\n"), options)
		if err != nil {
			continue // a comment, or a filter the gateway refuses
		}
		asked++
		if store.users.filters.Where(f).Rest == nil {
			inSQL++
		}
		for _, sort := range []*scim.Sort{nil, {By: byName.AttrPath}, {By: byName.AttrPath, Descending: true}} {
			q := scim.Query{Filter: f, Sort: sort, StartIndex: 1, Count: 100}
			want, _ := inmem.List(page.Resources, q)
			got, err := users.List(ctx, q)
			if err != nil || got.Total != want.Total || !slices.Equal(names(got), names(want)) {
				t.Errorf("%s (sort %v): %v of %d, want %v (%v)", f, sort, names(got), got.Total, names(want), err)
			}
		}
	}
	return asked, inSQL
}

func names(p scim.Page[scim.User]) (out []string) {
	for _, u := range p.Resources {
		out = append(out, u.UserName)
	}
	return out
}

// client sends requests of one tenant to one gateway
type client struct {
	t     *testing.T
	h     http.Handler
	token string
}

func (c client) do(method, path, body string) (int, map[string]any) {
	r := httptest.NewRequest(method, "/v2"+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("Content-Type", "application/scim+json")
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (c client) create(path, body string) string {
	c.t.Helper()
	status, out := c.do("POST", path, body)
	if status != http.StatusCreated {
		c.t.Fatalf("POST %s: %d %v", path, status, out)
	}
	return out["id"].(string)
}

// gateway serves a store as the program does, with a tenant for each token
func gateway(t *testing.T, store *Store, tenants map[string]string) http.Handler {
	t.Helper()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	var tokens []auth.Token
	for token, tenant := range tenants {
		tokens = append(tokens, auth.Token{Value: token, Principal: auth.Principal{Subject: token, Tenant: tenant}})
	}
	gw, err := newGateway(store, tokens...)
	if err != nil {
		t.Fatal(err)
	}
	return gw
}

const (
	user  = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":%q}`
	group = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":%q,"members":[%s]}`
	patch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[%s]}`
)

// Tenants share the tables and see nothing of each other
func TestTenants(t *testing.T) {
	h := gateway(t, open(t), map[string]string{"acme-token": tenant(), "globex-token": tenant()})
	acme, globex := client{t, h, "acme-token"}, client{t, h, "globex-token"}
	id := acme.create("/Users", fmt.Sprintf(user, "bjensen"))
	other := globex.create("/Users", fmt.Sprintf(user, "bjensen")) // the name is free there
	in := globex.create("/Groups", fmt.Sprintf(group, "Everyone", `{"value":"`+id+`"}`))
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/Users/" + id, ""}, {"DELETE", "/Users/" + id, ""},
		{"PATCH", "/Users/" + id, fmt.Sprintf(patch, `{"op":"replace","path":"active","value":false}`)},
	} {
		if status, body := globex.do(c.method, c.path, c.body); status != http.StatusNotFound {
			t.Errorf("%s of a user of another tenant: %d %v", c.method, status, body)
		}
	}
	if _, body := globex.do("GET", "/Users?filter=userName+co+%22bj%22+or+active+pr", ""); body["totalResults"] != 1.0 {
		t.Errorf("a list with or: %v", body)
	}
	// An id of another tenant in a group is an id nobody has here
	if _, body := acme.do("GET", "/Users/"+id, ""); body["groups"] != nil {
		t.Errorf("groups of another tenant: %v", body["groups"])
	}
	if status, _ := acme.do("DELETE", "/Users/"+id, ""); status != http.StatusNoContent {
		t.Error(status)
	}
	if _, body := globex.do("GET", "/Groups/"+in, ""); len(body["members"].([]any)) != 1 {
		t.Errorf("a delete in one tenant changed a group of another: %v", body)
	}
	if status, _ := globex.do("GET", "/Users/"+other, ""); status != http.StatusOK {
		t.Error(status)
	}
}

// Two gateways over one database: no member is lost, a name is given once,
// and users who leave their groups at the same time do not deadlock
func TestTwoProcesses(t *testing.T) {
	name := map[string]string{"token": tenant()}
	clients := []client{{t, gateway(t, open(t), name), "token"}, {t, gateway(t, open(t), name), "token"}}
	const n = 24
	groups, users := make([]string, 3), make([]string, n)
	for i := range groups {
		groups[i] = clients[0].create("/Groups", fmt.Sprintf(group, "Everyone", ""))
	}
	for i := range users {
		users[i] = clients[0].create("/Users", fmt.Sprintf(user, fmt.Sprint("user", i)))
	}
	all := func(do func(i int, c client)) {
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { do(i, clients[i%2]) })
		}
		wg.Wait()
	}
	count := func() (out []int) {
		for _, g := range groups {
			_, body := clients[0].do("GET", "/Groups/"+g, "")
			members, _ := body["members"].([]any)
			out = append(out, len(members))
		}
		return out
	}

	created := make([]int, n)
	all(func(i int, c client) {
		created[i], _ = c.do("POST", "/Users", fmt.Sprintf(user, []string{"jörg", "JÖRG"}[i/2%2]))
		for k := range groups { // each in another order
			at := "/Groups/" + groups[(i+k)%len(groups)]
			if status, body := c.do("PATCH", at, fmt.Sprintf(patch, `{"op":"add","path":"members","value":[{"value":"`+users[i]+`"}]}`)); status >= 300 {
				t.Errorf("add: %d %v", status, body)
			}
		}
	})
	slices.Sort(created)
	if created[0] != http.StatusCreated || created[1] != http.StatusConflict || created[n-1] != http.StatusConflict {
		t.Errorf("creates of one name, with and without capitals: %v", created)
	}
	if got := count(); !slices.Equal(got, []int{n, n, n}) {
		t.Errorf("members %v, want %d in each", got, n)
	}
	all(func(i int, c client) {
		if status, body := c.do("DELETE", "/Users/"+users[i], ""); status != http.StatusNoContent {
			t.Errorf("delete: %d %v", status, body)
		}
	})
	if got := count(); !slices.Equal(got, []int{0, 0, 0}) {
		t.Errorf("members %v after all users were deleted", got)
	}
}

// A user is deleted while one of their groups is being changed. The delete
// waits for the group before it touches a member row, so the change can
// finish; the other way round the two would wait for each other.
func TestDeleteWaitsForTheGroup(t *testing.T) {
	store, name, ctx := open(t), tenant(), context.Background()
	b := store.For(name)
	u, err := b.Users.Create(ctx, &scim.User{UserName: "bjensen"}, scim.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	g, err := b.Groups.Create(ctx, &scim.Group{DisplayName: "Everyone", Members: []scim.MemberRef{{Value: "z"}, {Value: u.ID}, {Value: "a"}}}, scim.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	change, err := store.db.BeginTx(ctx, nil) // what ChangeMembers does, step by step
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = change.Rollback() }()
	if _, err := change.ExecContext(ctx, "SELECT 1 FROM groups WHERE tenant = $1 AND id = $2 FOR UPDATE", name, g.ID); err != nil {
		t.Fatal(err)
	}
	deleted := make(chan error, 1)
	go func() { deleted <- b.Users.Delete(ctx, u.ID, scim.DeleteOptions{}) }()
	for waiting := 0; waiting == 0; time.Sleep(5 * time.Millisecond) {
		if err := store.db.QueryRowContext(ctx, "SELECT count(*) FROM pg_locks WHERE NOT granted").Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := change.ExecContext(ctx, "DELETE FROM group_members WHERE tenant = $1 AND group_id = $2 AND member_id = $3", name, g.ID, u.ID); err != nil {
		t.Errorf("the member change: %v", err)
	}
	if err := change.Commit(); err != nil {
		t.Error(err)
	}
	if err := <-deleted; err != nil {
		t.Errorf("the delete: %v", err)
	}
	if g, err = b.Groups.Get(ctx, g.ID, scim.GetOptions{}); err != nil || len(g.Members) != 2 || g.Members[0].Value != "z" || g.Members[1].Value != "a" {
		t.Errorf("the members that are left, in the order they came: %+v, %v", g, err)
	}
}

// What SQL leaves over is answered from whole resources, also when the
// response wants less than the filter needs
func TestWhatSQLLeavesOver(t *testing.T) {
	b, ctx := open(t).For(tenant()), context.Background()
	g, err := b.Groups.Create(ctx, &scim.Group{DisplayName: "Everyone", Members: []scim.MemberRef{{Value: "1", Display: "Zoë"}}}, scim.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	later := g.Meta.Created.Add(100 * time.Nanosecond).Format(time.RFC3339Nano) // no such time in a timestamptz
	for filter, want := range map[string]int{
		`members.display eq "ZOË"`: 1, `members.display eq "ZOE"`: 0,
		`meta.created ge "` + later + `"`: 0, `meta.created lt "` + later + `"`: 1, `meta.created eq "` + later + `"`: 0,
	} {
		f, err := scim.ParseFilter(filter, scim.ParseOptions{Type: scim.GroupType()})
		if err != nil {
			t.Fatal(err)
		}
		page, err := b.Groups.List(ctx, scim.Query{Filter: f, StartIndex: 1, Count: 10, Attributes: scim.Except("members")})
		if err != nil || page.Total != want {
			t.Errorf("%s: %d groups, want %d (%v)", filter, page.Total, want, err)
		}
	}
}

// What identity providers look up all day finds an index, in a tenant that
// is large enough to need one
func TestLookupsUseAnIndex(t *testing.T) {
	store, name := open(t), tenant()
	ctx := context.Background()
	for _, fill := range []string{
		`INSERT INTO users (tenant, id, name, data) SELECT $1, 'u' || i, 'user' || i, jsonb_build_object('userName', 'User' || i, 'externalId', 'x' || i, 'active', true) FROM generate_series(1, 3000) i`,
		`INSERT INTO groups (tenant, id, name, data) SELECT $1, 'g' || i, 'group ' || i, jsonb_build_object('displayName', 'Group ' || i) FROM generate_series(1, 3000) i`,
		`INSERT INTO group_members (tenant, group_id, member_id, display, type) SELECT $1, 'g' || i, 'u' || i, '', '' FROM generate_series(1, 3000) i`,
	} {
		if _, err := store.db.ExecContext(ctx, fill, name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.db.ExecContext(ctx, "ANALYZE users, groups, group_members"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		filters       *sqlfilter.Translator
		typ           *scim.ResourceType
		table, filter string
		index         string
	}{
		{store.users.filters, scim.UserType(), "users", `userName eq "USER77"`, "users_name_key"},
		{store.users.filters, scim.UserType(), "users", `userName sw "user77" and active eq true`, "users_name_key"},
		{store.users.filters, scim.UserType(), "users", `externalId eq "x77"`, "users_by_external_id"},
		{store.users.filters, scim.UserType(), "users", `id eq "u77"`, "users_pkey"},
		{store.groups.filters, scim.GroupType(), "groups", `displayName eq "Group 77"`, "groups_by_name"},
		{store.groups.filters, scim.GroupType(), "groups", `members.value eq "u77"`, "members_by_id"},
	} {
		f, err := scim.ParseFilter(c.filter, scim.ParseOptions{Type: c.typ})
		if err != nil {
			t.Fatal(err)
		}
		w := c.filters.Where(f, name)
		var plan strings.Builder
		if err := each(ctx, store.db, "EXPLAIN SELECT r.id FROM "+c.table+" r WHERE r.tenant = $1 AND "+w.SQL, w.Args, func(row *sql.Rows) error {
			var line string
			err := row.Scan(&line)
			plan.WriteString(line + "\n")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(plan.String(), c.index) || strings.Contains(plan.String(), "Seq Scan") {
			t.Errorf("%s does not use %s:\n%s", c.filter, c.index, plan.String())
		}
	}
}

// A NUL cannot be stored in PostgreSQL, nor can every number. That is the
// client's mistake, and never a 500
func TestValuesTheDatabaseRefuses(t *testing.T) {
	c := client{t, gateway(t, open(t), map[string]string{"token": tenant()}), "token"}
	id := c.create("/Users", fmt.Sprintf(user, "bjensen"))
	in := c.create("/Groups", fmt.Sprintf(group, "Everyone", ""))
	long := "" // an index holds 2704 bytes of a value, compressed
	for len(long) < 4000 {
		long += rand.Text()
	}
	for _, r := range []struct{ method, path, body string }{
		{"POST", "/Users", fmt.Sprintf(user, long)},
		{"PATCH", "/Users/" + id, fmt.Sprintf(patch, `{"op":"replace","path":"userName","value":"`+long+`"}`)},
		{"PATCH", "/Users/" + id, fmt.Sprintf(patch, `{"op":"replace","path":"externalId","value":"`+long+`"}`)},
		{"POST", "/Groups", fmt.Sprintf(group, long, "")},
		{"PATCH", "/Groups/" + in, fmt.Sprintf(patch, `{"op":"add","path":"members","value":[{"value":"`+long+`"}]}`)},
		{"POST", "/Users", `{"schemas":["` + scim.SchemaUser + `"],"userName":"a","title":"\u0000"}`},
		{"PATCH", "/Users/" + id, fmt.Sprintf(patch, `{"op":"replace","path":"title","value":"\u0000"}`)},
		{"PATCH", "/Users/" + id, fmt.Sprintf(patch, `{"op":"add","path":"urn:example:x:n","value":1e999999}`)},
		{"PATCH", "/Groups/" + in, fmt.Sprintf(patch, `{"op":"add","path":"members","value":[{"value":"\u0000"}]}`)},
	} {
		if status, body := c.do(r.method, r.path, r.body); status != http.StatusBadRequest {
			t.Errorf("%s %s: %d %v", r.method, r.body, status, body)
		}
	}
	for _, op := range []string{`{"op":"remove","path":"members[value eq \"\\u0000\"]"}`, `{"op":"remove","path":"members","value":[{"value":"\u0000"}]}`} {
		if status, body := c.do("PATCH", "/Groups/"+in, fmt.Sprintf(patch, op)); status != http.StatusNoContent { // nobody has this id
			t.Errorf("%s: %d %v", op, status, body)
		}
	}
	for _, filter := range []string{`title eq "\u0000"`, `userName co "\u0000"`, `id eq "\u0000"`} {
		if status, body := c.do("GET", "/Users?filter="+url.QueryEscape(filter), ""); status != http.StatusOK || body["totalResults"] != 0.0 {
			t.Errorf("%s: %d %v", filter, status, body)
		}
	}
}
