package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scim/inmem"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

func open(t *testing.T, path string) *Store {
	t.Helper()
	passwordRounds = 1 // a test needs no slow hash
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestContract(t *testing.T) {
	var store *Store
	scimtest.TestBackend(t,
		func(t *testing.T) scim.Backend {
			store = open(t, filepath.Join(t.TempDir(), "scim.db"))
			return store.Backend()
		},
		scimtest.VerifyPassword(func(id, password string) bool { return store.CheckPassword(id, password) }))
}

// What Microsoft Entra ID, Okta and OneLogin send, replayed
func TestClients(t *testing.T) {
	scimtest.RunClientFixtures(t, func(t *testing.T) http.Handler {
		h, err := scimgateway.NewHandler(open(t, filepath.Join(t.TempDir(), "scim.db")).Backend(), auth.None(), scimgateway.Options{BaseURL: "https://scim.example.com"})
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
	users := open(t, filepath.Join(t.TempDir(), "scim.db")).Backend().Users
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
	all, err := users.List(ctx, scim.Query{StartIndex: 1, Count: 100})
	if err != nil || len(all.Resources) != len(list) {
		t.Fatalf("%d users: %v", len(all.Resources), err)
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
		if users.(*table[scim.User]).filters.Where(f).Rest == nil {
			inSQL++
		}
		for _, sort := range []*scim.Sort{nil, {By: byName.AttrPath}, {By: byName.AttrPath, Descending: true}} {
			q := scim.Query{Filter: f, Sort: sort, StartIndex: 1, Count: 100}
			want, _ := inmem.List(all.Resources, q)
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

// A write of another process waits for a Replace that has begun, and then
// finds that the version has moved
func TestReplaceHoldsTheLock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "scim.db")
	one, two := open(t, path), open(t, path)
	u, err := one.users.Create(ctx, &scim.User{UserName: "bjensen"}, scim.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	expected := scim.ReplaceOptions{ExpectedVersion: u.Meta.Version}
	second := make(chan error, 1)
	keep := one.users.keep
	one.users.keep = func(stored, next *scim.User) { // between the read and the write
		go func() {
			_, err := two.users.Replace(ctx, u.ID, &scim.User{UserName: "bjensen", Title: "second"}, expected)
			second <- err
		}()
		time.Sleep(50 * time.Millisecond)
		keep(stored, next)
	}
	if _, err := one.users.Replace(ctx, u.ID, &scim.User{UserName: "bjensen", Title: "first"}, expected); err != nil {
		t.Errorf("the first write: %v", err)
	}
	if err := <-second; !errors.Is(err, scim.ErrVersionMismatch) {
		t.Errorf("the second write: %v, want a version mismatch", err)
	}
	if got, err := two.users.Get(ctx, u.ID, scim.GetOptions{}); err != nil || got.Title != "first" {
		t.Errorf("stored %+v, %v", got, err)
	}
}

// A hash takes a tenth of a second, and every other write waits for the lock
func TestThePasswordIsHashedBeforeTheLock(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "scim.db"))
	u, err := s.users.Create(ctx, &scim.User{UserName: "bjensen"}, scim.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	keep := s.users.keep
	s.users.keep = func(stored, next *scim.User) {
		if !matches(next.Password, "new password") {
			t.Error("the password is not hashed when the transaction has begun")
		}
		keep(stored, next)
	}
	if _, err := s.users.Replace(ctx, u.ID, &scim.User{UserName: "bjensen", Password: "new password"}, scim.ReplaceOptions{}); err != nil {
		t.Fatal(err)
	}
	if !s.CheckPassword(u.ID, "new password") {
		t.Error("the new password was not stored")
	}
}

// What a client can store and SQLite reads in a way of its own
func TestValuesOfSQLite(t *testing.T) {
	h, err := scimgateway.NewHandler(open(t, filepath.Join(t.TempDir(), "scim.db")).Backend(), auth.None(), scimgateway.Options{BaseURL: "https://id.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) (int, map[string]any) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/scim+json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	user := func(name, more string) string {
		return `{"schemas":["` + scim.SchemaUser + `"],"userName":"` + name + `",` + more + `}`
	}
	if status, body := do("POST", "/Users", user("nul", `"title":"a\u0000bc"`)); status != http.StatusCreated {
		t.Fatal(status, body)
	}
	// Its JSON functions read 1000 levels, and a document they cannot read
	// fails every statement that comes across it
	deep := `"urn:example:x":` + strings.Repeat(`{"a":`, 1001) + "1" + strings.Repeat("}", 1001)
	if status, body := do("POST", "/Users", user("deep", deep)); status != http.StatusBadRequest {
		t.Errorf("a document SQLite cannot read: %d %v", status, body)
	}
	for filter, want := range map[string]float64{
		`title ew "a"`: 0, `title ew "bc"`: 1, `title ew "\u0000bc"`: 1, `title sw "a"`: 1, `title co "bc"`: 1,
		`title ew "aaaa\u0000bc"`: 0, `displayName pr`: 0,
	} {
		if status, body := do("GET", "/Users?filter="+url.QueryEscape(filter), ""); status != http.StatusOK || body["totalResults"] != want {
			t.Errorf("%s: %d %v, want %v", filter, status, body, want)
		}
	}
}

// Two gateways over one file, as two processes would be. No write is lost,
// and a name is given once.
func TestTwoProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scim.db")
	var handlers []http.Handler
	for range 2 {
		h, err := scimgateway.NewHandler(open(t, path).Backend(), auth.Bearer("a-token-for-tests"), scimgateway.Options{BaseURL: "https://id.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		handlers = append(handlers, h)
	}
	do := func(i int, method, path, body string) (int, map[string]any) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer a-token-for-tests")
		r.Header.Set("Content-Type", "application/scim+json")
		w := httptest.NewRecorder()
		handlers[i%2].ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	status, group := do(0, "POST", "/Groups", `{"schemas":["`+scim.SchemaGroup+`"],"displayName":"Everyone"}`)
	if status != http.StatusCreated {
		t.Fatal(status, group)
	}
	at := "/Groups/" + group["id"].(string)

	const n = 20
	var wg sync.WaitGroup
	created := make([]int, n)
	for i := range n {
		wg.Go(func() {
			created[i], _ = do(i, "POST", "/Users", `{"schemas":["`+scim.SchemaUser+`"],"userName":"`+[]string{"jörg", "JÖRG"}[i/2%2]+`"}`)
			status, body := do(i, "PATCH", at, fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"members","value":[{"value":"u%d"}]}]}`, i))
			if status != http.StatusOK && status != http.StatusNoContent {
				t.Errorf("adding u%d: %d %v", i, status, body)
			}
		})
	}
	wg.Wait()
	slices.Sort(created)
	if created[0] != http.StatusCreated || created[1] != http.StatusConflict || created[n-1] != http.StatusConflict {
		t.Errorf("%d creates of one name, with and without capitals: %v", n, created)
	}
	if _, group = do(0, "GET", at, ""); len(group["members"].([]any)) != n {
		t.Errorf("%d of %d members", len(group["members"].([]any)), n)
	}
}
