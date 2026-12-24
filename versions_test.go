package scimgateway_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/internal/sqlish"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

func ifMatch(tag string) func(*http.Request) {
	return func(r *http.Request) {
		if tag != "" {
			r.Header.Set("If-Match", tag)
		}
	}
}

// meta.version is the entity tag (RFC 7643 section 3.1), in every body, and
// a filter finds a resource by what a client was shown.
func TestTheVersionInABodyIsTheETag(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	version := func(resource any) any { return resource.(map[string]any)["meta"].(map[string]any)["version"] }
	created := call(gw, "POST", "/hr/Users", `{"userName":"a"}`)
	path := "/hr/Users/" + created.body["id"].(string)
	call(gw, "POST", "/hr/Users", `{"userName":"b"}`)
	call(gw, "PATCH", path, patchHead+`{"op":"replace","path":"title","value":"T"}]}`)
	got := call(gw, "GET", path, "")
	tag := got.Header().Get("ETag")
	if version(created.body) != `W/"1"` || created.Header().Get("ETag") != `W/"1"` || version(got.body) != `W/"2"` || tag != `W/"2"` {
		t.Errorf("POST: %v and %q; GET: %v and %q", version(created.body), created.Header().Get("ETag"), version(got.body), tag)
	}
	for filter, want := range map[string]int{
		`meta.version eq "W/\"2\""`: 1, `meta.version eq "2"`: 1, `meta.version ne "W/\"2\""`: 1,
		`meta.version eq "W/\"9\""`: 0, `userName eq "a" and meta.version eq "W/\"2\""`: 1,
	} {
		list := call(gw, "GET", "/hr/Users?filter="+url.QueryEscape(filter), "")
		if list.body["totalResults"] != float64(want) {
			t.Errorf("%s: %d %s, want %d", filter, list.Code, list.Body, want)
			continue
		}
		for _, r := range list.body["Resources"].([]any) {
			if !strings.HasPrefix(version(r).(string), `W/"`) {
				t.Errorf("%s: the list has version %v", filter, version(r))
			}
		}
	}
	if got := call(gw, "PATCH", path, patchHead+`{"op":"replace","path":"title","value":"U"}]}`, ifMatch(tag)); got.Code != 200 {
		t.Errorf("If-Match with the version of the body: %d", got.Code)
	}
}

// down is a store whose backend is away, and whose driver calls that "not
// found" too
type down struct {
	scim.Store[scim.User]
	scim.MemberStore
	err error
}

func (d down) Get(context.Context, string, scim.GetOptions) (*scim.User, error) { return nil, d.err }
func (d down) Delete(context.Context, string, scim.DeleteOptions) error         { return d.err }
func (d down) ChangeMembers(context.Context, string, scim.MemberChange) (*scim.Group, error) {
	return nil, d.err
}

// If-Match: * is false for a resource that is not there. Only a store that
// says so, and nothing worse, makes it a 412: after an outage a client tries
// again, after a 412 it does not.
func TestIfMatchAnyAndAMissingResource(t *testing.T) {
	outage := fmt.Errorf("%w: GET /users/x: %w", scim.ErrUnavailable, scim.ErrNotFound)
	for _, c := range []struct {
		err          error
		without, any int
	}{{scim.ErrNotFound, 404, 412}, {outage, 503, 503}} {
		d := down{Store: scimtest.NewMemoryBackend().Users, err: c.err}
		gw := openGateway(t, scim.Backend{Users: d, Groups: sqlish.Open().For("acme").Groups, Members: d}, scimgateway.Limits{})
		for _, r := range [][3]string{
			{"PATCH", "/hr/Users/x", patchHead + `{"op":"replace","path":"title","value":"t"}]}`},
			{"PUT", "/hr/Users/x", `{"userName":"u"}`},
			{"DELETE", "/hr/Users/x", ""},
			{"PATCH", "/hr/Groups/x", patchHead + `{"op":"add","path":"members","value":[{"value":"a"}]}]}`},
		} {
			for tag, want := range map[string]int{"": c.without, "*": c.any} {
				if got := call(gw, r[0], r[1], r[2], ifMatch(tag)); got.Code != want {
					t.Errorf("the store says %q: %s %s with If-Match %q: %d, want %d", c.err, r[0], r[1], tag, got.Code, want)
				}
			}
		}
	}
}

// slow is a store without versions whose reads take a while
type slow struct{ scim.Store[scim.Group] }

func (slow) Capabilities() scim.Capabilities { return scim.Capabilities{NoVersions: true} }

func (s slow) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.Group, error) {
	g, err := s.Store.Get(ctx, id, o)
	time.Sleep(3 * time.Millisecond)
	return g, err
}

func (s slow) Replace(ctx context.Context, id string, g *scim.Group, _ scim.ReplaceOptions) (*scim.Group, error) {
	return s.Store.Replace(ctx, id, g, scim.ReplaceOptions{})
}

// Without versions the queue is all that keeps two writes apart. So one
// resource has one queue when a store is mounted twice, and when two
// credentials that name no tenant reach it.
func TestWithoutVersionsAResourceHasOneQueue(t *testing.T) {
	const writers = 8
	tokens := auth.Tokens(auth.Token{Value: "one", Principal: auth.Principal{Subject: "idp-one"}}, auth.Token{Value: "two", Principal: auth.Principal{Subject: "idp-two"}})
	for name, mount := range map[string]func(*scimgateway.Gateway, scim.Backend) error{
		"two mounts": func(gw *scimgateway.Gateway, b scim.Backend) error {
			if err := gw.Mount("one", b, tokens); err != nil {
				return err
			}
			return gw.Mount("two", b, tokens)
		},
		"two callers without a tenant": func(gw *scimgateway.Gateway, b scim.Backend) error {
			per := scimgateway.PerCaller{Shape: scim.ShapeOf(b), AllowNoTenant: true,
				Resolve: func(context.Context, auth.Principal) (scim.Backend, error) { return b, nil }}
			return gw.MountPerCaller("one", per, tokens)
		},
	} {
		groups := scimtest.NewMemoryBackend().Groups
		gw := newGateway(t, nil)
		if err := mount(gw, scim.Backend{Groups: slow{groups}}); err != nil {
			t.Fatal(err)
		}
		group, err := groups.Create(context.Background(), &scim.Group{DisplayName: "g"})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := range writers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				way, at := []string{"one", "two"}[i%2], "one"
				if name == "two mounts" {
					at = way
				}
				body := patchHead + fmt.Sprintf(`{"op":"add","path":"members","value":[{"value":"m%d"}]}]}`, i)
				if got := call(gw, "PATCH", "/"+at+"/Groups/"+group.ID, body, bearer(way)); got.Code != 200 {
					t.Errorf("%s: %d %s", name, got.Code, got.Body)
				}
			}()
		}
		wg.Wait()
		if after, _ := groups.Get(context.Background(), group.ID, scim.GetOptions{}); len(after.Members) != writers {
			t.Errorf("%s: %d requests answered success and the group has %d members", name, writers, len(after.Members))
		}
	}
}

// A store without versions cannot meet a version a client names, on any path
// to it. The member store must not be asked to compare one.
func TestWithoutVersionsAnyNamedVersionIsStale(t *testing.T) {
	backend := sqlish.Open().For("acme")
	var changes []scim.MemberChange
	backend.Groups, backend.Members = slow{backend.Groups}, told{backend.Members, &changes}
	gw := openGateway(t, backend, scimgateway.Limits{})
	path := "/hr/Groups/" + call(gw, "POST", "/hr/Groups", `{"displayName":"g","members":[{"value":"a"}]}`).body["id"].(string)
	for _, r := range [][2]string{
		{"PATCH", patchHead + `{"op":"add","path":"members","value":[{"value":"b"}]}]}`},
		{"PATCH", patchHead + `{"op":"remove","path":"members[value eq \"a\"]"}]}`},
		{"PATCH", patchHead + `{"op":"replace","path":"displayName","value":"x"}]}`},
		{"PUT", `{"displayName":"x"}`},
		{"DELETE", ""},
	} {
		if got := call(gw, r[0], path, r[1], ifMatch(`W/"1"`)); got.Code != 412 {
			t.Errorf("%s %s: %d, want 412", r[0], r[1], got.Code)
		}
	}
	if got := groupState(gw, path[len("/hr/Groups/"):]); len(changes) != 0 || got != "g [a]" {
		t.Errorf("the member store was asked %+v; the group is %s", changes, got)
	}
}

// serial is a store without versions with one group, whose id is "1", as a
// table with a serial key has it. Get waits for held, when there is one.
type serial struct {
	scim.Store[scim.Group]
	real    string
	entered chan<- struct{}
	held    <-chan struct{}
}

// uncomparable is a store value that == cannot compare
type uncomparable struct {
	serial
	_ []int
}

func newSerial(t *testing.T) serial {
	groups := scimtest.NewMemoryBackend().Groups
	g, err := groups.Create(context.Background(), &scim.Group{DisplayName: "g"})
	if err != nil {
		t.Fatal(err)
	}
	return serial{Store: groups, real: g.ID}
}

func (serial) Capabilities() scim.Capabilities { return scim.Capabilities{NoVersions: true} }

func (s serial) Get(ctx context.Context, _ string, o scim.GetOptions) (*scim.Group, error) {
	if s.held != nil {
		s.entered <- struct{}{}
		<-s.held
	}
	return s.renamed(s.Store.Get(ctx, s.real, o))
}

func (s serial) Replace(ctx context.Context, _ string, g *scim.Group, _ scim.ReplaceOptions) (*scim.Group, error) {
	return s.renamed(s.Store.Replace(ctx, s.real, g, scim.ReplaceOptions{}))
}

func (serial) renamed(g *scim.Group, err error) (*scim.Group, error) {
	if g != nil {
		g.ID = "1"
	}
	return g, err
}

// Two stores have a queue each, also when both have a group with the id 1:
// a call that hangs in one tenant's store holds up nobody else's
func TestWithoutVersionsStoresDoNotWaitForEachOther(t *testing.T) {
	for name, of := range map[string]func(serial) scim.Store[scim.Group]{
		"comparable":   func(s serial) scim.Store[scim.Group] { return s },
		"uncomparable": func(s serial) scim.Store[scim.Group] { return uncomparable{serial: s} },
	} {
		t.Run(name, func(t *testing.T) { testStoresDoNotWait(t, of) })
	}
}

func testStoresDoNotWait(t *testing.T, of func(serial) scim.Store[scim.Group]) {
	entered, held := make(chan struct{}, 1), make(chan struct{})
	acme, globex := newSerial(t), newSerial(t)
	acme.entered, acme.held = entered, held
	gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com", Limits: scimgateway.Limits{WriteContentionTimeout: 300 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	for name, store := range map[string]serial{"acme": acme, "globex": globex} {
		if err := gw.Mount(name, scim.Backend{Groups: of(store)}, auth.None()); err != nil {
			t.Fatal(err)
		}
	}
	const rename = patchHead + `{"op":"replace","path":"displayName","value":"x"}]}`
	done := make(chan struct{})
	go func() {
		defer close(done)
		call(gw, "PATCH", "/acme/Groups/1", rename)
	}()
	<-entered
	if got := call(gw, "PATCH", "/globex/Groups/1", rename); got.Code != 200 {
		t.Errorf("while a call to acme's store hangs, globex gets %d %s", got.Code, got.Body)
	}
	close(held)
	<-done
}

// A version no store gives out is one that does not match. It reaches no
// store: empty, it would mean that the client has no condition.
func TestAVersionThatIsNone(t *testing.T) {
	seen := []string{}
	b := sqlish.Open().For("acme")
	b.Users = watchedVersions[scim.User]{b.Users, &seen}
	b.Groups = watchedVersions[scim.Group]{b.Groups, &seen}
	b.Members = watchedMembers{b.Members, &seen}
	h, err := scimgateway.NewHandler(b, auth.None(), scimgateway.Options{BaseURL: "https://id.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	user := "/Users/" + call(h, "POST", "/Users", `{"userName":"alice"}`).body["id"].(string)
	group := "/Groups/" + call(h, "POST", "/Groups", `{"displayName":"g"}`).body["id"].(string)
	const head = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":`
	for _, tag := range []string{`W/""`, `""`, "W/\"\xff\"", "W/\"a\x7f\"", `W/"`, `W/"a b"`} {
		for _, r := range [][3]string{
			{"PUT", user, `{"userName":"bob"}`},
			{"PATCH", user, head + `[{"op":"replace","path":"title","value":"x"}]}`},
			{"PATCH", group, head + `[{"op":"add","path":"members","value":[{"value":"m"}]}]}`},
			{"DELETE", group, ""},
			{"DELETE", user, ""},
		} {
			got := call(h, r[0], r[1], r[2], func(q *http.Request) { q.Header.Set("If-Match", tag) })
			if got.Code != 412 {
				t.Errorf("%s %s with If-Match %q: %d %s", r[0], r[1], tag, got.Code, got.Body)
			}
		}
		body, _ := json.Marshal(tag)
		bulk := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"DELETE","path":"` + user + `","version":` + string(body) + `}]}`
		if got := call(h, "POST", "/Bulk", bulk); !strings.Contains(got.Body.String(), `"412"`) {
			t.Errorf("bulk DELETE with version %q: %s", tag, got.Body)
		}
	}
	if got := call(h, "DELETE", "/Users/none", "", func(q *http.Request) { q.Header.Set("If-Match", `W/""`) }); got.Code != 404 {
		t.Errorf("a user who is not there: %d", got.Code)
	}
	for _, version := range seen {
		if version != "1" { // what a PATCH or a PUT read before it compared
			t.Errorf("a store was given the version %q", version)
		}
	}
	if got := call(h, "GET", user, ""); got.Code != 200 || got.body["userName"] != "alice" {
		t.Errorf("the user is %d %s", got.Code, got.Body)
	}
}

type watchedVersions[T any] struct {
	scim.Store[T]
	seen *[]string
}

func (s watchedVersions[T]) Replace(ctx context.Context, id string, r *T, o scim.ReplaceOptions) (*T, error) {
	*s.seen = append(*s.seen, o.ExpectedVersion)
	return s.Store.Replace(ctx, id, r, o)
}

func (s watchedVersions[T]) Delete(ctx context.Context, id string, o scim.DeleteOptions) error {
	*s.seen = append(*s.seen, o.ExpectedVersion)
	return s.Store.Delete(ctx, id, o)
}

type watchedMembers struct {
	scim.MemberStore
	seen *[]string
}

func (s watchedMembers) ChangeMembers(ctx context.Context, id string, c scim.MemberChange) (*scim.Group, error) {
	*s.seen = append(*s.seen, c.ExpectedVersion)
	return s.MemberStore.ChangeMembers(ctx, id, c)
}

// Lines of a header that has them twice are one list (RFC 9110 section 5.3)
func TestIfMatchOnSeveralLines(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	path := "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"a"}`).body["id"].(string)
	lines := func(name string, tags ...string) func(*http.Request) {
		return func(r *http.Request) { r.Header[name] = tags }
	}
	for _, c := range []struct {
		tags []string
		want int
	}{
		{[]string{"", `W/"9"`}, 412}, {[]string{`W/"9"`, `W/"8"`}, 412}, {[]string{`W/"9"`, `W/"1"`}, 200},
	} {
		if got := call(gw, "PUT", path, `{"userName":"a"}`, lines("If-Match", c.tags...)); got.Code != c.want {
			t.Errorf("PUT with If-Match %q: %d, want %d", c.tags, got.Code, c.want)
		}
	}
	if got := call(gw, "GET", path, "", lines("If-None-Match", `W/"9"`, `W/"2"`)); got.Code != http.StatusNotModified {
		t.Errorf("GET with the version on the second line of If-None-Match: %d", got.Code)
	}
}
