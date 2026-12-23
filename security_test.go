package scimgateway_test

import (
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
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// The security properties v1 paid for, each as something a client can try.
// They hold for every endpoint, so each test goes over all of them.

const (
	patchHead  = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`
	searchHead = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],`
)

func openGateway(t *testing.T, b scim.Backend, limits scimgateway.Limits) *scimgateway.Gateway {
	t.Helper()
	gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com", Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Mount("hr", b, auth.None()); err != nil {
		t.Fatal(err)
	}
	return gw
}

// Input that ended the process or a request with a panic in v1, or would
// with a parser that trusts it. A panic is answered with 500, so 500 is the
// failure.
func TestMalformedInputIsRefused(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	id := call(gw, "POST", "/hr/Users", `{"userName":"alice","emails":[{"value":"a@example.com","type":"work"}]}`).body["id"].(string)
	expressions := []string{
		`emails[] pr`, `[a] pr`, `[] pr`, `emails[x[` + "\t" + `pr]`, `emails[type eq "work"`, `emails]type[ pr`, `.a pr`, `a. pr`, `a..b pr`, `urn: pr`, `urn:: pr`, `urn:a:b: pr`,
		`userName eq "`, `userName eq "\`, `userName eq "\u"`, `userName eq "\ud800"`, `userName eq "a` + "\x00" + `"`, `userName eq "` + "\xff\xfe" + `"`, `userName eq 1e999999`, `userName eq -`,
		`not`, `not (`, `and`, `userName pr and`, `userName pr or or active pr`, `()`, `(((`, `)`, `"userName" pr`, `userName.a.b.c pr`, `emails[type eq "a"][type eq "b"] pr`, `emails[emails[type pr]]`,
		strings.Repeat("(", 5000) + `userName pr` + strings.Repeat(")", 5000), strings.Repeat("not (", 3000) + `userName pr` + strings.Repeat(")", 3000),
		strings.Repeat("emails[", 5000), `userName pr` + strings.Repeat(` or userName pr`, 20000), strings.Repeat("a", 1<<20) + ` pr`,
	}
	quote := func(s string) string { data, _ := json.Marshal(s); return string(data) }
	for _, e := range expressions {
		path := strings.TrimSuffix(e, " pr")
		for name, got := range map[string]reply{
			"filter":             call(gw, "GET", "/hr/Users?filter="+url.QueryEscape(e), ""),
			"sortBy":             call(gw, "GET", "/hr/Users?sortBy="+url.QueryEscape(path), ""),
			"attributes":         call(gw, "GET", "/hr/Users/"+id+"?attributes="+url.QueryEscape(path), ""),
			"excludedAttributes": call(gw, "GET", "/hr/Users/"+id+"?excludedAttributes="+url.QueryEscape(path), ""),
			"search":             call(gw, "POST", "/hr/Users/.search", searchHead+`"filter":`+quote(e)+`}`),
			"PATCH path":         call(gw, "PATCH", "/hr/Users/"+id, patchHead+`{"op":"remove","path":`+quote(path)+`}]}`),
			"PATCH value filter": call(gw, "PATCH", "/hr/Users/"+id, patchHead+`{"op":"replace","path":`+quote("emails["+e+"].type")+`,"value":"x"}]}`),
			"PATCH key":          call(gw, "PATCH", "/hr/Users/"+id, patchHead+`{"op":"add","value":{`+quote(path)+`:"x"}}]}`),
		} {
			if got.Code >= 500 {
				t.Errorf("%s %.60q: %d %.200s", name, e, got.Code, got.Body)
			}
			if got.Code >= 400 && got.body["status"] != fmt.Sprint(got.Code) {
				t.Errorf("%s %.60q: %d without a SCIM error body: %.100s", name, e, got.Code, got.Body)
			}
		}
	}
	after := call(gw, "GET", "/hr/Users/"+id, "")
	if after.body["userName"] != "alice" || after.body["id"] != id {
		t.Errorf("the user after all that: %s", after.Body)
	}
}

// A request cannot make the gateway read, allocate or return more than the
// limits say, with or without a Content-Length.
func TestRequestLimits(t *testing.T) {
	ctx := context.Background()
	backend := scimtest.NewMemoryBackend().Backend()
	for i := range 30 {
		if _, err := backend.Users.Create(ctx, &scim.User{UserName: fmt.Sprint("user", i)}); err != nil {
			t.Fatal(err)
		}
	}
	gw := openGateway(t, backend, scimgateway.Limits{MaxBodyBytes: 4096, MaxPageSize: 20, MaxPatchOperations: 5, MaxAttributePaths: 5})
	id := call(gw, "GET", "/hr/Users?count=1", "").body["Resources"].([]any)[0].(map[string]any)["id"].(string)

	big := `{"userName":"big","displayName":"` + strings.Repeat("x", 8192) + `"}`
	for _, r := range [][2]string{{"POST", "/hr/Users"}, {"PUT", "/hr/Users/" + id}, {"PATCH", "/hr/Users/" + id}, {"POST", "/hr/Users/.search"}} {
		if got := call(gw, r[0], r[1], big); got.Code != 413 {
			t.Errorf("%s %s with a body over the limit: %d, want 413", r[0], r[1], got.Code)
		}
		chunked := httptest.NewRequest(r[0], r[1], io.MultiReader(strings.NewReader(big))) // no Content-Length
		chunked.ContentLength = -1
		w := httptest.NewRecorder()
		if gw.ServeHTTP(w, chunked); w.Code != 413 {
			t.Errorf("%s %s, chunked: %d, want 413", r[0], r[1], w.Code)
		}
	}
	op := `{"op":"replace","path":"title","value":"t"}`
	if got := call(gw, "PATCH", "/hr/Users/"+id, patchHead+op+strings.Repeat(","+op, 5)+`]}`); got.Code != 413 {
		t.Errorf("6 operations with a limit of 5: %d, want 413", got.Code)
	}
	if got := call(gw, "GET", "/hr/Users?attributes=a,b,c,d,e,f", ""); got.Code != 413 {
		t.Errorf("6 attribute paths with a limit of 5: %d, want 413", got.Code)
	}

	for query, items := range map[string]float64{
		"count=5000": 20, "": 20, "startIndex=2&count=9223372036854775807": 20, "startIndex=9223372036854775807": 0, "startIndex=-9223372036854775808&count=3": 3, "startIndex=25&count=20": 6, "count=-1": 0, "count=0": 0,
	} {
		got := call(gw, "GET", "/hr/Users?"+query, "")
		body := map[string]any{}
		for name, v := range must(url.ParseQuery(query)) {
			body[name] = json.Number(v[0])
		}
		body["schemas"] = []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}
		data, _ := json.Marshal(body)
		search := call(gw, "POST", "/hr/Users/.search", string(data))
		for name, r := range map[string]reply{"GET": got, "search": search} {
			if r.Code != 200 || r.body["itemsPerPage"] != items || r.body["totalResults"] != 30.0 {
				t.Errorf("%s %q: %d, itemsPerPage %v of %v, want %v of 30", name, query, r.Code, r.body["itemsPerPage"], r.body["totalResults"], items)
			}
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// What a client cannot set, it cannot set anywhere: not in a body, not by a
// PATCH in any spelling. What the store receives is what counts.
func TestAClientCannotSetWhatTheServerOwns(t *testing.T) {
	const core = scim.SchemaUser
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	owned := `"id":"mine","ID":"mine","meta":{"version":"99","created":"1999-01-01T00:00:00Z","resourceType":"X","location":"https://evil.example"},"groups":[{"value":"admins"}],"schemas":["` + core + `"]`
	created := call(gw, "POST", "/hr/Users", `{"userName":"alice",`+owned+`}`)
	id, _ := created.body["id"].(string)
	check := func(what string, got reply) {
		t.Helper()
		now := call(gw, "GET", "/hr/Users/"+id, "")
		meta, _ := now.body["meta"].(map[string]any)
		if now.Code != 200 || now.body["id"] != id || now.body["groups"] != nil || meta["resourceType"] != "User" || meta["location"] != "https://id.example.com/hr/Users/"+id ||
			strings.HasPrefix(fmt.Sprint(meta["created"]), "1999") || meta["version"] == "99" {
			t.Errorf("%s (%d): the user is now %s", what, got.Code, now.Body)
		}
	}
	if created.Code != 201 || id == "mine" {
		t.Fatalf("POST: %d %s", created.Code, created.Body)
	}
	check("POST", created)
	check("PUT", call(gw, "PUT", "/hr/Users/"+id, `{"userName":"alice",`+owned+`}`))
	check("PATCH without a path", call(gw, "PATCH", "/hr/Users/"+id, patchHead+`{"op":"replace","value":{`+owned+`}}]}`))
	for _, path := range []string{"id", "ID", "meta", "meta.version", "META.Created", "meta.resourceType", "groups", "Groups", `groups[value eq "admins"]`, "groups.value", "schemas", "meta.bogus", "id.x"} {
		for _, spelled := range []string{path, core + ":" + path, strings.ToUpper(core) + ":" + path} {
			for _, value := range []string{`"mine"`, `{"version":"99","value":"admins"}`, `[{"value":"admins"}]`} {
				for _, op := range []string{"add", "replace", "remove"} {
					data, _ := json.Marshal(spelled)
					got := call(gw, "PATCH", "/hr/Users/"+id, patchHead+`{"op":"`+op+`","path":`+string(data)+`,"value":`+value+`}]}`)
					check(op+" "+spelled+" "+value, got)
					if got.Code != 400 || got.body["scimType"] != "mutability" {
						t.Errorf("%s %s: %d %v, want 400 mutability: nothing happened, and the client must know", op, spelled, got.Code, got.body["scimType"])
					}
				}
			}
		}
	}
}

// The gateway writes meta.location and more into its answers, never into
// what a store returned: a store may return the same value to every
// request. Run with -race.
func TestConcurrentReadsShareNothing(t *testing.T) {
	backend := scimtest.NewMemoryBackend().Backend()
	shared := must(backend.Users.Create(context.Background(), &scim.User{UserName: "alice", Emails: []scim.Email{{Value: "a@x"}},
		Extensions: map[string]json.RawMessage{scim.SchemaEnterpriseUser: json.RawMessage(`{"manager":{"value":"m"}}`)}}))
	backend.Users = same{backend.Users, shared}
	gw := openGateway(t, backend, scimgateway.Limits{})
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			for range 10 {
				for _, r := range [][3]string{
					{"GET", "/hr/Users/" + shared.ID, ""},
					{"GET", "/hr/Users/" + shared.ID + "?excludedAttributes=emails.value", ""},
					{"GET", "/hr/Users?sortBy=userName", ""},
					{"PATCH", "/hr/Users/" + shared.ID, patchHead + `{"op":"replace","path":"` + scim.SchemaEnterpriseUser + `:manager","value":"m` + fmt.Sprint(i) + `"},{"op":"add","path":"emails","value":{"value":"b@x"}}]}`},
				} {
					if got := call(gw, r[0], r[1], r[2]); got.Code != http.StatusOK {
						t.Errorf("%s %s: %d %s", r[0], r[1], got.Code, got.Body)
					}
				}
			}
		})
	}
	wg.Wait()
	if shared.Meta.Location != "" || len(shared.Emails) != 1 || string(shared.Extensions[scim.SchemaEnterpriseUser]) != `{"manager":{"value":"m"}}` {
		t.Errorf("the store's own value was changed: %+v", shared)
	}
}

// same returns one value to every caller, against the advice of the contract
type same struct {
	scim.Store[scim.User]
	user *scim.User
}

func (s same) Get(context.Context, string, scim.GetOptions) (*scim.User, error) { return s.user, nil }
func (s same) List(context.Context, scim.Query) (scim.Page[scim.User], error) {
	return scim.Page[scim.User]{Resources: []*scim.User{s.user}, Total: 1}, nil
}
func (s same) Replace(_ context.Context, _ string, u *scim.User, _ scim.ReplaceOptions) (*scim.User, error) {
	return s.user, nil
}
