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
		if _, err := backend.Users.Create(ctx, &scim.User{UserName: fmt.Sprint("user", i)}, scim.CreateOptions{}); err != nil {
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

// A body costs memory by the values it has, not by its bytes: "{}" is three
// of them with its comma, and some sixty in memory.
func TestTheValuesOfABodyAreCounted(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{MaxBodyValues: 20})
	id := call(gw, "POST", "/hr/Users", `{"userName":"a"}`).body["id"].(string)
	for _, r := range []struct{ method, path, head, tail string }{ // each with 3 values, the list one of them
		{"POST", "/hr/Users", `{"userName":"b","x":[`, `]}`},
		{"PUT", "/hr/Users/" + id, `{"userName":"a","x":[`, `]}`},
		{"PATCH", "/hr/Users/" + id, `{"Operations":[],"x":[`, `]}`},
		{"POST", "/hr/Users/.search", `{"count":1,"x":[`, `]}`},
		{"POST", "/hr/Bulk", `{"Operations":[],"x":[`, `]}`},
	} {
		for _, item := range []string{`{}`, `[]`, `1`, `null`, `"a,b{[\",\"\\"`, ` { } `} {
			body := func(n int) string { return r.head + strings.Repeat(item+",", n-1) + item + r.tail }
			if got := call(gw, r.method, r.path, body(17)); got.Code == 413 {
				t.Errorf("%s %s with 20 values, 17 of them %s: %s", r.method, r.path, item, got.Body)
			}
			if got := call(gw, r.method, r.path, body(18)); got.Code != 413 {
				t.Errorf("%s %s with 21 values, 18 of them %s: %d, want 413", r.method, r.path, item, got.Code)
			}
		}
	}
	// A list of members that fills the largest body is within the default
	gw = openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	member := `{"value":"2819c223-7f76-453a-919d-413861904646","display":"A"}`
	big := `{"displayName":"All","members":[` + strings.Repeat(member+",", 10<<20/(len(member)+1)-2) + member + `]}`
	if got := call(gw, "POST", "/hr/Groups?attributes=id", big); got.Code != 201 {
		t.Errorf("a group of %d bytes: %d", len(big), got.Code)
	}
}

// The filters in the paths of a PATCH are filters: they have the same limits
// as others, and what they do to a long list together has one too.
func TestFiltersInPatchPathsAreLimited(t *testing.T) {
	bulk := func(gw http.Handler, id string, operations ...string) (statuses []any) {
		for i, o := range operations {
			operations[i] = `{"method":"PATCH","path":"` + id + `","data":{"Operations":[` + o + `]}}`
		}
		got := call(gw, "POST", "/hr/Bulk", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[`+strings.Join(operations, ",")+`]}`)
		for _, r := range got.body["Operations"].([]any) {
			statuses = append(statuses, r.(map[string]any)["status"])
		}
		return statuses
	}
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{MaxFilterComparisons: 2, MaxFilterDepth: 2, MaxFilterBytes: 200})
	user := "/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"a","emails":[{"value":"a@example.com","type":"work"}]}`).body["id"].(string)
	for name, filter := range map[string]string{
		"3 comparisons": `type eq \"a\" or type eq \"b\" or type eq \"c\"`,
		"3 levels":      `(((type eq \"a\")))`,
		"300 bytes":     `type eq \"` + strings.Repeat("x", 300) + `\"`,
	} {
		op := `{"op":"remove","path":"emails[` + filter + `]"}`
		if got := call(gw, "PATCH", "/hr"+user, patchHead+op+`]}`); got.Code != 400 {
			t.Errorf("%s in a PATCH: %d, want 400", name, got.Code)
		}
		if got := bulk(gw, user, op); got[0] != "400" {
			t.Errorf("%s in a bulk PATCH: %v, want 400", name, got)
		}
	}

	// An object with 100 names, in an extension that nobody registered. To find
	// a name in any spelling means to read them all
	gw = openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{MaxPatchComparisons: 1000})
	names := make([]string, 100)
	for i := range names {
		names[i] = fmt.Sprintf(`"k%d":"v"`, i)
	}
	wide := "/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"wide","urn:x:y":{"o":{`+strings.Join(names, ",")+`}},"`+scim.SchemaEnterpriseUser+`":{"manager":{"value":"m"}}}`).body["id"].(string)
	for op, most := range map[string]int{ // how many of it are answered 200
		`{"op":"remove","path":"urn:x:y:o.none"}`:                                               8,
		`{"op":"add","path":"urn:x:y:o","value":{"none":null}}`:                                 8,
		`{"op":"replace","path":"urn:x:y:o","value":{"none":null,"k1":"w"}}`:                    8,
		`{"op":"replace","path":"urn:x:y:o.k1","value":"w"}`:                                    500,
		`{"op":"add","path":"urn:x:y:o","value":{"k1":"w"}}`:                                    500,
		`{"op":"add","path":"` + scim.SchemaEnterpriseUser + `:manager","value":{"$ref":null}}`: 500,
		`{"op":"remove","path":"` + scim.SchemaEnterpriseUser + `:manager.$ref"}`:               500,
	} {
		many := func(n int) string { return strings.Repeat(op+",", n-1) + op }
		if got := call(gw, "PATCH", "/hr"+wide, patchHead+many(most)+`]}`); got.Code != 200 {
			t.Errorf("%d times %s: %d, want 200: %s", most, op, got.Code, got.Body)
		}
		if most == 500 {
			continue
		}
		if got := call(gw, "PATCH", "/hr"+wide, patchHead+many(most+1)+`]}`); got.Code != 413 {
			t.Errorf("%d times %s: %d, want 413", most+1, op, got.Code)
		}
		if got := bulk(gw, wide, many(most/2), many(most/2), many(most/2)); fmt.Sprint(got) != "[200 200 413]" {
			t.Errorf("3 PATCHes in a bulk request, each %d times %s: %v", most/2, op, got)
		}
	}

	// 100 members: each operation compares 100 times what its filter says
	gw = openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{MaxPatchComparisons: 1000})
	members := make([]string, 100)
	for i := range members {
		members[i] = fmt.Sprintf(`{"value":"m%d","display":"M"}`, i)
	}
	group := "/Groups/" + call(gw, "POST", "/hr/Groups", `{"displayName":"G","members":[`+strings.Join(members, ",")+`]}`).body["id"].(string)
	repeat := func(n int, op string) string { return strings.Repeat(op+",", n-1) + op }
	one, two := `{"op":"remove","path":"members[display eq \"x\"]"}`, `{"op":"remove","path":"members[display eq \"x\" or not (display pr)]"}`
	named := `{"op":"remove","path":"members[value eq \"nobody\"]"}`
	for _, c := range []struct {
		name, ops string
		status    int
	}{
		{"10 operations with 1 comparison", repeat(10, one), 200},
		{"11 operations with 1 comparison", repeat(11, one), 413},
		{"5 operations with 2 comparisons", repeat(5, two), 200},
		{"6 operations with 2 comparisons", repeat(6, two), 413},
		{"11 that write to every member", repeat(11, `{"op":"replace","path":"members.display","value":"M"}`), 413},
		{"500 members removed by value, read as one", repeat(500, named), 200},
	} {
		if got := call(gw, "PATCH", "/hr"+group, patchHead+c.ops+`]}`); got.Code != c.status {
			t.Errorf("%s: %d, want %d: %s", c.name, got.Code, c.status, got.Body)
		}
	}
	emails := make([]string, 100)
	for i := range emails {
		emails[i] = fmt.Sprintf(`{"value":"e%d"}`, i)
	}
	user = "/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"many","emails":[`+strings.Join(emails, ",")+`]}`).body["id"].(string)
	first := `{"op":"add","path":"emails","value":[{"value":"e1","primary":true}]}` // takes primary off all others
	for n, status := range map[int]int{9: 200, 10: 413} {
		if got := call(gw, "PATCH", "/hr"+user, patchHead+repeat(n, first)+`]}`); got.Code != status {
			t.Errorf("%d operations that make a value primary: %d, want %d", n, got.Code, status)
		}
	}
	if got := bulk(gw, group, repeat(6, one), repeat(4, one), repeat(1, one), `{"op":"replace","path":"displayName","value":"H"}`); fmt.Sprint(got) != "[200 200 413 200]" {
		t.Errorf("a bulk request has the limit once: %v, want [200 200 413 200]", got)
	}
}

// What a PATCH costs grows with the length of the texts it compares, and what
// it stores with the length of the one it writes into many values
func TestLongTextsCountInAPatch(t *testing.T) {
	text := func(n int) string { return strings.Repeat("x", n) }
	repeat := func(n int, op string) string { return strings.Repeat(op+",", n-1) + op }
	names := func(n int) string { // the members of an object
		var all []string
		for i := range n {
			all = append(all, fmt.Sprintf(`"%050d":0`, i))
		}
		return strings.Join(all, ",")
	}
	user := func(gw http.Handler, emails string) string {
		return "/hr/Users/" + call(gw, "POST", "/hr/Users", `{"userName":"ann","emails":[`+emails+`]}`).body["id"].(string)
	}
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{MaxPatchComparisons: 1000})
	long := user(gw, `{"display":"`+text(96+100*8)+`"}`)
	op := `{"op":"remove","path":"emails[display co \"nobody\"]"}`
	for n, status := range map[int]int{6: 200, 7: 413} {
		if got := call(gw, "PATCH", long, patchHead+repeat(n, op)+`]}`); got.Code != status {
			t.Errorf("%d comparisons with a long text: %d, want %d", n, got.Code, status)
		}
	}

	// Every value costs time to compare, not only a text: an extension that
	// nobody registered can hold a long number, or a list of anything
	for what, value := range map[string]string{
		"a long number": strings.Repeat("7", 96+100*8), "many names": `{` + names(20) + `}`, "many booleans": `[` + repeat(200, "true") + `]`, "many empty lists": `[` + repeat(200, "[]") + `]`,
	} {
		id := call(gw, "POST", "/hr/Users", `{"userName":"`+what+`","urn:x:y":{"list":[{"n":`+value+`}]}}`).body["id"].(string)
		op := `{"op":"remove","path":"urn:x:y:list[n eq 5]"}`
		for n, status := range map[int]int{2: 200, 20: 413} {
			if got := call(gw, "PATCH", "/hr/Users/"+id, patchHead+repeat(n, op)+`]}`); got.Code != status {
				t.Errorf("%d comparisons with %s: %d, want %d: %.200s", n, what, got.Code, status, got.Body)
			}
		}
	}

	gw = openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{MaxBodyBytes: 100_000})
	many := user(gw, repeat(100, `{"type":"work"}`))
	for _, path := range []string{`emails.display`, `emails[type eq \"work\"].display`, `emails[type eq \"work\"]`} {
		for n, status := range map[int]int{900: 200, 1100: 413} {
			value := `"` + text(n) + `"`
			if strings.HasSuffix(path, "]") {
				value = `{"type":"work","display":` + value + `}`
			}
			if got := call(gw, "PATCH", many, patchHead+`{"op":"replace","path":"`+path+`","value":`+value+`}]}`); got.Code != status {
				t.Errorf("%d bytes for each of 100 values of %s: %d, want %d", n, path, got.Code, status)
			}
		}
	}
	// What a request writes once is in the request, and counts there
	gw2 := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{MaxBodyBytes: 100_000, MaxBulkBytes: 1 << 20})
	one := strings.TrimPrefix(user(gw2, `{"type":"work"}`), "/hr")
	set := `{"method":"PATCH","path":"` + one + `","data":{"Operations":[{"op":"replace","path":"emails[type eq \"work\"].display","value":"` + text(60_000) + `"}]}}`
	if got := statuses(bulk(t, gw2, set, set, set)); got != "200 200 200" {
		t.Errorf("a bulk request that writes three long values once each: %s", got)
	}
	list := call(gw, "POST", "/hr/Users", `{"userName":"list","urn:x:y":{"list":[`+repeat(100, `{"n":1}`)+`]}}`).body["id"].(string)
	for what, value := range map[string]string{"a number": strings.Repeat("7", 1100), "an object": `{` + names(25) + `}`, "a list": `[` + repeat(200, "true") + `]`} {
		if got := call(gw, "PATCH", "/hr/Users/"+list, patchHead+`{"op":"replace","path":"urn:x:y:list.n","value":`+value+`}]}`); got.Code != 413 {
			t.Errorf("%s for each of 100 values: %d, want 413", what, got.Code)
		}
	}
	twice := `{"op":"replace","path":"emails.display","value":"` + text(600) + `"}`
	if got := call(gw, "PATCH", many, patchHead+repeat(2, twice)+`]}`); got.Code != 413 {
		t.Errorf("two operations that write more than a body may hold: %d, want 413", got.Code)
	}
	inBulk := `{"method":"PATCH","path":"` + strings.TrimPrefix(many, "/hr") + `","data":{"Operations":[` + twice + `]}}`
	if got := statuses(bulk(t, gw, inBulk, inBulk)); got != "200 413" {
		t.Errorf("the same in a bulk request, which has the limit once: %s", got)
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
		Extensions: map[string]json.RawMessage{scim.SchemaEnterpriseUser: json.RawMessage(`{"manager":{"value":"m"}}`)}}, scim.CreateOptions{}))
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

// Without credentials there is nothing but discovery, for every way to
// mount, every method and every spelling of a path. The backend counts the
// calls it gets: a 401 after the store was asked is too late.
func TestEveryRouteNeedsCredentials(t *testing.T) {
	calls := 0
	backend := scimtest.NewMemoryBackend().Backend()
	backend.Users = counting{backend.Users, &calls}
	token := auth.Tokens(auth.Token{Value: "a-long-enough-token", Principal: auth.Principal{Subject: "okta", Tenant: "acme"}})

	gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Mount("fixed", backend, token); err != nil {
		t.Fatal(err)
	}
	perCaller := scimgateway.PerCaller{Shape: scim.ShapeOf(backend), Resolve: func(context.Context, auth.Principal) (scim.Backend, error) {
		calls++
		return backend, nil
	}}
	if err := gw.MountPerCaller("tenants", perCaller, token); err != nil {
		t.Fatal(err)
	}
	single, err := scimgateway.NewHandler(backend, token, scimgateway.Options{BaseURL: "https://id.example.com"})
	if err != nil {
		t.Fatal(err)
	}

	resources := []string{"/Users", "/Users/", "/Users/1", "/Users/1/", "/Users/1/2", "/Users/.search", "/Groups", "/Groups/1", "/Groups/.search", "/Bulk", "/.search", "/Me", "/", "", "/users", "/Nothing",
		"/ServiceProviderConfig/../Users", "/Schemas/../Users/1", "/Schemas/%2e%2e/Users", "//Users", "/./Users", "/Users%2f1", "/%55sers", "/ServiceProviderConfigs", "/schemas", "/Users/ServiceProviderConfig", "/Users/Schemas", "/Users?x=/Schemas", "/Users/1;/Schemas"}
	public := []string{"/ServiceProviderConfig", "/ResourceTypes", "/ResourceTypes/User", "/Schemas", "/Schemas/" + scim.SchemaUser}
	for _, m := range []struct {
		name, prefix string
		h            http.Handler
	}{{"Mount", "/fixed", gw}, {"MountPerCaller", "/tenants", gw}, {"NewHandler", "", single}} {
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "get", "PROPFIND"} {
			ask := func(path string, set ...func(*http.Request)) reply {
				r := httptest.NewRequest("GET", "/", strings.NewReader(`{"userName":"x"}`))
				r.Method = method
				u, err := url.ParseRequestURI("https://id.example.com" + m.prefix + path)
				if err != nil {
					t.Fatal(err)
				}
				r.URL = u
				for _, f := range set {
					f(r)
				}
				w := httptest.NewRecorder()
				m.h.ServeHTTP(w, r)
				return reply{ResponseRecorder: w}
			}
			for _, path := range resources {
				for name, credentials := range map[string]func(*http.Request){
					"none": func(*http.Request) {}, "wrong": bearer("wrong"), "empty": bearer(""), "basic": func(r *http.Request) { r.SetBasicAuth("a-long-enough-token", "a-long-enough-token") },
					"two": func(r *http.Request) {
						r.Header["Authorization"] = []string{"Bearer wrong", "Bearer a-long-enough-token"}
					},
				} {
					got := ask(path, credentials)
					if notMounted := got.Code == 404 && m.prefix != "" && (path == "" || path == "/"); got.Code != 401 && !notMounted {
						t.Errorf("%s, credentials %s: %s %s%s: %d, want 401", m.name, name, method, m.prefix, path, got.Code)
					}
				}
			}
			for _, path := range public {
				got := ask(path)
				if read := method == "GET" || method == "HEAD"; read && got.Code != 200 || !read && got.Code < 400 {
					t.Errorf("%s: %s %s%s: %d", m.name, method, m.prefix, path, got.Code)
				}
			}
		}
	}
	if calls != 0 {
		t.Errorf("the backend was called %d times without credentials", calls)
	}
	if got := call(gw, "GET", "/fixed/Users/1", "", bearer("a-long-enough-token")); got.Code != 404 || calls != 1 {
		t.Errorf("with credentials: %d after %d calls; the test would prove nothing", got.Code, calls)
	}
	// What looks like discovery and is not is no server error either
	for request, want := range map[string]int{"GET /ServiceProviderConfig/x": 404, "GET /Schemas/a/b": 404, "POST /Schemas": 405, "DELETE /ResourceTypes/User": 405, "PUT /ServiceProviderConfig": 405} {
		method, path, _ := strings.Cut(request, " ")
		got := call(gw, method, "/fixed"+path, "", bearer("a-long-enough-token"))
		if got.Code != want || want == 405 && got.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s with credentials: %d, Allow %q, want %d", request, got.Code, got.Header().Get("Allow"), want)
		}
	}
}

type counting struct {
	scim.Store[scim.User]
	calls *int
}

func (c counting) Get(ctx context.Context, id string, o scim.GetOptions) (*scim.User, error) {
	*c.calls++
	return c.Store.Get(ctx, id, o)
}
func (c counting) List(ctx context.Context, q scim.Query) (scim.Page[scim.User], error) {
	*c.calls++
	return c.Store.List(ctx, q)
}
func (c counting) Create(ctx context.Context, u *scim.User, o scim.CreateOptions) (*scim.User, error) {
	*c.calls++
	return c.Store.Create(ctx, u, o)
}

// An attribute of a registered extension that is read-only is the backend's,
// in every way to write a PATCH, and in a PUT and a POST
func TestReadOnlyAttributeOfAnExtension(t *testing.T) {
	const urn = "urn:acme:params:scim:schemas:extension:x:2.0:User"
	memory := scimtest.NewMemoryBackend()
	backend := memory.Backend()
	backend.UserType = scim.UserType()
	hides(&scim.Attribute{Name: "grade", Type: scim.String, Mutability: scim.ReadOnly})(backend.UserType)
	h, err := scimgateway.NewHandler(backend, auth.None(), scimgateway.Options{BaseURL: "https://id.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	stored := &scim.User{UserName: "alice"}
	if err := scim.SetExtension(&stored.Extensions, urn, map[string]any{"grade": "A"}); err != nil {
		t.Fatal(err)
	}
	stored, err = backend.Users.Create(t.Context(), stored, scim.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	url := "/Users/" + stored.ID
	grade := func() any {
		x, _ := call(h, "GET", url, "").body[urn].(map[string]any)
		return x["grade"]
	}
	if grade() != "A" {
		t.Fatalf("the grade is %v", grade())
	}
	for _, operation := range []string{
		`{"op":"replace","path":"` + urn + `:grade","value":"B"}`,
		`{"op":"add","path":"` + strings.ToUpper(urn) + `:GRADE","value":"B"}`,
		`{"op":"remove","path":"` + urn + `:grade"}`,
	} {
		got := call(h, "PATCH", url, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+operation+`]}`)
		if got.Code != 400 || got.body["scimType"] != "mutability" {
			t.Errorf("%s: %d %s", operation, got.Code, got.Body)
		}
	}
	for _, operation := range []string{
		`{"op":"replace","path":"` + urn + `","value":{"grade":"B"}}`,
		`{"op":"add","value":{"` + urn + `":{"grade":"B"},"title":"x"}}`,
		`{"op":"add","value":{"` + urn + `:grade":"B","title":"y"}}`,
		`{"op":"remove","path":"` + urn + `"}`,
	} {
		got := call(h, "PATCH", url, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`+operation+`]}`)
		if grade() != "A" {
			t.Errorf("%s: %d, and the grade is %v", operation, got.Code, grade())
		}
	}
	if got := call(h, "PUT", url, `{"userName":"alice","`+urn+`":{"grade":"B"}}`); got.Code != 200 || grade() != "A" {
		t.Errorf("PUT: %d %s", got.Code, got.Body)
	}
	created := call(h, "POST", "/Users", `{"userName":"bob","`+urn+`":{"grade":"B"}}`)
	if x, given := created.body[urn]; created.Code != 201 || given {
		t.Errorf("POST: %d, and the extension is %v", created.Code, x)
	}
	// Nor can a client give one to a user who has none
	url = "/Users/" + created.body["id"].(string)
	for _, r := range [][2]string{
		{"PUT", `{"userName":"bob","` + urn + `":{"grade":"B"}}`},
		{"PATCH", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"` + urn + `","value":{"grade":"B"}}]}`},
		{"PATCH", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","value":{"` + urn + `":{"grade":"B"},"title":"z"}}]}`},
	} {
		if got := call(h, r[0], url, r[1]); got.Code >= 500 || grade() != nil {
			t.Errorf("%s %s: %d, and the grade is %v", r[0], r[1], got.Code, grade())
		}
	}
}

// A filter or a sort by a complex attribute compares its "value". One that is
// never returned must not be read that way either: "sw" and the order of a
// list tell a secret letter by letter.
func TestAHiddenValueCannotBeFilteredOrSortedBy(t *testing.T) {
	const urn = "urn:acme:params:scim:schemas:extension:x:2.0:User"
	hidden := func() *scim.Attribute {
		return &scim.Attribute{Name: "value", CaseExact: true, Mutability: scim.WriteOnly, Returned: scim.ReturnedNever}
	}
	typ := scim.UserType()
	typ.Extensions = append(typ.Extensions, scim.SchemaExtension{Schema: &scim.Schema{ID: urn, Attributes: []*scim.Attribute{
		{Name: "apiKey", Type: scim.Complex, SubAttributes: []*scim.Attribute{{Name: "label"}, hidden()}},
		hidden(),
	}}})
	gw := openGateway(t, scimtest.NewMemoryBackend(typ).Backend(), scimgateway.Limits{})
	for i, secret := range []string{"zebra", "alpha", "mango"} {
		body := fmt.Sprintf(`{"userName":"u%d","%s":{"apiKey":{"label":"l","value":%q},"value":%[3]q}}`, i, urn, secret)
		if got := call(gw, "POST", "/hr/Users", body); got.Code != 201 || strings.Contains(got.Body.String(), secret) {
			t.Fatalf("create: %d %s", got.Code, got.Body)
		}
	}
	for _, path := range []string{urn + ":apiKey", urn + ":apiKey.value", urn + ":value", urn} {
		for _, op := range []string{` sw "a"`, ` eq "mango"`, ` gt "m"`} {
			quoted, _ := json.Marshal(path + op)
			for name, got := range map[string]reply{
				"filter":  call(gw, "GET", "/hr/Users?filter="+url.QueryEscape(path+op), ""),
				".search": call(gw, "POST", "/hr/Users/.search", searchHead+`"filter":`+string(quoted)+`}`),
			} {
				if got.Code != 400 {
					t.Errorf("%s %s%s: %d %s", name, path, op, got.Code, got.Body)
				}
			}
		}
		if got := call(gw, "GET", "/hr/Users?sortBy="+url.QueryEscape(path), ""); got.Code != 400 {
			t.Errorf("sortBy %s: %d %s", path, got.Code, got.Body)
		}
	}
	// What can be read stays usable, and so does a write that selects by it
	if got := call(gw, "GET", "/hr/Users?sortBy="+url.QueryEscape(urn+":apiKey.label")+"&filter="+url.QueryEscape(urn+`:apiKey.label eq "l"`), ""); got.Code != 200 || got.body["totalResults"] != 3.0 {
		t.Errorf("by label: %d %s", got.Code, got.Body)
	}
	if got := call(gw, "GET", "/hr/Users?sortBy=emails&filter="+url.QueryEscape(`not (emails eq "x")`), ""); got.Code != 200 || got.body["totalResults"] != 3.0 {
		t.Errorf("by emails: %d %s", got.Code, got.Body)
	}
}

// A page of another site can make a browser send a POST, with the Basic
// credentials or the client certificate it has for this one, and without
// asking first when the body is said to be text or a form. Bulk makes any
// change of that one POST.
func TestAPageOfAnotherSiteCannotWrite(t *testing.T) {
	gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.Basic("admin", "s3cret-pass")); err != nil {
		t.Fatal(err)
	}
	n := 0
	send := func(contentType string, headers ...string) int {
		n++
		return call(gw, "POST", "/hr/Users", fmt.Sprintf(`{"userName":"u%d"}`, n), func(r *http.Request) {
			r.SetBasicAuth("admin", "s3cret-pass")
			r.Header.Del("Content-Type")
			if contentType != "" {
				r.Header.Set("Content-Type", contentType)
			}
			for i := 0; i < len(headers); i += 2 {
				r.Header.Set(headers[i], headers[i+1])
			}
		}).Code
	}
	simple := []string{"text/plain;charset=UTF-8", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "Text/Plain", "not a type", ""}
	for _, contentType := range simple {
		for _, from := range [][]string{
			{"Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example"},
			{"Sec-Fetch-Site", "same-site", "Origin", "https://blog.example.com"},
			{"Origin", "https://evil.example"}, // a browser without Sec-Fetch-Site
			{"Origin", "null"},                 // a sandboxed frame
		} {
			if got := send(contentType, from...); got != 403 {
				t.Errorf("Content-Type %q from %v: %d, want 403", contentType, from, got)
			}
		}
		// Identity providers and scripts are no browsers, and v1 never asked for a type
		if got := send(contentType); got != 201 {
			t.Errorf("Content-Type %q and no browser: %d, want 201", contentType, got)
		}
		if got := send(contentType, "Sec-Fetch-Site", "same-origin", "Origin", "https://id.example.com"); got != 201 {
			t.Errorf("Content-Type %q from the same origin: %d, want 201", contentType, got)
		}
	}
	// For these a browser asks first (CORS), and the application has said yes
	for _, contentType := range []string{"application/scim+json", "application/json; charset=utf-8"} {
		if got := send(contentType, "Sec-Fetch-Site", "cross-site", "Origin", "https://admin.example.com"); got != 201 {
			t.Errorf("Content-Type %q from an application that may: %d, want 201", contentType, got)
		}
	}
	for _, path := range []string{"/hr/Bulk", "/hr/.search"} {
		got := call(gw, "POST", path, `{}`, func(r *http.Request) {
			r.SetBasicAuth("admin", "s3cret-pass")
			r.Header.Set("Content-Type", "text/plain")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		})
		if got.Code != 403 {
			t.Errorf("%s: %d, want 403", path, got.Code)
		}
	}
	// Of the other methods that write a browser always asks first
	if got := call(gw, "DELETE", "/hr/Users/nobody", "", func(r *http.Request) {
		r.SetBasicAuth("admin", "s3cret-pass")
		r.Header.Set("Origin", "https://admin.example.com")
		r.Header.Set("Sec-Fetch-Site", "same-site")
	}); got.Code != 404 {
		t.Errorf("DELETE from an application that may: %d, want 404", got.Code)
	}
	// Links from elsewhere to what can be read work
	if got := call(gw, "GET", "/hr/ServiceProviderConfig", "", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }); got.Code != 200 {
		t.Errorf("GET: %d", got.Code)
	}
}

// A query that net/url cannot read loses the pair it stumbles over. Without
// its filter, the answer to "is there a user with this name" is everybody,
// and a client that takes the first of them links the wrong person.
func TestAFilterIsNeverDropped(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	for _, name := range []string{"ann", "bob", "a;b", "100% sure"} {
		if got := call(gw, "POST", "/hr/Users", `{"userName":"`+name+`"}`); got.Code != 201 {
			t.Fatal(got.Code, got.Body)
		}
	}
	for query, want := range map[string]any{
		"filter=userName+eq+%22no;body%22":               0.0, // ";" need not be escaped
		"filter=userName+eq+%22a;b%22":                   1.0,
		"filter=userName+eq+%22a%3Bb%22&count=1":         1.0,
		"x=1;y&filter=userName+eq+%22ann%22":             1.0,
		"filter=userName+eq+%22100%25+sure%22":           1.0,
		"filter=userName+eq+%22100%+sure%22":             nil, // "%" must be
		"count=1&filter=userName+eq+%22ann%22&%zz=1":     nil,
		"filter=userName+eq+%22ann%22&sortBy=userName%2": nil,
		"filter=&filter=userName+eq+%22ann%22":           nil, // which of the two?
		"count=1&count=2":                                nil,
	} {
		got := call(gw, "GET", "/hr/Users?"+query, "")
		if want == nil {
			if got.Code != 400 || got.body["scimType"] != "invalidValue" {
				t.Errorf("%s: %d %s, want 400 invalidValue", query, got.Code, got.Body)
			}
		} else if got.Code != 200 || got.body["totalResults"] != want {
			t.Errorf("%s: %d with %v results, want %v", query, got.Code, got.body["totalResults"], want)
		}
	}
	// A search has its filter in the body
	const search = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]}`
	for _, path := range []string{"/hr/Users/.search", "/hr/.search"} {
		if got := call(gw, "POST", path+"?filter=userName+eq+%22ann%22", search); got.Code != 400 {
			t.Errorf("POST %s with a filter in the URL: %d, want 400", path, got.Code)
		}
	}
	// Names of attributes in two parameters are one list
	if got := call(gw, "GET", "/hr/Users?count=1&attributes=userName&attributes=active", ""); !strings.Contains(got.Body.String(), `"active":true`) || !strings.Contains(got.Body.String(), `"userName"`) {
		t.Errorf("attributes twice: %d %s", got.Code, got.Body)
	}
	// The same for what a write asks to have left out of the response
	if got := call(gw, "POST", "/hr/Users?attributes=userName%", `{"userName":"new"}`); got.Code != 400 {
		t.Errorf("a POST with a query that cannot be read: %d, want 400", got.Code)
	}
	if got := call(gw, "GET", "/hr/Users?filter=userName+eq+%22new%22", ""); got.body["totalResults"] != 0.0 {
		t.Error("the refused POST has created the user")
	}
}
