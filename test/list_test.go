package test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/marcelom97/scimgateway/internal/testutil"
	"github.com/marcelom97/scimgateway/scim"
)

// queryingPlugin pages in its backend, as a database plugin does, and
// implements the optional scim.UserQuerier to say so
type queryingPlugin struct {
	*testutil.MemoryPlugin
	total int
}

func (p *queryingPlugin) QueryUsers(ctx context.Context, params scim.QueryParams) (*scim.ListResponse[*scim.User], error) {
	start := params.StartIndex - 1
	users := []*scim.User{}
	for i := start; i < p.total && i < start+params.Count; i++ {
		users = append(users, &scim.User{ID: fmt.Sprintf("u%d", i), UserName: fmt.Sprintf("user%03d", i)})
	}
	return &scim.ListResponse[*scim.User]{TotalResults: p.total, Resources: users}, nil
}

// A plugin that paged in its backend had its page paged again by the gateway,
// so page 2 was empty and totalResults was the page size
func TestQuerierResultsAreNotPagedAgain(t *testing.T) {
	h := newSecurityGateway(t, &queryingPlugin{MemoryPlugin: testutil.NewMemoryPlugin("sec"), total: 250}, nil)

	body := decodeBody(t, send(t, h, "GET", "/sec/Users?startIndex=101&count=100", nil))
	resources, _ := body["Resources"].([]any)
	if body["totalResults"] != float64(250) || len(resources) != 100 || body["startIndex"] != float64(101) {
		t.Fatalf("totalResults=%v startIndex=%v resources=%d, want 250, 101, 100",
			body["totalResults"], body["startIndex"], len(resources))
	}
	if first := resources[0].(map[string]any)["userName"]; first != "user100" {
		t.Errorf("first user = %v, want user100", first)
	}
}

func newSearchGateway(t *testing.T, users, groups int) http.Handler {
	t.Helper()
	mem := testutil.NewMemoryPlugin("sec")
	for i := range users {
		if _, err := mem.CreateUser(context.Background(), &scim.User{UserName: fmt.Sprintf("user%03d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range groups {
		if _, err := mem.CreateGroup(context.Background(), &scim.Group{DisplayName: fmt.Sprintf("group%03d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	return newSecurityGateway(t, mem, nil)
}

func searchPage(t *testing.T, h http.Handler, target string, req map[string]any) (float64, []map[string]any) {
	t.Helper()
	req["schemas"] = []string{searchSchema}
	rec := send(t, h, "POST", target, req)
	wantStatus(t, rec, http.StatusOK)
	body := decodeBody(t, rec)
	var resources []map[string]any
	for _, r := range body["Resources"].([]any) {
		resources = append(resources, r.(map[string]any))
	}
	total, _ := body["totalResults"].(float64)
	return total, resources
}

// /.search paged the plugin's first page again, so totalResults was the page
// size and page 2 was empty
func TestSearchPaginatesAcrossPages(t *testing.T) {
	h := newSearchGateway(t, 30, 0)

	total, page1 := searchPage(t, h, "/sec/.search", map[string]any{"sortBy": "userName", "count": 10})
	_, page2 := searchPage(t, h, "/sec/.search", map[string]any{"sortBy": "userName", "count": 10, "startIndex": 11})
	if total != 30 || len(page1) != 10 || len(page2) != 10 {
		t.Fatalf("totalResults=%v page1=%d page2=%d, want 30, 10, 10", total, len(page1), len(page2))
	}
	if page1[0]["userName"] != "user000" || page2[0]["userName"] != "user010" {
		t.Errorf("pages start at %v and %v, want user000 and user010", page1[0]["userName"], page2[0]["userName"])
	}
}

// RFC 7644 section 3.4.3: a search on a resource endpoint is scoped to it
func TestSearchIsScopedToTheEndpoint(t *testing.T) {
	h := newSearchGateway(t, 3, 2)

	for target, want := range map[string]string{"/sec/Users/.search": "User", "/sec/Groups/.search": "Group"} {
		_, resources := searchPage(t, h, target, map[string]any{})
		for _, r := range resources {
			if got := r["meta"].(map[string]any)["resourceType"]; got != want {
				t.Errorf("%s returned a %v", target, got)
			}
		}
	}

	total, _ := searchPage(t, h, "/sec/.search", map[string]any{})
	if total != 5 {
		t.Errorf("/.search totalResults = %v, want 5", total)
	}
}

// /.search answered 200 with no results when the backend failed
func TestSearchReportsPluginErrors(t *testing.T) {
	p := failingPlugin{MemoryPlugin: testutil.NewMemoryPlugin("sec"), err: fmt.Errorf("backend down")}
	h := newSecurityGateway(t, p, nil)

	rec := send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}})
	wantStatus(t, rec, http.StatusInternalServerError)
}

// RFC 7643 section 3.1: meta.version is the ETag. In lists it was the plugin's
// own value, so it never matched the ETag of the same resource.
func TestListVersionIsTheETag(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice"})

	got := send(t, h, "GET", "/sec/Users/"+id, nil)
	want := got.Header().Get("ETag")

	// RFC 7643 section 3.1: version "MUST be the same as the ETag HTTP response header"
	if v := decodeBody(t, got)["meta"].(map[string]any)["version"]; v != want {
		t.Errorf("GET meta.version = %v, want the ETag %v", v, want)
	}
	patch := map[string]any{"schemas": []string{scim.SchemaPatchOp}, "Operations": []any{
		map[string]any{"op": "replace", "path": "displayName", "value": "x"},
	}}
	wantStatus(t, send(t, h, "PATCH", "/sec/Users/"+id, patch, "If-Match", want), http.StatusOK)
	want = send(t, h, "GET", "/sec/Users/"+id, nil).Header().Get("ETag")

	versionIn := func(rec *httptest.ResponseRecorder) any {
		resources, _ := decodeBody(t, rec)["Resources"].([]any)
		if len(resources) == 0 {
			return nil
		}
		return resources[0].(map[string]any)["meta"].(map[string]any)["version"]
	}

	if got := versionIn(send(t, h, "GET", "/sec/Users", nil)); got != want {
		t.Errorf("list meta.version = %v, want %v", got, want)
	}
	if got := versionIn(send(t, h, "POST", "/sec/.search", map[string]any{"schemas": []string{searchSchema}})); got != want {
		t.Errorf("search meta.version = %v, want %v", got, want)
	}
}

// The adapter selected attributes before the server computed meta.version, so
// with excludedAttributes the version of a list item was not its ETag
func TestListVersionWithAttributeSelectionIsTheETag(t *testing.T) {
	h := newSecurityGateway(t, testutil.NewMemoryPlugin("sec"), nil)
	id := createUser(t, h, "sec", map[string]any{"userName": "alice", "emails": []any{map[string]any{"value": "a@example.com"}}})
	etag := send(t, h, "GET", "/sec/Users/"+id, nil).Header().Get("ETag")

	list := decodeBody(t, send(t, h, "GET", "/sec/Users?excludedAttributes=emails", nil))
	item := list["Resources"].([]any)[0].(map[string]any)
	if item["meta"].(map[string]any)["version"] != etag {
		t.Errorf("meta.version = %v, want the ETag %v", item["meta"].(map[string]any)["version"], etag)
	}
	if _, ok := item["emails"]; ok {
		t.Error("excludedAttributes=emails was not applied")
	}
}

// The scope came from the end of the URL path, so for a plugin named "Users"
// the root search /Users/.search was treated as a search on users only
func TestSearchScopeComesFromTheRoute(t *testing.T) {
	mem := testutil.NewMemoryPlugin("Users")
	if _, err := mem.CreateUser(context.Background(), &scim.User{UserName: "alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := mem.CreateGroup(context.Background(), &scim.Group{DisplayName: "admins"}); err != nil {
		t.Fatal(err)
	}
	h := newSecurityGateway(t, mem, nil)

	total, _ := searchPage(t, h, "/Users/.search", map[string]any{})
	if total != 2 {
		t.Errorf("root search of plugin Users: totalResults %v, want 2", total)
	}
	total, _ = searchPage(t, h, "/Users/Users/.search", map[string]any{})
	if total != 1 {
		t.Errorf("user search of plugin Users: totalResults %v, want 1", total)
	}
}

// recordingQuerier records the paging it is asked for
type recordingQuerier struct {
	*testutil.MemoryPlugin
	counts []int
}

func (p *recordingQuerier) QueryUsers(ctx context.Context, params scim.QueryParams) (*scim.ListResponse[*scim.User], error) {
	p.counts = append(p.counts, params.Count)
	return &scim.ListResponse[*scim.User]{TotalResults: 0, Resources: []*scim.User{}}, nil
}

// /.search asked each type for startIndex-1+count values, up to math.MaxInt.
// A scoped or unsorted search can pass the page through instead.
func TestSearchDoesNotAskForHugePages(t *testing.T) {
	p := &recordingQuerier{MemoryPlugin: testutil.NewMemoryPlugin("sec")}
	h := newSecurityGateway(t, p, nil)

	searchPage(t, h, "/sec/Users/.search", map[string]any{"startIndex": 9000000000, "count": 10})
	searchPage(t, h, "/sec/.search", map[string]any{"startIndex": 9000000000, "count": 10})
	for _, count := range p.counts {
		if count > 1000 {
			t.Errorf("plugin was asked for %d users", count)
		}
	}
}

// Without sortBy, a search over users and groups pages through users first,
// then groups
func TestRootSearchPagesFromUsersIntoGroups(t *testing.T) {
	h := newSearchGateway(t, 3, 2)

	total, page := searchPage(t, h, "/sec/.search", map[string]any{"startIndex": 3, "count": 2})
	if total != 5 || len(page) != 2 {
		t.Fatalf("totalResults %v, page %d, want 5 and 2", total, len(page))
	}
	if page[0]["meta"].(map[string]any)["resourceType"] != "User" || page[1]["meta"].(map[string]any)["resourceType"] != "Group" {
		t.Errorf("page holds %v and %v, want a user then a group", page[0]["meta"], page[1]["meta"])
	}

	total, page = searchPage(t, h, "/sec/.search", map[string]any{"startIndex": 5, "count": 10})
	if total != 5 || len(page) != 1 {
		t.Errorf("last page: totalResults %v, page %d, want 5 and 1", total, len(page))
	}
}

// shortPageQuerier returns at most two users per page, as backends with a
// page cap do
type shortPageQuerier struct {
	*testutil.MemoryPlugin
	users int
}

func (p *shortPageQuerier) QueryUsers(ctx context.Context, params scim.QueryParams) (*scim.ListResponse[*scim.User], error) {
	users := []*scim.User{}
	for i := params.StartIndex - 1; i < p.users && len(users) < min(params.Count, 2); i++ {
		users = append(users, &scim.User{ID: fmt.Sprintf("u%d", i), UserName: fmt.Sprintf("user%d", i)})
	}
	return &scim.ListResponse[*scim.User]{TotalResults: p.users, Resources: users}, nil
}

// QueryGroups returns five groups in a stable order. The memory plugin's
// order changes between calls, which would make paging look broken.
func (p *shortPageQuerier) QueryGroups(ctx context.Context, params scim.QueryParams) (*scim.ListResponse[*scim.Group], error) {
	groups := []*scim.Group{}
	for i := params.StartIndex - 1; i < 5 && len(groups) < params.Count; i++ {
		groups = append(groups, &scim.Group{ID: fmt.Sprintf("g%d", i), DisplayName: fmt.Sprintf("group%d", i)})
	}
	return &scim.ListResponse[*scim.Group]{TotalResults: 5, Resources: groups}, nil
}

// Groups were appended right after a short page of users, so the users the
// page left out were never returned
func TestRootSearchWithShortUserPagesReturnsEveryResource(t *testing.T) {
	p := &shortPageQuerier{MemoryPlugin: testutil.NewMemoryPlugin("sec"), users: 7}
	h := newSecurityGateway(t, p, nil)

	seen := map[string]bool{}
	for start := 1; start <= 12; {
		_, page := searchPage(t, h, "/sec/.search", map[string]any{"startIndex": start, "count": 5})
		if len(page) == 0 {
			t.Fatalf("empty page at startIndex %d", start)
		}
		for _, r := range page {
			seen[r["id"].(string)] = true
		}
		start += len(page)
	}
	if len(seen) != 12 {
		t.Errorf("paging returned %d distinct resources, want 12", len(seen))
	}
}
