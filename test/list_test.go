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
