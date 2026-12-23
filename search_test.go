package scimgateway_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"

	scimgateway "github.com/marcelom97/scimgateway/v2"
)

// A search request is a message with a schema (RFC 7644 section 3.4.3). What
// it holds and cannot mean is refused: ignoring it would answer another
// question, such as every attribute for attributes that could not be read.
func TestSearchRequestsAreChecked(t *testing.T) {
	gw := openGateway(t, scimtest.NewMemoryBackend().Backend(), scimgateway.Limits{})
	for _, u := range []string{"alice", "bob", "carol"} {
		call(gw, "POST", "/hr/Users", `{"userName":"`+u+`","title":"t"}`)
	}
	for body, want := range map[string]string{
		`{}`: "invalidSyntax", `{"count":1}`: "invalidSyntax", `{"schemas":[]}`: "invalidSyntax", `{"schemas":["urn:x"]}`: "invalidSyntax", `{"schemas":["` + scim.SchemaUser + `"]}`: "invalidSyntax",
		searchHead + `"count":"5"}`: "invalidValue", searchHead + `"count":1.5}`: "invalidValue", searchHead + `"count":true}`: "invalidValue", searchHead + `"count":99999999999999999999}`: "invalidValue",
		searchHead + `"startIndex":"x"}`: "invalidValue", searchHead + `"startIndex":[1]}`: "invalidValue", searchHead + `"filter":5}`: "invalidValue", searchHead + `"filter":["userName pr"]}`: "invalidValue",
		searchHead + `"sortBy":5}`: "invalidValue", searchHead + `"sortOrder":1}`: "invalidValue", searchHead + `"attributes":"userName"}`: "invalidValue", searchHead + `"attributes":[5]}`: "invalidValue",
		searchHead + `"excludedAttributes":["title",{"a":1}]}`: "invalidValue", searchHead + `"count":2.0}`: "invalidValue",
	} {
		if got := call(gw, "POST", "/hr/Users/.search", body); got.Code != 400 || got.body["scimType"] != want {
			t.Errorf("%s: %d %v, want 400 %s", body, got.Code, got.body["scimType"], want)
		}
	}
	// Names compare without case, null is absent, and a member of the
	// message that no one defined is ignored
	for body, want := range map[string][2]float64{ // itemsPerPage, totalResults
		searchHead + `"COUNT":2,"StartIndex":2,"sortby":"userName"}`:                                           {2, 3},
		searchHead + `"Filter":"userName eq \"bob\""}`:                                                         {1, 1},
		searchHead + `"count":null,"startIndex":null,"filter":null,"sortBy":null,"attributes":null,"bogus":1}`: {3, 3},
		searchHead + `"count":0}`: {0, 3},
		searchHead + `"count":2,"attributes":[],"excludedAttributes":{}}`:     {2, 3}, // what is empty is absent, as everywhere
		searchHead + `"count":1,"COUNT":3}`:                                   {1, 3}, // the defined spelling wins
		`{"SCHEMAS":["URN:ietf:params:scim:api:messages:2.0:searchrequest"]}`: {3, 3},
	} {
		if got := call(gw, "POST", "/hr/Users/.search", body); got.Code != 200 || got.body["itemsPerPage"] != want[0] || got.body["totalResults"] != want[1] {
			t.Errorf("%s: %d, %v of %v, want %v", body, got.Code, got.body["itemsPerPage"], got.body["totalResults"], want)
		}
	}
}

// The search at the root covers every type of the mount, users before groups
// (RFC 7644 section 3.4.3). Its pages are the pages of the two lists put
// together, wherever a page begins and ends.
func TestRootSearch(t *testing.T) {
	b := scimtest.NewMemoryBackend().Backend()
	gw := openGateway(t, b, scimgateway.Limits{MaxPageSize: 4, DefaultPageSize: 3})
	for _, u := range []string{"ann", "bob", "cid"} {
		call(gw, "POST", "/hr/Users", `{"userName":"`+u+`","displayName":"`+u+`"}`)
	}
	call(gw, "POST", "/hr/Groups", `{"displayName":"ops"}`)
	call(gw, "POST", "/hr/Groups", `{"displayName":"bob"}`)
	all := []string{"User ann", "User bob", "User cid", "Group ops", "Group bob"}

	for start := -1; start <= 7; start++ {
		for count := -1; count <= 6; count++ {
			got := call(gw, "POST", "/hr/.search", fmt.Sprintf(searchHead+`"startIndex":%d,"count":%d}`, start, count))
			from := min(max(start, 1)-1, len(all))
			want := all[from:min(from+min(max(count, 0), 4), len(all))]
			if got.Code != 200 || !slices.Equal(found(got), want) || got.body["totalResults"] != 5.0 || got.body["startIndex"] != float64(max(start, 1)) || got.body["itemsPerPage"] != float64(len(want)) {
				t.Errorf("startIndex %d, count %d: %d %v, want %v (%v)", start, count, got.Code, found(got), want, got.body)
			}
		}
	}

	for body, want := range map[string][]string{
		`"x":1}`:                             {"User ann", "User bob", "User cid"}, // the default page
		`"filter":"displayName eq \"bob\""}`: {"User bob", "Group bob"},
		`"filter":"displayName eq \"bob\"","startIndex":2}`:                          {"Group bob"},
		`"filter":"userName pr"}`:                                                    {"User ann", "User bob", "User cid"},
		`"filter":"meta.resourceType eq \"Group\""}`:                                 {"Group ops", "Group bob"},
		`"filter":"urn:ietf:params:scim:schemas:core:2.0:User:userName eq \"cid\""}`: {"User cid"},
		`"filter":"userName eq \"nobody\""}`:                                         nil,
	} {
		if got := call(gw, "POST", "/hr/.search", searchHead+body); got.Code != 200 || !slices.Equal(found(got), want) {
			t.Errorf("%s: %d %v, want %v", body, got.Code, found(got), want)
		}
	}
	got := call(gw, "POST", "/hr/.search", searchHead+`"filter":"displayName eq \"bob\"","attributes":["userName"]}`)
	for _, e := range got.body["Resources"].([]any) {
		if r := e.(map[string]any); r["displayName"] != nil || r["id"] == nil {
			t.Errorf("attributes: %v", r)
		}
	}
	if got := call(gw, "POST", "/hr/.search", searchHead+`"filter":"displayName eq \"bob\""}`); !strings.Contains(got.Body.String(), "https://id.example.com/hr/Groups/") || !strings.Contains(got.Body.String(), "https://id.example.com/hr/Users/") {
		t.Errorf("locations: %s", got.Body)
	}
}

// found names the resources of a page by type and name
func found(r reply) []string {
	var out []string
	list, _ := r.body["Resources"].([]any)
	for _, e := range list {
		u := e.(map[string]any)
		meta, _ := u["meta"].(map[string]any)
		out = append(out, fmt.Sprint(meta["resourceType"], " ", u["displayName"]))
	}
	return out
}

// A store that returns less than it was asked for has more: the groups wait
// until every user was returned, so that a client that adds itemsPerPage to
// startIndex sees everything once
func TestRootSearchOverStoresWithSmallPages(t *testing.T) {
	for _, limits := range [][2]int{{1, 0}, {2, 0}, {0, 1}, {2, 1}, {3, 2}, {50, 50}} {
		b := scimtest.NewMemoryBackend().Backend()
		b.Users, b.Groups = capped[scim.User]{b.Users, limits[0]}, capped[scim.Group]{b.Groups, limits[1]}
		gw := openGateway(t, b, scimgateway.Limits{})
		var want, got []string
		for i := range 5 {
			call(gw, "POST", "/hr/Users", fmt.Sprintf(`{"userName":"u%d","displayName":"u%[1]d"}`, i))
			want = append(want, fmt.Sprint("User u", i))
		}
		for i := range 3 {
			call(gw, "POST", "/hr/Groups", fmt.Sprintf(`{"displayName":"g%d"}`, i))
			want = append(want, fmt.Sprint("Group g", i))
		}
		for start := 1; start <= 8; {
			page := call(gw, "POST", "/hr/.search", fmt.Sprintf(searchHead+`"startIndex":%d,"count":4}`, start))
			n, _ := page.body["itemsPerPage"].(float64)
			if n == 0 || page.body["totalResults"] != 8.0 {
				t.Fatalf("%v at %d: %d %s", limits, start, page.Code, page.Body)
			}
			got = append(got, found(page)...)
			start += int(n)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%v: %v", limits, got)
		}
	}
}

// capped declares MaxCount and refuses a larger page
type capped[T scim.User | scim.Group] struct {
	scim.Store[T]
	max int
}

func (c capped[T]) Capabilities() scim.Capabilities {
	caps := c.Store.Capabilities()
	caps.MaxCount = c.max
	return caps
}

func (c capped[T]) List(ctx context.Context, q scim.Query) (scim.Page[T], error) {
	if c.max > 0 && q.Count > c.max {
		return scim.Page[T]{}, fmt.Errorf("asked for %d", q.Count)
	}
	return c.Store.List(ctx, q)
}

// What cannot be answered is refused before any store is asked
func TestRootSearchRefuses(t *testing.T) {
	b := scimtest.NewMemoryBackend().Backend()
	users, groups := &counted[scim.User]{Store: b.Users}, &counted[scim.Group]{Store: b.Groups}
	b.Users, b.Groups = users, groups
	gw := openGateway(t, b, scimgateway.Limits{})
	for body, want := range map[string]string{
		`{}`: "invalidSyntax", searchHead + `"count":"5"}`: "invalidValue", searchHead + `"startIndex":true}`: "invalidValue",
		searchHead + `"sortBy":"displayName"}`: "invalidValue", // a merge of two sorted stores: not in this contract
		searchHead + `"filter":"displayName"}`: "invalidFilter", searchHead + `"filter":"password eq \"x\""}`: "invalidFilter",
		searchHead + `"attributes":["a b"]}`: "invalidPath",
	} {
		if got := call(gw, "POST", "/hr/.search", body); got.Code != 400 || got.body["scimType"] != want {
			t.Errorf("%s: %d %s, want 400 %s", body, got.Code, got.Body, want)
		}
	}
	if users.n+groups.n != 0 {
		t.Errorf("%d calls to a store", users.n+groups.n)
	}
	for _, r := range []struct {
		method, path string
		status       int
		allow        string
	}{
		{"GET", "/hr/.search", 405, "POST"}, {"PUT", "/hr/.search", 405, "POST"}, {"GET", "/hr/Bulk", 405, "POST"},
		{"POST", "/hr/.search/x", 404, ""}, {"POST", "/hr/Bulk/x", 404, ""},
		{"GET", "/hr/Me", 501, ""}, // RFC 7644 section 3.11: a provider without it answers 501
	} {
		if got := call(gw, r.method, r.path, searchHead+`"count":1}`); got.Code != r.status || got.Header().Get("Allow") != r.allow {
			t.Errorf("%s %s: %d, Allow %q, want %d %q", r.method, r.path, got.Code, got.Header().Get("Allow"), r.status, r.allow)
		}
	}
}

type counted[T scim.User | scim.Group] struct {
	scim.Store[T]
	n int
}

func (c *counted[T]) List(ctx context.Context, q scim.Query) (scim.Page[T], error) {
	c.n++
	return c.Store.List(ctx, q)
}

func TestRootSearchWithOneType(t *testing.T) {
	b := scimtest.NewMemoryBackend().Backend()
	gw := openGateway(t, scim.Backend{Users: b.Users}, scimgateway.Limits{})
	call(gw, "POST", "/hr/Users", `{"userName":"ann","displayName":"ann"}`)
	if got := call(gw, "POST", "/hr/.search", searchHead+`"count":5}`); got.Code != 200 || !slices.Equal(found(got), []string{"User ann"}) {
		t.Errorf("%d %s", got.Code, got.Body)
	}
}
