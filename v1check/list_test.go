package v1check

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

// listing is one list request, as query parameters. The same request is
// also sent as the body of POST /Users/.search.
type listing struct{ sortBy, sortOrder, startIndex, count, filter string }

func (l listing) query() string {
	q := url.Values{}
	for name, v := range l.members() {
		q.Set(name, fmt.Sprint(v))
	}
	return "?" + q.Encode()
}

func (l listing) members() map[string]any {
	out := map[string]any{}
	for name, v := range map[string]string{"sortBy": l.sortBy, "sortOrder": l.sortOrder, "filter": l.filter} {
		if v != "" {
			out[name] = v
		}
	}
	for name, v := range map[string]string{"startIndex": l.startIndex, "count": l.count} {
		if v != "" {
			out[name] = json.Number(v)
		}
	}
	return out
}

func (l listing) search() string {
	m := l.members()
	m["schemas"] = []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}
	data, _ := json.Marshal(m)
	return string(data)
}

// page is what a list response says, without what differs between two
// gateways that hold the same users: ids, times and versions
func page(r response) string {
	if r.status != 200 {
		return fmt.Sprint(r.status, " ", r.body["scimType"])
	}
	var names []string
	resources, isList := r.body["Resources"].([]any)
	for _, e := range resources {
		names = append(names, fmt.Sprint(e.(map[string]any)["userName"]))
	}
	return fmt.Sprintf("total %v, startIndex %v, itemsPerPage %v, list %v: %s", r.body["totalResults"], r.body["startIndex"], r.body["itemsPerPage"], isList, strings.Join(names, " "))
}

// listRules explain the differences between the two versions. A difference
// that no rule explains fails, and so does a rule that explains nothing.
var listRules = map[string]func(l listing, v1, v2 string) bool{
	// RFC 7644 section 3.4.2.3 sorts a case-exact attribute with case, and
	// externalId is one: v1.4.1 held Ext-A and ext-a for equal
	"externalId sorts with case": func(l listing, v1, v2 string) bool {
		return l.sortBy == "externalId" && strings.NewReplacer("alice", "carol", "carol", "alice").Replace(v1) == v2
	},
	// Refused in both; v2 has one answer for a path that cannot be read
	"sorting on the password": func(l listing, v1, v2 string) bool {
		return l.sortBy == "password" && v1 == "400 invalidValue" && v2 == "400 invalidPath"
	},
}

// TestListsAsV1 sends every combination of sort, order, page and filter to
// both versions, as a GET and as a search. It leaves out sortBy=id: ids are
// random, so no two gateways agree on their order.
func TestListsAsV1(t *testing.T) {
	var listings []listing
	sorts := []string{"", "userName", "USERNAME", "displayName", "title", "active", "name.familyName", "name", "emails", "emails.value", "emails.type", "externalId", "nickName",
		"meta.created", "meta.lastModified", "addresses.locality", "roles.value", "doesNotExist", "name.bogus", "password", "userName.foo",
		enterprise + ":department", enterprise + ":employeeNumber", "urn:ietf:params:scim:schemas:core:2.0:User:userName"}
	for _, by := range sorts {
		for _, order := range []string{"", "ascending", "descending", "DESCENDING", "sideways"} {
			for _, p := range [][2]string{{"", ""}, {"1", "2"}, {"3", "2"}, {"5", "10"}, {"6", "1"}, {"0", "2"}, {"-3", "-1"}, {"2", "0"}, {"", "100000"}} {
				for _, filter := range []string{"", `active eq true`} {
					listings = append(listings, listing{by, order, p[0], p[1], filter})
				}
			}
		}
	}
	fill := func(h *session) *session {
		for _, u := range filterUsers {
			if r := h.do("POST", "/Users", u); r.status != 201 {
				t.Fatalf("%d %s", r.status, r.raw)
			}
		}
		return h
	}
	old, _ := v1Gateway(t)
	v1, v2 := fill(&session{h: old}), fill(&session{h: v2Gateway(t)})
	explained := map[string]int{}
	for _, l := range listings {
		for _, method := range []string{"GET", "POST"} {
			ask := func(s *session) string {
				if method == "GET" {
					return page(s.do("GET", "/Users"+l.query(), ""))
				}
				return page(s.do("POST", "/Users/.search", l.search()))
			}
			a, b := ask(v1), ask(v2)
			if a == b {
				continue
			}
			why := ""
			for name, rule := range listRules {
				if rule(l, a, b) {
					why = name
				}
			}
			if explained[why]++; why == "" {
				t.Errorf("%s %+v\n v1.4.1 %s\n v2     %s", method, l, a, b)
			}
		}
	}
	for name := range listRules {
		if explained[name] == 0 {
			t.Errorf("the rule %q explains nothing any more: remove it", name)
		}
	}
	t.Logf("%d requests; answered differently, by rule: %v", 2*len(listings), explained)
}

// TestRootSearchAsV1 sends every page and a set of filters to POST /.search
// of both versions. Sorted searches are left out: v2 refuses them.
func TestRootSearchAsV1(t *testing.T) {
	old, _ := v1Gateway(t)
	fill := func(s *session) *session {
		for _, u := range filterUsers {
			if r := s.do("POST", "/Users", u); r.status != 201 {
				t.Fatalf("%d %s", r.status, r.raw)
			}
		}
		for _, g := range []string{"alice", "ops", "Bob"} {
			if r := s.do("POST", "/Groups", `{"displayName":"`+g+`"}`); r.status != 201 {
				t.Fatalf("%d %s", r.status, r.raw)
			}
		}
		return s
	}
	v1, v2 := fill(&session{h: old}), fill(&session{h: v2Gateway(t)})
	names := func(r response) string {
		out := page(r)
		list, _ := r.body["Resources"].([]any)
		for _, e := range list {
			u := e.(map[string]any)
			out += fmt.Sprint(" | ", u["meta"].(map[string]any)["resourceType"], " ", u["displayName"])
		}
		return out
	}
	n := 0
	for _, filter := range []string{"", `userName pr`, `displayName pr`, `displayName eq "alice"`, `displayName co "o"`, `members pr`, `not (userName pr)`, `active eq true or displayName eq "ops"`, `id eq "x"`,
		`meta.resourceType eq "Group"`, `meta.resourceType ne "Group"`, `urn:ietf:params:scim:schemas:core:2.0:User:userName pr`, `password eq "x"`, `displayName`} {
		for _, start := range []string{"", "0", "1", "2", "4", "5", "6", "7", "8", "9", "30"} {
			for _, count := range []string{"", "-1", "0", "1", "2", "3", "5", "8", "100"} {
				l := listing{startIndex: start, count: count, filter: filter}
				a, b := names(v1.do("POST", "/.search", l.search())), names(v2.do("POST", "/.search", l.search()))
				if n++; a != b {
					t.Errorf("%+v\n v1.4.1 %s\n v2     %s", l, a, b)
				}
			}
		}
	}
	t.Logf("%d searches", n)
}
