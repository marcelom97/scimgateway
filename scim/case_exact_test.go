package scim

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Identifiers are case-exact (RFC 7643 section 3.1). Removing a member by a
// value filter removed every member whose id differed only in case, as two
// Salesforce ids can.
func TestMemberValueFilterIsCaseExact(t *testing.T) {
	mock := newMockPlugin()
	mock.groups["g"] = &Group{ID: "g", DisplayName: "G", Members: []MemberRef{
		{Value: "0015000000Abcde"}, {Value: "0015000000aBcde"},
	}}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("PATCH", "/test/Groups/g", strings.NewReader(
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members[value eq \"0015000000Abcde\"]"}]}`)))
	if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
		t.Fatalf("PATCH: %d %s", w.Code, w.Body.String())
	}
	members := mock.groups["g"].Members
	if len(members) != 1 || members[0].Value != "0015000000aBcde" {
		t.Errorf("members after the remove: %v, want only 0015000000aBcde", members)
	}
}

func TestIdentifierFiltersAreCaseExact(t *testing.T) {
	groups := []*Group{
		{ID: "Abc", DisplayName: "one", Members: []MemberRef{{Value: "u-Xyz"}}},
		{ID: "abc", DisplayName: "two", Members: []MemberRef{{Value: "u-xyz"}}},
	}
	for filter, want := range map[string]string{
		`id eq "Abc"`:               "one",
		`members[value eq "u-Xyz"]`: "one",
		`members.value eq "u-xyz"`:  "two",
		`displayName eq "ONE"`:      "one", // not an identifier: without case
		`members[value co "Xy"]`:    "one",
	} {
		got, err := ApplyResourceFilter(groups, filter)
		if err != nil || len(got) != 1 || got[0].DisplayName != want {
			names := []string{}
			for _, g := range got {
				names = append(names, g.DisplayName)
			}
			t.Errorf("%s: %v (err %v), want [%s]", filter, names, err, want)
		}
	}
}

// Every spelling of a reference's value compares with case, as
// members.value does
func TestIdentifierSpellings(t *testing.T) {
	groups := []*Group{
		{ID: "1", DisplayName: "one", Members: []MemberRef{{Value: "u-Xyz", Type: "User"}}},
		{ID: "2", DisplayName: "two", Members: []MemberRef{{Value: "u-xyz", Type: "User"}}},
	}
	for _, filter := range []string{
		`members eq "u-Xyz"`,
		`members[type eq "User"].value eq "u-Xyz"`,
		`urn:ietf:params:scim:schemas:core:2.0:Group:members.value eq "u-Xyz"`,
		`urn:ietf:params:scim:schemas:core:2.0:Group:members eq "u-Xyz"`,
	} {
		got, err := ApplyResourceFilter(groups, filter)
		if err != nil || len(got) != 1 || got[0].DisplayName != "one" {
			t.Errorf("%s: matched %d (err %v), want only one", filter, len(got), err)
		}
	}
}

// Sorting by id compares with case, as id gt does, so paging by
// id gt <last> skips nothing
func TestSortByIDAgreesWithIDComparisons(t *testing.T) {
	users := []*User{{ID: "a1"}, {ID: "B2"}, {ID: "c3"}, {ID: "D4"}}
	sorted := SortResources(users, "id", "ascending")
	for i := 1; i < len(sorted); i++ {
		later, _ := ApplyResourceFilter([]*User{sorted[i]}, `id gt "`+sorted[i-1].ID+`"`)
		if len(later) != 1 {
			t.Errorf("sorted %v: %s is not gt %s", ids(sorted), sorted[i].ID, sorted[i-1].ID)
		}
	}
}

// A member without a type matched type eq "" before v1.4.1, as missing
// sub-attributes of other multi-valued attributes do
func TestReferenceFiltersSeeMissingSubAttributesAsEmpty(t *testing.T) {
	mock := newMockPlugin()
	mock.groups["g"] = &Group{ID: "g", DisplayName: "G", Members: []MemberRef{{Value: "a", Type: "User"}, {Value: "b"}}}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("PATCH", "/test/Groups/g", strings.NewReader(
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members[type eq \"\"]"}]}`)))
	if m := mock.groups["g"].Members; len(m) != 1 || m[0].Value != "a" {
		t.Errorf("members after removing those without a type: %v", m)
	}
}
