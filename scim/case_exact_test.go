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
