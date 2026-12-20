package scim

import (
	"slices"
	"testing"
)

func sortedIDs(users []*User, sortBy, order string) []string {
	return ids(SortResources(users, sortBy, order))
}

// RFC 7644 section 3.4.2.3: resources with no value for the sort attribute
// are ordered last if ascending and first if descending
func TestSortPutsMissingValuesLastWhenAscending(t *testing.T) {
	users := []*User{{ID: "none"}, {ID: "b", Title: "B"}, {ID: "empty", Title: ""}, {ID: "a", Title: "a"}}
	if got := sortedIDs(users, "title", "ascending"); !slices.Equal(got, []string{"a", "b", "none", "empty"}) {
		t.Errorf("ascending: %v", got)
	}
	if got := sortedIDs(users, "title", "descending"); !slices.Equal(got, []string{"none", "empty", "b", "a"}) {
		t.Errorf("descending: %v", got)
	}
}

// RFC 7644 section 3.4.2.3: a multi-valued attribute sorts by its primary
// value, if any, or else its first value
func TestSortByMultiValuedUsesPrimaryValue(t *testing.T) {
	users := []*User{
		{ID: "x", Emails: []Email{{Value: "a@x.com"}, {Value: "z@x.com", Primary: true}}},
		{ID: "y", Emails: []Email{{Value: "m@y.com"}, {Value: "b@y.com"}}},
		{ID: "z"},
	}
	for _, sortBy := range []string{"emails", "emails.value", "Emails.Value"} {
		if got := sortedIDs(users, sortBy, "ascending"); !slices.Equal(got, []string{"y", "x", "z"}) {
			t.Errorf("sortBy=%s: %v, want [y x z]: x sorts by its primary z@, y by its first m@", sortBy, got)
		}
	}
}
