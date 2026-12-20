package scim

import (
	"testing"
	"time"
)

func userNames(users []*User) []string {
	names := make([]string, len(users))
	for i, u := range users {
		names[i] = u.UserName
	}
	return names
}

// userName and most attributes are not case-exact, so sorting ignores case;
// it put every capitalised name first
func TestSortIgnoresCase(t *testing.T) {
	users := []*User{{UserName: "Carol"}, {UserName: "dave"}, {UserName: "alice"}, {UserName: "Bob"}}
	wantStrings(t, "order", userNames(SortResources(users, "userName", "ascending")), "alice", "Bob", "Carol", "dave")
	wantStrings(t, "order", userNames(SortResources(users, "userName", "descending")), "dave", "Carol", "Bob", "alice")
}

// Equal sort keys keep their order, so pages do not overlap
func TestSortIsStable(t *testing.T) {
	users := []*User{}
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n"} {
		users = append(users, &User{UserName: name, Title: "same"})
	}
	got := userNames(SortResources(users, "title", "ascending"))
	for i, name := range got {
		if name != users[i].UserName {
			t.Fatalf("equal keys reordered: %v", got)
		}
	}
}

// Without sortBy, a plugin that returns users in a different order on every
// call, as a map-backed one does, made pages overlap and skip users
func TestListsHaveAStableDefaultOrder(t *testing.T) {
	t1 := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	users := []*User{
		{ID: "c", UserName: "carol", Meta: &Meta{Created: &t2}},
		{ID: "b", UserName: "bob", Meta: &Meta{Created: &t1}},
		{ID: "a", UserName: "alice", Meta: &Meta{Created: &t2}},
	}
	list, err := ProcessListQuery(users, QueryParams{StartIndex: 1, Count: 10})
	if err != nil {
		t.Fatal(err)
	}
	wantStrings(t, "order", userNames(list.Resources), "bob", "alice", "carol")
}
