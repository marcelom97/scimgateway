package scim

import (
	"encoding/json"
	"math"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// record embeds User, as plugins do for their storage rows
type record struct {
	User
	Internal string `json:"internal,omitempty"`
}

// marshalled has its own JSON form
type marshalled struct{ name string }

func (m marshalled) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"userName": m.name})
}

// Filters and sorting read the fields an embedded User promotes, as
// encoding/json does, and the JSON form of a type with MarshalJSON.
// The reflection-based evaluator saw a field named "User" instead.
func TestFiltersSeeEmbeddedAndMarshalledResources(t *testing.T) {
	created := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	records := []*record{
		{User: User{ID: "1", UserName: "bjensen", Active: Bool(true), Meta: &Meta{Created: &created},
			Emails: []Email{{Value: "b@example.com", Type: "work"}}}},
		{User: User{ID: "2", UserName: "alice"}},
	}

	for _, filter := range []string{
		`userName eq "bjensen"`, `id eq "1"`, `active eq true`,
		`meta.created eq "2020-01-01T00:00:00Z"`, `emails[type eq "work"].value co "example"`,
	} {
		got, err := ApplyResourceFilter(records, filter)
		if err != nil || len(got) != 1 || got[0].ID != "1" {
			t.Errorf("%s: matched %d records, err %v", filter, len(got), err)
		}
	}
	if got := SortResources(records, "userName", "ascending"); got[0].UserName != "alice" {
		t.Errorf("sort by userName: first is %q", got[0].UserName)
	}
	// The embedded struct is not an attribute named after its Go type
	if got, _ := ApplyResourceFilter(records, `User.userName pr`); len(got) != 0 {
		t.Errorf("User.userName matched %d records", len(got))
	}

	others := []marshalled{{name: "x"}, {name: "y"}}
	if got, _ := ApplyResourceFilter(others, `userName eq "y"`); len(got) != 1 {
		t.Errorf("MarshalJSON resource: matched %d, want 1", len(got))
	}
}

// The password check read only the first segment of a path
func TestPasswordIsRefusedInAnySegment(t *testing.T) {
	for _, filter := range []string{
		`User.password sw "a"`, `User[password sw "a"]`, `emails[password pr]`,
		`name.password pr`, enterpriseURN + `:password pr`,
	} {
		if checkQueryAttributes(QueryParams{Filter: filter}) == nil {
			t.Errorf("%s: accepted", filter)
		}
	}
	if err := checkQueryAttributes(QueryParams{Filter: `displayName eq "password"`}); err != nil {
		t.Errorf("password in a value refused: %v", err)
	}
}

// RFC 7644 section 3.4.2.2: pr matches any non-null value, false included
func TestPresentMatchesFalse(t *testing.T) {
	users := []*User{{ID: "1", Active: Bool(false)}, {ID: "2", Active: Bool(true)}, {ID: "3"}}
	got, err := ApplyResourceFilter(users, `active pr`)
	if err != nil || len(got) != 2 {
		t.Errorf("active pr matched %d users, want 2", len(got))
	}
}

// null means unassigned (RFC 7643 section 2.5), not 0
func TestSearchCountNullIsTheDefault(t *testing.T) {
	if searchRequestsCountOnly([]byte(`{"count": null}`)) {
		t.Error(`"count": null was read as count 0`)
	}
	if !searchRequestsCountOnly([]byte(`{"count": 0}`)) {
		t.Error(`"count": 0 was not read as count 0`)
	}
}

// v1.2.0 matched sw, co and ew on DateTime against its text
func TestStringOperatorsOnDateTime(t *testing.T) {
	created := time.Date(2010, 5, 1, 0, 0, 0, 0, time.UTC)
	users := []*User{{ID: "1", Meta: &Meta{Created: &created}}}
	if got, _ := ApplyResourceFilter(users, `meta.created sw "2010"`); len(got) != 1 {
		t.Error(`meta.created sw "2010" matched nothing`)
	}
}

// With sortBy and equal keys, a plugin that returns resources in a different
// order on every call made pages overlap
func TestSortedPagesWithTiesAreStableAcrossCalls(t *testing.T) {
	users := []*User{}
	for _, id := range []string{"d", "a", "c", "b"} {
		users = append(users, &User{ID: id, Title: "same"})
	}
	first, _ := ProcessListQuery(users, QueryParams{StartIndex: 1, Count: 10, SortBy: "title"})
	reversed := []*User{users[3], users[2], users[1], users[0]}
	second, _ := ProcessListQuery(reversed, QueryParams{StartIndex: 1, Count: 10, SortBy: "title"})
	for i := range first.Resources {
		if first.Resources[i].ID != second.Resources[i].ID {
			t.Fatalf("order depends on the plugin's order: %v vs %v", ids(first.Resources), ids(second.Resources))
		}
	}
}

func ids(users []*User) []string {
	out := []string{}
	for _, u := range users {
		out = append(out, u.ID)
	}
	return out
}

// Control characters, NUL included, are not a userName
func TestUserNameRejectsControlCharacters(t *testing.T) {
	for _, name := range []string{"a\x00b", "a\nb", "a\x7fb"} {
		if err := NewValidator().ValidateUser(&User{UserName: name}); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

// groups is read-only (RFC 7643 section 4.1.2): POST ignores it, as the
// User schema says
func TestCreateIgnoresGroups(t *testing.T) {
	mock := newMockPlugin()
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("POST", "/test/Users", strings.NewReader(`{"userName":"alice","groups":[{"value":"admins"}]}`)))
	for _, u := range mock.users {
		if len(u.Groups) != 0 {
			t.Errorf("POST stored groups %v", u.Groups)
		}
	}
}

// 10 times a huge MaxResults overflowed
func TestSortedSearchWindowDoesNotOverflow(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	srv.SetLimits(Limits{MaxResults: math.MaxInt})
	if srv.sortedSearchWindow() <= 0 {
		t.Errorf("window = %d", srv.sortedSearchWindow())
	}
}
