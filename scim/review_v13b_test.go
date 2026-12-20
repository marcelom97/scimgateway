package scim

import (
	"testing"
	"time"
)

// x eq null matches a resource where x has no value, the same as not (x pr);
// x ne null matches where it has one. A complex value without a "value"
// sub-attribute compared as null, which inverted both.
func TestNullComparisonsMeanAbsentAndPresent(t *testing.T) {
	users := []*User{
		{ID: "named", Name: &Name{FamilyName: "Jensen"}, Title: "Guide", Meta: &Meta{ResourceType: "User"}},
		{ID: "bare"},
	}
	for filter, want := range map[string]string{
		`name eq null`:  "bare",
		`name ne null`:  "named",
		`meta eq null`:  "bare",
		`title eq null`: "bare",
		`title ne null`: "named",
	} {
		got, err := ApplyResourceFilter(users, filter)
		if err != nil || len(got) != 1 || got[0].ID != want {
			t.Errorf("%s: got %v (err %v), want [%s]", filter, ids(got), err, want)
		}
	}
}

// pr counts false and 0 wherever they are values: in extension objects and
// in resources read through their JSON form. A zero field the JSON form
// omits, such as primary: false, is not present.
func TestPresentCountsFalseAndZeroInJSONValues(t *testing.T) {
	user := &User{ID: "1",
		EnterpriseUser: map[string]any{"flag": false, "count": 0, "blank": ""},
		Emails:         []Email{{Value: "a@example.com"}},
	}
	users := []*User{user}
	for filter, want := range map[string]int{
		enterpriseURN + `:flag pr`:  1,
		enterpriseURN + `:count pr`: 1,
		enterpriseURN + `:blank pr`: 0,
		`emails.primary pr`:         0,
		`emails[primary pr]`:        0,
		`emails[primary eq false]`:  1,
	} {
		if got, _ := ApplyResourceFilter(users, filter); len(got) != want {
			t.Errorf("%s: matched %d, want %d", filter, len(got), want)
		}
	}

	generic := []map[string]any{{"active": false}}
	if got, _ := ApplyResourceFilter(generic, `active pr`); len(got) != 1 {
		t.Error("active pr on a map with active: false matched nothing")
	}
}

// encoding/json promotes the fields of an embedded struct of an unexported
// type, such as type user scim.User
type user User

type unexportedRecord struct {
	user
	Note string `json:"note"`
}

func TestUnexportedEmbeddedStructIsPromoted(t *testing.T) {
	records := []unexportedRecord{{user: user{ID: "1", UserName: "alice"}}, {user: user{ID: "2", UserName: "bob"}}}
	got, err := ApplyResourceFilter(records, `userName eq "alice"`)
	if err != nil || len(got) != 1 {
		t.Errorf("matched %d records, err %v", len(got), err)
	}
}

// A type that embeds a pointer to itself, with a cycle in the data, must not
// recurse without end
type Node struct {
	*Node
	Label string `json:"label"`
}

func TestEmbeddedPointerCycleTerminates(t *testing.T) {
	n := &Node{Label: "a"}
	n.Node = n
	done := make(chan int, 1)
	go func() {
		got, _ := ApplyResourceFilter([]*Node{n}, `missing eq "x"`)
		done <- len(got)
	}()
	select {
	case got := <-done:
		if got != 0 {
			t.Errorf("matched %d", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("filter did not return")
	}
}

// A leaf value whose type has its own MarshalJSON compares by its JSON form,
// as a struct that embeds time.Time does
type stamp struct{ time.Time }

type stamped struct {
	ID      string `json:"id"`
	Details struct {
		Stamp stamp `json:"stamp"`
	} `json:"details"`
}

func TestLeafValuesCompareByTheirJSONForm(t *testing.T) {
	r := stamped{ID: "1"}
	r.Details.Stamp = stamp{time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)}
	for _, filter := range []string{
		`details.stamp eq "2024-01-02T03:04:05Z"`,
		`details.stamp sw "2024-01"`,
		`details.stamp gt "2023-12-31T00:00:00Z"`,
	} {
		if got, _ := ApplyResourceFilter([]stamped{r}, filter); len(got) != 1 {
			t.Errorf("%s: matched %d", filter, len(got))
		}
	}
}

// RFC 7644 filter values are JSON strings, but clients send Windows account
// names unescaped, as v1.2.0 accepted: a backslash that starts no JSON escape
// is kept as it is
func TestBackslashThatStartsNoEscapeIsLiteral(t *testing.T) {
	for filter, want := range map[string]string{
		`userName eq "DOMAIN\user"`:  `DOMAIN\user`,
		`userName eq "CORP\jdoe"`:    `CORP\jdoe`,
		`userName eq "DOMAIN\\user"`: `DOMAIN\user`,
		`userName eq "a\"b"`:         `a"b`,
		`userName eq "\u00e9"`:       "é",
		`userName eq "x\u12"`:        `x\u12`,
	} {
		parsed, err := NewFilterParser(filter).Parse()
		if err != nil {
			t.Errorf("%s: %v", filter, err)
			continue
		}
		if got := parsed.(*AttributeExpression).Value; got != want {
			t.Errorf("%s: value %q, want %q", filter, got, want)
		}
	}
	if _, err := NewFilterParser("userName eq \"a\x01b\"").Parse(); err == nil {
		t.Error("raw control character accepted")
	}
}
