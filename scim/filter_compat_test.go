package scim

import (
	"testing"
	"time"
)

func compatUsers() []*User {
	older := time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := time.Date(2012, 6, 1, 0, 0, 0, 0, time.UTC)
	return []*User{
		{
			ID: "1", UserName: "alice", Title: `x"y`,
			Meta: &Meta{ResourceType: "User", Created: &older, LastModified: &older},
			Emails: []Email{
				{Value: "alice@example.com", Type: "work", Primary: true},
				{Value: "alice@other.org", Type: "home"},
			},
			EnterpriseUser: map[string]any{"department": "Eng", "level": float64(5), "manager": map[string]any{"value": "m1"}},
		},
		{
			ID: "2", UserName: "Bob",
			Meta: &Meta{ResourceType: "User", Created: &newer, LastModified: &newer},
		},
		{
			ID: "3", UserName: "carol",
			Meta:   &Meta{ResourceType: "User", Created: &newer, LastModified: &newer},
			Emails: []Email{{Value: "team[eu]-42@example.com", Type: "work"}},
		},
	}
}

func matchingIDs(t *testing.T, filter string) []string {
	t.Helper()
	got, err := ApplyResourceFilter(compatUsers(), filter)
	if err != nil {
		t.Fatalf("%s: %v", filter, err)
	}
	ids := []string{}
	for _, u := range got {
		ids = append(ids, u.ID)
	}
	return ids
}

func TestFilterCompatibility(t *testing.T) {
	cases := []struct {
		filter string
		want   []string
	}{
		// RFC 7644 section 3.4.2.2: strings compare lexicographically, DateTime
		// chronologically. These matched nothing.
		{`userName gt "alice"`, []string{"2", "3"}},
		{`userName lt "B"`, []string{"1"}},
		{`meta.lastModified gt "2011-05-13T04:42:34Z"`, []string{"2", "3"}},
		{`meta.created le "2010-01-01T00:00:00Z"`, []string{"1"}},

		// Multi-valued attributes match when any value does; a complex
		// multi-valued attribute without a sub-attribute compares "value"
		{`emails.value eq "alice@other.org"`, []string{"1"}},
		{`emails.type eq "home"`, []string{"1"}},
		{`emails co "example.com"`, []string{"1", "3"}},
		{`emails pr`, []string{"1", "3"}},
		{`not (emails pr)`, []string{"2"}},

		// Value paths may hold any characters in quoted values, and a bare
		// value path is a filter
		{`emails[type eq "work" and value co "@example.com"]`, []string{"1", "3"}},
		{`emails[value eq "alice@other.org"].type eq "home"`, []string{"1"}},
		{`emails[value eq "team[eu]-42@example.com"]`, []string{"3"}},
		{`emails[primary eq false and type eq "home"]`, []string{"1"}},

		// URN-qualified attribute names
		{SchemaUser + `:userName eq "alice"`, []string{"1"}},
		{`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department eq "Eng"`, []string{"1"}},
		{`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value eq "m1"`, []string{"1"}},
		{`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:level gt 3`, []string{"1"}},

		// JSON escapes in string values
		{`title eq "x\"y"`, []string{"1"}},
	}

	for _, tc := range cases {
		t.Run(tc.filter, func(t *testing.T) {
			got := matchingIDs(t, tc.filter)
			if len(got) != len(tc.want) {
				t.Fatalf("matched %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("matched %v, want %v", got, tc.want)
				}
			}
		})
	}
}

// Input after a complete filter was ignored
func TestFilterTrailingInputIsRejected(t *testing.T) {
	for _, filter := range []string{
		`userName eq "a" garbage`,
		`userName eq "a")`,
		`userName eq "a" and`,
		`emails[type eq "work"] extra`,
		`emails[type eq "work"].value`,
	} {
		if _, err := NewFilterParser(filter).Parse(); err == nil {
			t.Errorf("%q: accepted", filter)
		}
	}
}
