package scim

import (
	"testing"
)

func fuzzUser() *User {
	active := true
	return &User{
		ID:       "1",
		UserName: "first.last@example.com",
		Name:     &Name{GivenName: "First", FamilyName: "Last"},
		Active:   &active,
		Emails: []Email{
			{Value: "first.last@example.com", Type: "work", Primary: true},
			{Value: "home@example.com", Type: "home"},
		},
		EnterpriseUser: map[string]any{"department": "Eng"},
	}
}

// FuzzFilter checks that no filter can crash the parser or the evaluator.
// Run it with: go test ./scim -run '^$' -fuzz FuzzFilter -fuzztime 60s
func FuzzFilter(f *testing.F) {
	for _, seed := range []string{
		`userName eq "a"`,
		`emails[type eq "work"].value co "example"`,
		`(userName sw "f" and not (active eq false)) or meta.created gt "2020-01-01"`,
		`emails[] pr`,
		`[a] pr`,
		"emails[x[\tpr]",
		`emails[ ].value eq "x"`,
		`((((userName pr))))`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		filter, err := NewFilterParser(input).Parse()
		if err != nil || filter == nil {
			return
		}
		filter.Matches(fuzzUser())
	})
}
