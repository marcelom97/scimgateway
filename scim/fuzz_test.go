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

// FuzzPatchPath checks that no PATCH path can crash the patch processor.
// Run it with: go test ./scim -run '^$' -fuzz FuzzPatchPath -fuzztime 60s
func FuzzPatchPath(f *testing.F) {
	for _, seed := range []string{
		`emails[type eq "work"].value`,
		`emails[value eq "first.last@example.com"].type`,
		`name.givenName`,
		`urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department`,
		`emails[type eq "work"`,
		`emails[type eq "work" and primary eq true]`,
		`userName.foo`,
		"emails[x[\tpr]",
		`meta.lastModified`,
	} {
		f.Add(seed)
	}

	f.Add(SchemaUser + " :id")
	f.Add("urn:ietf:paramſ:scim:schemas:core:2.0:User:meta")

	f.Fuzz(func(t *testing.T, path string) {
		for _, op := range []string{"add", "replace", "remove"} {
			for _, patchOp := range []PatchOperation{
				{Op: op, Path: path, Value: "x"},
				{Op: op, Value: map[string]any{path: "x"}},
			} {
				user := fuzzUser()
				user.Meta = &Meta{ResourceType: "User", Version: "v"}
				_ = NewPatchProcessor().ApplyPatch(user, &PatchOp{Operations: []PatchOperation{patchOp}})
				// No path, in any spelling, may change id or meta
				if user.ID != "1" || user.Meta == nil || user.Meta.ResourceType != "User" || user.Meta.Version != "v" {
					t.Fatalf("%+v changed id or meta: id %q meta %+v", patchOp, user.ID, user.Meta)
				}
			}
		}
	})
}
