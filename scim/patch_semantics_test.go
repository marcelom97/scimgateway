package scim

import (
	"reflect"
	"testing"
)

func groupWithMembers(values ...string) *Group {
	g := &Group{ID: "g1", DisplayName: "Admins"}
	for _, v := range values {
		g.Members = append(g.Members, MemberRef{Value: v})
	}
	return g
}

func memberValues(g *Group) []string {
	values := make([]string, 0, len(g.Members))
	for _, m := range g.Members {
		values = append(values, m.Value)
	}
	return values
}

func emailsOf(u *User) []string {
	values := make([]string, 0, len(u.Emails))
	for _, e := range u.Emails {
		values = append(values, e.Value+"/"+e.Type)
	}
	return values
}

func mustApply(t *testing.T, resource any, ops ...PatchOperation) {
	t.Helper()
	if err := NewPatchProcessor().ApplyPatch(resource, &PatchOp{Operations: ops}); err != nil {
		t.Fatalf("ApplyPatch: %v", err)
	}
}

func wantStrings(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

// RFC 7644 section 3.5.2.3: "If the target location is a multi-valued attribute
// and no filter is specified, the attribute and all values are replaced."
// Okta replaces group membership this way.
func TestPatchReplaceMultiValuedAttributeReplacesAllValues(t *testing.T) {
	g := groupWithMembers("1", "2", "3")
	mustApply(t, g, PatchOperation{Op: "replace", Path: "members", Value: []any{map[string]any{"value": "9"}}})
	wantStrings(t, "members", memberValues(g), "9")

	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "replace", Path: "emails", Value: []any{map[string]any{"value": "new@example.com", "type": "work"}}})
	wantStrings(t, "emails", emailsOf(u), "new@example.com/work")
}

// "If the target location is a multi-valued attribute for which a value
// selection filter has been supplied ... all matching record values SHALL be replaced."
func TestPatchReplaceWithValueFilterReplacesMatchingValues(t *testing.T) {
	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "replace", Path: `emails[type eq "work"]`,
		Value: map[string]any{"value": "new@example.com", "type": "work"}})
	wantStrings(t, "emails", emailsOf(u), "new@example.com/work", "home@example.com/home")
}

func TestPatchSubAttributeAppliesToEveryMatchingValue(t *testing.T) {
	u := patchSecurityUser()
	u.Emails = append(u.Emails, Email{Value: "second@example.com", Type: "work"})
	mustApply(t, u, PatchOperation{Op: "replace", Path: `emails[type eq "work"].display`, Value: "Work"})
	for _, e := range u.Emails {
		if (e.Type == "work") != (e.Display == "Work") {
			t.Errorf("email %s/%s has display %q", e.Value, e.Type, e.Display)
		}
	}
}

// RFC 7644 section 3.5.2.1: without a path, "If the target location specifies a
// multi-valued attribute, the values are added", as in the RFC's own example
func TestPatchAddWithoutPathAppendsToMultiValuedAttribute(t *testing.T) {
	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "add", Value: map[string]any{
		"emails": []any{map[string]any{"value": "babs@jensen.org", "type": "home"}},
	}})
	wantStrings(t, "emails", emailsOf(u), "first.last@example.com/work", "home@example.com/home", "babs@jensen.org/home")
}

// "If the target location already contains the value specified, no changes SHOULD be made"
func TestPatchAddExistingValueMakesNoChange(t *testing.T) {
	g := groupWithMembers("1", "2")
	mustApply(t, g, PatchOperation{Op: "add", Path: "members", Value: []any{
		map[string]any{"value": "2"}, map[string]any{"value": "3"},
	}})
	wantStrings(t, "members", memberValues(g), "1", "2", "3")
}

func TestPatchPathFiltersWithLogicalOperators(t *testing.T) {
	u := patchSecurityUser()
	u.Emails = append(u.Emails, Email{Value: "other@example.com", Type: "work"})
	mustApply(t, u, PatchOperation{Op: "remove", Path: `emails[type eq "work" and primary eq true]`})
	wantStrings(t, "emails", emailsOf(u), "home@example.com/home", "other@example.com/work")

	g := groupWithMembers("1", "2", "3")
	mustApply(t, g, PatchOperation{Op: "remove", Path: `members[value eq "1" or value eq "2"]`})
	wantStrings(t, "members", memberValues(g), "3")

	g = groupWithMembers("1", "2", "3")
	mustApply(t, g, PatchOperation{Op: "remove", Path: `members[not (value eq "2")]`})
	wantStrings(t, "members", memberValues(g), "2")
}

// Microsoft Entra ID removes members with the value in the request body
// instead of a filter in the path
func TestPatchRemoveWithValueRemovesOnlyThoseValues(t *testing.T) {
	g := groupWithMembers("1", "2", "3")
	mustApply(t, g, PatchOperation{Op: "Remove", Path: "members", Value: []any{map[string]any{"value": "2"}}})
	wantStrings(t, "members", memberValues(g), "1", "3")

	// Without a value the whole attribute is removed
	mustApply(t, g, PatchOperation{Op: "remove", Path: "members"})
	wantStrings(t, "members", memberValues(g))
}

// RFC 7644 section 3.5.2: "If an error occurs ... the original SCIM resource MUST
// be restored", so a failed operation must not leave earlier ones applied
func TestPatchIsAtomic(t *testing.T) {
	u := patchSecurityUser()
	err := NewPatchProcessor().ApplyPatch(u, &PatchOp{Operations: []PatchOperation{
		{Op: "replace", Path: "displayName", Value: "Changed"},
		{Op: "replace", Path: "doesNotExist", Value: "x"},
	}})
	if err == nil {
		t.Fatal("want an error for the unknown attribute")
	}
	if u.DisplayName != "First Last" {
		t.Errorf("displayName = %q: the failed PATCH was partly applied", u.DisplayName)
	}
}

// Microsoft Entra ID sends booleans as the strings "True" and "False"
func TestPatchAcceptsBooleanStrings(t *testing.T) {
	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "Replace", Path: "active", Value: "False"})
	if u.Active == nil || *u.Active {
		t.Errorf("active = %v, want false", u.Active)
	}

	mustApply(t, u, PatchOperation{Op: "replace", Value: map[string]any{"active": "True"}})
	if u.Active == nil || !*u.Active {
		t.Errorf("active = %v, want true", u.Active)
	}

	mustApply(t, u, PatchOperation{Op: "replace", Path: `emails[type eq "home"].primary`, Value: "True"})
	if !u.Emails[1].Primary {
		t.Error("emails[home].primary was not set from the string \"True\"")
	}
}

// Microsoft Entra ID without its SCIM compatibility flag sends attribute paths
// as keys of a path-less value
func TestPatchWithoutPathAcceptsAttributePathsAsKeys(t *testing.T) {
	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "replace", Value: map[string]any{
		"name.givenName":              "Barbara",
		enterpriseURN + ":department": "Sales",
	}})
	if u.Name == nil || u.Name.GivenName != "Barbara" {
		t.Errorf("name.givenName = %+v, want Barbara", u.Name)
	}
	if u.EnterpriseUser["department"] != "Sales" {
		t.Errorf("enterprise department = %v, want Sales", u.EnterpriseUser["department"])
	}
}

func TestPatchExtensionComplexAttribute(t *testing.T) {
	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "replace", Path: enterpriseURN + ":manager.value", Value: "boss-1"})
	manager, _ := u.EnterpriseUser["manager"].(map[string]any)
	if manager["value"] != "boss-1" {
		t.Errorf("enterprise manager = %v, want value boss-1", u.EnterpriseUser["manager"])
	}
}

// RFC 7644 section 3.10: attribute names are case-insensitive
func TestPatchAttributeNamesAreCaseInsensitive(t *testing.T) {
	u := patchSecurityUser()
	mustApply(t, u, PatchOperation{Op: "replace", Path: "DisplayName", Value: "Case"})
	if u.DisplayName != "Case" {
		t.Errorf("displayName = %q, want Case", u.DisplayName)
	}
	mustApply(t, u, PatchOperation{Op: "replace", Path: SchemaUser + ":NAME.givenname", Value: "Given"})
	if u.Name == nil || u.Name.GivenName != "Given" {
		t.Errorf("name.givenName = %+v, want Given", u.Name)
	}
}
