package scim

import (
	"testing"
)

// The response was a shallow copy of the plugin's user: its maps and lists
// were the plugin's, and were encoded after the plugin call returned. A
// plugin that changed its stored user meanwhile made Go stop the process with
// "concurrent map read and map write". The response now owns its data.
func TestPreparedResourcesShareNothingWithThePlugin(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	user := &User{ID: "1", UserName: "a",
		Name:           &Name{GivenName: "Ann"},
		Emails:         []Email{{Value: "a@example.com"}},
		Groups:         []GroupRef{{Value: "g"}},
		EnterpriseUser: map[string]any{"department": "Eng", "manager": map[string]any{"value": "m1"}},
	}
	prepared := srv.prepareUser(user, "test")

	user.EnterpriseUser["department"] = "changed"
	user.EnterpriseUser["manager"].(map[string]any)["value"] = "changed"
	user.Emails[0].Value = "changed"
	user.Groups[0].Value = "changed"
	user.Name.GivenName = "changed"

	if prepared.EnterpriseUser["department"] != "Eng" ||
		prepared.EnterpriseUser["manager"].(map[string]any)["value"] != "m1" ||
		prepared.Emails[0].Value != "a@example.com" ||
		prepared.Groups[0].Value != "g" ||
		prepared.Name.GivenName != "Ann" {
		t.Errorf("the prepared user shares data with the plugin's: %+v", prepared)
	}

	group := &Group{ID: "g", DisplayName: "G", Members: []MemberRef{{Value: "u"}}}
	preparedGroup := srv.prepareGroup(group, "test")
	group.Members[0].Value = "changed"
	if preparedGroup.Members[0].Value != "u" {
		t.Errorf("the prepared group shares its members with the plugin's")
	}
}
