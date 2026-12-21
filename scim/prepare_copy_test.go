package scim

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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

// Values of any map or list type inside the extension, and meta's times,
// are copied too
func TestPreparedExtensionValuesOfOtherTypesAreCopied(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	created := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	user := &User{ID: "1", UserName: "a", Meta: &Meta{Created: &created},
		EnterpriseUser: map[string]any{
			"strings": map[string]string{"k": "v"},
			"list":    []string{"x"},
			"objects": []map[string]any{{"k": "v"}},
		}}
	prepared := srv.prepareUser(user, "test")
	user.EnterpriseUser["strings"].(map[string]string)["k"] = "changed"
	user.EnterpriseUser["list"].([]string)[0] = "changed"
	user.EnterpriseUser["objects"].([]map[string]any)[0]["k"] = "changed"
	*user.Meta.Created = time.Time{}
	if prepared.EnterpriseUser["strings"].(map[string]string)["k"] != "v" ||
		prepared.EnterpriseUser["list"].([]string)[0] != "x" ||
		prepared.EnterpriseUser["objects"].([]map[string]any)[0]["k"] != "v" ||
		!prepared.Meta.Created.Equal(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("shared: %+v meta %v", prepared.EnterpriseUser, prepared.Meta.Created)
	}
}

// A map that contains itself is a plugin bug; the response is an error, as
// in v1.4.0, and the copy must not overflow the stack
func TestSelfContainingExtensionIsAnErrorNotACrash(t *testing.T) {
	mock := newMockPlugin()
	ext := map[string]any{"department": "x"}
	ext["self"] = ext
	mock.users["1"] = &User{ID: "1", UserName: "a", EnterpriseUser: ext}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("GET", "/test/Users/1", nil))
	if w.Code != http.StatusInternalServerError {
		t.Errorf("status %d, want 500", w.Code)
	}
}
