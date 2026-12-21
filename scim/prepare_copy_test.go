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

// A cycle with branches, two children pointing back at their parent, made
// the copy double at every turn: no answer, and memory without bound
func TestBranchingCycleInExtensionIsAnError(t *testing.T) {
	mock := newMockPlugin()
	parent := map[string]any{}
	parent["children"] = []any{map[string]any{"parent": parent}, map[string]any{"parent": parent}}
	mock.users["1"] = &User{ID: "1", UserName: "a", EnterpriseUser: parent}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	done := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("GET", "/test/Users/1", nil))
		done <- w.Code
	}()
	select {
	case code := <-done:
		if code != http.StatusInternalServerError {
			t.Errorf("status %d, want 500", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer within 5 s")
	}
}

// A nil map or list inside the extension stays null; it became {} or [],
// which changed the body and the ETag
func TestNilExtensionValuesStayNull(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	var noManager map[string]any
	var noTags []any
	prepared := srv.prepareUser(&User{ID: "1", UserName: "a", EnterpriseUser: map[string]any{"manager": noManager, "tags": noTags}}, "test")
	if m, ok := prepared.EnterpriseUser["manager"].(map[string]any); !ok || m != nil {
		t.Errorf("manager = %#v, want a nil map", prepared.EnterpriseUser["manager"])
	}
	if l, ok := prepared.EnterpriseUser["tags"].([]any); !ok || l != nil {
		t.Errorf("tags = %#v, want a nil list", prepared.EnterpriseUser["tags"])
	}
}

// Lists of plain values, such as bytes, are copied whole, not element by
// element
func TestPlainListsInExtensionAreCopied(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	data := []byte("photo")
	prepared := srv.prepareUser(&User{ID: "1", UserName: "a", EnterpriseUser: map[string]any{"data": data}}, "test")
	data[0] = 'X'
	if got := prepared.EnterpriseUser["data"].([]byte); string(got) != "photo" {
		t.Errorf("data = %q", got)
	}
}
