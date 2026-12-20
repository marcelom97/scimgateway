package scim

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// nilResultPlugin returns no resource and no error, a common Go way to say "not
// found", and lists with nil entries or no list at all
type nilResultPlugin struct {
	*mockPlugin
	nilList bool
}

func (p *nilResultPlugin) GetUser(ctx context.Context, id string, attributes []string) (*User, error) {
	return nil, nil
}

func (p *nilResultPlugin) GetGroup(ctx context.Context, id string, attributes []string) (*Group, error) {
	return nil, nil
}

func (p *nilResultPlugin) GetUsers(ctx context.Context, params QueryParams) (*ListResponse[*User], error) {
	if p.nilList {
		return nil, nil
	}
	return &ListResponse[*User]{TotalResults: 2, Resources: []*User{nil, {ID: "1", UserName: "alice"}}}, nil
}

func (p *nilResultPlugin) GetGroups(ctx context.Context, params QueryParams) (*ListResponse[*Group], error) {
	if p.nilList {
		return nil, nil
	}
	return &ListResponse[*Group]{TotalResults: 2, Resources: []*Group{{ID: "g", DisplayName: "G"}, nil}}, nil
}

// A nil resource panicked with a nil dereference on GET, PATCH, PUT and
// DELETE; it is now 404, and nil list entries are left out
func TestNilResultsFromPluginsDoNotPanic(t *testing.T) {
	for _, nilList := range []bool{false, true} {
		srv := NewServer("http://localhost", &mockPluginManager{plugin: &nilResultPlugin{mockPlugin: newMockPlugin(), nilList: nilList}})
		for _, req := range []struct{ method, path, body string }{
			{"GET", "/test/Users/1", ""},
			{"PATCH", "/test/Users/1", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"x"}]}`},
			{"PUT", "/test/Users/1", `{"userName":"alice"}`},
			{"DELETE", "/test/Users/1", ""},
			{"GET", "/test/Groups/1", ""},
			{"PATCH", "/test/Groups/1", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"displayName","value":"x"}]}`},
			{"PUT", "/test/Groups/1", `{"displayName":"G"}`},
			{"DELETE", "/test/Groups/1", ""},
		} {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("nilList=%v %s %s: panic: %v", nilList, req.method, req.path, r)
					}
				}()
				w := httptest.NewRecorder()
				srv.ServeHTTP(w, httptest.NewRequest(req.method, req.path, strings.NewReader(req.body)))
				deleted := req.method == "DELETE" && w.Code == http.StatusNoContent
				if w.Code != http.StatusNotFound && !deleted {
					t.Errorf("nilList=%v %s %s: status %d, want 404", nilList, req.method, req.path, w.Code)
				}
			}()
		}

		for _, path := range []string{"/test/Users", "/test/Groups", "/test/Users?sortBy=userName"} {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("nilList=%v GET %s: panic: %v", nilList, path, r)
					}
				}()
				w := httptest.NewRecorder()
				srv.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
				if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "null") {
					t.Errorf("nilList=%v GET %s: %d %s", nilList, path, w.Code, w.Body.String())
				}
			}()
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("nilList=%v POST /.search: panic: %v", nilList, r)
				}
			}()
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, httptest.NewRequest("POST", "/test/.search", strings.NewReader(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]}`)))
			if w.Code != http.StatusOK {
				t.Errorf("nilList=%v POST /.search: %d %s", nilList, w.Code, w.Body.String())
			}
		}()
	}
}

// A plugin that leaves out schemas or meta returned "schemas": null and no
// meta; RFC 7643 requires schemas, and the gateway knows the resource type
// and location
func TestResourcesGetSchemasAndMeta(t *testing.T) {
	user := prepareForTest(t, func(s *Server) any { return s.prepareUser(&User{ID: "1", UserName: "a"}, "test") }).(*User)
	if len(user.Schemas) != 1 || user.Schemas[0] != SchemaUser || user.Meta == nil ||
		user.Meta.ResourceType != "User" || user.Meta.Location != "http://localhost/test/Users/1" {
		t.Errorf("user schemas %v meta %+v", user.Schemas, user.Meta)
	}
	withExtension := prepareForTest(t, func(s *Server) any {
		return s.prepareUser(&User{ID: "2", UserName: "b", EnterpriseUser: map[string]any{"department": "x"}}, "test")
	}).(*User)
	if len(withExtension.Schemas) != 2 || withExtension.Schemas[1] != enterpriseURN {
		t.Errorf("schemas with the enterprise extension: %v", withExtension.Schemas)
	}
	group := prepareForTest(t, func(s *Server) any { return s.prepareGroup(&Group{ID: "g", DisplayName: "G"}, "test") }).(*Group)
	if len(group.Schemas) != 1 || group.Schemas[0] != SchemaGroup || group.Meta == nil || group.Meta.ResourceType != "Group" {
		t.Errorf("group schemas %v meta %+v", group.Schemas, group.Meta)
	}
	// A plugin's own schemas are kept
	own := prepareForTest(t, func(s *Server) any {
		return s.prepareUser(&User{ID: "3", Schemas: []string{SchemaUser, "urn:example"}}, "test")
	}).(*User)
	if len(own.Schemas) != 2 || own.Schemas[1] != "urn:example" {
		t.Errorf("own schemas replaced: %v", own.Schemas)
	}
}

func prepareForTest(t *testing.T, prepare func(*Server) any) any {
	t.Helper()
	return prepare(NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()}))
}

// The gateway answers nil results sensibly, but they are plugin bugs; a
// warning keeps them visible
func TestNilResultsAreLogged(t *testing.T) {
	var logs bytes.Buffer
	srv := NewServerWithLogger("http://localhost", &mockPluginManager{plugin: &nilResultPlugin{mockPlugin: newMockPlugin()}}, slog.New(slog.NewTextHandler(&logs, nil)))
	for _, path := range []string{"/test/Users/1", "/test/Users"} {
		srv.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
	}
	out := logs.String()
	if !strings.Contains(out, "no resource and no error") {
		t.Errorf("no warning for GetUser returning nil, nil:\n%s", out)
	}
	if !strings.Contains(out, "nil entries") {
		t.Errorf("no warning for nil list entries:\n%s", out)
	}
}
