package scim

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// projectingPlugin follows the documented attributes hint: it returns only
// the attributes asked for
type projectingPlugin struct {
	*mockPlugin
	gotAttributes [][]string
}

func (p *projectingPlugin) GetUser(ctx context.Context, id string, attributes []string) (*User, error) {
	p.gotAttributes = append(p.gotAttributes, attributes)
	user, err := p.mockPlugin.GetUser(ctx, id, nil)
	if err != nil || len(attributes) == 0 {
		return user, err
	}
	return &User{ID: user.ID, UserName: user.UserName, Meta: user.Meta}, nil
}

// The ETag is a hash of the whole resource, but GET passed the client's
// attributes to the plugin and hashed the projection it returned, so an ETag
// read with ?attributes=userName failed If-Match with 412
func TestAttributesDoNotChangeTheETag(t *testing.T) {
	plugin := &projectingPlugin{mockPlugin: newMockPlugin()}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: plugin})

	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("POST", "/test/Users", strings.NewReader(`{"userName":"alice","title":"Engineer"}`)))
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	path := location[strings.Index(location, "/test/"):]

	get := func(query string) string {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest("GET", path+query, nil))
		return w.Header().Get("ETag")
	}
	full, projected := get(""), get("?attributes=userName")
	if full == "" || full != projected {
		t.Errorf("ETag %q with attributes=userName, %q without", projected, full)
	}

	w = httptest.NewRecorder()
	req := httptest.NewRequest("PATCH", path, strings.NewReader(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Lead"}]}`))
	req.Header.Set("If-Match", projected)
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("PATCH with If-Match from a projected GET: %d %s", w.Code, w.Body.String())
	}

	for _, attrs := range plugin.gotAttributes {
		if attrs != nil {
			t.Errorf("plugin got attributes %v, want nil", attrs)
		}
	}
}
