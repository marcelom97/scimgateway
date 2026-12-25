package scim

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// net/url leaves out a pair that it cannot read, and a list without its
// filter is everybody
func TestAFilterIsNeverDropped(t *testing.T) {
	mock := newMockPlugin()
	mock.users["1"] = &User{ID: "1", UserName: "a;b"}
	mock.users["2"] = &User{ID: "2", UserName: "other"}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	get := func(query string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/test/Users", nil)
		r.URL.RawQuery = query
		srv.ServeHTTP(w, r)
		return w
	}
	if w := get(`filter=userName%20eq%20%22a;b%22`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"totalResults":1`) || strings.Contains(w.Body.String(), "other") {
		t.Errorf("a filter with a semicolon: %d %s", w.Code, w.Body.String())
	}
	for _, query := range []string{`filter=userName%20eq%20%22100%%22`, `filter=userName%20eq%20%22a%zz%22`} {
		if w := get(query); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", query, w.Code, w.Body.String())
		}
	}
}

// A browser sends Basic credentials and client certificates along with a
// request that a page of another site makes
func TestAnotherSiteCannotWrite(t *testing.T) {
	mock := newMockPlugin()
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	send := func(method, path, body string, header map[string]string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "http://scim.example.com"+path, strings.NewReader(body))
		for k, v := range header {
			r.Header.Set(k, v)
		}
		srv.ServeHTTP(w, r)
		return w.Code
	}
	const user = `{"schemas":["` + SchemaUser + `"],"userName":"a"}`
	const bulk = `{"schemas":["` + SchemaBulkRequest + `"],"Operations":[{"method":"POST","path":"/Users","bulkId":"1","data":` + user + `}]}`
	for name, header := range map[string]map[string]string{
		"Sec-Fetch-Site": {"Content-Type": "text/plain", "Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
		"Origin alone":   {"Content-Type": "text/plain", "Origin": "https://evil.example"},
	} {
		for path, body := range map[string]string{"/test/Users": user, "/test/Bulk": bulk} {
			if code := send("POST", path, body, header); code != http.StatusForbidden {
				t.Errorf("%s, POST %s: %d", name, path, code)
			}
		}
	}
	if len(mock.users) != 0 {
		t.Errorf("%d users were created", len(mock.users))
	}
	// Of a body that is said to be JSON the browser asks first, and the
	// application's own CORS rules have answered
	for _, media := range []string{"application/json; charset=utf-8", "application/scim+json"} {
		if code := send("POST", "/test/Users", user, map[string]string{"Content-Type": media, "Sec-Fetch-Site": "cross-site", "Origin": "https://admin.example"}); code != http.StatusCreated {
			t.Errorf("%s: %d", media, code)
		}
	}
	// Identity providers send neither header
	if code := send("POST", "/test/Users", user, nil); code != http.StatusCreated {
		t.Errorf("a client that is no browser: %d", code)
	}
}
