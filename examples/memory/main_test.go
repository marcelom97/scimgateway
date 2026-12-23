package main

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServer(t *testing.T) {
	if _, err := newHandler("http://localhost:8080", "", slog.New(slog.DiscardHandler)); err == nil {
		t.Error("the server starts without a token")
	}
	h, err := newHandler("https://tunnel.example.com", "a-token-for-tests", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method, path, token, body string
		status                    int
		has                       string
	}{
		{"GET", "/scim/ServiceProviderConfig", "", "", http.StatusOK, `"patch":{"supported":true}`},
		{"POST", "/scim/Users", "a-token-for-tests", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bjensen"}`, http.StatusCreated, `"https://tunnel.example.com/scim/Users/`},
		{"GET", "/scim/Users?filter=userName+eq+%22BJENSEN%22", "a-token-for-tests", "", http.StatusOK, `"totalResults":1`},
		{"GET", "/scim/Users", "another-token", "", http.StatusUnauthorized, ""},
		{"GET", "/Users", "a-token-for-tests", "", http.StatusNotFound, ""},
	} {
		r := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		r.Header.Set("Authorization", "Bearer "+c.token)
		r.Header.Set("Content-Type", "application/scim+json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.status || !strings.Contains(w.Body.String(), c.has) {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
}
