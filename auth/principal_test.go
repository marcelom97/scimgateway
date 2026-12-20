package auth

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The middleware puts the caller an authenticator accepted in the request
// context, where plugins read it with FromContext
func TestMiddlewarePutsThePrincipalInTheContext(t *testing.T) {
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	for _, tc := range []struct {
		name          string
		authenticator Authenticator
		header        string
		want          Principal
	}{
		{"basic", NewBasicAuthenticator("alice", "secret"), basic, Principal{Subject: "alice", Scheme: "Basic"}},
		{"bearer", NewBearerAuthenticator("token"), "Bearer token", Principal{Scheme: "Bearer"}},
		{"multi, second", NewMultiAuthenticator(NewBearerAuthenticator("token"), NewBasicAuthenticator("alice", "secret")), basic, Principal{Subject: "alice", Scheme: "Basic"}},
	} {
		var got Principal
		var found bool
		h := Middleware(tc.authenticator)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got, found = FromContext(r.Context())
		}))
		req := httptest.NewRequest("GET", "/p/Users", nil)
		req.Header.Set("Authorization", tc.header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK || !found || got.Subject != tc.want.Subject || got.Scheme != tc.want.Scheme {
			t.Errorf("%s: %d, principal %+v (found %v), want %+v", tc.name, w.Code, got, found, tc.want)
		}
	}
}

// customAuthenticator implements only Authenticate, as authenticators before
// v1.4 do
type customAuthenticator struct{}

func (customAuthenticator) Authenticate(r *http.Request) error { return nil }

func TestAuthenticatorsWithoutPrincipalStillWork(t *testing.T) {
	var found bool
	h := Middleware(customAuthenticator{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, found = FromContext(r.Context())
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != http.StatusOK || found {
		t.Errorf("status %d, principal found %v", w.Code, found)
	}
}

func TestPrincipalContextRoundTrip(t *testing.T) {
	if _, ok := FromContext(context.Background()); ok {
		t.Error("principal in an empty context")
	}
	ctx := WithPrincipal(context.Background(), Principal{Subject: "s", Claims: map[string]any{"tenant": "t1"}})
	if p, ok := FromContext(ctx); !ok || p.Subject != "s" || p.Claims["tenant"] != "t1" {
		t.Errorf("got %+v %v", p, ok)
	}
}
