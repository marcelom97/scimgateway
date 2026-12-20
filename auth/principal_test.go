package auth

import (
	"context"
	"encoding/base64"
	"errors"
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

// networkBearer embeds BearerAuthenticator and adds its own check: it
// promotes AuthenticatePrincipal, which must not replace its Authenticate
type networkBearer struct {
	*BearerAuthenticator
	allowed bool
}

func (n *networkBearer) Authenticate(r *http.Request) error {
	if !n.allowed {
		return errors.New("network not allowed")
	}
	return n.BearerAuthenticator.Authenticate(r)
}

type refusingMulti struct{ *MultiAuthenticator }

func (refusingMulti) Authenticate(r *http.Request) error { return errors.New("refused") }

// An authenticator that embeds a built-in one and overrides Authenticate kept
// its check before v1.4; the principal path must not bypass it
func TestEmbeddedAuthenticatorKeepsItsOwnAuthenticate(t *testing.T) {
	for name, a := range map[string]Authenticator{
		"bearer wrapper": &networkBearer{BearerAuthenticator: NewBearerAuthenticator("token")},
		"multi wrapper":  refusingMulti{NewMultiAuthenticator(NewBearerAuthenticator("token"))},
		"inside multi":   NewMultiAuthenticator(&networkBearer{BearerAuthenticator: NewBearerAuthenticator("token")}),
	} {
		called := false
		h := Middleware(a)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
		req := httptest.NewRequest("GET", "/p/Users", nil)
		req.Header.Set("Authorization", "Bearer token")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized || called {
			t.Errorf("%s: %d, handler called %v; want 401", name, w.Code, called)
		}
	}

	// When the wrapper's own check passes, the principal is still there
	allowed := &networkBearer{BearerAuthenticator: NewBearerAuthenticator("token"), allowed: true}
	var got Principal
	h := Middleware(allowed)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got, _ = FromContext(r.Context()) }))
	req := httptest.NewRequest("GET", "/p/Users", nil)
	req.Header.Set("Authorization", "Bearer token")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got.Scheme != "Bearer" {
		t.Errorf("principal %+v", got)
	}
}
