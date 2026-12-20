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

}

// rotatingBearer embeds the current token's authenticator and also accepts
// the previous token
type rotatingBearer struct {
	*BearerAuthenticator
	previous string
}

func (rb *rotatingBearer) Authenticate(r *http.Request) error {
	if r.Header.Get("Authorization") == "Bearer "+rb.previous {
		return nil
	}
	return rb.BearerAuthenticator.Authenticate(r)
}

// userTable embeds BasicAuthenticator for its scheme and checks its own users
type userTable struct {
	*BasicAuthenticator
	users map[string]string
}

func (u *userTable) Authenticate(r *http.Request) error {
	name, password, ok := r.BasicAuth()
	if !ok || u.users[name] != password {
		return errors.New("invalid credentials")
	}
	return nil
}

// A type that embeds a built-in authenticator and accepts more than it, as
// before v1.4, still accepts: its own Authenticate decides both ways
func TestEmbeddedAuthenticatorThatAcceptsMore(t *testing.T) {
	for name, tc := range map[string]struct {
		a      Authenticator
		header string
	}{
		"rotated-out token": {&rotatingBearer{BearerAuthenticator: NewBearerAuthenticator("new"), previous: "old"}, "Bearer old"},
		"own user table":    {&userTable{BasicAuthenticator: NewBasicAuthenticator("x", "y"), users: map[string]string{"okta": "pw1"}}, "Basic " + base64.StdEncoding.EncodeToString([]byte("okta:pw1"))},
	} {
		called := false
		h := Middleware(tc.a)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true }))
		req := httptest.NewRequest("GET", "/p/Users", nil)
		req.Header.Set("Authorization", tc.header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK || !called {
			t.Errorf("%s: %d, want 200", name, w.Code)
		}
	}
}

// countingPrincipal counts its calls: a PrincipalAuthenticator is asked once
// per request, so one-time tokens keep working
type countingPrincipal struct{ authenticate, principal int }

func (c *countingPrincipal) Authenticate(r *http.Request) error { c.authenticate++; return nil }
func (c *countingPrincipal) AuthenticatePrincipal(r *http.Request) (Principal, error) {
	c.principal++
	return Principal{Subject: "s"}, nil
}

func TestPrincipalAuthenticatorIsCalledOnce(t *testing.T) {
	for name, wrap := range map[string]func(Authenticator) Authenticator{
		"alone":        func(a Authenticator) Authenticator { return a },
		"inside multi": func(a Authenticator) Authenticator { return NewMultiAuthenticator(a) },
	} {
		c := &countingPrincipal{}
		var got Principal
		h := Middleware(wrap(c))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got, _ = FromContext(r.Context()) }))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
		if c.authenticate+c.principal != 1 || c.principal != 1 || got.Subject != "s" {
			t.Errorf("%s: Authenticate %d, AuthenticatePrincipal %d calls, principal %+v", name, c.authenticate, c.principal, got)
		}
	}
}
