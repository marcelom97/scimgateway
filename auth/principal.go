package auth

import (
	"context"
	"fmt"
	"net/http"
)

// Principal identifies the caller an authenticator accepted
type Principal struct {
	// Subject names the caller, such as the Basic user name or a token's
	// subject. It is empty when the credential names no one, as a shared
	// bearer token does.
	Subject string
	// Scheme is the authentication scheme, such as "Basic" or "Bearer"
	Scheme string
	// Claims holds what else the authenticator knows about the caller, such
	// as the claims of a JWT or a tenant
	Claims map[string]any
}

// PrincipalAuthenticator is an Authenticator that also says who the caller
// is. The authentication middleware calls AuthenticatePrincipal instead of
// Authenticate, once per request; it decides, and the middleware puts the
// principal in the request context, which reaches every plugin call. Plugins
// read it with FromContext.
//
// The built-in BasicAuthenticator, BearerAuthenticator and
// MultiAuthenticator name the caller too, without this method, so that a
// type that embeds one of them and overrides Authenticate keeps deciding
// with its own Authenticate. Such a type gives no principal unless it
// implements AuthenticatePrincipal itself.
//
// A type that embeds a PrincipalAuthenticator of your own gets its
// AuthenticatePrincipal promoted, which then decides; to add checks, override
// AuthenticatePrincipal too, not only Authenticate.
//
// Use the principal for auditing and for choosing data, such as a tenant. The
// gateway has already decided that the request is allowed.
type PrincipalAuthenticator interface {
	Authenticator
	AuthenticatePrincipal(r *http.Request) (Principal, error)
}

type principalKey struct{}

// WithPrincipal returns a copy of ctx that carries p
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// FromContext returns the principal the authentication middleware stored for
// the request. There is one when the plugin's authenticator is a built-in
// one or a PrincipalAuthenticator, and the request was accepted.
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// authenticate decides a request and names its caller when it can.
//
// A PrincipalAuthenticator is asked once, with AuthenticatePrincipal. The
// built-in authenticators are recognised by their exact type, so a type that
// embeds one and overrides Authenticate is treated as any other
// Authenticator: its Authenticate decides, and it gives no principal.
func authenticate(a Authenticator, r *http.Request) (Principal, bool, error) {
	switch x := a.(type) {
	case PrincipalAuthenticator:
		p, err := x.AuthenticatePrincipal(r)
		return p, err == nil, err
	case *BasicAuthenticator:
		if err := x.Authenticate(r); err != nil {
			return Principal{}, false, err
		}
		return Principal{Subject: x.Username, Scheme: "Basic"}, true, nil
	case *BearerAuthenticator:
		if err := x.Authenticate(r); err != nil {
			return Principal{}, false, err
		}
		// A shared token names no one
		return Principal{Scheme: "Bearer"}, true, nil
	case *MultiAuthenticator:
		return x.authenticate(r)
	}
	return Principal{}, false, a.Authenticate(r)
}

// authenticate tries each authenticator until one accepts, and returns its
// principal, if it gives one
func (ma *MultiAuthenticator) authenticate(r *http.Request) (Principal, bool, error) {
	if len(ma.Authenticators) == 0 {
		return Principal{}, false, fmt.Errorf("no authenticators configured")
	}
	var lastErr error
	for _, a := range ma.Authenticators {
		p, identified, err := authenticate(a, r)
		if err == nil {
			return p, identified, nil
		}
		lastErr = err
	}
	return Principal{}, false, lastErr
}
