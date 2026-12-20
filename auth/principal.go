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
// Authenticate and puts the principal in the request context, which reaches
// every plugin call; plugins read it with FromContext.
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
// the request, if its authenticator is a PrincipalAuthenticator
func FromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// authenticate runs an authenticator, and returns the principal when it is
// a PrincipalAuthenticator
func authenticate(a Authenticator, r *http.Request) (Principal, bool, error) {
	if pa, ok := a.(PrincipalAuthenticator); ok {
		p, err := pa.AuthenticatePrincipal(r)
		return p, err == nil, err
	}
	return Principal{}, false, a.Authenticate(r)
}

// AuthenticatePrincipal validates Basic credentials and names the user
func (ba *BasicAuthenticator) AuthenticatePrincipal(r *http.Request) (Principal, error) {
	if err := ba.Authenticate(r); err != nil {
		return Principal{}, err
	}
	return Principal{Subject: ba.Username, Scheme: "Basic"}, nil
}

// AuthenticatePrincipal validates the bearer token. A shared token names no
// one, so the subject is empty.
func (ba *BearerAuthenticator) AuthenticatePrincipal(r *http.Request) (Principal, error) {
	if err := ba.Authenticate(r); err != nil {
		return Principal{}, err
	}
	return Principal{Scheme: "Bearer"}, nil
}

// AuthenticatePrincipal tries each authenticator until one succeeds, and
// returns its principal: empty when that authenticator gives none
func (ma *MultiAuthenticator) AuthenticatePrincipal(r *http.Request) (Principal, error) {
	if len(ma.Authenticators) == 0 {
		return Principal{}, fmt.Errorf("no authenticators configured")
	}
	var lastErr error
	for _, a := range ma.Authenticators {
		p, _, err := authenticate(a, r)
		if err == nil {
			return p, nil
		}
		lastErr = err
	}
	return Principal{}, lastErr
}
