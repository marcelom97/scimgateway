package main

import (
	"crypto/rsa"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/marcelom97/scimgateway/v2/auth"
)

// scope is what a token must be allowed to do
const scope = "scim"

// claims are what this service reads from a token
type claims struct {
	jwt.RegisteredClaims
	Tenant string `json:"tenant"`
	Scope  string `json:"scope"` // separated by spaces (RFC 8693 section 4.2)
}

// JWT accepts bearer tokens that are JWTs signed with the key's private
// half, for this audience and from this issuer.
func JWT(key *rsa.PublicKey, audience, issuer string) auth.Authenticator {
	parser := jwt.NewParser(
		// The algorithm is ours to choose, not the token's
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithExpirationRequired(), // a token without exp is good for ever
		jwt.WithAudience(audience),   // one made for another service is not for us
		jwt.WithIssuer(issuer),
	)
	schemes := []auth.Scheme{{Type: "oauthbearertoken", Name: "JWT", Description: "A JWT as bearer token (RFC 6750)", Challenge: `Bearer realm="scim"`}}
	return auth.Func(schemes, func(r *http.Request) (auth.Principal, error) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") {
			return auth.Principal{}, auth.ErrUnauthenticated
		}
		var c claims
		if _, err := parser.ParseWithClaims(strings.TrimSpace(token), &c, func(*jwt.Token) (any, error) { return key, nil }); err != nil {
			return auth.Principal{}, fmt.Errorf("%w: %w", auth.ErrUnauthenticated, err) // logged, and not told to the client
		}
		if !slices.Contains(strings.Fields(c.Scope), scope) {
			return auth.Principal{}, fmt.Errorf("%w: %s has no scope %q", auth.ErrForbidden, c.Subject, scope)
		}
		return auth.Principal{Subject: c.Subject, Tenant: c.Tenant, Scheme: "jwt"}, nil
	})
}
