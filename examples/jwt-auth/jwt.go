package main

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/marcelom97/scimgateway/v2/auth"
)

// scope is what a token must be allowed to do
const scope = "scim"

// claims are what this service reads from a token. Look at a token of your
// provider before you copy this. The scope here is "scope", with spaces
// between the values (RFC 8693 section 4.2); Entra ID has them in "scp" for
// a user and in the list "roles" for a program, Okta in the list "scp".
type claims struct {
	jwt.RegisteredClaims
	Tenant string `json:"tenant"`
	Scope  string `json:"scope"`
}

// mlDSA signs and checks tokens with ML-DSA (FIPS 204), a signature that a
// quantum computer is not known to break, in the way of RFC 9964. The jwt
// package has no method for it yet (v5.4.0).
type mlDSA struct{ size mldsa.Parameters }

func init() {
	for _, size := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		jwt.RegisterSigningMethod(size.String(), func() jwt.SigningMethod { return mlDSA{size} })
	}
}

func (m mlDSA) Alg() string { return m.size.String() } // such as "ML-DSA-87"

func (m mlDSA) Verify(signed string, signature []byte, key any) error {
	public, ok := key.(*mldsa.PublicKey)
	if !ok || public.Parameters() != m.size {
		return jwt.ErrInvalidKeyType
	}
	return mldsa.Verify(public, []byte(signed), signature, nil)
}

func (m mlDSA) Sign(text string, key any) ([]byte, error) {
	private, ok := key.(*mldsa.PrivateKey)
	if !ok || private.PublicKey().Parameters() != m.size {
		return nil, jwt.ErrInvalidKeyType
	}
	return private.Sign(nil, []byte(text), nil)
}

// JWT accepts bearer tokens that are JWTs signed with the key's private
// half, for this audience and from this issuer. It knows one key: a provider
// that changes its keys publishes them as a JWKS, and then the function that
// returns key has to look up the token's kid there.
//
// Ask your provider which algorithm it signs with. Many still use RS256: for
// them key is an *rsa.PublicKey, and the one valid method is "RS256".
func JWT(key *mldsa.PublicKey, audience, issuer string) (auth.Authenticator, error) {
	if key == nil || audience == "" || issuer == "" {
		return nil, errors.New("jwt: a key, an audience and an issuer are needed: without one of them its check is off")
	}
	parser := jwt.NewParser(
		// The key says which algorithm it is, and not the token
		jwt.WithValidMethods([]string{key.Parameters().String()}),
		jwt.WithExpirationRequired(), // a token without exp is good for ever
		jwt.WithAudience(audience),   // one made for another service is not for us
		jwt.WithIssuer(issuer),
		jwt.WithLeeway(30*time.Second), // clocks differ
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
	}), nil
}
