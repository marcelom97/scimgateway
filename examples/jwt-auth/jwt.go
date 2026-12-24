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
	ClientID string `json:"client_id"`
	Tenant   string `json:"tenant"`
	Scope    string `json:"scope"`
}

// tokenType tells an access token from every other JWT that the same key may
// sign one day, such as an ID token (RFC 9068 section 2.1)
const tokenType = "at+jwt"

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
// Whoever issues the token chooses its algorithm. Entra ID and Okta get it
// from a token endpoint of yours and do not look into it, so that is you.
// An issuer that you do not run may still sign with RS256: then key is an
// *rsa.PublicKey, and the one valid method is "RS256". Many issuers write
// "JWT" as the type of every token: then the audience has to tell them apart.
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
	const challenge = `Bearer realm="scim"`
	schemes := []auth.Scheme{{Type: "oauthbearertoken", Name: "JWT", Description: "A JWT as bearer token", SpecURI: "https://www.rfc-editor.org/info/rfc6750", Challenge: challenge}}
	return auth.Func(schemes, func(r *http.Request) (auth.Principal, error) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") {
			return auth.Principal{}, auth.ErrUnauthenticated
		}
		var c claims
		_, err := parser.ParseWithClaims(strings.TrimSpace(token), &c, func(t *jwt.Token) (any, error) {
			typ, _ := t.Header["typ"].(string)
			if strings.TrimPrefix(strings.ToLower(typ), "application/") != tokenType {
				return nil, fmt.Errorf("a JWT of the type %q is no access token", typ)
			}
			return key, nil
		})
		if err == nil && c.Subject == "" {
			err = errors.New("the token names nobody")
		}
		if err != nil {
			// The client learns that it needs a new token; why is logged
			return auth.Principal{}, &auth.Refusal{Challenges: []string{challenge + `, error="invalid_token"`}, Cause: err}
		}
		if !slices.Contains(strings.Fields(c.Scope), scope) {
			return auth.Principal{}, &auth.Refusal{
				Kind:       auth.ErrForbidden,
				Challenges: []string{challenge + `, error="insufficient_scope", scope="` + scope + `"`},
				Cause:      fmt.Errorf("%s has the scope %q", c.Subject, c.Scope),
			}
		}
		return auth.Principal{Subject: c.Subject, Tenant: c.Tenant, Scheme: "jwt"}, nil
	}), nil
}
