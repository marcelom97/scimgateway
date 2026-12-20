package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/marcelom97/scimgateway/auth"
)

// JWTAuthenticator implements auth.Authenticator for JWT tokens
type JWTAuthenticator struct {
	publicKey *rsa.PublicKey
	audience  string
	issuer    string
}

// NewJWTAuthenticator creates a JWT authenticator from a public key file
func NewJWTAuthenticator(publicKeyPath, audience, issuer string) (*JWTAuthenticator, error) {
	// Read public key
	keyData, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read public key: %w", err)
	}

	// Parse PEM
	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	// Parse RSA public key
	publicKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	rsaKey, ok := publicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key is not an RSA public key")
	}

	return &JWTAuthenticator{
		publicKey: rsaKey,
		audience:  audience,
		issuer:    issuer,
	}, nil
}

// Authenticate implements the auth.Authenticator interface
func (j *JWTAuthenticator) Authenticate(r *http.Request) error {
	_, err := j.validate(r)
	return err
}

// AuthenticatePrincipal implements the optional auth.PrincipalAuthenticator
// interface: the gateway stores the token's subject and claims in the
// request context, where plugins read them with auth.FromContext
func (j *JWTAuthenticator) AuthenticatePrincipal(r *http.Request) (auth.Principal, error) {
	claims, err := j.validate(r)
	if err != nil {
		return auth.Principal{}, err
	}
	subject, _ := claims["sub"].(string)
	return auth.Principal{Subject: subject, Scheme: "Bearer", Claims: claims}, nil
}

// validate checks the bearer token and returns its claims
func (j *JWTAuthenticator) validate(r *http.Request) (jwt.MapClaims, error) {
	// Extract token from Authorization header
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return nil, fmt.Errorf("missing authorization header")
	}

	// The scheme is case-insensitive (RFC 7235 section 2.1)
	if len(authHeader) < 7 || !strings.EqualFold(authHeader[:7], "Bearer ") {
		return nil, fmt.Errorf("invalid authorization type")
	}

	tokenString := authHeader[7:]

	// Let the JWT library validate the claims: it requires exp, so a leaked
	// token cannot work forever, and it accepts aud as a string or an array
	// (RFC 7519 section 4.1.3)
	options := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512"}),
		jwt.WithExpirationRequired(),
	}
	if j.audience != "" {
		options = append(options, jwt.WithAudience(j.audience))
	}
	if j.issuer != "" {
		options = append(options, jwt.WithIssuer(j.issuer))
	}

	// Parse and validate token
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		return j.publicKey, nil
	}, options...)

	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}

	if !token.Valid {
		return nil, fmt.Errorf("token is invalid")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, fmt.Errorf("invalid claims format")
	}
	return claims, nil
}

// Schemes implements the optional auth.SchemeProvider interface, so that 401
// responses and ServiceProviderConfig tell clients to send a bearer token
func (j *JWTAuthenticator) Schemes() []auth.Scheme {
	return []auth.Scheme{{
		Type:        "oauthbearertoken",
		Name:        "JWT",
		Description: "JWT bearer token signed with RSA",
		SpecURI:     "http://www.rfc-editor.org/info/rfc6750",
		Challenge:   `Bearer realm="SCIM Gateway"`,
	}}
}

// ClaimsFromContext returns the JWT claims of the request, from the
// principal the gateway stored in the context
func ClaimsFromContext(ctx context.Context) jwt.MapClaims {
	principal, _ := auth.FromContext(ctx)
	if principal.Claims == nil {
		return nil
	}
	return jwt.MapClaims(principal.Claims)
}
