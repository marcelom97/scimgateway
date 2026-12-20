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

// contextKey is used for storing JWT claims in request context
type contextKey string

const ClaimsContextKey contextKey = "jwt_claims"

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
	// Extract token from Authorization header
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return fmt.Errorf("missing authorization header")
	}

	// The scheme is case-insensitive (RFC 7235 section 2.1)
	if len(authHeader) < 7 || !strings.EqualFold(authHeader[:7], "Bearer ") {
		return fmt.Errorf("invalid authorization type")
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
		return fmt.Errorf("token validation failed: %w", err)
	}

	if !token.Valid {
		return fmt.Errorf("token is invalid")
	}

	// Extract claims
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return fmt.Errorf("invalid claims format")
	}

	// Add claims to request context
	ctx := context.WithValue(r.Context(), ClaimsContextKey, claims)
	*r = *r.WithContext(ctx)

	return nil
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

// ClaimsFromContext extracts JWT claims from the request context
func ClaimsFromContext(ctx context.Context) jwt.MapClaims {
	claims, _ := ctx.Value(ClaimsContextKey).(jwt.MapClaims)
	return claims
}
