package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/marcelom97/scimgateway/auth"
)

const (
	testAudience = "scim-gateway"
	testIssuer   = "auth.example.com"
)

func newTestAuthenticator(t *testing.T) (*JWTAuthenticator, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "public-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	authenticator, err := NewJWTAuthenticator(path, testAudience, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	return authenticator, key
}

func authenticate(a *JWTAuthenticator, token string) error {
	r := httptest.NewRequest("GET", "/jwt/Users", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return a.Authenticate(r)
}

func signRS256(t *testing.T, key *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func validClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"sub": "client-1",
		"aud": testAudience,
		"iss": testIssuer,
		"exp": time.Now().Add(time.Hour).Unix(),
	}
}

func TestJWTAuthenticatorAcceptsValidTokens(t *testing.T) {
	a, key := newTestAuthenticator(t)

	if err := authenticate(a, signRS256(t, key, validClaims())); err != nil {
		t.Errorf("valid token rejected: %v", err)
	}

	// RFC 7519 section 4.1.3: aud may be an array of audiences
	claims := validClaims()
	claims["aud"] = []string{"other-service", testAudience}
	if err := authenticate(a, signRS256(t, key, claims)); err != nil {
		t.Errorf("token with an audience array that includes ours rejected: %v", err)
	}
}

func TestJWTAuthenticatorRejectsInvalidTokens(t *testing.T) {
	a, key := newTestAuthenticator(t)

	without := func(claim string) jwt.MapClaims {
		claims := validClaims()
		delete(claims, claim)
		return claims
	}
	with := func(claim string, value any) jwt.MapClaims {
		claims := validClaims()
		claims[claim] = value
		return claims
	}

	cases := map[string]string{
		// A token without exp never expired, so a leaked token worked forever
		"no exp":         signRS256(t, key, without("exp")),
		"expired":        signRS256(t, key, with("exp", time.Now().Add(-time.Hour).Unix())),
		"no aud":         signRS256(t, key, without("aud")),
		"wrong aud":      signRS256(t, key, with("aud", "other-service")),
		"no iss":         signRS256(t, key, without("iss")),
		"wrong iss":      signRS256(t, key, with("iss", "evil.example.com")),
		"other key":      signRS256(t, mustKey(t), validClaims()),
		"alg none":       signNone(t, validClaims()),
		"alg HS256":      signHS256(t, &key.PublicKey, validClaims()),
		"malformed":      "not-a-jwt",
		"empty":          "",
		"not yet valid":  signRS256(t, key, with("nbf", time.Now().Add(time.Hour).Unix())),
		"audience array": signRS256(t, key, with("aud", []string{"other-service"})),
	}
	for name, token := range cases {
		if err := authenticate(a, token); err == nil {
			t.Errorf("%s: token accepted", name)
		}
	}
}

func mustKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signNone(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// signHS256 signs with the RSA public key as an HMAC secret: the classic
// algorithm confusion attack against verifiers that trust the alg header
func signHS256(t *testing.T, public *rsa.PublicKey, claims jwt.MapClaims) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	secret := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// The middleware stores the token's subject and claims as the principal,
// which plugins read from their context; the example overwrote the request
// to do this before auth.PrincipalAuthenticator existed
func TestJWTClaimsReachThePlugin(t *testing.T) {
	a, key := newTestAuthenticator(t)
	var got auth.Principal
	var claims jwt.MapClaims
	h := auth.Middleware(a)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = auth.FromContext(r.Context())
		claims = ClaimsFromContext(r.Context())
	}))
	req := httptest.NewRequest("GET", "/jwt/Users", nil)
	req.Header.Set("Authorization", "Bearer "+signRS256(t, key, validClaims()))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || got.Subject != "client-1" || got.Scheme != "Bearer" || claims["iss"] != testIssuer {
		t.Errorf("status %d, principal %+v, claims %v", w.Code, got, claims)
	}
}
