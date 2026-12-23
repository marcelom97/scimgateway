package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestJWT(t *testing.T) {
	key, stranger := newKey(t), newKey(t)
	guard, err := JWT(&key.PublicKey, audience, issuer)
	if err != nil {
		t.Fatal(err)
	}
	h, err := scimgateway.NewHandler(scimtest.NewMemoryBackend().Backend(), guard, scimgateway.Options{BaseURL: "https://id.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	in := func(d time.Duration) int64 { return time.Now().Add(d).Unix() }
	with := func(changes jwt.MapClaims) jwt.MapClaims { // a good token, changed; nil removes
		c := jwt.MapClaims{"sub": "okta", "tenant": "acme", "aud": audience, "iss": issuer, "exp": in(time.Hour), "scope": "openid scim"}
		maps.Copy(c, changes)
		maps.DeleteFunc(c, func(_ string, v any) bool { return v == nil })
		return c
	}
	sign := func(method jwt.SigningMethod, key any, c jwt.MapClaims) string {
		token, err := jwt.NewWithClaims(method, c).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	for name, c := range map[string]struct {
		header string
		status int
	}{
		"a good token":               {"Bearer " + sign(jwt.SigningMethodRS256, key, with(nil)), 200},
		"bearer in lower case":       {"bearer " + sign(jwt.SigningMethodRS256, key, with(nil)), 200},
		"one of several audience":    {"Bearer " + sign(jwt.SigningMethodRS256, key, with(jwt.MapClaims{"aud": []string{"other", audience}})), 200},
		"no header":                  {"", 401},
		"another scheme":             {"Basic " + sign(jwt.SigningMethodRS256, key, with(nil)), 401},
		"no JWT":                     {"Bearer abc", 401},
		"another key":                {"Bearer " + sign(jwt.SigningMethodRS256, stranger, with(nil)), 401},
		"no signature":               {"Bearer " + sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, with(nil)), 401},
		"the public key as HMAC":     {"Bearer " + sign(jwt.SigningMethodHS256, public, with(nil)), 401},
		"another algorithm":          {"Bearer " + sign(jwt.SigningMethodRS512, key, with(nil)), 401},
		"expired":                    {"Bearer " + sign(jwt.SigningMethodRS256, key, with(jwt.MapClaims{"exp": in(-time.Minute)})), 401},
		"never expires":              {"Bearer " + sign(jwt.SigningMethodRS256, key, with(jwt.MapClaims{"exp": nil})), 401},
		"from a clock ahead of ours": {"Bearer " + sign(jwt.SigningMethodRS256, key, with(jwt.MapClaims{"nbf": in(10 * time.Second), "iat": in(10 * time.Second)})), 200},
		"not valid yet":              {"Bearer " + sign(jwt.SigningMethodRS256, key, with(jwt.MapClaims{"nbf": in(time.Hour)})), 401},
		"another audience":           {"Bearer " + sign(jwt.SigningMethodRS256, key, with(jwt.MapClaims{"aud": "other"})), 401},
		"no audience":                {"Bearer " + sign(jwt.SigningMethodRS256, key, with(jwt.MapClaims{"aud": nil})), 401},
		"another issuer":             {"Bearer " + sign(jwt.SigningMethodRS256, key, with(jwt.MapClaims{"iss": "https://evil.example.com"})), 401},
		"another scope":              {"Bearer " + sign(jwt.SigningMethodRS256, key, with(jwt.MapClaims{"scope": "scimitar"})), 403},
		"no scope":                   {"Bearer " + sign(jwt.SigningMethodRS256, key, with(jwt.MapClaims{"scope": nil})), 403},
	} {
		r := httptest.NewRequest("GET", "/Users", nil)
		r.Header.Set("Authorization", c.header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.status {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.status, w.Body)
		}
		if challenge := w.Header().Get("WWW-Authenticate"); (w.Code == http.StatusUnauthorized) != (challenge != "") {
			t.Errorf("%s: %d with the challenge %q", name, w.Code, challenge)
		}
	}

	r := httptest.NewRequest("GET", "/Users", nil)
	r.Header.Set("Authorization", "Bearer "+sign(jwt.SigningMethodRS256, key, with(nil)))
	if p, err := guard.Authenticate(r); err != nil || p.Subject != "okta" || p.Tenant != "acme" || p.Scheme != "jwt" {
		t.Errorf("the caller is %+v, %v", p, err)
	}
}

// A setting that is missing, such as an environment variable nobody set,
// must not turn a check off
func TestJWTNeedsEverySetting(t *testing.T) {
	key := &newKey(t).PublicKey
	for name, c := range map[string]struct {
		key              *rsa.PublicKey
		audience, issuer string
	}{
		"key": {nil, audience, issuer}, "audience": {key, "", issuer}, "issuer": {key, audience, ""},
	} {
		if guard, err := JWT(c.key, c.audience, c.issuer); err == nil || guard != nil {
			t.Errorf("without %s: %v, %v", name, guard, err)
		}
	}
}
