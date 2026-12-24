package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"maps"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

func newKey(t *testing.T, size mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(size)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestJWT(t *testing.T) {
	key, stranger, smaller := newKey(t, mldsa.MLDSA87()), newKey(t, mldsa.MLDSA87()), newKey(t, mldsa.MLDSA44())
	classical, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := JWT(key.PublicKey(), audience, issuer)
	if err != nil {
		t.Fatal(err)
	}
	h, err := scimgateway.NewHandler(scimtest.NewMemoryBackend().Backend(), guard, scimgateway.Options{BaseURL: "https://id.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})

	in := func(d time.Duration) int64 { return time.Now().Add(d).Unix() }
	with := func(changes jwt.MapClaims) jwt.MapClaims { // a good token, changed; nil removes
		c := jwt.MapClaims{"sub": "okta", "tenant": "acme", "aud": audience, "iss": issuer, "exp": in(time.Hour), "scope": "openid scim"}
		maps.Copy(c, changes)
		maps.DeleteFunc(c, func(_ string, v any) bool { return v == nil })
		return c
	}
	signAs := func(typ string, method jwt.SigningMethod, key any, c jwt.MapClaims) string {
		unsigned := jwt.NewWithClaims(method, c)
		unsigned.Header["typ"] = typ
		token, err := unsigned.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	sign := func(method jwt.SigningMethod, key any, c jwt.MapClaims) string {
		return signAs("at+jwt", method, key, c)
	}
	mlDSA44, mlDSA87 := mlDSA{mldsa.MLDSA44()}, mlDSA{mldsa.MLDSA87()}
	good := sign(mlDSA87, key, with(nil))
	head, rest, _ := strings.Cut(good, ".")
	_, signature, _ := strings.Cut(rest, ".")
	_, others, _ := strings.Cut(sign(mlDSA87, key, with(jwt.MapClaims{"tenant": "globex"})), ".")
	claimed, _, _ := strings.Cut(others, ".")
	smallerHead, _, _ := strings.Cut(sign(mlDSA44, smaller, with(nil)), ".")
	misnamed := smallerHead + "." + good[len(head)+1:len(good)-len(signature)-1]
	itsSignature, err := key.Sign(nil, []byte(misnamed), nil)
	if err != nil {
		t.Fatal(err)
	}
	misnamed += "." + base64.RawURLEncoding.EncodeToString(itsSignature)
	for name, c := range map[string]struct {
		header string
		status int
	}{
		"a good token":              {"Bearer " + sign(mlDSA87, key, with(nil)), 200},
		"bearer in lower case":      {"bearer " + sign(mlDSA87, key, with(nil)), 200},
		"one of several audience":   {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"aud": []string{"other", audience}})), 200},
		"the type in full":          {"Bearer " + signAs("application/AT+JWT", mlDSA87, key, with(nil)), 200},
		"a JWT for something else":  {"Bearer " + signAs("logout+jwt", mlDSA87, key, with(nil)), 401},
		"a JWT of no known use":     {"Bearer " + signAs("JWT", mlDSA87, key, with(nil)), 401},
		"for nobody":                {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"sub": nil})), 401},
		"no header":                 {"", 401},
		"another scheme":            {"Basic " + sign(mlDSA87, key, with(nil)), 401},
		"no JWT":                    {"Bearer abc", 401},
		"another key":               {"Bearer " + sign(mlDSA87, stranger, with(nil)), 401},
		"no signature":              {"Bearer " + sign(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, with(nil)), 401},
		"the public key as HMAC":    {"Bearer " + sign(jwt.SigningMethodHS256, public, with(nil)), 401},
		"a classical algorithm":     {"Bearer " + sign(jwt.SigningMethodRS256, classical, with(nil)), 401},
		"a smaller key's signature": {"Bearer " + sign(mlDSA44, smaller, with(nil)), 401},
		"signed by the key, under another algorithm": {"Bearer " + misnamed, 401},
		"other claims":               {"Bearer " + head + "." + claimed + "." + signature, 401},
		"half a signature":           {"Bearer " + good[:len(good)-len(signature)/2], 401},
		"expired":                    {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"exp": in(-time.Minute)})), 401},
		"never expires":              {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"exp": nil})), 401},
		"from a clock ahead of ours": {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"nbf": in(10 * time.Second), "iat": in(10 * time.Second)})), 200},
		"not valid yet":              {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"nbf": in(time.Hour)})), 401},
		"another audience":           {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"aud": "other"})), 401},
		"no audience":                {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"aud": nil})), 401},
		"another issuer":             {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"iss": "https://evil.example.com"})), 401},
		"another scope":              {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"scope": "scimitar"})), 403},
		"no scope":                   {"Bearer " + sign(mlDSA87, key, with(jwt.MapClaims{"scope": nil})), 403},
	} {
		r := httptest.NewRequest("GET", "/Users", nil)
		r.Header.Set("Authorization", c.header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.status {
			t.Errorf("%s: %d, want %d: %s", name, w.Code, c.status, w.Body)
		}
		want := map[int]string{200: "", 401: `Bearer realm="scim", error="invalid_token"`, 403: `Bearer realm="scim", error="insufficient_scope", scope="scim"`}[c.status]
		if !strings.HasPrefix(strings.ToLower(c.header), "bearer ") {
			want = `Bearer realm="scim"` // no token: nothing is wrong with it (RFC 6750 section 3.1)
		}
		if challenge := w.Header().Get("WWW-Authenticate"); challenge != want {
			t.Errorf("%s: %d with the challenge %q, want %q", name, w.Code, challenge, want)
		}
	}

	r := httptest.NewRequest("GET", "/Users", nil)
	r.Header.Set("Authorization", "Bearer "+sign(mlDSA87, key, with(nil)))
	if p, err := guard.Authenticate(r); err != nil || p.Subject != "okta" || p.Tenant != "acme" || p.Scheme != "jwt" {
		t.Errorf("the caller is %+v, %v", p, err)
	}
}

// A setting that is missing, such as an environment variable nobody set,
// must not turn a check off
func TestJWTNeedsEverySetting(t *testing.T) {
	key := newKey(t, mldsa.MLDSA87()).PublicKey()
	for name, c := range map[string]struct {
		key              *mldsa.PublicKey
		audience, issuer string
	}{
		"key": {nil, audience, issuer}, "audience": {key, "", issuer}, "issuer": {key, audience, ""},
	} {
		if guard, err := JWT(c.key, c.audience, c.issuer); err == nil || guard != nil {
			t.Errorf("without %s: %v, %v", name, guard, err)
		}
	}
}

// The key says which of the three sizes a token has to be signed with
func TestEveryKeySize(t *testing.T) {
	for _, size := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key := newKey(t, size)
		guard, err := JWT(key.PublicKey(), audience, issuer)
		if err != nil {
			t.Fatal(err)
		}
		token, err := newToken(key, issuer, audience, "okta", "acme")
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/Users", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		if _, err := guard.Authenticate(r); err != nil {
			t.Errorf("%s: %v", size, err)
		}
		// Many proxies refuse a header line of more than 8 KB
		if n := len("Authorization: Bearer " + token); n > 8000 {
			t.Errorf("%s: a header line of %d characters", size, n)
		}
	}
}

// The signed messages of RFC 9964, appendix A.1, one of each size: what others
// sign is accepted here. They have the form of a JWT and are none, because
// what they sign is a sentence and no JSON; "go run . token" prints a JWT.
// Their key is the one with 32 zero bytes as its seed.
func TestTheSignaturesOfTheRFC(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9964-a1.txt")
	if err != nil {
		t.Fatal(err)
	}
	messages := strings.Fields(string(raw))
	sizes := []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}
	if len(messages) != len(sizes) {
		t.Fatalf("%d messages", len(messages))
	}
	for i, size := range sizes {
		key, err := mldsa.NewPrivateKey(size, make([]byte, mldsa.PrivateKeySize))
		if err != nil {
			t.Fatal(err)
		}
		method := jwt.GetSigningMethod(size.String())
		if method == nil {
			t.Fatalf("the jwt package does not know %s", size)
		}
		dot := strings.LastIndex(messages[i], ".")
		signature, err := base64.RawURLEncoding.DecodeString(messages[i][dot+1:])
		if err != nil {
			t.Fatal(err)
		}
		if err := method.Verify(messages[i][:dot], signature, key.PublicKey()); err != nil {
			t.Errorf("%s: %v", size, err)
		}
		if err := method.Verify(messages[i][:dot]+"x", signature, key.PublicKey()); err == nil {
			t.Errorf("%s: another text has the same signature", size)
		}
		other := newKey(t, sizes[(i+1)%len(sizes)])
		if _, err := method.Sign("text", other); !errors.Is(err, jwt.ErrInvalidKeyType) {
			t.Errorf("%s signs with a key of another size: %v", size, err)
		}
		if err := method.Verify("text", signature, other.PublicKey()); !errors.Is(err, jwt.ErrInvalidKeyType) {
			t.Errorf("%s verifies with a key of another size: %v", size, err)
		}
	}
}

// What "keys" writes is what "serve" and "token" read, and one pair
func TestKeyFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := writeKeys(); err != nil {
		t.Fatal(err)
	}
	private, err := readPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("public-key.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	public, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !private.PublicKey().Equal(public) || private.PublicKey().Parameters() != mldsa.MLDSA87() {
		t.Errorf("a pair of %s keys that do not belong together", private.PublicKey().Parameters())
	}
	if info, err := os.Stat("private-key.pem"); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the private key can be read by others: %v, %v", info.Mode(), err)
	}
	if err := writeKeys(); err == nil {
		t.Error("the keys are replaced without a word")
	}
}

func TestClientsFromTheEnvironment(t *testing.T) {
	const guid, secret = "11111111-2222-3333-4444-555555555555", "0123456789abcdef0123456789abcdef"
	for name, c := range map[string]struct {
		env  map[string]string
		want int // clients; 0 is an error
	}{
		"nothing":        {nil, 0},
		"a short secret": {map[string]string{"SCIM_CLIENT_SECRET": "demo"}, 0},
		"a secret":       {map[string]string{"SCIM_CLIENT_SECRET": secret}, 1},
		"no issuer":      {map[string]string{"ENTRA_ISSUER": "acme"}, 0},
		"both":           {map[string]string{"SCIM_CLIENT_SECRET": secret, "ENTRA_ISSUER": "https://login.microsoftonline.com/" + guid + "/v2.0", "ENTRA_AUDIENCE": "a", "ENTRA_AUTHORIZED_PARTY": "p"}, 2},
	} {
		clients, err := clientsFrom(func(name string) string { return c.env[name] })
		if len(clients) != c.want || (err == nil) != (c.want > 0) {
			t.Errorf("%s: %d clients, %v", name, len(clients), err)
		}
		for id, client := range clients {
			if err := client.check(); err != nil {
				t.Errorf("%s: %s: %v", name, id, err)
			}
		}
	}
}
