package main

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/marcelom97/scimgateway/v2/scim"
)

// provider stands for an identity provider: it signs assertions, and
// publishes its keys at an address that only its own http.Client can reach
type provider struct {
	mu    sync.Mutex
	keys  []map[string]string
	down  bool
	asked int
	slow  time.Duration
	// what it answers in place of its keys
	status int
	body   string
	header http.Header
}

func (p *provider) RoundTrip(r *http.Request) (*http.Response, error) {
	if p.slow > 0 {
		select {
		case <-time.After(p.slow):
		case <-r.Context().Done():
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked++
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if p.down {
		return nil, errors.New("connection refused")
	}
	body, _ := json.Marshal(map[string]any{"keys": p.keys})
	if p.body != "" {
		body = []byte(p.body)
	}
	return &http.Response{StatusCode: max(p.status, 200), Header: p.header, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

func (p *provider) set(down bool, keys ...map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down, p.keys = down, keys
}

func (p *provider) keySet() *KeySet {
	return &KeySet{URL: "https://login.example.net/keys", Client: &http.Client{Transport: p}}
}

func rsaJWK(kid string, key *rsa.PublicKey) map[string]string {
	encode := base64.RawURLEncoding.EncodeToString
	return map[string]string{"kid": kid, "kty": "RSA", "use": "sig", "n": encode(key.N.Bytes()), "e": encode(big.NewInt(int64(key.E)).Bytes())}
}

func newRSA(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signed(t *testing.T, method jwt.SigningMethod, kid string, key any, c jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(method, c)
	if kid != "" {
		token.Header["kid"] = kid
	}
	s, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type answer struct {
	status int
	header http.Header
	body   map[string]any
}

func post(h http.Handler, form url.Values, set ...func(*http.Request)) answer {
	r := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, f := range set {
		f(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	out := answer{status: w.Code, header: w.Header()}
	_ = json.Unmarshal(w.Body.Bytes(), &out.body)
	return out
}

func basic(id, secret string) func(*http.Request) {
	return func(r *http.Request) { r.SetBasicAuth(id, secret) }
}

const theSecret = "a secret+with/odd%characters"

// newEndpoint has three clients: one with a secret, one whose secret has
// expired, and one that an identity provider vouches for
func newEndpoint(t *testing.T, p *provider, logs io.Writer) (http.Handler, *mldsa.PrivateKey) {
	t.Helper()
	key := newKey(t, mldsa.MLDSA87())
	h, err := NewTokenEndpoint(key, issuer, audience, map[string]Client{
		"okta":  {Tenant: "acme", SecretHash: sha256.Sum256([]byte(theSecret)), SecretExpires: time.Now().Add(time.Hour)},
		"old":   {Tenant: "acme", SecretHash: sha256.Sum256([]byte(theSecret)), SecretExpires: time.Now().Add(-time.Hour)},
		"entra": {Tenant: "globex", Trust: &Trust{Issuer: "https://login.example.net/t1/v2.0", Audience: "workload-app", AuthorizedParty: "provisioning-app", Keys: p.keySet()}},
		"other": {Tenant: "initech", Trust: &Trust{Issuer: "https://login.example.net/t2/v2.0", Audience: "workload-app", AuthorizedParty: "provisioning-app", Keys: p.keySet()}},
	}, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return h, key
}

func TestClientSecret(t *testing.T) {
	var logs bytes.Buffer
	h, key := newEndpoint(t, &provider{}, &logs)
	grant := url.Values{"grant_type": {"client_credentials"}}
	with := func(more url.Values) url.Values {
		out := maps.Clone(grant)
		maps.Copy(out, more)
		return out
	}
	inBody := with(url.Values{"client_id": {"okta"}, "client_secret": {theSecret}})
	encoded := basic(url.QueryEscape("okta"), url.QueryEscape(theSecret)) // RFC 6749 section 2.3.1
	for name, c := range map[string]struct {
		form   url.Values
		set    []func(*http.Request)
		status int
		error  string
	}{
		"in the header":             {grant, []func(*http.Request){encoded}, 200, ""},
		"in the body":               {inBody, nil, 200, ""},
		"with the scope":            {with(url.Values{"scope": {"scim"}}), []func(*http.Request){encoded}, 200, ""},
		"wrong secret":              {grant, []func(*http.Request){basic("okta", "x")}, 401, "invalid_client"},
		"empty secret":              {grant, []func(*http.Request){basic("okta", "")}, 401, "invalid_client"},
		"unknown client":            {grant, []func(*http.Request){basic("nobody", "x")}, 401, "invalid_client"},
		"expired secret":            {grant, []func(*http.Request){basic("old", url.QueryEscape(theSecret))}, 401, "invalid_client"},
		"a client without a secret": {grant, []func(*http.Request){basic("entra", "")}, 401, "invalid_client"},
		"no client":                 {grant, nil, 401, "invalid_client"},
		"in the query":              {grant, []func(*http.Request){func(r *http.Request) { r.URL.RawQuery = inBody.Encode() }}, 401, "invalid_client"},
		"in the header and in the body, as Entra ID can": {inBody, []func(*http.Request){encoded}, 200, ""},
		"two secrets":               {with(url.Values{"client_id": {"okta"}, "client_secret": {"x"}}), []func(*http.Request){encoded}, 400, "invalid_request"},
		"two clients":               {with(url.Values{"client_id": {"entra"}}), []func(*http.Request){encoded}, 400, "invalid_request"},
		"a secret and an assertion": {with(url.Values{"client_assertion": {"x.y.z"}}), []func(*http.Request){encoded}, 400, "invalid_request"},
		"not encoded":               {grant, []func(*http.Request){basic("okta", "S3cr3t%ZZtail")}, 401, "invalid_client"},
		"a broken form":             {grant, []func(*http.Request){func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("client_secret=S3cr3t%ZZtail")) }}, 400, "invalid_request"},
		"the secret as the id":      {with(url.Values{"client_id": {"swapped"}, "client_secret": {"okta"}}), nil, 401, "invalid_client"},
		"a wrong secret, logged":    {with(url.Values{"client_id": {"okta"}, "client_secret": {"S3cr3t-guess"}}), nil, 401, "invalid_client"},
		"twice":                     {with(url.Values{"client_id": {"okta", "okta"}, "client_secret": {theSecret}}), nil, 400, "invalid_request"},
		"no grant type":             {url.Values{}, []func(*http.Request){encoded}, 400, "invalid_request"},
		"another grant type":        {url.Values{"grant_type": {"password"}}, []func(*http.Request){encoded}, 400, "unsupported_grant_type"},
		"another scope":             {with(url.Values{"scope": {"scim admin"}}), []func(*http.Request){encoded}, 400, "invalid_scope"},
		"a huge body":               {with(url.Values{"x": {strings.Repeat("x", 1<<20)}}), []func(*http.Request){encoded}, 400, "invalid_request"},
		"JSON":                      {grant, []func(*http.Request){encoded, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }}, 400, "invalid_request"},
	} {
		got := post(h, c.form, c.set...)
		if code, _ := got.body["error"].(string); got.status != c.status || code != c.error {
			t.Errorf("%s: %d %v, want %d %s", name, got.status, got.body, c.status, c.error)
		}
		if got.header.Get("Pragma") != "no-cache" || got.header.Get("Cache-Control") != "no-store" || got.header.Get("Content-Type") != "application/json" {
			t.Errorf("%s: %v", name, got.header)
		}
		if (got.status == 401) != (got.header.Get("WWW-Authenticate") != "") {
			t.Errorf("%s: %d with the challenge %q", name, got.status, got.header.Get("WWW-Authenticate"))
		}
		if got.status != 200 && got.body["access_token"] != nil {
			t.Errorf("%s: %v", name, got.body)
		}
	}
	if a, b := post(h, grant, basic("okta", "x")), post(h, grant, basic("nobody", "x")); a.body["error_description"] != b.body["error_description"] {
		t.Error("the answer says which clients exist")
	}
	got := post(h, grant, encoded)
	for _, secret := range []string{"a secret", "swapped", url.QueryEscape(theSecret), "S3cr3t", "%ZZ", got.body["access_token"].(string)} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("%.20q is in the log", secret)
		}
	}
	if !strings.Contains(logs.String(), "more than one kind") {
		t.Error("the operator does not learn what was wrong with a request")
	}
	var c claims
	token, _, err := jwt.NewParser().ParseUnverified(got.body["access_token"].(string), &c)
	if err != nil || c.ExpiresAt.Sub(c.IssuedAt.Time) != time.Hour || c.ID == "" || c.ClientID != "okta" || token.Header["typ"] != "at+jwt" {
		t.Errorf("%+v, %v", c, err)
	}
	if got.body["token_type"] != "Bearer" || got.body["expires_in"] != float64(3600) {
		t.Errorf("%v", got.body)
	}
	guard, err := JWT(key.PublicKey(), audience, issuer)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/Users", nil)
	r.Header.Set("Authorization", "Bearer "+got.body["access_token"].(string))
	if p, err := guard.Authenticate(r); err != nil || p.Subject != "okta" || p.Tenant != "acme" {
		t.Errorf("the token is for %+v, %v", p, err)
	}

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/token?"+inBody.Encode(), nil))
	if w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Errorf("GET: %d %v", w.Code, w.Header())
	}
}

// What Entra ID sends with workload identity federation
func TestAssertion(t *testing.T) {
	var logs bytes.Buffer
	classical, stranger, quantum := newRSA(t, 2048), newRSA(t, 2048), newKey(t, mldsa.MLDSA65())
	p := &provider{}
	p.set(false, rsaJWK("rsa-1", &classical.PublicKey), map[string]string{"kid": "pq-1", "kty": "AKP", "alg": "ML-DSA-65", "pub": base64.RawURLEncoding.EncodeToString(quantum.PublicKey().Bytes())})
	h, _ := newEndpoint(t, p, &logs)
	der, err := x509.MarshalPKIXPublicKey(&classical.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	in := func(d time.Duration) int64 { return time.Now().Add(d).Unix() }
	with := func(changes jwt.MapClaims) jwt.MapClaims {
		c := jwt.MapClaims{"iss": "https://login.example.net/t1/v2.0", "aud": "workload-app", "azp": "provisioning-app", "uti": "id-of-the-assertion", "iat": in(0), "nbf": in(0), "exp": in(time.Hour)}
		maps.Copy(c, changes)
		maps.DeleteFunc(c, func(_ string, v any) bool { return v == nil })
		return c
	}
	good := signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(nil))
	const bearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	form := func(client, kind, assertion string) url.Values {
		return url.Values{"grant_type": {"client_credentials"}, "client_id": {client}, "client_assertion_type": {kind}, "client_assertion": {assertion}}
	}
	for name, c := range map[string]struct {
		form   url.Values
		status int
	}{
		"good":                      {form("entra", bearer, good), 200},
		"a post-quantum signature":  {form("entra", bearer, signed(t, mlDSA{mldsa.MLDSA65()}, "pq-1", quantum, with(nil))), 200},
		"another issuer":            {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(jwt.MapClaims{"iss": "https://login.example.net/t2/v2.0"}))), 401},
		"another customer's client": {form("other", bearer, good), 401},
		"a client with a secret":    {form("okta", bearer, good), 401},
		"unknown client":            {form("nobody", bearer, good), 401},
		"another audience":          {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(jwt.MapClaims{"aud": "another-app"}))), 401},
		"another authorized party":  {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(jwt.MapClaims{"azp": "another-app"}))), 401},
		"no authorized party":       {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(jwt.MapClaims{"azp": nil}))), 401},
		"expired":                   {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(jwt.MapClaims{"exp": in(-time.Hour)}))), 401},
		"never expires":             {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(jwt.MapClaims{"exp": nil}))), 401},
		"issued tomorrow":           {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(jwt.MapClaims{"iat": in(24 * time.Hour), "exp": in(25 * time.Hour)}))), 401},
		"of last month":             {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(jwt.MapClaims{"iat": in(-30 * 24 * time.Hour), "nbf": nil}))), 401},
		"good for years":            {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(jwt.MapClaims{"exp": in(9999 * time.Hour)}))), 401},
		"of no known age":           {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", classical, with(jwt.MapClaims{"iat": nil}))), 401},
		"another RSA algorithm":     {form("entra", bearer, signed(t, jwt.SigningMethodRS512, "rsa-1", classical, with(nil))), 401},
		"another key":               {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "rsa-1", stranger, with(nil))), 401},
		"the key of another type":   {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "pq-1", classical, with(nil))), 401},
		"no key id":                 {form("entra", bearer, signed(t, jwt.SigningMethodRS256, "", classical, with(nil))), 401},
		"no signature":              {form("entra", bearer, signed(t, jwt.SigningMethodNone, "rsa-1", jwt.UnsafeAllowNoneSignatureType, with(nil))), 401},
		"the public key as HMAC":    {form("entra", bearer, signed(t, jwt.SigningMethodHS256, "rsa-1", public, with(nil))), 401},
		"no JWT":                    {form("entra", bearer, "abc"), 401},
		"empty":                     {form("entra", bearer, ""), 401},
		"another type of assertion": {form("entra", "urn:ietf:params:oauth:client-assertion-type:saml2-bearer", good), 401},
		"beside a secret":           {url.Values{"grant_type": {"client_credentials"}, "client_id": {"entra"}, "client_assertion_type": {bearer}, "client_assertion": {good}, "client_secret": {"x"}}, 400},
	} {
		if got := post(h, c.form); got.status != c.status || (got.body["access_token"] != nil) != (c.status == 200) {
			t.Errorf("%s: %d %v, want %d", name, got.status, got.body, c.status)
		}
	}
	if strings.Contains(logs.String(), good) || strings.Contains(logs.String(), good[strings.LastIndex(good, "."):]) {
		t.Error("an assertion is in the log")
	}
	// What each was used for can be found by its id, also a second time
	if n := strings.Count(logs.String(), "assertion=id-of-the-assertion"); n < 2 {
		t.Errorf("%d accepted assertions are in the log with their id", n)
	}
	// A trust that did not come through NewTokenEndpoint turns no check off
	if _, err := (&Trust{Audience: "workload-app", AuthorizedParty: "provisioning-app", Keys: p.keySet()}).verify(context.Background(), good); err == nil {
		t.Error("a trust without an issuer trusts everybody")
	}
}

func TestKeySet(t *testing.T) {
	first, second := newRSA(t, 2048), newRSA(t, 2048)
	weak := rsaJWK("weak", &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 1023), E: 65537})
	huge := rsaJWK("huge", &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 100_000), E: 65537})
	exponent := rsaJWK("exponent", &rsa.PublicKey{N: first.N, E: 1<<33 + 1})
	odd := map[string]string{"kid": "two", "kty": "EC"} // a key this code cannot use
	synctest.Test(t, func(t *testing.T) {
		p := &provider{}
		encrypts := rsaJWK("enc", &first.PublicKey)
		encrypts["use"] = "enc"
		p.set(false, rsaJWK("one", &first.PublicKey), weak, huge, exponent, encrypts, map[string]string{"kid": "odd", "kty": "EC"}, map[string]string{"kid": "bad", "kty": "RSA", "n": "%", "e": "AQAB"})
		s := p.keySet()
		is := func(when, kid string, want *rsa.PublicKey, kind error) {
			t.Helper()
			got, err := s.Key(context.Background(), kid)
			switch key, _ := got.(*rsa.PublicKey); {
			case want != nil && (err != nil || !want.Equal(key)):
				t.Errorf("%s: %q is %v, %v", when, kid, got, err)
			case want == nil && (err == nil || got != nil || errors.Is(err, scim.ErrUnavailable) != (kind != nil)):
				t.Errorf("%s: %q is %v, %v", when, kid, got, err)
			}
		}
		is("first", "one", &first.PublicKey, nil)
		for range 5 {
			is("again", "one", &first.PublicKey, nil)
		}
		if p.asked != 1 {
			t.Errorf("asked %d times for a key it has", p.asked)
		}

		// Anybody can invent a key id: that is no reason to ask each time
		time.Sleep(2 * time.Minute)
		is("asked just now", "invented", nil, nil)
		for range 5 {
			is("not asked again", "invented", nil, scim.ErrUnavailable) // nobody knows
		}
		for _, kid := range []string{"weak", "huge", "exponent", "enc", "odd", "bad", ""} {
			time.Sleep(2 * time.Minute)
			is("no key to use", kid, nil, nil)
		}
		asked := p.asked

		// A new key is found when its first signature arrives
		p.set(false, rsaJWK("one", &first.PublicKey), rsaJWK("two", &second.PublicKey))
		time.Sleep(2 * time.Minute)
		is("rotated", "two", &second.PublicKey, nil)
		if p.asked != asked+1 {
			t.Errorf("asked %d times", p.asked-asked)
		}

		// The provider is down: what is known stays good, the rest is unknown
		p.set(true)
		time.Sleep(2 * time.Hour)
		is("down", "one", &first.PublicKey, nil)
		is("down", "three", nil, scim.ErrUnavailable)

		// A key that is withdrawn is not good for ever
		p.set(false, rsaJWK("two", &second.PublicKey))
		time.Sleep(2 * time.Hour)
		is("withdrawn", "one", nil, nil)
		is("withdrawn", "two", &second.PublicKey, nil)

		// Also when the provider now has only keys of another kind, or none
		for _, keys := range [][]map[string]string{{odd}, {}} {
			p.set(false, rsaJWK("two", &second.PublicKey))
			time.Sleep(2 * time.Hour)
			is("again", "two", &second.PublicKey, nil)
			p.set(false, keys...)
			time.Sleep(2 * time.Hour)
			is("of another kind", "two", nil, nil)
		}

		// What is no key set says nothing about the keys
		p.set(false, rsaJWK("two", &second.PublicKey))
		time.Sleep(2 * time.Hour)
		is("again", "two", &second.PublicKey, nil)
		for name, broken := range map[string]*provider{
			"an error": {status: 500, body: `{"keys":[]}`}, "no key set": {body: `{"error":"x"}`}, "a page": {body: "<html>"}, "too large": {body: `{"keys":[` + strings.Repeat(" ", 2<<20) + `]}`},
		} {
			p.status, p.body, p.header = broken.status, broken.body, broken.header
			time.Sleep(2 * time.Hour)
			is(name, "two", &second.PublicKey, nil)
		}
		p.asked, p.status, p.body, p.header = 0, 302, "x", http.Header{"Location": {"http://127.0.0.1/keys"}}
		time.Sleep(2 * time.Hour)
		is("a redirect", "two", &second.PublicKey, nil)
		if p.asked != 1 {
			t.Errorf("a redirect was followed: asked %d times", p.asked)
		}

		// But not for ever: nobody can withdraw a key while it is down
		time.Sleep(24 * time.Hour)
		is("down for a day", "two", nil, scim.ErrUnavailable)
	})
}

// Whoever uses a key that is known does not wait for a slow provider that
// somebody else's invented key id made us ask. This one runs in real time: a
// wait for a lock would stop the clock of synctest.
func TestAKnownKeyDoesNotWait(t *testing.T) {
	key := newRSA(t, 2048)
	p := &provider{}
	p.set(false, rsaJWK("one", &key.PublicKey))
	s := p.keySet()
	if _, err := s.Key(context.Background(), "one"); err != nil {
		t.Fatal(err)
	}
	p.slow, s.tried = time.Second, time.Time{}
	var other sync.WaitGroup
	other.Go(func() { _, _ = s.Key(context.Background(), "invented") })
	time.Sleep(50 * time.Millisecond) // the other one is asking by now
	before := time.Now()
	if _, err := s.Key(context.Background(), "one"); err != nil || time.Since(before) > 500*time.Millisecond {
		t.Errorf("waited %s, %v", time.Since(before), err)
	}
	other.Wait()
	if p.asked != 2 {
		t.Errorf("asked %d times: nobody else was asking", p.asked)
	}
}

func TestAProviderThatNeverAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &provider{slow: time.Hour}
		before := time.Now()
		if _, err := p.keySet().Key(context.Background(), "one"); !errors.Is(err, scim.ErrUnavailable) || time.Since(before) > 10*time.Second {
			t.Errorf("waited %s, %v", time.Since(before), err)
		}
	})
}

// The client that made the request goes away: the keys are fetched for all
func TestAKeySetIsFetchedForAll(t *testing.T) {
	key := newRSA(t, 2048)
	p := &provider{slow: 50 * time.Millisecond}
	p.set(false, rsaJWK("one", &key.PublicKey))
	s := p.keySet()
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() {
			if _, err := s.Key(gone, "one"); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	if p.asked != 1 {
		t.Errorf("asked %d times", p.asked)
	}
}

// "Try again" is the answer while the provider's keys cannot be fetched
func TestTheProviderIsDown(t *testing.T) {
	key := newRSA(t, 2048)
	p := &provider{down: true}
	h, _ := newEndpoint(t, p, io.Discard)
	assertion := signed(t, jwt.SigningMethodRS256, "rsa-1", key, jwt.MapClaims{"iss": "https://login.example.net/t1/v2.0", "aud": "workload-app", "azp": "provisioning-app", "exp": time.Now().Add(time.Hour).Unix()})
	got := post(h, url.Values{"grant_type": {"client_credentials"}, "client_id": {"entra"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}})
	if got.status != 503 || got.header.Get("Retry-After") == "" || strings.Contains(got.body["error_description"].(string), "refused") {
		t.Errorf("%d %v %v", got.status, got.header, got.body)
	}
}

// A setting that is missing turns no check off
func TestTheEndpointNeedsEverySetting(t *testing.T) {
	key := newKey(t, mldsa.MLDSA87())
	keys := (&provider{}).keySet()
	hash, later := sha256.Sum256([]byte(theSecret)), time.Now().Add(time.Hour)
	for name, c := range map[string]Client{
		"nothing":                  {},
		"no credentials":           {Tenant: "acme"},
		"no tenant":                {SecretHash: hash, SecretExpires: later},
		"a secret for ever":        {Tenant: "acme", SecretHash: hash},
		"an empty secret":          {Tenant: "acme", SecretHash: sha256.Sum256(nil), SecretExpires: later},
		"a secret and a trust":     {Tenant: "acme", SecretHash: hash, SecretExpires: later, Trust: &Trust{Issuer: "i", Audience: "a", AuthorizedParty: "p", Keys: keys}},
		"a trust, an empty secret": {Tenant: "acme", SecretHash: sha256.Sum256(nil), SecretExpires: later, Trust: &Trust{Issuer: "i", Audience: "a", AuthorizedParty: "p", Keys: keys}},
		"no issuer":                {Tenant: "acme", Trust: &Trust{Audience: "a", AuthorizedParty: "p", Keys: keys}},
		"no audience":              {Tenant: "acme", Trust: &Trust{Issuer: "i", AuthorizedParty: "p", Keys: keys}},
		"no authorized party":      {Tenant: "acme", Trust: &Trust{Issuer: "i", Audience: "a", Keys: keys}},
		"no keys":                  {Tenant: "acme", Trust: &Trust{Issuer: "i", Audience: "a", AuthorizedParty: "p"}},
		"keys over HTTP":           {Tenant: "acme", Trust: &Trust{Issuer: "i", Audience: "a", AuthorizedParty: "p", Keys: &KeySet{URL: "http://login.example.net/keys"}}},
	} {
		if h, err := NewTokenEndpoint(key, issuer, audience, map[string]Client{"c": c}, slog.Default()); err == nil || h != nil {
			t.Errorf("%s: %v, %v", name, h, err)
		}
	}
	fine := map[string]Client{"c": {Tenant: "acme", SecretHash: hash, SecretExpires: later}}
	for name, f := range map[string]func() (http.Handler, error){
		"key":      func() (http.Handler, error) { return NewTokenEndpoint(nil, issuer, audience, fine, slog.Default()) },
		"issuer":   func() (http.Handler, error) { return NewTokenEndpoint(key, "", audience, fine, slog.Default()) },
		"audience": func() (http.Handler, error) { return NewTokenEndpoint(key, issuer, "", fine, slog.Default()) },
		"clients":  func() (http.Handler, error) { return NewTokenEndpoint(key, issuer, audience, nil, slog.Default()) },
		"logger":   func() (http.Handler, error) { return NewTokenEndpoint(key, issuer, audience, fine, nil) },
	} {
		if h, err := f(); err == nil || h != nil {
			t.Errorf("without %s: %v, %v", name, h, err)
		}
	}
	const guid = "aaaaaaaa-2222-3333-4444-555555555555"
	for _, issuer := range []string{
		"", guid, "https://login.microsoftonline.com/common/v2.0", "https://login.microsoftonline.com/" + guid + "/v2.0/x", "https://login.microsoftonline.com/" + guid + "/v2.0\n",
		"https://login.microsoftonline.com.evil.example/" + guid + "/v2.0", "x https://login.microsoftonline.com/" + guid + "/v2.0", "http://login.microsoftonline.com/" + guid + "/v2.0", "https://sts.windows.net/" + guid + "/",
	} {
		if trust, err := Entra(issuer, "app", "provisioning"); err == nil {
			t.Errorf("the issuer %q: %+v", issuer, trust)
		}
	}
	for _, id := range []string{guid, strings.ToUpper(guid)} {
		trust, err := Entra("https://login.microsoftonline.com/"+id+"/v2.0", "app", "provisioning")
		if err != nil || trust.Issuer != "https://login.microsoftonline.com/"+guid+"/v2.0" || trust.Keys.URL != "https://login.microsoftonline.com/"+guid+"/discovery/v2.0/keys" || trust.Audience != "app" || trust.AuthorizedParty != "provisioning" {
			t.Errorf("%+v, %v", trust, err)
		}
	}
}

// From the secret to a user, over HTTP, with what "go run ." serves
func TestTheWholeWay(t *testing.T) {
	client := func(tenant string) Client {
		return Client{Tenant: tenant, SecretHash: sha256.Sum256([]byte(theSecret)), SecretExpires: time.Now().Add(time.Hour)}
	}
	h, err := newHandler(newKey(t, mldsa.MLDSA87()), map[string]Client{"ours": client(tenant), "theirs": client("another tenant")})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	do := func(path, kind, body string, set func(*http.Request)) (int, []byte) {
		t.Helper()
		r, err := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", kind)
		set(r)
		res, err := srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(res.Body)
		if err := errors.Join(err, res.Body.Close()); err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, raw
	}
	for id, want := range map[string]int{"ours": 201, "theirs": 403} {
		var token struct {
			AccessToken string `json:"access_token"`
		}
		_, raw := do("/oauth2/token", "application/x-www-form-urlencoded", "grant_type=client_credentials", basic(id, url.QueryEscape(theSecret)))
		if err := json.Unmarshal(raw, &token); err != nil || token.AccessToken == "" {
			t.Fatalf("%s: %s, %v", id, raw, err)
		}
		for bearer, want := range map[string]int{token.AccessToken: want, token.AccessToken + "x": 401} {
			status, raw := do("/scim/Users", "application/scim+json", `{"userName":"ann"}`, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+bearer) })
			if status != want {
				t.Errorf("%s creates a user: %d %s, want %d", id, status, raw, want)
			}
		}
	}
}
