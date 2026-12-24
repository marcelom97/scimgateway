package scimgateway_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// What follows shows that an authenticator somebody else writes can do what
// identity providers and the OAuth documents ask of a resource server.

func challenges(r reply) []string { return r.Header().Values("WWW-Authenticate") }

func guarded(t *testing.T, logs *bytes.Buffer, a auth.Authenticator) http.Handler {
	t.Helper()
	gw := newGateway(t, logs)
	if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), a); err != nil {
		t.Fatal(err)
	}
	return gw
}

func failsWith(err error) auth.Authenticator {
	return auth.Func([]auth.Scheme{{Type: "oauth2", Name: "x", Challenge: `Bearer realm="hr"`}}, func(*http.Request) (auth.Principal, error) { return auth.Principal{}, err })
}

// Whoever is not authenticated learns nothing from an error: not that a
// tenant does not exist, and not what the authenticator looked for.
func TestWhatAnAuthenticatorsErrorAnswers(t *testing.T) {
	const secret = "tenant-acme-7"
	for name, c := range map[string]struct {
		err    error
		status int
		sent   bool // the detail reaches the client
	}{
		"any error":                      {errors.New(secret), 401, false},
		"a store's not found":            {scim.Errorf(scim.ErrNotFound, "no %s", secret), 401, false},
		"a store's conflict":             {scim.Errorf(scim.ErrUniqueness, "two of %s", secret), 401, false},
		"a store's bad value":            {scim.Errorf(scim.ErrInvalidValue, "odd %s", secret), 401, false},
		"not found, without a detail":    {scim.ErrNotFound, 401, false},
		"forbidden":                      {auth.ErrForbidden, 403, false},
		"forbidden, with a detail":       {scim.Errorf(auth.ErrForbidden, "%s is suspended", secret), 403, true},
		"keys cannot be fetched":         {scim.ErrUnavailable, 503, false},
		"keys cannot be fetched, joined": {errors.Join(auth.ErrUnauthenticated, scim.ErrUnavailable), 503, false},
		"too many attempts":              {&scim.Error{Kind: scim.ErrRateLimited, RetryAfter: 7 * time.Second}, 429, false},
		"a refusal":                      {&auth.Refusal{Cause: errors.New(secret)}, 401, false},
		"a refusal because of an outage": {&auth.Refusal{Cause: scim.Errorf(scim.ErrUnavailable, secret)}, 401, false}, // what the author says counts
		"a refusal that forbids":         {&auth.Refusal{Kind: auth.ErrForbidden, Cause: errors.New(secret)}, 403, false},
		"a refusal that cannot check":    {&auth.Refusal{Kind: scim.ErrUnavailable, Cause: errors.New(secret)}, 503, false},
		"a refusal of too many attempts": {&auth.Refusal{Kind: scim.ErrRateLimited, Header: http.Header{"retry-after": {"7"}}}, 429, false},
		"a refusal that says when":       {&auth.Refusal{Kind: scim.RetryAfter(scim.ErrRateLimited, 7*time.Second, errors.New(secret))}, 429, false},
		"a refusal of any other kind":    {&auth.Refusal{Kind: scim.Errorf(scim.ErrNotFound, "no %s", secret), Cause: errors.New(secret)}, 401, false},
		// The outer kind is not the author's last word when a store's error is in it
		"forbidden, and a store's not found":   {fmt.Errorf("%w: %w", auth.ErrForbidden, scim.Errorf(scim.ErrNotFound, "no %s", secret)), 401, false},
		"unavailable, and a store's not found": {fmt.Errorf("%w: %w", scim.ErrUnavailable, scim.Errorf(scim.ErrNotFound, "no %s", secret)), 401, false},
	} {
		for wrapper, a := range map[string]auth.Authenticator{"": failsWith(c.err), " in AnyOf": auth.AnyOf(failsWith(c.err), auth.Bearer("t")), " last in AnyOf": auth.AnyOf(auth.Bearer("t"), failsWith(c.err))} {
			var logs bytes.Buffer
			got := call(guarded(t, &logs, a), "GET", "/hr/Users", "", bearer("wrong"))
			if got.Code != c.status || strings.Contains(got.Body.String(), secret) != c.sent {
				t.Errorf("%s%s: %d %s, want %d", name, wrapper, got.Code, got.Body, c.status)
			}
			if (got.Code == 401) != (len(challenges(got)) > 0) {
				t.Errorf("%s%s: %d with the challenges %q", name, wrapper, got.Code, challenges(got))
			}
			if c.status != 401 && c.status != 403 {
				if c.status == 429 && got.Header().Get("Retry-After") != "7" {
					t.Errorf("%s%s: Retry-After %q", name, wrapper, got.Header().Get("Retry-After"))
				}
				continue
			}
			if strings.Contains(c.err.Error(), secret) && !strings.Contains(logs.String(), secret) {
				t.Errorf("%s%s: the operator does not learn why: %s", name, wrapper, logs.String())
			}
		}
	}
}

// Of several authenticators, one that forbids has the last word, then one
// that could not check, then one that has seen too much. What one of them
// calls wrong credentials is none of these, whatever else is in its error.
func TestWhichErrorOfAnyOfWins(t *testing.T) {
	wrong := fmt.Errorf("%w: tenant check: %w", auth.ErrUnauthenticated, auth.ErrForbidden)
	for name, c := range map[string]struct {
		a, b   error
		status int
	}{
		"forbidden and down":     {auth.ErrForbidden, scim.ErrUnavailable, 403},
		"forbidden and too many": {auth.ErrForbidden, scim.ErrRateLimited, 403},
		"down and too many":      {scim.ErrUnavailable, scim.ErrRateLimited, 503},
		"wrong and down":         {wrong, scim.ErrUnavailable, 503},
		"wrong and too many":     {wrong, scim.ErrRateLimited, 429},
		"wrong alone":            {wrong, wrong, 401},
	} {
		for _, pair := range [][2]error{{c.a, c.b}, {c.b, c.a}} {
			if got := call(guarded(t, nil, auth.AnyOf(failsWith(pair[0]), failsWith(pair[1]))), "GET", "/hr/Users", ""); got.Code != c.status {
				t.Errorf("%s: %d, want %d", name, got.Code, c.status)
			}
		}
	}
}

// RFC 6750 section 3: a request without a token is told how to
// authenticate and no more; one with a token is told what is wrong with it
func TestBearerErrors(t *testing.T) {
	const plain, wrong = `Bearer realm="scim"`, `Bearer realm="scim", error="invalid_token"`
	for name, c := range map[string]struct {
		a     auth.Authenticator
		token string
		want  []string
	}{
		"no token":                    {auth.Bearer("t"), "", []string{plain}},
		"a wrong token":               {auth.Bearer("t"), "x", []string{wrong}},
		"beside Basic, no token":      {auth.AnyOf(auth.Basic("u", "p"), auth.Bearer("t")), "", []string{`Basic realm="scim"`, plain}},
		"beside Basic, a wrong token": {auth.AnyOf(auth.Basic("u", "p"), auth.Bearer("t")), "x", []string{`Basic realm="scim"`, wrong}},
		"two of a kind, no token":     {auth.AnyOf(auth.Bearer("a"), auth.Bearer("b")), "", []string{plain}},
		"two of a kind, a wrong one":  {auth.AnyOf(auth.Bearer("a"), auth.AnyOf(auth.Bearer("b"))), "x", []string{wrong}},
	} {
		var set []func(*http.Request)
		if c.token != "" {
			set = append(set, bearer(c.token))
		}
		if got := call(guarded(t, nil, c.a), "GET", "/hr/Users", "", set...); got.Code != 401 || !slices.Equal(challenges(got), c.want) {
			t.Errorf("%s: %d %q, want %q", name, got.Code, challenges(got), c.want)
		}
	}
	// 403 with the scope that is missing (section 3.1)
	scope := `Bearer realm="hr", error="insufficient_scope", scope="scim"`
	got := call(guarded(t, nil, failsWith(&auth.Refusal{Kind: auth.ErrForbidden, Challenges: []string{scope}})), "GET", "/hr/Users", "")
	if got.Code != 403 || !slices.Equal(challenges(got), []string{scope}) {
		t.Errorf("a missing scope: %d %q", got.Code, challenges(got))
	}
	// a refusal that says nothing of its own has the challenge of Schemes
	got = call(guarded(t, nil, failsWith(&auth.Refusal{Header: http.Header{"X-Why": {"because"}}})), "GET", "/hr/Users", "")
	if got.Code != 401 || !slices.Equal(challenges(got), []string{`Bearer realm="hr"`}) || got.Header().Get("X-Why") != "because" {
		t.Errorf("no challenge of its own: %d %v", got.Code, got.Header())
	}
}

func segment(v any) string {
	b, ok := v.([]byte)
	if !ok {
		b, _ = json.Marshal(v)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// DPoP (RFC 9449): a token that is worth nothing without the client's key.
// The authenticator needs the method, the URL the client called, the token
// and two headers, and has to hand out a nonce.
func TestADPoPAuthenticator(t *testing.T) {
	const base, nonce = "https://id.example.com/scim", "nonce-1"
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	hash := func(token string) string { h := sha256.Sum256([]byte(token)); return segment(h[:]) }
	guard := auth.Func([]auth.Scheme{{Type: "oauth2", Name: "DPoP", Challenge: `DPoP algs="ML-DSA-44"`}}, func(r *http.Request) (auth.Principal, error) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "DPoP") {
			return auth.Principal{}, auth.ErrUnauthenticated
		}
		refuse := func(code string) (auth.Principal, error) {
			return auth.Principal{}, &auth.Refusal{Challenges: []string{`DPoP algs="ML-DSA-44", error="` + code + `"`}, Header: http.Header{"Dpop-Nonce": {nonce}}, Cause: errors.New(code)}
		}
		parts := strings.Split(r.Header.Get("DPoP"), ".")
		if len(parts) != 3 {
			return refuse("invalid_dpop_proof")
		}
		signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
		if mldsa.Verify(key.PublicKey(), []byte(parts[0]+"."+parts[1]), signature, nil) != nil {
			return refuse("invalid_dpop_proof")
		}
		var proof struct{ Htm, Htu, Ath, Nonce string }
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		if json.Unmarshal(payload, &proof) != nil || proof.Htm != r.Method || proof.Htu != base+r.URL.EscapedPath() || proof.Ath != hash(token) {
			return refuse("invalid_dpop_proof")
		}
		if proof.Nonce != nonce {
			return refuse("use_dpop_nonce")
		}
		return auth.Principal{Subject: token, Scheme: "dpop"}, nil
	})
	h := guarded(t, nil, guard)
	proof := func(method, url, token, nonce string) func(*http.Request) {
		signed := segment(map[string]any{"typ": "dpop+jwt", "alg": "ML-DSA-44"}) + "." + segment(map[string]any{"htm": method, "htu": url, "ath": hash(token), "nonce": nonce})
		signature, err := key.Sign(nil, []byte(signed), nil)
		if err != nil {
			t.Fatal(err)
		}
		return func(r *http.Request) {
			r.Header.Set("Authorization", "DPoP a-token")
			r.Header.Set("DPoP", signed+"."+segment(signature))
		}
	}
	const url = base + "/hr/Users/a%2Fb"
	first := call(h, "GET", "/hr/Users/a%2Fb?attributes=userName", "", proof("GET", url, "a-token", ""))
	if first.Code != 401 || first.Header().Get("DPoP-Nonce") != nonce || !slices.Equal(challenges(first), []string{`DPoP algs="ML-DSA-44", error="use_dpop_nonce"`}) {
		t.Fatalf("no nonce yet: %d %v", first.Code, first.Header())
	}
	if got := call(h, "GET", "/hr/Users/a%2Fb?attributes=userName", "", proof("GET", url, "a-token", first.Header().Get("DPoP-Nonce"))); got.Code != 404 {
		t.Errorf("a good proof: %d %s", got.Code, got.Body)
	}
	for name, set := range map[string]func(*http.Request){
		"for another method": proof("DELETE", url, "a-token", nonce), "for another URL": proof("GET", base+"/hr/Users/b", "a-token", nonce),
		"for another token": proof("GET", url, "other", nonce), "none": func(r *http.Request) { r.Header.Set("Authorization", "DPoP a-token") },
	} {
		if got := call(h, "GET", "/hr/Users/a%2Fb", "", set); got.Code != 401 || !strings.Contains(strings.Join(challenges(got), ""), "invalid_dpop_proof") {
			t.Errorf("a proof %s: %d %q", name, got.Code, challenges(got))
		}
	}
}

// Mutual TLS (RFC 8705): the token names the certificate of the client
func TestATokenBoundToACertificate(t *testing.T) {
	certificate := func(name string) tls.Certificate {
		key, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(nil, template, template, key.PublicKey(), key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	idp, thief := certificate("idp"), certificate("thief")
	bound := sha256.Sum256(idp.Certificate[0])
	guard := auth.Func(nil, func(r *http.Request) (auth.Principal, error) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || sha256.Sum256(r.TLS.PeerCertificates[0].Raw) != bound {
			return auth.Principal{}, &auth.Refusal{Challenges: []string{`Bearer error="invalid_token"`}}
		}
		return auth.Principal{Subject: r.TLS.PeerCertificates[0].Subject.CommonName}, nil
	})
	srv := httptest.NewUnstartedServer(guarded(t, nil, guard))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	for name, c := range map[string]struct {
		certs  []tls.Certificate
		status int
	}{"its own": {[]tls.Certificate{idp}, 200}, "another": {[]tls.Certificate{thief}, 401}, "none": {nil, 401}} {
		transport := srv.Client().Transport.(*http.Transport).Clone()
		transport.TLSClientConfig.Certificates = c.certs
		res, err := (&http.Client{Transport: transport}).Get(srv.URL + "/hr/Users")
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		transport.CloseIdleConnections()
		if res.StatusCode != c.status {
			t.Errorf("with certificate %s: %d, want %d", name, res.StatusCode, c.status)
		}
	}
}

// A signature over the request (RFC 9421) covers the body through its
// digest: the authenticator reads the body and puts it back
func TestAnAuthenticatorThatReadsTheBody(t *testing.T) {
	mac := func(method, path string, body []byte) string {
		h := hmac.New(sha256.New, []byte("a shared key"))
		_, _ = io.WriteString(h, method+"\n"+path+"\n")
		_, _ = h.Write(body)
		return segment(h.Sum(nil))
	}
	guard := auth.Func(nil, func(r *http.Request) (auth.Principal, error) {
		body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
		if err != nil {
			return auth.Principal{}, err
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if !hmac.Equal([]byte(r.Header.Get("Signature")), []byte(mac(r.Method, r.URL.Path, body))) {
			return auth.Principal{}, auth.ErrUnauthenticated
		}
		return auth.Principal{}, nil
	})
	h := guarded(t, nil, guard)
	signed := func(body string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Signature", mac(r.Method, r.URL.Path, []byte(body))) }
	}
	const body = `{"userName":"ann"}`
	if got := call(h, "POST", "/hr/Users", body, signed(body)); got.Code != 201 || got.body["userName"] != "ann" {
		t.Errorf("signed: %d %s", got.Code, got.Body)
	}
	if got := call(h, "POST", "/hr/Users", `{"userName":"eve"}`, signed(body)); got.Code != 401 {
		t.Errorf("another body: %d", got.Code)
	}
	if got := call(h, "POST", "/hr/Users", `{"userName":"`+strings.Repeat("a", 1<<20)+`"}`, signed(body)); got.Code != 401 {
		t.Errorf("a body over the authenticator's limit: %d", got.Code)
	}
}

// authenticationSchemes says where a scheme is described (RFC 7643 section 5)
func TestSchemesSayWhereTheyAreDescribed(t *testing.T) {
	h := guarded(t, nil, auth.Func([]auth.Scheme{
		{Type: "oauth2", Name: "OAuth 2.0", Description: "Client credentials", SpecURI: "https://www.rfc-editor.org/info/rfc6749", DocumentationURI: "https://example.com/docs"},
		{Type: "httpbasic", Name: "Basic"},
	}, func(*http.Request) (auth.Principal, error) { return auth.Principal{}, nil }))
	schemes := call(h, "GET", "/hr/ServiceProviderConfig", "").body["authenticationSchemes"].([]any)
	first, second := schemes[0].(map[string]any), schemes[1].(map[string]any)
	if first["specUri"] != "https://www.rfc-editor.org/info/rfc6749" || first["documentationUri"] != "https://example.com/docs" {
		t.Errorf("%v", first)
	}
	for _, name := range []string{"specUri", "documentationUri"} {
		if v, ok := second[name]; ok {
			t.Errorf("%s is %v, and nobody gave one", name, v)
		}
	}
}

// Beside another authenticator a refusal keeps its headers, and one refusal
// may serve every request: no response writes into it.
func TestARefusalIsShared(t *testing.T) {
	spare := func(value string) []string { return append(make([]string, 0, 4), value) }
	values, own := spare(`Extra realm="x"`), spare(`DPoP error="use_dpop_nonce"`)
	shared := &auth.Refusal{Challenges: own, Header: http.Header{"DPoP-Nonce": {"n"}, "Www-Authenticate": values}}
	silent := &auth.Refusal{Challenges: spare("")[:0]}
	for name, a := range map[string]auth.Authenticator{"alone": failsWith(shared), "in AnyOf": auth.AnyOf(auth.Bearer("t"), failsWith(shared))} {
		got := call(guarded(t, nil, a), "GET", "/hr/Users", "")
		if got.Code != 401 || got.Header().Get("DPoP-Nonce") != "n" || !slices.Contains(challenges(got), `DPoP error="use_dpop_nonce"`) || !slices.Contains(challenges(got), `Extra realm="x"`) {
			t.Errorf("%s: %d %v", name, got.Code, got.Header())
		}
	}
	if got := call(guarded(t, nil, failsWith(silent)), "GET", "/hr/Users", ""); got.Code != 401 || !slices.Equal(challenges(got), []string{`Bearer realm="hr"`}) {
		t.Errorf("without challenges of its own: %d %q", got.Code, challenges(got))
	}
	for name, left := range map[string][]string{"Header": values[:4], "Challenges": own[:4]} {
		if left[1] != "" {
			t.Errorf("a response wrote %q into %s", left[1], name)
		}
	}
	if left := silent.Challenges[:4]; left[0] != "" || len(shared.Header) != 2 {
		t.Errorf("a response wrote %q into the refusal", left[0])
	}
}

// Header names have no case: two spellings are one header, and lose nothing.
// The headers of the body are the gateway's, which writes it.
func TestHeadersOfARefusal(t *testing.T) {
	one := &auth.Refusal{Header: http.Header{"DPoP-Nonce": {"a"}, "Content-Length": {"3"}, "content-type": {"text/html"}, "Transfer-Encoding": {"x"}}}
	two := &auth.Refusal{Header: http.Header{"Dpop-Nonce": {"b"}}}
	both := &auth.Refusal{Header: http.Header{"DPoP-Nonce": {"a"}, "Dpop-Nonce": {"b"}}}
	for name, a := range map[string]auth.Authenticator{"in AnyOf": auth.AnyOf(failsWith(one), failsWith(two)), "alone": failsWith(both)} {
		for range 20 { // the order of a map is random
			got := call(guarded(t, nil, a), "GET", "/hr/Users", "")
			nonces := slices.Sorted(slices.Values(got.Header().Values("DPoP-Nonce")))
			if !slices.Equal(nonces, []string{"a", "b"}) || got.Header().Get("Content-Length") != "" || got.Header().Get("Transfer-Encoding") != "" || got.Header().Get("Content-Type") != "application/scim+json" {
				t.Fatalf("%s: %v", name, got.Header())
			}
		}
	}
	// Once, also when the kind says it too
	late := &auth.Refusal{Kind: scim.RetryAfter(scim.ErrUnavailable, time.Minute, nil), Header: http.Header{"Retry-After": {"5"}}}
	if got := call(guarded(t, nil, failsWith(late)), "GET", "/hr/Users", ""); got.Code != 503 || !slices.Equal(got.Header().Values("Retry-After"), []string{"5"}) {
		t.Errorf("%d, Retry-After %q", got.Code, got.Header().Values("Retry-After"))
	}
}
