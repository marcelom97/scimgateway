package main

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/marcelom97/scimgateway/v2/scim"
)

const (
	tokenLifetime = time.Hour // Entra ID asks for one to six hours
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	assertionLife = 24 * time.Hour // the longest; one of Entra ID lives about an hour
)

// Client is one integration: one customer's identity provider. It proves who
// it is with a secret, or with a JWT that the provider signed. Keep clients in
// your database, and let customers make them in your settings.
//
// To change a secret, a customer makes a second client, and removes the first
// when the provider uses the second.
type Client struct {
	Tenant string

	// SecretHash is the SHA-256 of a secret that you made: 32 random bytes,
	// written as hex, because not every provider encodes other characters
	// as the header needs it. A password that a person chose needs a slow
	// hash, such as PBKDF2.
	SecretHash    [sha256.Size]byte
	SecretExpires time.Time

	Trust *Trust // nil for a client with a secret
}

// Trust says whose JWT is good in place of a secret (the format is that of
// RFC 7523 section 2.2). Entra ID calls this workload identity federation.
//
// Such a JWT is not made for this endpoint alone: it is good wherever the same
// three values are trusted, and until it expires, also a second time. So ask
// customers to register a workload identity for your service only, and keep
// request bodies out of the logs of your proxies. Entra ID gives each JWT an
// id, "uti". To take each only once, remember it until the JWT expires, in a
// store that all your servers share; try first whether Entra ID sends the same
// one again, which is not documented.
type Trust struct {
	Issuer          string // iss
	Audience        string // aud
	AuthorizedParty string // azp: the program that asked the provider for the JWT
	Keys            *KeySet
}

// check finds what is missing: without it a check would be off
func (t *Trust) check() error {
	if t.Issuer == "" || t.Audience == "" || t.AuthorizedParty == "" {
		return errors.New("its trust needs an issuer, an audience and an authorized party")
	}
	if t.Keys == nil || !strings.HasPrefix(t.Keys.URL, "https://") {
		return errors.New("its trust needs the https address of the provider's keys")
	}
	return nil
}

var entraIssuer = regexp.MustCompile(`^https://login\.microsoftonline\.com/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})/v2\.0$`)

// Entra is the trust in one customer's Entra ID, in Microsoft's public cloud.
// The portal shows the customer the three values, and the address of the keys.
// Do not ask for that address: this server fetches it, and a customer could
// name one inside your network. It follows from the issuer. Make the trust of
// a client once and keep it: it remembers the keys that it fetched.
func Entra(issuer, audience, authorizedParty string) (*Trust, error) {
	issuer = strings.ToLower(issuer)
	tenant := entraIssuer.FindStringSubmatch(issuer)
	if tenant == nil {
		return nil, fmt.Errorf("%q is no issuer of Entra ID: https://login.microsoftonline.com/<tenant id>/v2.0", issuer)
	}
	keys := &KeySet{URL: "https://login.microsoftonline.com/" + tenant[1] + "/discovery/v2.0/keys"}
	return &Trust{Issuer: issuer, Audience: audience, AuthorizedParty: authorizedParty, Keys: keys}, nil
}

type tokenEndpoint struct {
	key              *mldsa.PrivateKey
	issuer, audience string
	clients          map[string]Client
	logger           *slog.Logger
}

// NewTokenEndpoint gives access tokens to clients, with the grant
// client_credentials of OAuth 2.0 (RFC 6749 section 4.4). JWT accepts them. A
// token stays good until it expires, also when its client is removed.
//
// Limit the attempts in front of it, as for every login.
func NewTokenEndpoint(key *mldsa.PrivateKey, issuer, audience string, clients map[string]Client, logger *slog.Logger) (http.Handler, error) {
	if key == nil || issuer == "" || audience == "" || len(clients) == 0 || logger == nil {
		return nil, errors.New("token endpoint: a key, an issuer, an audience, a client and a logger are needed")
	}
	for id, c := range clients {
		if err := c.check(); err != nil {
			return nil, fmt.Errorf("token endpoint: client %q: %w", id, err)
		}
	}
	return &tokenEndpoint{key, issuer, audience, clients, logger}, nil
}

// check finds what is missing or too much: without it a check would be off
func (c Client) check() error {
	hasSecret := c.SecretHash != [sha256.Size]byte{}
	switch {
	case c.Tenant == "":
		return errors.New("it has no tenant")
	case hasSecret == (c.Trust != nil):
		return errors.New("it needs a secret or a trust, and not both")
	case c.Trust != nil:
		return c.Trust.check()
	case c.SecretHash == sha256.Sum256(nil):
		return errors.New("its secret is empty")
	case c.SecretExpires.IsZero():
		return errors.New("its secret never expires")
	}
	return nil
}

// failure is an error answer (RFC 6749 section 5.2). The section has no code
// for an outage: "temporarily_unavailable" is one of section 4.1.2.1.
type failure struct {
	status      int
	code        string
	description string
	cause       error // logged, not sent; never one that quotes the request
}

func (e *tokenEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		e.refuse(w, r, &failure{http.StatusMethodNotAllowed, "invalid_request", "Use POST", nil})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	id, client, fail := e.client(r)
	if fail != nil {
		e.refuse(w, r, fail)
		return
	}
	for _, s := range strings.Fields(r.PostForm.Get("scope")) {
		if s != scope {
			e.refuse(w, r, &failure{http.StatusBadRequest, "invalid_scope", "The only scope is " + scope, nil})
			return
		}
	}
	token, err := newToken(e.key, e.issuer, e.audience, id, client.Tenant)
	if err != nil {
		e.refuse(w, r, &failure{http.StatusInternalServerError, "server_error", "No token could be made", err})
		return
	}
	e.logger.InfoContext(r.Context(), "access token issued", "client", id, "tenant", client.Tenant)
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": int(tokenLifetime.Seconds()), "scope": scope})
}

// client returns who is asking. PostForm has the body alone: a secret in the
// URL would end up in logs, so it is not looked for there.
func (e *tokenEndpoint) client(r *http.Request) (string, Client, *failure) {
	invalid := func(description string) (string, Client, *failure) {
		return "", Client{}, &failure{http.StatusBadRequest, "invalid_request", description, nil}
	}
	// One answer for an unknown client and for a wrong secret. A 503 tells
	// that a client with a trust exists; its id is no secret.
	refused := func(cause error) (string, Client, *failure) {
		return "", Client{}, &failure{http.StatusUnauthorized, "invalid_client", "The client is unknown or its credentials are wrong", cause}
	}
	if err := r.ParseForm(); err != nil {
		return invalid("The body is not a form, or it is too large") // err can quote a secret
	}
	for _, values := range r.PostForm {
		if len(values) > 1 {
			return invalid("A parameter is there twice")
		}
	}
	switch r.PostForm.Get("grant_type") {
	case "client_credentials":
	case "":
		return invalid("grant_type is missing")
	default:
		return "", Client{}, &failure{http.StatusBadRequest, "unsupported_grant_type", "Use client_credentials", nil}
	}

	id, secret, assertion := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret"), r.PostForm.Get("client_assertion")
	user, password, inHeader := r.BasicAuth()
	if assertion != "" && (inHeader || secret != "") {
		return invalid("There is more than one kind of credentials")
	}
	if inHeader { // both are form-encoded within the header (RFC 6749 section 2.3.1)
		name, errName := url.QueryUnescape(user)
		pass, errPass := url.QueryUnescape(password)
		if errName != nil || errPass != nil {
			return refused(errors.New("the credentials in the header are not form-encoded")) // the errors quote them
		}
		// Entra ID can be set to send both, which RFC 6749 does not allow
		if id != "" && id != name || secret != "" && secret != pass {
			return invalid("The header and the body have different credentials")
		}
		id, secret = name, pass
	}

	c, known := e.clients[id]  // the zero Client of an unknown id has no way in
	who := "an unknown client" // not the id: some send their secret in its place
	if known {
		who = fmt.Sprintf("client %q", id)
	}
	if assertion != "" {
		if c.Trust == nil || r.PostForm.Get("client_assertion_type") != assertionType {
			return refused(fmt.Errorf("%s: it has no trust, or sent another type of assertion", who))
		}
		used, err := c.Trust.verify(r.Context(), assertion)
		switch {
		case errors.Is(err, scim.ErrUnavailable):
			return "", Client{}, &failure{http.StatusServiceUnavailable, "temporarily_unavailable", "The keys of the identity provider cannot be fetched", err}
		case err != nil:
			return refused(fmt.Errorf("%s: %w", who, err))
		}
		// The same id twice is an assertion that was used twice
		e.logger.InfoContext(r.Context(), "assertion accepted", "client", id, "assertion", used)
		return id, c, nil
	}
	hash := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(hash[:], c.SecretHash[:]) != 1 {
		return refused(fmt.Errorf("%s: a wrong secret", who))
	}
	if !time.Now().Before(c.SecretExpires) {
		return refused(fmt.Errorf("%s: its secret expired on %s", who, c.SecretExpires.Format(time.DateOnly)))
	}
	return id, c, nil
}

// verify checks a JWT that stands in place of a secret, and returns its id
func (t *Trust) verify(ctx context.Context, assertion string) (string, error) {
	if err := t.check(); err != nil {
		return "", err
	}
	var c struct {
		jwt.RegisteredClaims
		AuthorizedParty string `json:"azp"`
		TokenID         string `json:"uti"` // Entra ID has this and no jti
	}
	_, err := jwt.NewParser(
		// Which of these it is, is up to the key: each takes its own type alone
		jwt.WithValidMethods([]string{"RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(), // not in the future
		jwt.WithIssuer(t.Issuer),
		jwt.WithAudience(t.Audience),
		jwt.WithLeeway(30*time.Second),
	).ParseWithClaims(assertion, &c, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		return t.Keys.Key(ctx, kid)
	})
	if err != nil {
		return "", err
	}
	if c.AuthorizedParty != t.AuthorizedParty {
		return "", fmt.Errorf("the authorized party is %q", c.AuthorizedParty)
	}
	if c.IssuedAt == nil || c.ExpiresAt.Sub(c.IssuedAt.Time) > assertionLife {
		return "", errors.New("it is good for too long, or does not say since when")
	}
	return c.TokenID, nil
}

func (e *tokenEndpoint) refuse(w http.ResponseWriter, r *http.Request, f *failure) {
	e.logger.WarnContext(r.Context(), "no access token", "status", f.status, "error", f.code, "description", f.description, "cause", f.cause)
	switch f.status {
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
	case http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", "60")
	}
	w.WriteHeader(f.status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": f.code, "error_description": f.description})
}

// newToken signs an access token for a client (RFC 9068)
func newToken(key *mldsa.PrivateKey, issuer, audience, client, tenant string) (string, error) {
	now := time.Now()
	token := jwt.NewWithClaims(mlDSA{key.PublicKey().Parameters()}, claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ID: rand.Text(), Subject: client, Issuer: issuer, Audience: jwt.ClaimStrings{audience},
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(tokenLifetime)),
		},
		ClientID: client,
		Tenant:   tenant,
		Scope:    scope,
	})
	token.Header["typ"] = tokenType
	return token.SignedString(key)
}
