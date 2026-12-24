package main

import (
	"context"
	"crypto/mldsa"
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
)

// Client is one integration: one customer's identity provider. It proves who
// it is with a secret, or with a JWT that the provider signed. Keep clients in
// your database, and let customers make them in your settings.
type Client struct {
	Tenant string

	// SecretHash is the SHA-256 of a secret that you made: 32 random bytes. A
	// password that a person chose needs a slow hash, such as PBKDF2.
	SecretHash    [sha256.Size]byte
	SecretExpires time.Time

	Trust *Trust // nil for a client with a secret
}

// Trust says whose JWT is good in place of a secret (RFC 7523 section 2.2).
// Entra ID calls this workload identity federation.
type Trust struct {
	Issuer          string // iss
	Audience        string // aud
	AuthorizedParty string // azp: the program that asked the provider for the JWT
	Keys            *KeySet
}

var guid = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

// Entra is the trust in one customer's Entra ID. The portal shows the
// customer the three values. Ask for the tenant's id and not for the address
// of its keys: this server fetches that address, and a customer could name
// one inside your network.
func Entra(tenantID, audience, authorizedParty string) (*Trust, error) {
	if !guid.MatchString(tenantID) {
		return nil, fmt.Errorf("%q is no tenant id of Entra ID", tenantID)
	}
	base := "https://login.microsoftonline.com/" + tenantID
	return &Trust{Issuer: base + "/v2.0", Audience: audience, AuthorizedParty: authorizedParty, Keys: &KeySet{URL: base + "/discovery/v2.0/keys"}}, nil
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
	if key == nil || issuer == "" || audience == "" || len(clients) == 0 {
		return nil, errors.New("token endpoint: a key, an issuer, an audience and a client are needed")
	}
	for id, c := range clients {
		if err := c.check(); err != nil {
			return nil, fmt.Errorf("token endpoint: client %q: %w", id, err)
		}
	}
	return &tokenEndpoint{key, issuer, audience, clients, logger}, nil
}

// check finds what is missing: without it a check would be off
func (c Client) check() error {
	t := c.Trust
	switch {
	case c.Tenant == "":
		return errors.New("it has no tenant")
	case t == nil && (c.SecretHash == [sha256.Size]byte{} || c.SecretHash == sha256.Sum256(nil)):
		return errors.New("it has no secret and no trust")
	case t == nil && c.SecretExpires.IsZero():
		return errors.New("its secret never expires")
	case t != nil && (t.Issuer == "" || t.Audience == "" || t.AuthorizedParty == ""):
		return errors.New("its trust needs an issuer, an audience and an authorized party")
	case t != nil && (t.Keys == nil || !strings.HasPrefix(t.Keys.URL, "https://")):
		return errors.New("its trust needs the https address of the provider's keys")
	}
	return nil
}

// failure is an error answer (RFC 6749 section 5.2)
type failure struct {
	status      int
	code        string
	description string
	cause       error // logged, not sent
}

func (e *tokenEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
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
	invalid := func(description string, cause error) (string, Client, *failure) {
		return "", Client{}, &failure{http.StatusBadRequest, "invalid_request", description, cause}
	}
	// One answer for an unknown client and for a wrong secret
	refused := func(cause error) (string, Client, *failure) {
		return "", Client{}, &failure{http.StatusUnauthorized, "invalid_client", "The client is unknown or its credentials are wrong", cause}
	}
	if err := r.ParseForm(); err != nil {
		return invalid("The body is not a form, or it is too large", err)
	}
	for name, values := range r.PostForm {
		if len(values) > 1 {
			return invalid("A parameter is there twice", fmt.Errorf("%d times %q", len(values), name))
		}
	}
	switch r.PostForm.Get("grant_type") {
	case "client_credentials":
	case "":
		return invalid("grant_type is missing", nil)
	default:
		return "", Client{}, &failure{http.StatusBadRequest, "unsupported_grant_type", "Use client_credentials", nil}
	}

	id, secret, assertion := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret"), r.PostForm.Get("client_assertion")
	user, password, inHeader := r.BasicAuth()
	if inHeader && (secret != "" || assertion != "") || secret != "" && assertion != "" {
		return invalid("There is more than one kind of credentials", nil)
	}
	if inHeader { // both are form-encoded within the header (RFC 6749 section 2.3.1)
		name, errName := url.QueryUnescape(user)
		pass, errPass := url.QueryUnescape(password)
		if err := errors.Join(errName, errPass); err != nil {
			return refused(err)
		}
		if id != "" && id != name {
			return invalid("client_id is not the client of the header", nil)
		}
		id, secret = name, pass
	}

	c := e.clients[id] // the zero Client of an unknown id has no way in
	if assertion != "" {
		if c.Trust == nil || r.PostForm.Get("client_assertion_type") != assertionType {
			return refused(fmt.Errorf("client %q has no trust, or sent another type of assertion", id))
		}
		switch err := c.Trust.verify(r.Context(), assertion); {
		case errors.Is(err, scim.ErrUnavailable):
			return "", Client{}, &failure{http.StatusServiceUnavailable, "temporarily_unavailable", "The keys of the identity provider cannot be fetched", err}
		case err != nil:
			return refused(fmt.Errorf("client %q: %w", id, err))
		}
		return id, c, nil
	}
	hash := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(hash[:], c.SecretHash[:]) != 1 {
		return refused(fmt.Errorf("client %q: unknown, or a wrong secret", id))
	}
	if !time.Now().Before(c.SecretExpires) {
		return refused(fmt.Errorf("client %q: its secret expired on %s", id, c.SecretExpires.Format(time.DateOnly)))
	}
	return id, c, nil
}

// verify checks a JWT that stands in place of a secret
func (t *Trust) verify(ctx context.Context, assertion string) error {
	var c struct {
		jwt.RegisteredClaims
		AuthorizedParty string `json:"azp"`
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
		return err
	}
	if c.AuthorizedParty != t.AuthorizedParty {
		return fmt.Errorf("the authorized party is %q", c.AuthorizedParty)
	}
	return nil
}

func (e *tokenEndpoint) refuse(w http.ResponseWriter, r *http.Request, f *failure) {
	e.logger.WarnContext(r.Context(), "no access token", "status", f.status, "error", f.code, "cause", f.cause)
	switch f.status {
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
	case http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", "60")
	}
	w.WriteHeader(f.status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": f.code, "error_description": f.description})
}

// newToken signs an access token for a client
func newToken(key *mldsa.PrivateKey, issuer, audience, client, tenant string) (string, error) {
	now := time.Now()
	return jwt.NewWithClaims(mlDSA{key.PublicKey().Parameters()}, claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: client, Issuer: issuer, Audience: jwt.ClaimStrings{audience},
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(tokenLifetime)),
		},
		Tenant: tenant,
		Scope:  scope,
	}).SignedString(key)
}
