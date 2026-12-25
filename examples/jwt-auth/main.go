// Command jwt-auth guards a gateway with OAuth 2.0, as Entra ID and Okta ask
// for it. An identity provider gets an access token from /oauth2/token, and
// sends it with every SCIM request.
//
//	go run . keys
//	export SCIM_CLIENT_SECRET=$(openssl rand -hex 32)
//	go run . &
//	curl -u "demo:$SCIM_CLIENT_SECRET" -d grant_type=client_credentials http://localhost:8080/oauth2/token
//	curl -H "Authorization: Bearer <the access_token>" http://localhost:8080/scim/Users
//
// jwt.go checks an access token. token.go hands them out, for a secret or for
// a JWT of the provider, whose keys keyset.go fetches. For workload identity
// federation with Entra ID, set three of the values that its portal shows:
// ENTRA_ISSUER, ENTRA_AUDIENCE and ENTRA_AUTHORIZED_PARTY; the client's id is
// "entra", and the scope, where the portal asks for one, "scim".
//
// The tokens are signed with ML-DSA-87, the largest size of the post-quantum
// signature ML-DSA. They have more than 6,000 characters, and many proxies
// refuse a header line of more than 8 KB: with more claims than these,
// ML-DSA-65 is the smaller choice. "go run . token" prints one to look at.
package main

import (
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

const (
	audience = "scim.example.com"          // this service
	issuer   = "https://login.example.com" // its token endpoint
	tenant   = "acme"                      // the one customer it has
)

func main() {
	do := map[string]func() error{"": serve, "keys": writeKeys, "token": printToken}[strings.Join(os.Args[1:], " ")]
	if do == nil {
		fmt.Fprintln(os.Stderr, "usage: jwt-auth [keys | token]")
		os.Exit(2)
	}
	if err := do(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func serve() error {
	key, err := readPrivateKey()
	if err != nil {
		return err
	}
	clients, err := clientsFrom(os.Getenv)
	if err != nil {
		return err
	}
	h, err := newHandler(key, clients)
	if err != nil {
		return err
	}
	slog.Info("serving SCIM", "url", "http://localhost:8080/scim", "tokens", "http://localhost:8080/oauth2/token")
	return (&http.Server{Addr: "localhost:8080", Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, ReadTimeout: 30 * time.Second}).ListenAndServe()
}

func newHandler(key *mldsa.PrivateKey, clients map[string]Client) (http.Handler, error) {
	endpoint, err := NewTokenEndpoint(key, issuer, audience, clients, slog.Default())
	if err != nil {
		return nil, err
	}
	guard, err := JWT(key.PublicKey(), audience, issuer)
	if err != nil {
		return nil, err
	}
	// The users are those of one tenant. MountPerCaller serves many.
	gateway, err := scimgateway.NewHandler(scimtest.NewMemoryBackend().Backend(), auth.ForTenant(tenant, guard), scimgateway.Options{
		BaseURL: "http://localhost:8080/scim",
		Logger:  slog.Default(),
	})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/oauth2/token", endpoint)
	mux.Handle("/scim/", http.StripPrefix("/scim", gateway))
	return mux, nil
}

// clientsFrom reads the clients from the environment. A service with
// customers has them in a database, each secret with the day it expires.
func clientsFrom(env func(string) string) (map[string]Client, error) {
	clients := map[string]Client{}
	if secret := env("SCIM_CLIENT_SECRET"); secret != "" {
		if len(secret) < 32 {
			return nil, errors.New("SCIM_CLIENT_SECRET is too short to be random: use openssl rand -hex 32")
		}
		clients["demo"] = Client{Tenant: tenant, SecretHash: sha256.Sum256([]byte(secret)), SecretExpires: time.Now().AddDate(1, 0, 0)}
	}
	if issuer := env("ENTRA_ISSUER"); issuer != "" {
		trust, err := Entra(issuer, env("ENTRA_AUDIENCE"), env("ENTRA_AUTHORIZED_PARTY"))
		if err != nil {
			return nil, err
		}
		clients["entra"] = Client{Tenant: tenant, Trust: trust}
	}
	if len(clients) == 0 {
		return nil, errors.New("no client: set SCIM_CLIENT_SECRET or ENTRA_ISSUER")
	}
	return clients, nil
}

func printToken() error {
	key, err := readPrivateKey()
	if err != nil {
		return err
	}
	token, err := newToken(key, issuer, audience, "demo", tenant)
	if err == nil {
		fmt.Println(token)
	}
	return err
}

// writeKeys makes the key that signs access tokens. The public half is for
// others who check them; this program does not read it.
func writeKeys() error {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	public, err := x509.MarshalPKIXPublicKey(key.PublicKey())
	if err != nil {
		return err
	}
	if err := writePEM("private-key.pem", "PRIVATE KEY", private); err != nil {
		return err
	}
	return writePEM("public-key.pem", "PUBLIC KEY", public)
}

// writePEM writes a file that only its owner can read, and replaces none
func writePEM(name, kind string, der []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: kind, Bytes: der}); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func readPrivateKey() (*mldsa.PrivateKey, error) {
	raw, err := os.ReadFile("private-key.pem")
	if err != nil {
		return nil, fmt.Errorf("%w; make one with: go run . keys", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("private-key.pem is no PEM file")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("private-key.pem: %w", err)
	}
	key, ok := parsed.(*mldsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private-key.pem holds a %T and no ML-DSA key", parsed)
	}
	return key, nil
}
