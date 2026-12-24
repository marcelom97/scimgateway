// Command jwt-auth guards a gateway with JWTs. jwt.go is the part to read.
//
//	go run . keys
//	go run . &
//	curl -H "Authorization: Bearer $(go run . token)" http://localhost:8080/scim/Users
//
// "keys" and "token" stand for your identity provider: it has a pair of keys,
// and signs a token that is good for an hour.
//
// The keys are ML-DSA-87, the largest size of the post-quantum signature
// ML-DSA. Its tokens have more than 6,000 characters, and many proxies refuse
// a header line of more than 8 KB: with more claims than these, ML-DSA-65 is
// the smaller choice.
package main

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

const (
	audience = "scim.example.com"
	issuer   = "https://login.example.com"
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
	key, err := readPublicKey()
	if err != nil {
		return err
	}
	guard, err := JWT(key, audience, issuer)
	if err != nil {
		return err
	}
	h, err := scimgateway.NewHandler(scimtest.NewMemoryBackend().Backend(), guard, scimgateway.Options{
		BaseURL: "http://localhost:8080/scim",
		Logger:  slog.Default(),
	})
	if err != nil {
		return err
	}
	slog.Info("serving SCIM", "url", "http://localhost:8080/scim")
	return (&http.Server{Addr: "localhost:8080", Handler: http.StripPrefix("/scim", h), ReadHeaderTimeout: 10 * time.Second}).ListenAndServe()
}

func printToken() error {
	key, err := readPrivateKey()
	if err != nil {
		return err
	}
	token, err := newToken(key)
	if err == nil {
		fmt.Println(token)
	}
	return err
}

func newToken(key *mldsa.PrivateKey) (string, error) {
	return jwt.NewWithClaims(mlDSA{key.PublicKey().Parameters()}, claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: "an identity provider", Issuer: issuer, Audience: jwt.ClaimStrings{audience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Scope: scope,
	}).SignedString(key)
}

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
	return readPEM[*mldsa.PrivateKey]("private-key.pem", x509.ParsePKCS8PrivateKey)
}

func readPublicKey() (*mldsa.PublicKey, error) {
	return readPEM[*mldsa.PublicKey]("public-key.pem", x509.ParsePKIXPublicKey)
}

func readPEM[K any](name string, parse func([]byte) (any, error)) (K, error) {
	var none K
	raw, err := os.ReadFile(name)
	if err != nil {
		return none, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return none, fmt.Errorf("%s is no PEM file", name)
	}
	parsed, err := parse(block.Bytes)
	if err != nil {
		return none, fmt.Errorf("%s: %w", name, err)
	}
	key, ok := parsed.(K)
	if !ok {
		return none, fmt.Errorf("%s holds a %T and no ML-DSA key", name, parsed)
	}
	return key, nil
}
