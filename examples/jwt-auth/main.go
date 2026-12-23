// Command jwt-auth guards a gateway with JWTs. jwt.go is the part to read.
//
//	openssl genrsa -out private-key.pem 2048
//	openssl rsa -in private-key.pem -pubout -out public-key.pem
//	go run . &
//	curl -H "Authorization: Bearer $(go run . token)" http://localhost:8080/scim/Users
//
// "token" stands for your identity provider: it signs a token that is good
// for an hour.
package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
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
	do := serve
	if len(os.Args) == 2 && os.Args[1] == "token" {
		do = printToken
	}
	if err := do(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func serve() error {
	pem, err := os.ReadFile("public-key.pem")
	if err != nil {
		return err
	}
	key, err := jwt.ParseRSAPublicKeyFromPEM(pem)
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
	pem, err := os.ReadFile("private-key.pem")
	if err != nil {
		return err
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM(pem)
	if err != nil {
		return err
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: "an identity provider", Issuer: issuer, Audience: jwt.ClaimStrings{audience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Scope: scope,
	}).SignedString(key)
	if err == nil {
		fmt.Println(token)
	}
	return err
}
