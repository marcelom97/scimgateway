// Command postgres serves SCIM for two tenants from one PostgreSQL
// database. Both use the same URL; the token says whose users a request
// sees.
//
//	export DATABASE_URL='postgres://localhost/scim?sslmode=disable'
//	export ACME_TOKEN=$(openssl rand -hex 32) GLOBEX_TOKEN=$(openssl rand -hex 32)
//	go run .
//
// and then, with the same tokens,
//
//	curl -H "Authorization: Bearer $ACME_TOKEN" http://localhost:8080/scim/v2/Users
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scim"
)

func main() {
	if err := run(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	store, err := Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	// Real tokens come from a table of yours: write an auth.Func that looks
	// one up. A token that is empty, or the same for both, is an error here
	// and not an open door later.
	gw, err := newGateway(store,
		auth.Token{Value: os.Getenv("ACME_TOKEN"), Principal: auth.Principal{Subject: "acme's identity provider", Tenant: "acme"}},
		auth.Token{Value: os.Getenv("GLOBEX_TOKEN"), Principal: auth.Principal{Subject: "globex's identity provider", Tenant: "globex"}},
	)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/scim/", http.StripPrefix("/scim", gw))
	server := &http.Server{Addr: "localhost:8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}

	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServe() }()
	slog.Info("serving SCIM", "url", "http://localhost:8080/scim/v2")
	select {
	case err := <-failed:
		return err
	case <-ctx.Done(): // finish the requests that are running
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

// newGateway serves the tenants of a store under one URL. The token says
// which tenant a request is for.
func newGateway(store *Store, tokens ...auth.Token) (*scimgateway.Gateway, error) {
	gw, err := scimgateway.New(scimgateway.Options{
		BaseURL: "http://localhost:8080/scim", // what clients call it, behind your proxy
		Logger:  slog.Default(),
	})
	if err != nil {
		return nil, err
	}
	// The shape is what every tenant's backend can do: discovery is public
	// and must answer before it is known who asks
	shape := scim.ShapeOf(store.For(""))
	return gw, gw.MountPerCaller("v2", scimgateway.PerCaller{Shape: shape, Resolve: store.Resolve}, auth.Tokens(tokens...))
}
