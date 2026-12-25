// Command sqlite serves SCIM from a SQLite file.
//
//	export SCIM_TOKEN=$(openssl rand -hex 32)
//	go run . &
//	curl -H "Authorization: Bearer $SCIM_TOKEN" -H 'Content-Type: application/scim+json' \
//	  -d '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"bjensen"}' \
//	  http://localhost:8080/scim/v2/Users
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
)

func main() {
	if err := run(); err != nil {
		slog.Error("stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	store, err := Open("scim.db")
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	// Without a token NewHandler returns an error: there is no open server
	// by omission
	scim, err := scimgateway.NewHandler(store.Backend(), auth.Bearer(os.Getenv("SCIM_TOKEN")), scimgateway.Options{
		BaseURL: "http://localhost:8080/scim/v2", // what clients call it, behind your proxy
		Logger:  slog.Default(),
	})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/scim/v2/", http.StripPrefix("/scim/v2", scim))
	server := &http.Server{Addr: "localhost:8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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
