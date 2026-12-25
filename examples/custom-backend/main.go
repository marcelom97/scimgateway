// Command custom-backend puts SCIM in front of an application that already
// has users, in a form of its own. employees.go is the part to read: it is
// what you would write.
//
//	export SCIM_TOKEN=$(openssl rand -hex 32)
//	go run . &
//	curl -H "Authorization: Bearer $SCIM_TOKEN" http://localhost:8080/scim/Users
package main

import (
	"log/slog"
	"net/http"
	"os"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
)

func main() {
	err := run()
	slog.Error("stopped", "error", err)
	os.Exit(1)
}

func run() error {
	employees := NewEmployees()
	scim, err := scimgateway.NewHandler(employees.Backend(), auth.Bearer(os.Getenv("SCIM_TOKEN")), scimgateway.Options{
		BaseURL: "http://localhost:8080/scim",
		Logger:  slog.Default(),
	})
	if err != nil {
		return err
	}
	mux := http.NewServeMux() // the application's own
	mux.Handle("/scim/", http.StripPrefix("/scim", scim))
	slog.Info("serving SCIM", "url", "http://localhost:8080/scim")
	return (&http.Server{Addr: "localhost:8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}).ListenAndServe()
}
