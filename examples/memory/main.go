// Command memory serves SCIM from memory: to try the gateway, and to give an
// identity provider or a validator something to talk to. It forgets
// everything when it stops, and it keeps passwords in clear text.
//
//	export SCIM_TOKEN=$(openssl rand -hex 32)
//	go run . -url https://something.example.com &
//	curl -H "Authorization: Bearer $SCIM_TOKEN" http://localhost:8080/scim/Users
//
// -url is what clients call it, for instance the address of a tunnel. It is
// in every meta.location and $ref.
package main

import (
	"flag"
	"log/slog"
	"net/http"
	"os"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

func main() {
	addr := flag.String("addr", "localhost:8080", "address to listen on")
	url := flag.String("url", "http://localhost:8080", "address clients use")
	flag.Parse()
	handler, err := newHandler(*url, os.Getenv("SCIM_TOKEN"), slog.Default())
	if err == nil {
		slog.Info("serving SCIM", "url", *url+"/scim")
		server := &http.Server{Addr: *addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
		err = server.ListenAndServe()
	}
	slog.Error("stopped", "error", err)
	os.Exit(1)
}

func newHandler(url, token string, log *slog.Logger) (http.Handler, error) {
	backend := scimtest.NewMemoryBackend().Backend()
	h, err := scimgateway.NewHandler(backend, auth.Bearer(token), scimgateway.Options{BaseURL: url + "/scim", Logger: log})
	return http.StripPrefix("/scim", h), err
}
