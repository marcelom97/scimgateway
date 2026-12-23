package scimgateway_test

import (
	"net/http"
	"testing"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/examples/sqlish"
	"github.com/marcelom97/scimgateway/v2/scim"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// The 39 request sequences that Microsoft Entra ID, Okta and OneLogin
// document, replayed against a gateway over each kind of backend: one where
// membership is part of the group, and one with a member store, whose group
// PATCH answers 204. They are v1.4.1's fixtures and v1.4.1's runner,
// unchanged. This is the evidence that v2 keeps v1's answers to real
// clients.
func TestClientFixtures(t *testing.T) {
	backends := map[string]func() scim.Backend{
		"memory":       func() scim.Backend { return scimtest.NewMemoryBackend().Backend() },
		"member store": func() scim.Backend { return sqlish.Open().For("acme") },
	}
	for name, backend := range backends {
		t.Run(name, func(t *testing.T) {
			scimtest.RunClientFixtures(t, func(t *testing.T) http.Handler {
				gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://scim.example.com"})
				if err != nil {
					t.Fatal(err)
				}
				if err := gw.Mount("hr", backend(), auth.None()); err != nil {
					t.Fatal(err)
				}
				return gw
			}, scimtest.ClientOptions{Prefix: "/hr"})
		})
	}
}
