package test

import (
	"net/http"
	"testing"

	"github.com/marcelom97/scimgateway/internal/testutil"
	"github.com/marcelom97/scimgateway/scimtest"
)

// TestClientFixtures replays the requests Microsoft Entra ID, Okta and
// OneLogin document (see scimtest/clients) against the gateway with the
// in-memory plugin
func TestClientFixtures(t *testing.T) {
	scimtest.RunClientFixtures(t, func(t *testing.T) http.Handler {
		return newSecurityGateway(t, testutil.NewMemoryPlugin("c"), nil)
	}, scimtest.ClientOptions{Prefix: "/c"})
}
