package scimgateway_test

import (
	"fmt"
	"net/http/httptest"
	"strings"

	"github.com/marcelom97/scimgateway"
	"github.com/marcelom97/scimgateway/auth"
	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/scimtest"
)

// A gateway with one plugin, protected by a bearer token, used as an
// http.Handler
func Example() {
	gw := scimgateway.New(&config.Config{
		Gateway: config.GatewayConfig{BaseURL: "https://scim.example.com"},
	})
	if err := gw.RegisterPluginWithAuth(scimtest.NewMemoryPlugin("hr"), auth.NewBearerAuthenticator("s3cret")); err != nil {
		panic(err)
	}
	if err := gw.Initialize(); err != nil {
		panic(err)
	}

	req := httptest.NewRequest("POST", "/hr/Users", strings.NewReader(`{"userName":"alice@example.com"}`))
	req.Header.Set("Authorization", "Bearer s3cret")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	fmt.Println(rec.Code, rec.Header().Get("Content-Type"))
	// Output: 201 application/scim+json
}
