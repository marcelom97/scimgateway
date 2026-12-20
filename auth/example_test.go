package auth_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/marcelom97/scimgateway/auth"
)

// The middleware stores the caller that a PrincipalAuthenticator accepted in
// the request context; plugin calls receive that context
func ExampleFromContext() {
	handler := auth.Middleware(auth.NewBasicAuthenticator("provisioner", "pw"))(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller, _ := auth.FromContext(r.Context())
			fmt.Println(caller.Scheme, caller.Subject)
		}))

	req := httptest.NewRequest("GET", "/hr/Users", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("provisioner:pw")))
	handler.ServeHTTP(httptest.NewRecorder(), req)
	// Output: Basic provisioner
}
