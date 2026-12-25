package scimgateway_test

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	scimgateway "github.com/marcelom97/scimgateway/v2"
	"github.com/marcelom97/scimgateway/v2/auth"
	"github.com/marcelom97/scimgateway/v2/scimtest"
)

// The whole of an application: a gateway, one mounted backend with its
// authenticator, and the application's own http.Server. This is the "after"
// of the migration guide.
func Example() {
	gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com/scim"})
	if err != nil {
		log.Fatal(err)
	}
	// The authenticator is an argument of the call that makes the backend
	// reachable. nil is refused; auth.None() serves openly, on purpose.
	if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.Basic("admin", "secret")); err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              ":8443",
		Handler:           http.StripPrefix("/scim", gw),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	// srv.ListenAndServeTLS(...) in a real program; here, two requests:
	request := func(authorize bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/scim/hr/Users", strings.NewReader(`{"userName":"bjensen@example.com"}`))
		if authorize {
			r.SetBasicAuth("admin", "secret")
		}
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, r)
		return w
	}
	fmt.Println(request(false).Code, request(false).Header().Get("WWW-Authenticate"))
	created := request(true)
	fmt.Println(created.Code, created.Header().Get("ETag"), strings.HasPrefix(created.Header().Get("Location"), "https://id.example.com/scim/hr/Users/"))
	// Output:
	// 401 Basic realm="scim"
	// 201 W/"1" true
}
