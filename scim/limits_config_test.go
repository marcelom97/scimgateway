package scim

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServerLimitsAreConfigurable(t *testing.T) {
	mock := newMockPlugin()
	for i := range 10 {
		mock.users[fmt.Sprint(i)] = &User{ID: fmt.Sprint(i), UserName: fmt.Sprintf("user%d", i)}
	}
	srv := NewServer("http://localhost", &mockPluginManager{plugin: mock})
	srv.SetLimits(Limits{MaxRequestBodyBytes: 100, MaxBulkOperations: 2, MaxBulkPayloadBytes: 5000, MaxResults: 5})

	do := func(method, target, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest(method, target, strings.NewReader(body)))
		return w
	}

	if w := do("POST", "/test/Users", `{"userName":"`+strings.Repeat("x", 200)+`"}`); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("body over MaxRequestBodyBytes: status %d, want 413", w.Code)
	}
	ops := `{"method":"DELETE","path":"/Users/1"}`
	if w := do("POST", "/test/Bulk", `{"schemas":["`+SchemaBulkRequest+`"],"Operations":[`+ops+`,`+ops+`,`+ops+`]}`); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("bulk over MaxBulkOperations: status %d, want 413", w.Code)
	}

	// The default count of 100 and an explicit 10 are both capped at MaxResults
	for _, target := range []string{"/test/Users", "/test/Users?count=10"} {
		var list ListResponse[map[string]any]
		if err := json.Unmarshal(do("GET", target, "").Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		if list.ItemsPerPage > 5 {
			t.Errorf("%s: itemsPerPage %d over MaxResults 5", target, list.ItemsPerPage)
		}
	}

	// ServiceProviderConfig advertises the configured limits
	var spc ServiceProviderConfig
	if err := json.Unmarshal(do("GET", "/test/ServiceProviderConfig", "").Body.Bytes(), &spc); err != nil {
		t.Fatal(err)
	}
	if spc.Bulk.MaxOperations != 2 || spc.Bulk.MaxPayloadSize != 5000 || spc.Filter.MaxResults != 5 {
		t.Errorf("ServiceProviderConfig advertises bulk %+v, filter %+v", spc.Bulk, spc.Filter)
	}
}

func TestZeroLimitsKeepTheDefaults(t *testing.T) {
	srv := NewServer("http://localhost", &mockPluginManager{plugin: newMockPlugin()})
	srv.SetLimits(Limits{})
	if srv.limits != DefaultLimits() {
		t.Errorf("limits = %+v, want the defaults %+v", srv.limits, DefaultLimits())
	}
}
