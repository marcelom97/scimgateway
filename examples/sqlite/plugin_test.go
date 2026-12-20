package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/marcelom97/scimgateway"
	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/plugin"
	"github.com/marcelom97/scimgateway/scimtest"
)

func sqliteGateway(t *testing.T) http.Handler {
	t.Helper()
	plugin, err := NewSQLitePlugin("db", filepath.Join(t.TempDir(), "scim.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { plugin.Close() })

	gw := scimgateway.New(&config.Config{
		Gateway: config.GatewayConfig{BaseURL: "http://localhost"},
		Plugins: []config.PluginConfig{{Name: "db"}},
	})
	gw.RegisterPlugin(plugin)
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	h, err := gw.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// post sends n POST requests at once and returns their status codes
func post(h http.Handler, path string, bodies []string) []int {
	codes := make([]int, len(bodies))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, body := range bodies {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("POST", path, strings.NewReader(body)))
			codes[i] = rec.Code
		}()
	}
	close(start)
	wg.Wait()
	return codes
}

// Concurrent writes failed with SQLITE_BUSY ("database is locked"), which
// the plugin answered with 500
func TestSQLiteConcurrentWritesSucceed(t *testing.T) {
	h := sqliteGateway(t)
	var bodies []string
	for i := range 16 {
		bodies = append(bodies, fmt.Sprintf(`{"userName":"user%02d"}`, i))
	}
	for i, code := range post(h, "/db/Users", bodies) {
		if code != http.StatusCreated {
			t.Errorf("create %d: status %d", i, code)
		}
	}
}

// Creates at the same time both passed the uniqueness check before
// inserting. A unique index decides, and the loser gets 409 uniqueness.
func TestSQLiteConcurrentCreatesKeepNamesUnique(t *testing.T) {
	h := sqliteGateway(t)
	for _, tc := range []struct{ path, body string }{
		{"/db/Users", `{"userName":"Same.Name"}`},
		{"/db/Groups", `{"displayName":"Same Group"}`},
	} {
		var bodies []string
		for i := range 8 {
			body := tc.body
			if i%2 == 1 {
				body = strings.ToLower(body) // unique without case
			}
			bodies = append(bodies, body)
		}
		created, conflicts := 0, 0
		for _, code := range post(h, tc.path, bodies) {
			switch code {
			case http.StatusCreated:
				created++
			case http.StatusConflict:
				conflicts++
			default:
				t.Errorf("%s: unexpected status %d", tc.path, code)
			}
		}
		if created != 1 || conflicts != 7 {
			t.Errorf("%s: %d created, %d conflicts; want 1 and 7", tc.path, created, conflicts)
		}
	}
}

// The plugin keeps the contract the gateway relies on, and passes the
// requests Entra ID, Okta and OneLogin send
func TestPluginContract(t *testing.T) {
	scimtest.TestPlugin(t, func(t *testing.T) plugin.Plugin {
		p, err := NewSQLitePlugin("sqlite", filepath.Join(t.TempDir(), "scim.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { p.Close() })
		return p
	})
}
