package scimgateway

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/internal/testutil"
	"github.com/marcelom97/scimgateway/scim"
)

func loggedGateway(t *testing.T, logger *slog.Logger, setAfterInitialize bool) http.Handler {
	t.Helper()
	gw := New(&config.Config{
		Gateway: config.GatewayConfig{BaseURL: "http://localhost"},
		Plugins: []config.PluginConfig{{Name: "p", Auth: &config.AuthConfig{Type: "bearer", Bearer: &config.BearerAuth{Token: "secret"}}}},
	})
	gw.RegisterPlugin(testutil.NewMemoryPlugin("p"))
	if !setAfterInitialize {
		gw.SetLogger(logger)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	if setAfterInitialize {
		gw.SetLogger(logger)
	}
	h, err := gw.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// Authentication wrapped the logging middleware, so a rejected request was
// never logged
func TestFailedAuthenticationIsLogged(t *testing.T) {
	var logs bytes.Buffer
	h := loggedGateway(t, slog.New(slog.NewTextHandler(&logs, nil)), false)
	req := httptest.NewRequest("GET", "/p/Users", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !strings.Contains(logs.String(), "status=401") || !strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("no WARN log line with status 401:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "wrong") {
		t.Errorf("the credentials were logged:\n%s", logs.String())
	}
}

// The raw query, with filter values such as e-mail addresses, was logged at
// INFO; it is logged only at DEBUG
func TestQueryIsLoggedOnlyAtDebug(t *testing.T) {
	filter := "/p/Users?filter=userName+eq+%22alice%40example.com%22"
	for _, level := range []slog.Level{slog.LevelInfo, slog.LevelDebug} {
		var logs bytes.Buffer
		h := loggedGateway(t, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: level})), false)
		req := httptest.NewRequest("GET", filter, nil)
		req.Header.Set("Authorization", "Bearer secret")
		h.ServeHTTP(httptest.NewRecorder(), req)
		logged := strings.Contains(logs.String(), "alice")
		if logged != (level == slog.LevelDebug) {
			t.Errorf("level %v: filter value logged=%v:\n%s", level, logged, logs.String())
		}
	}
}

// SetLogger after Initialize was silently ignored
func TestSetLoggerAfterInitializeTakesEffect(t *testing.T) {
	var logs bytes.Buffer
	h := loggedGateway(t, slog.New(slog.NewTextHandler(&logs, nil)), true)
	req := httptest.NewRequest("GET", "/p/Users", nil)
	req.Header.Set("Authorization", "Bearer secret")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !strings.Contains(logs.String(), "HTTP request") {
		t.Errorf("nothing logged after SetLogger following Initialize:\n%q", logs.String())
	}
}

// DefaultConfig set port 8880 but a base URL without it, so locations
// pointed at port 80
func TestDefaultConfigBaseURLHasThePort(t *testing.T) {
	cfg := config.DefaultConfig() //nolint:staticcheck // deprecated, but supported until v2
	if cfg.Gateway.BaseURL != "http://localhost:8880" {
		t.Errorf("BaseURL %q, want http://localhost:8880", cfg.Gateway.BaseURL)
	}
}

// failingUserPlugin fails every user lookup with a plain error
type failingUserPlugin struct{ *testutil.MemoryPlugin }

func (p *failingUserPlugin) GetUser(ctx context.Context, id string, attributes []string) (*scim.User, error) {
	return nil, errors.New("connection refused")
}

func TestStrictPluginErrorsFromConfig(t *testing.T) {
	for _, strict := range []bool{false, true} {
		gw := New(&config.Config{
			Gateway: config.GatewayConfig{BaseURL: "http://localhost", StrictPluginErrors: strict},
			Plugins: []config.PluginConfig{{Name: "p"}},
		})
		gw.RegisterPlugin(&failingUserPlugin{testutil.NewMemoryPlugin("p")})
		if err := gw.Initialize(); err != nil {
			t.Fatal(err)
		}
		h, _ := gw.Handler()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/p/Users/1", nil))
		want := http.StatusNotFound
		if strict {
			want = http.StatusInternalServerError
		}
		if w.Code != want {
			t.Errorf("strict=%v: %d, want %d", strict, w.Code, want)
		}
	}
}
