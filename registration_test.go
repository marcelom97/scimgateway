package scimgateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/marcelom97/scimgateway/auth"
	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/internal/testutil"
	"github.com/marcelom97/scimgateway/scim"
)

func baseConfig(plugins ...config.PluginConfig) *config.Config {
	return &config.Config{Gateway: config.GatewayConfig{BaseURL: "http://localhost"}, Plugins: plugins}
}

// RegisterPluginWithAuth binds a plugin and its authenticator in one call,
// without a name string that must match the config
func TestRegisterPluginWithAuth(t *testing.T) {
	gw := New(baseConfig())
	if err := gw.RegisterPluginWithAuth(testutil.NewMemoryPlugin("p"), auth.NewBearerAuthenticator("secret")); err != nil {
		t.Fatal(err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	for token, want := range map[string]int{"": http.StatusUnauthorized, "wrong": http.StatusUnauthorized, "secret": http.StatusOK} {
		req := httptest.NewRequest("GET", "/p/Users", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("token %q: %d, want %d", token, w.Code, want)
		}
	}
}

func TestRegisterPluginWithAuthRejectsMistakes(t *testing.T) {
	gw := New(baseConfig(config.PluginConfig{Name: "configured", Auth: &config.AuthConfig{Type: "bearer", Bearer: &config.BearerAuth{Token: "t"}}}))
	for name, call := range map[string]func() error{
		"nil plugin":        func() error { return gw.RegisterPluginWithAuth(nil, &auth.NoAuth{}) },
		"nil authenticator": func() error { return gw.RegisterPluginWithAuth(testutil.NewMemoryPlugin("a"), nil) },
		"empty name":        func() error { return gw.RegisterPluginWithAuth(testutil.NewMemoryPlugin(""), &auth.NoAuth{}) },
		"auth also in config": func() error {
			return gw.RegisterPluginWithAuth(testutil.NewMemoryPlugin("configured"), &auth.NoAuth{})
		},
	} {
		if err := call(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := gw.RegisterPluginWithAuth(testutil.NewMemoryPlugin("b"), &auth.NoAuth{}); err != nil {
		t.Fatal(err)
	}
	if err := gw.RegisterPluginWithAuth(testutil.NewMemoryPlugin("b"), &auth.NoAuth{}); err == nil {
		t.Error("a second plugin named b was accepted")
	}
}

// A second plugin with the same name silently replaced the first
func TestInitializeFailsOnDuplicatePluginNames(t *testing.T) {
	gw := New(baseConfig(config.PluginConfig{Name: "p"}))
	gw.RegisterPlugin(testutil.NewMemoryPlugin("p"))
	gw.RegisterPlugin(testutil.NewMemoryPlugin("p"))
	if err := gw.Initialize(); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Errorf("Initialize: %v, want a duplicate-name error", err)
	}
}

// A plugin without authentication is served openly; Initialize says so,
// unless the openness is explicit, and warns about names Okta cannot use
func TestInitializeWarnsAboutOpenPluginsAndUnderscores(t *testing.T) {
	var logs bytes.Buffer
	gw := New(baseConfig(
		config.PluginConfig{Name: "open"},
		config.PluginConfig{Name: "explicit", Auth: &config.AuthConfig{Type: "none"}},
		config.PluginConfig{Name: "with_underscore", Auth: &config.AuthConfig{Type: "bearer", Bearer: &config.BearerAuth{Token: "t"}}},
	))
	gw.SetLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	for _, name := range []string{"open", "explicit", "with_underscore"} {
		gw.RegisterPlugin(testutil.NewMemoryPlugin(name))
	}
	if err := gw.RegisterPluginWithAuth(testutil.NewMemoryPlugin("public"), &auth.NoAuth{}); err != nil {
		t.Fatal(err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	if !strings.Contains(out, "without authentication") || !strings.Contains(out, "plugin=open") {
		t.Errorf("no warning for the open plugin:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "without authentication") &&
			(strings.Contains(line, "plugin=explicit") || strings.Contains(line, "plugin=public")) {
			t.Errorf("warned about a plugin that is open on purpose: %s", line)
		}
	}
	if !strings.Contains(lineWith(out, "plugin=with_underscore"), "underscore") {
		t.Errorf("no underscore warning:\n%s", out)
	}
}

func lineWith(text, part string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, part) {
			return line
		}
	}
	return ""
}

// principalPlugin records the caller each request had
type principalPlugin struct {
	*testutil.MemoryPlugin
	got []auth.Principal
}

func (p *principalPlugin) GetUsers(ctx context.Context, params scim.QueryParams) ([]*scim.User, error) {
	principal, _ := auth.FromContext(ctx)
	p.got = append(p.got, principal)
	return p.MemoryPlugin.GetUsers(ctx, params)
}

// The authenticated caller reaches the plugin through the context
func TestPluginsSeeTheCaller(t *testing.T) {
	plugin := &principalPlugin{MemoryPlugin: testutil.NewMemoryPlugin("p")}
	gw := New(baseConfig())
	if err := gw.RegisterPluginWithAuth(plugin, auth.NewBasicAuthenticator("provisioner", "pw")); err != nil {
		t.Fatal(err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/p/Users", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("provisioner:pw")))
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)
	if w.Code != http.StatusOK || len(plugin.got) != 1 || plugin.got[0].Subject != "provisioner" {
		t.Errorf("status %d, principals %+v", w.Code, plugin.got)
	}
}

// Before Initialize there is nothing to serve
func TestServeHTTPBeforeInitialize(t *testing.T) {
	w := httptest.NewRecorder()
	New(baseConfig()).ServeHTTP(w, httptest.NewRequest("GET", "/p/Users", nil))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Header().Get("Content-Type"), "scim+json") {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
}

// Registering a new instance of a plugin that was registered with its
// authenticator kept no authentication: the plugin became open
func TestReRegistrationKeepsTheAuthenticator(t *testing.T) {
	gw := New(baseConfig())
	if err := gw.RegisterPluginWithAuth(testutil.NewMemoryPlugin("p"), auth.NewBearerAuthenticator("secret")); err != nil {
		t.Fatal(err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	gw.RegisterPlugin(testutil.NewMemoryPlugin("p")) // a new instance, after Initialize
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, httptest.NewRequest("GET", "/p/Users", nil))
	if w.Code != http.StatusUnauthorized {
		t.Errorf("without credentials after re-registration: %d, want 401", w.Code)
	}
}

// ServeHTTP may be called while Initialize runs; it answers 503 until the
// gateway is ready. Run with -race.
func TestServeHTTPDuringInitialize(t *testing.T) {
	gw := New(baseConfig(config.PluginConfig{Name: "p", Auth: &config.AuthConfig{Type: "none"}}))
	gw.RegisterPlugin(testutil.NewMemoryPlugin("p"))
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 50 {
			w := httptest.NewRecorder()
			gw.ServeHTTP(w, httptest.NewRequest("GET", "/p/Users", nil))
			if w.Code != http.StatusOK && w.Code != http.StatusServiceUnavailable {
				t.Errorf("status %d", w.Code)
			}
		}
	}()
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	<-done
}

// Re-registering an instance used the authenticator cached at the first
// registration, bringing back a credential replaced since
func TestReRegistrationUsesTheCurrentAuthenticator(t *testing.T) {
	gw := New(baseConfig())
	if err := gw.RegisterPluginWithAuth(testutil.NewMemoryPlugin("p"), auth.NewBearerAuthenticator("old")); err != nil {
		t.Fatal(err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatal(err)
	}
	gw.PluginManager().RegisterWithAuthenticator(testutil.NewMemoryPlugin("p"), auth.NewBearerAuthenticator("new"))
	gw.RegisterPlugin(testutil.NewMemoryPlugin("p"))
	for token, want := range map[string]int{"old": http.StatusUnauthorized, "new": http.StatusOK} {
		req := httptest.NewRequest("GET", "/p/Users", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		gw.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("token %s: %d, want %d", token, w.Code, want)
		}
	}
}

// Two Start calls on a gateway that is not initialized both initialize it;
// that must not race. Run with -race.
func TestConcurrentInitialize(t *testing.T) {
	gw := New(baseConfig(config.PluginConfig{Name: "p", Auth: &config.AuthConfig{Type: "none"}}))
	gw.RegisterPlugin(testutil.NewMemoryPlugin("p"))
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- gw.Initialize() }()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}
