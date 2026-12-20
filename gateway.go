package scimgateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/marcelom97/scimgateway/auth"
	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/plugin"
	"github.com/marcelom97/scimgateway/scim"
)

// discardLogger returns a no-op logger that discards all output
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// Gateway represents a SCIM gateway instance
type Gateway struct {
	config        *config.Config
	pluginManager *plugin.Manager
	server        *scim.Server
	handler       atomic.Pointer[http.Handler] // set by Initialize; read by every request
	logger        *slog.Logger                 // forwards to current
	current       atomic.Pointer[slog.Logger]  // the logger SetLogger set

	// registrations behind a pointer keeps Gateway comparable, as it was
	reg *registrations

	initMu     sync.Mutex // serialises Initialize
	mu         sync.Mutex
	httpServer *http.Server // the server Start runs, for Shutdown
	stopped    bool         // Shutdown was called
}

// New creates a new Gateway instance
func New(cfg *config.Config) *Gateway {
	g := &Gateway{
		config:        cfg,
		pluginManager: plugin.NewManager(),
		reg:           &registrations{count: map[string]int{}, authenticators: map[string]auth.Authenticator{}},
	}
	g.current.Store(discardLogger()) // no logging until SetLogger
	// The server and middleware keep this logger, which writes through the
	// one SetLogger set last, so SetLogger also works after Initialize
	g.logger = slog.New(&forwardingHandler{current: &g.current})
	return g
}

// NewWithDefaults creates a new Gateway with default valid configuration
//
// Deprecated: it uses config.DefaultConfig, which only suits a demo. Use New
// with a Config for your plugins. It will be removed in v2.
func NewWithDefaults() *Gateway {
	return New(config.DefaultConfig())
}

// RegisterPlugin registers a plugin with the gateway
// The plugin config is automatically looked up from the gateway config by plugin name
func (g *Gateway) RegisterPlugin(p plugin.Plugin) {
	// Find the plugin config by name
	var pluginCfg *config.PluginConfig
	for i := range g.config.Plugins {
		if g.config.Plugins[i].Name == p.Name() {
			pluginCfg = &g.config.Plugins[i]
			break
		}
	}
	g.reg.mu.Lock()
	defer g.reg.mu.Unlock()
	g.reg.count[p.Name()]++
	// A plugin registered with RegisterPluginWithAuth keeps its
	// authenticator, the one it has now, when a new instance is registered
	// under its name
	if authenticator, ok := g.reg.authenticators[p.Name()]; ok {
		if current, has := g.pluginManager.GetAuthenticator(p.Name()); has {
			authenticator = current
		}
		g.pluginManager.RegisterWithAuthenticator(p, authenticator)
		return
	}
	g.pluginManager.Register(p, pluginCfg)
}

// registrations counts registrations per plugin name, so that Initialize can
// refuse a name registered twice, and holds the authenticators of the
// plugins registered with RegisterPluginWithAuth
type registrations struct {
	mu             sync.Mutex
	count          map[string]int
	authenticators map[string]auth.Authenticator
}

// explicitAuth reports whether a plugin was registered with its authenticator
func (r *registrations) explicitAuth(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.authenticators[name]
	return ok
}

// RegisterPluginWithAuth registers a plugin together with its authenticator,
// instead of an authentication setting in the configuration matched by name.
// Pass &auth.NoAuth{} to serve the plugin without authentication on purpose.
//
// It returns an error for a nil plugin or authenticator, a plugin without a
// name, a name that is already registered, and a plugin whose configuration
// also sets authentication.
func (g *Gateway) RegisterPluginWithAuth(p plugin.Plugin, authenticator auth.Authenticator) error {
	if p == nil {
		return fmt.Errorf("plugin is nil")
	}
	name := p.Name()
	if name == "" {
		return fmt.Errorf("plugin has no name")
	}
	if authenticator == nil {
		return fmt.Errorf("plugin %q: authenticator is nil; use &auth.NoAuth{} to serve it without authentication", name)
	}
	for _, pc := range g.config.Plugins {
		if pc.Name == name && pc.Auth != nil {
			return fmt.Errorf("plugin %q: authentication is also set in the configuration; set it in one place", name)
		}
	}
	g.reg.mu.Lock()
	defer g.reg.mu.Unlock()
	if g.reg.count[name] > 0 {
		return fmt.Errorf("a plugin named %q is already registered", name)
	}
	g.reg.count[name]++
	g.reg.authenticators[name] = authenticator
	g.pluginManager.RegisterWithAuthenticator(p, authenticator)
	return nil
}

// ServeHTTP serves SCIM requests, so that the gateway is an http.Handler
// once Initialize has succeeded. Before that it answers 503.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	handler := g.handler.Load()
	if handler == nil {
		w.Header().Set("Content-Type", "application/scim+json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"503","detail":"the gateway is not initialized"}`))
		return
	}
	(*handler).ServeHTTP(w, r)
}

// SetLogger sets the logger for the gateway; nil, the default, disables
// logging. It may be called before or after Initialize.
//
// Every request is logged: at INFO, at WARN for a 4xx status (including
// failed authentication) and at ERROR for a 5xx status. The query string,
// which can hold filter values such as e-mail addresses, is logged only at
// DEBUG. Startup and configuration errors are logged as well.
func (g *Gateway) SetLogger(logger *slog.Logger) {
	if logger == nil {
		logger = discardLogger()
	}
	g.current.Store(logger)
}

// Initialize initializes the gateway (must be called before Start)
func (g *Gateway) Initialize() error {
	g.initMu.Lock()
	defer g.initMu.Unlock()

	// Validate configuration first
	if err := g.validateConfig(); err != nil {
		g.logger.Error("configuration validation failed", "error", err)
		return fmt.Errorf("invalid configuration: %w", err)
	}

	// Validate that at least one plugin has been registered
	if len(g.pluginManager.List()) == 0 {
		err := fmt.Errorf("no plugins registered: at least one plugin must be registered via RegisterPlugin() before initialization")
		g.logger.Error("plugin registration validation failed", "error", err)
		return err
	}

	g.reg.mu.Lock()
	counts := maps.Clone(g.reg.count)
	g.reg.mu.Unlock()
	for name, count := range counts {
		if count > 1 {
			err := fmt.Errorf("plugin %q is registered more than once; a later registration replaced the earlier one", name)
			g.logger.Error("plugin registration validation failed", "error", err)
			return err
		}
	}

	if err := g.validateAuthPlugins(); err != nil {
		g.logger.Error("plugin authentication validation failed", "error", err)
		return err
	}

	g.logger.Info("initializing SCIM gateway",
		"base_url", g.config.Gateway.BaseURL,
		"port", g.config.Gateway.Port,
		"tls_enabled", g.config.Gateway.TLS != nil && g.config.Gateway.TLS.Enabled,
	)

	// Create adapted manager
	adaptedManager := plugin.NewAdaptedManager(g.pluginManager)

	// Create SCIM server with logger
	g.server = scim.NewServerWithLogger(g.config.Gateway.BaseURL, adaptedManager, g.logger)
	limits := g.config.Gateway.Limits
	g.server.SetLimits(scim.Limits{
		MaxRequestBodyBytes: limits.MaxRequestBodyBytes,
		MaxBulkOperations:   limits.MaxBulkOperations,
		MaxBulkPayloadBytes: limits.MaxBulkPayloadBytes,
		MaxResults:          limits.MaxResults,
	})
	g.server.SetStrictPluginErrors(g.config.Gateway.StrictPluginErrors)

	// Setup handler with middleware chain
	var handler http.Handler = g.server

	// Add per-plugin authentication middleware
	handler = plugin.PerPluginAuthMiddleware(g.pluginManager)(handler)

	// Log every request, including those authentication rejects
	handler = LoggingMiddleware(g.logger)(handler)

	g.handler.Store(&handler)

	pluginNames := g.pluginManager.List()
	g.warnAboutPlugins(pluginNames)
	g.logger.Info("gateway initialized successfully",
		"plugins", pluginNames,
		"plugin_count", len(pluginNames),
	)

	return nil
}

// validateConfig validates the configuration. Plugins registered with
// RegisterPluginWithAuth need no entry in it, so with those the rule that the
// configuration lists a plugin does not apply.
func (g *Gateway) validateConfig() error {
	err := g.config.Validate()
	var problems config.ValidationErrors
	g.reg.mu.Lock()
	explicit := len(g.reg.authenticators) > 0
	g.reg.mu.Unlock()
	if err == nil || !explicit || !errors.As(err, &problems) {
		return err
	}
	remaining := problems[:0:0]
	for _, p := range problems {
		if p.Field != "plugins" || len(g.config.Plugins) != 0 {
			remaining = append(remaining, p)
		}
	}
	if len(remaining) == 0 {
		return nil
	}
	return remaining
}

// warnAboutPlugins logs plugins that are open by omission, and names that
// some clients cannot use
func (g *Gateway) warnAboutPlugins(names []string) {
	for _, name := range names {
		if _, hasAuth := g.pluginManager.GetAuthenticator(name); !hasAuth && !g.explicitlyOpen(name) {
			g.logger.Warn("plugin is served without authentication; configure authentication, or set Auth to Type \"none\" (or register it with auth.NoAuth) to make that explicit",
				"plugin", name)
		}
		if strings.Contains(name, "_") {
			g.logger.Warn("plugin name contains an underscore, which Okta does not accept in a SCIM base URL",
				"plugin", name)
		}
	}
}

// explicitlyOpen reports whether a plugin is meant to have no authentication:
// registered with an authenticator, or configured with Type "none"
func (g *Gateway) explicitlyOpen(name string) bool {
	if g.reg.explicitAuth(name) {
		return true
	}
	for _, pc := range g.config.Plugins {
		if pc.Name == name && pc.Auth != nil && strings.EqualFold(pc.Auth.Type, "none") {
			return true
		}
	}
	return false
}

// validateAuthPlugins checks that every plugin config with authentication belongs
// to a registered plugin. Configs are matched by exact name, so a typo would
// otherwise leave the plugin served without authentication.
func (g *Gateway) validateAuthPlugins() error {
	for _, pluginCfg := range g.config.Plugins {
		if pluginCfg.Auth == nil {
			continue
		}
		if authType := strings.ToLower(pluginCfg.Auth.Type); authType == "" || authType == "none" {
			continue
		}
		if _, ok := g.pluginManager.Get(pluginCfg.Name); !ok {
			return fmt.Errorf("authentication is configured for plugin %q, but no plugin with that name is registered (registered: %q)",
				pluginCfg.Name, g.pluginManager.List())
		}
		// RegisterPlugin sets up authentication from the config as it is at
		// that moment, so auth added later would not be enforced
		if _, ok := g.pluginManager.GetAuthenticator(pluginCfg.Name); !ok {
			return fmt.Errorf("authentication is configured for plugin %q, but it was added after RegisterPlugin was called: complete the config before registering the plugin",
				pluginCfg.Name)
		}
	}
	return nil
}

// Handler returns the HTTP handler for the gateway.
// Returns an error if the gateway has not been initialized.
func (g *Gateway) Handler() (http.Handler, error) {
	handler := g.handler.Load()
	if handler == nil {
		return nil, fmt.Errorf("gateway not initialized - call Initialize() first")
	}
	return *handler, nil
}

// Start starts the gateway HTTP server (blocking)
func (g *Gateway) Start() error {
	if g.handler.Load() == nil {
		if err := g.Initialize(); err != nil {
			g.logger.Error("failed to initialize gateway", "error", err)
			return err
		}
	}

	if g.config.Gateway.Port == 0 {
		return fmt.Errorf("port is required for standalone mode - use Handler() for embedded mode")
	}

	addr := fmt.Sprintf(":%d", g.config.Gateway.Port)

	server := g.newHTTPServer(addr)
	g.mu.Lock()
	if g.stopped {
		g.mu.Unlock()
		return nil
	}
	if g.httpServer != nil {
		g.mu.Unlock()
		return fmt.Errorf("the gateway server is already started")
	}
	g.httpServer = server
	g.mu.Unlock()
	defer func() {
		// A server that failed to start, rather than one that was shut down,
		// does not keep Start from being called again
		g.mu.Lock()
		if g.httpServer == server && !g.stopped {
			g.httpServer = nil
		}
		g.mu.Unlock()
	}()

	var err error
	if g.config.Gateway.TLS != nil && g.config.Gateway.TLS.Enabled {
		g.logger.Info("starting SCIM gateway with TLS",
			"addr", addr,
			"cert_file", g.config.Gateway.TLS.CertFile,
		)
		err = server.ListenAndServeTLS(g.config.Gateway.TLS.CertFile, g.config.Gateway.TLS.KeyFile)
	} else {
		g.logger.Info("starting SCIM gateway", "addr", addr)
		err = server.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		g.logger.Info("gateway server stopped")
		return nil
	}
	g.logger.Error("gateway server stopped", "error", err)
	return err
}

// Shutdown stops the server Start runs: it stops accepting connections and
// waits for requests in progress until ctx ends, as http.Server.Shutdown
// does. Start then returns nil. Shutdown before Start makes Start return nil
// at once.
func (g *Gateway) Shutdown(ctx context.Context) error {
	g.mu.Lock()
	g.stopped = true
	server := g.httpServer
	g.mu.Unlock()
	if server == nil {
		return nil
	}
	return server.Shutdown(ctx)
}

// newHTTPServer returns the server Start runs. http.ListenAndServe sets no
// timeouts, which lets a client hold connections open by sending headers or
// the body slowly, or by reading the response slowly.
func (g *Gateway) newHTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           *g.handler.Load(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       120 * time.Second,
	}
}

// Config returns the gateway configuration
func (g *Gateway) Config() *config.Config {
	return g.config
}

// PluginManager returns the plugin manager
func (g *Gateway) PluginManager() *plugin.Manager {
	return g.pluginManager
}
