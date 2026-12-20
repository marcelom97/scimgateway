package scimgateway

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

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
	handler       http.Handler
	logger        *slog.Logger                // forwards to current
	current       atomic.Pointer[slog.Logger] // the logger SetLogger set
}

// New creates a new Gateway instance
func New(cfg *config.Config) *Gateway {
	g := &Gateway{
		config:        cfg,
		pluginManager: plugin.NewManager(),
	}
	g.current.Store(discardLogger()) // no logging until SetLogger
	// The server and middleware keep this logger, which writes through the
	// one SetLogger set last, so SetLogger also works after Initialize
	g.logger = slog.New(&forwardingHandler{current: &g.current})
	return g
}

// NewWithDefaults creates a new Gateway with default valid configuration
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
	g.pluginManager.Register(p, pluginCfg)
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
	// Validate configuration first
	if err := g.config.Validate(); err != nil {
		g.logger.Error("configuration validation failed", "error", err)
		return fmt.Errorf("invalid configuration: %w", err)
	}

	// Validate that at least one plugin has been registered
	if len(g.pluginManager.List()) == 0 {
		err := fmt.Errorf("no plugins registered: at least one plugin must be registered via RegisterPlugin() before initialization")
		g.logger.Error("plugin registration validation failed", "error", err)
		return err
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

	g.handler = handler

	pluginNames := g.pluginManager.List()
	g.logger.Info("gateway initialized successfully",
		"plugins", pluginNames,
		"plugin_count", len(pluginNames),
	)

	return nil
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
	if g.handler == nil {
		return nil, fmt.Errorf("gateway not initialized - call Initialize() first")
	}
	return g.handler, nil
}

// Start starts the gateway HTTP server (blocking)
func (g *Gateway) Start() error {
	if g.handler == nil {
		if err := g.Initialize(); err != nil {
			g.logger.Error("failed to initialize gateway", "error", err)
			return err
		}
	}

	if g.config.Gateway.Port == 0 {
		return fmt.Errorf("port is required for standalone mode - use Handler() for embedded mode")
	}

	addr := fmt.Sprintf(":%d", g.config.Gateway.Port)

	if g.config.Gateway.TLS != nil && g.config.Gateway.TLS.Enabled {
		g.logger.Info("starting SCIM gateway with TLS",
			"addr", addr,
			"cert_file", g.config.Gateway.TLS.CertFile,
		)
		err := g.newHTTPServer(addr).ListenAndServeTLS(
			g.config.Gateway.TLS.CertFile,
			g.config.Gateway.TLS.KeyFile,
		)
		if err != nil {
			g.logger.Error("gateway server stopped", "error", err)
		}
		return err
	}

	g.logger.Info("starting SCIM gateway", "addr", addr)
	err := g.newHTTPServer(addr).ListenAndServe()
	if err != nil {
		g.logger.Error("gateway server stopped", "error", err)
	}
	return err
}

// newHTTPServer returns the server Start runs. http.ListenAndServe sets no
// timeouts, which lets a client hold connections open by sending headers or
// the body slowly, or by reading the response slowly.
func (g *Gateway) newHTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           g.handler,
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
