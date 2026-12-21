package config

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/marcelom97/scimgateway/auth"
)

// ValidationError represents a configuration validation error
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("config validation error [%s]: %s", e.Field, e.Message)
}

// ValidationErrors represents multiple validation errors
type ValidationErrors []ValidationError

func (e ValidationErrors) Error() string {
	if len(e) == 0 {
		return "no validation errors"
	}
	if len(e) == 1 {
		return e[0].Error()
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "config validation failed with %d errors:\n", len(e))
	for i, err := range e {
		fmt.Fprintf(&sb, "  %d. %s\n", i+1, err.Error())
	}
	return sb.String()
}

// Config represents the gateway configuration
type Config struct {
	Gateway GatewayConfig
	Plugins []PluginConfig
}

// Validate validates the entire configuration
func (c *Config) Validate() error {
	var errors ValidationErrors

	// Validate gateway config
	if err := c.Gateway.Validate(); err != nil {
		if verrs, ok := err.(ValidationErrors); ok {
			errors = append(errors, verrs...)
		} else if verr, ok := err.(*ValidationError); ok {
			errors = append(errors, *verr)
		} else {
			errors = append(errors, ValidationError{
				Field:   "gateway",
				Message: err.Error(),
			})
		}
	}

	// Validate plugins
	if len(c.Plugins) == 0 {
		errors = append(errors, ValidationError{
			Field:   "plugins",
			Message: "at least one plugin must be configured",
		})
	}

	// Check for duplicate plugin names
	pluginNames := make(map[string]bool)
	for i, plugin := range c.Plugins {
		if plugin.Name == "" {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("plugins[%d].name", i),
				Message: "plugin name cannot be empty",
			})
			continue
		}

		if pluginNames[plugin.Name] {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("plugins[%d].name", i),
				Message: fmt.Sprintf("duplicate plugin name: %s", plugin.Name),
			})
		}
		pluginNames[plugin.Name] = true

		// Validate plugin auth if present
		if plugin.Auth != nil {
			if err := plugin.Auth.Validate(fmt.Sprintf("plugins[%d].auth", i)); err != nil {
				if verrs, ok := err.(ValidationErrors); ok {
					errors = append(errors, verrs...)
				} else if verr, ok := err.(*ValidationError); ok {
					errors = append(errors, *verr)
				}
			}
		}
	}

	if len(errors) > 0 {
		return errors
	}
	return nil
}

// GatewayConfig represents gateway-specific configuration
type GatewayConfig struct {
	BaseURL string
	Port    int
	TLS     *TLS

	// Limits bounds what one request can do. A zero field keeps its default.
	Limits Limits

	// StrictPluginErrors answers every plugin error that is not a
	// *scim.SCIMError with 500. Without it, such an error on GET, PATCH, PUT
	// or DELETE of one resource is answered 404, which tells clients such as
	// Okta and Entra ID that the resource does not exist. v2 makes this the
	// only behaviour; see scim.Server.SetStrictPluginErrors.
	StrictPluginErrors bool
}

// Limits bounds what one request can make the gateway do. A zero field keeps
// the default: 10 MiB request bodies, bulk requests of 1,000 operations and
// 1 MiB, and 1,000 results per page. MaxBulkOperations also bounds the
// operations of one PATCH request.
type Limits struct {
	MaxRequestBodyBytes int64
	MaxBulkOperations   int
	MaxBulkPayloadBytes int64
	MaxResults          int
}

// Validate validates the gateway configuration
func (g *GatewayConfig) Validate() error {
	var errors ValidationErrors

	// Validate limits: zero means the default, negative is a mistake
	for field, value := range map[string]int64{
		"gateway.limits.maxRequestBodyBytes": g.Limits.MaxRequestBodyBytes,
		"gateway.limits.maxBulkOperations":   int64(g.Limits.MaxBulkOperations),
		"gateway.limits.maxBulkPayloadBytes": g.Limits.MaxBulkPayloadBytes,
		"gateway.limits.maxResults":          int64(g.Limits.MaxResults),
	} {
		if value < 0 {
			errors = append(errors, ValidationError{Field: field, Message: "cannot be negative"})
		}
	}

	// Validate BaseURL
	if g.BaseURL == "" {
		errors = append(errors, ValidationError{
			Field:   "gateway.baseURL",
			Message: "baseURL cannot be empty",
		})
	} else {
		// Parse and validate URL format
		parsedURL, err := url.Parse(g.BaseURL)
		if err != nil {
			errors = append(errors, ValidationError{
				Field:   "gateway.baseURL",
				Message: fmt.Sprintf("invalid URL format: %v", err),
			})
		} else {
			// Check scheme
			if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
				errors = append(errors, ValidationError{
					Field:   "gateway.baseURL",
					Message: fmt.Sprintf("invalid URL scheme '%s': must be http or https", parsedURL.Scheme),
				})
			}
			// Check host
			if parsedURL.Host == "" {
				errors = append(errors, ValidationError{
					Field:   "gateway.baseURL",
					Message: "URL must include a host (e.g., http://localhost:8080)",
				})
			}
		}
	}

	// Validate Port (0 means unspecified - valid for embedded mode using Handler())
	if g.Port != 0 && (g.Port < 1 || g.Port > 65535) {
		errors = append(errors, ValidationError{
			Field:   "gateway.port",
			Message: fmt.Sprintf("port %d is out of range: must be between 1 and 65535", g.Port),
		})
	}

	// Validate TLS configuration
	if g.TLS != nil && g.TLS.Enabled {
		if g.TLS.CertFile == "" {
			errors = append(errors, ValidationError{
				Field:   "gateway.tls.certFile",
				Message: "certFile is required when TLS is enabled",
			})
		}
		if g.TLS.KeyFile == "" {
			errors = append(errors, ValidationError{
				Field:   "gateway.tls.keyFile",
				Message: "keyFile is required when TLS is enabled",
			})
		}
	}

	if len(errors) > 0 {
		return errors
	}
	return nil
}

// TLS represents TLS configuration
type TLS struct {
	Enabled  bool
	CertFile string
	KeyFile  string
}

// PluginConfig represents plugin-specific configuration
type PluginConfig struct {
	Name string
	Auth *AuthConfig
	// Deprecated: the gateway never reads Config; pass settings to the plugin
	// when constructing it. It will be removed in v2.
	Config map[string]any
}

// AuthConfig represents authentication configuration with type-safe config
type AuthConfig struct {
	Type   string // basic, bearer, custom, none
	Basic  *BasicAuth
	Bearer *BearerAuth
	Custom *CustomAuth
}

// Validate validates the authentication configuration
func (a *AuthConfig) Validate(fieldPrefix string) error {
	var errors ValidationErrors

	// Validate Type
	validTypes := map[string]bool{
		"basic":  true,
		"bearer": true,
		"custom": true,
		"none":   true,
		"":       true, // empty is treated as none
	}

	if !validTypes[strings.ToLower(a.Type)] {
		errors = append(errors, ValidationError{
			Field:   fmt.Sprintf("%s.type", fieldPrefix),
			Message: fmt.Sprintf("invalid auth type '%s': must be 'basic', 'bearer', 'custom', or 'none'", a.Type),
		})
	}

	// Validate type-specific configuration
	authType := strings.ToLower(a.Type)

	// The type alone decides whether a plugin is protected. Credentials with an
	// empty or "none" type would otherwise leave the plugin unauthenticated.
	if (authType == "" || authType == "none") && (a.Basic != nil || a.Bearer != nil || a.Custom != nil) {
		errors = append(errors, ValidationError{
			Field:   fmt.Sprintf("%s.type", fieldPrefix),
			Message: "credentials are configured but type is empty or 'none': set type to 'basic', 'bearer' or 'custom'",
		})
	}

	switch authType {
	case "basic":
		if a.Basic == nil {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("%s.basic", fieldPrefix),
				Message: "basic auth configuration is required when type is 'basic'",
			})
		} else {
			if a.Basic.Username == "" {
				errors = append(errors, ValidationError{
					Field:   fmt.Sprintf("%s.basic.username", fieldPrefix),
					Message: "username cannot be empty for basic auth",
				})
			}
			if a.Basic.Password == "" {
				errors = append(errors, ValidationError{
					Field:   fmt.Sprintf("%s.basic.password", fieldPrefix),
					Message: "password cannot be empty for basic auth",
				})
			}
		}
	case "bearer":
		if a.Bearer == nil {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("%s.bearer", fieldPrefix),
				Message: "bearer auth configuration is required when type is 'bearer'",
			})
		} else {
			if a.Bearer.Token == "" {
				errors = append(errors, ValidationError{
					Field:   fmt.Sprintf("%s.bearer.token", fieldPrefix),
					Message: "token cannot be empty for bearer auth",
				})
			}
		}
	case "custom":
		if a.Custom == nil || a.Custom.Authenticator == nil {
			errors = append(errors, ValidationError{
				Field:   fmt.Sprintf("%s.custom", fieldPrefix),
				Message: "custom auth configuration is required when type is 'custom'",
			})
		}
	}

	if len(errors) > 0 {
		return errors
	}
	return nil
}

// BasicAuth represents basic authentication configuration
type BasicAuth struct {
	Username string
	Password string
}

// BearerAuth represents bearer token authentication configuration
type BearerAuth struct {
	Token string
}

// CustomAuth represents custom authentication configuration
type CustomAuth struct {
	Authenticator auth.Authenticator
}

// DefaultConfig returns a default configuration
//
// Deprecated: it configures a plugin named "memory" on port 8880, which only
// suits a demo. Build a Config for your plugins. It will be removed in v2.
func DefaultConfig() *Config {
	return &Config{
		Gateway: GatewayConfig{
			BaseURL: "http://localhost:8880",
			Port:    8880,
		},
		Plugins: []PluginConfig{
			{Name: "memory"},
		},
	}
}
