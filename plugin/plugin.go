package plugin

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/marcelom97/scimgateway/auth"
	"github.com/marcelom97/scimgateway/config"
	"github.com/marcelom97/scimgateway/scim"
)

// Plugin defines the interface that all SCIM plugins must implement.
//
// Thread Safety:
// Plugin implementations must be thread-safe as they will be called concurrently
// by multiple HTTP request handlers.
//
// Design Philosophy:
//   - Plugins return raw/complete resources from the backend
//   - The adapter layer applies SCIM protocol operations (filtering, pagination, sorting)
//   - This separation keeps plugins simple and focused on backend integration
//
// Query Optimization:
//   - GetUsers/GetGroups: Return ALL data; the adapter filters, sorts and pages it.
//     To do that in your backend, implement the optional scim.UserQuerier and
//     scim.GroupQuerier, whose result the adapter uses as it is
//   - GetUser/GetGroup: 'attributes' parameter is an optimization hint only
//     The server layer handles both 'attributes' and 'excludedAttributes' query parameters
//
// Error Handling:
//   - Use scim.ErrNotFound() for missing resources (becomes HTTP 404)
//   - Use scim.ErrUniqueness() for duplicate keys (becomes HTTP 409)
//   - Use scim.ErrInternalServer() for backend errors (becomes HTTP 500)
//   - See scim/errors.go for the complete list of error constructors
//
// See PLUGIN_DEVELOPMENT.md for detailed plugin development guide.
type Plugin interface {
	// Name returns the unique plugin identifier used in URL paths.
	// Example: If Name() returns "ldap", URLs will be /ldap/Users, /ldap/Groups, etc.
	Name() string

	// GetUsers retrieves users from the backend.
	//
	// Return all users. The adapter applies filtering, pagination and sorting to
	// the result, so a page returned here would be paged a second time.
	//
	// Optimized Implementation:
	//   Implement the optional scim.UserQuerier. The adapter then calls
	//   QueryUsers instead, which filters, sorts and pages in your backend.
	//
	// Parameters:
	//   - ctx: Request context for cancellation and timeouts. Always respect ctx.Done().
	//   - params: Query parameters, for information only:
	//       * Filter: SCIM filter expression (e.g., "userName eq \"john\"")
	//       * StartIndex/Count: Pagination parameters (1-based index)
	//       * SortBy/SortOrder: Sorting parameters
	//       * Attributes/ExcludedAttr: empty on list calls, because the
	//         gateway needs whole resources to compute meta.version
	//
	// Returns:
	//   - All users; params is for information only
	//   - Error if backend operation fails
	GetUsers(ctx context.Context, params scim.QueryParams) ([]*scim.User, error)

	// CreateUser creates a new user in the backend.
	//
	// Implementation Requirements:
	//   - Assign user.ID: the gateway always clears the ID a client sends
	//   - Set user.Meta.Created and LastModified
	//   - Return scim.ErrUniqueness() if userName already exists, compared
	//     without case (RFC 7643 section 4.1.1)
	//   - Store a copy: the gateway reads what you return after the call
	//
	// The gateway fills in schemas, meta.resourceType and meta.location when
	// they are missing, and sets meta.version to its own hash of the
	// resource, which is also the ETag.
	CreateUser(ctx context.Context, user *scim.User) (*scim.User, error)

	// GetUser retrieves a specific user by ID.
	//
	// The gateway always passes nil for attributes and needs the whole
	// resource: the ETag is a hash of all of it, and the gateway applies the
	// client's attributes and excludedAttributes itself. (Before v1.3.1 it
	// passed the client's attributes, and a plugin that returned only those
	// gave the resource a second ETag.)
	//
	// Returns:
	//   - The whole user, as a copy the gateway may read after the call
	//   - scim.ErrNotFound() if the user doesn't exist; nil without an error
	//     is also treated as not found
	GetUser(ctx context.Context, id string, attributes []string) (*scim.User, error)

	// ModifyUser applies PATCH operations to update a user's attributes.
	//
	// Implementation:
	//   1. Retrieve the current user (return ErrNotFound if missing)
	//   2. Apply the operations to a copy with scim.NewPatchProcessor().ApplyPatch()
	//   3. Enforce the same rules as CreateUser, such as a unique userName:
	//      a PATCH, or a PUT the gateway applies through ModifyUser, can rename
	//   4. Update user.Meta.LastModified and save the copy
	//
	// The patch parameter contains Operations (add, remove, replace) with paths and values.
	// The PatchProcessor handles all RFC 7644 PATCH semantics automatically.
	//
	// Returns error if user not found or patch application fails.
	ModifyUser(ctx context.Context, id string, patch *scim.PatchOp) error

	// DeleteUser deletes a user from the backend.
	//
	// Returns scim.ErrNotFound() if the user doesn't exist.
	DeleteUser(ctx context.Context, id string) error

	// GetGroups retrieves groups from the backend.
	// See GetUsers documentation for details - same pattern applies.
	GetGroups(ctx context.Context, params scim.QueryParams) ([]*scim.Group, error)

	// CreateGroup creates a new group in the backend.
	// See CreateUser documentation for details - same pattern applies.
	CreateGroup(ctx context.Context, group *scim.Group) (*scim.Group, error)

	// GetGroup retrieves a specific group by ID.
	// See GetUser documentation for details - same pattern applies.
	GetGroup(ctx context.Context, id string, attributes []string) (*scim.Group, error)

	// ModifyGroup applies PATCH operations to update a group's attributes.
	// See ModifyUser documentation for details - same pattern applies.
	ModifyGroup(ctx context.Context, id string, patch *scim.PatchOp) error

	// DeleteGroup deletes a group from the backend.
	// See DeleteUser documentation for details - same pattern applies.
	DeleteGroup(ctx context.Context, id string) error
}

// Manager manages multiple plugins and their authentication.
//
// Thread Safety:
// Manager is thread-safe and can be accessed concurrently from multiple goroutines.
// All methods use sync.RWMutex to protect concurrent access to internal maps.
//
// Typical Usage:
//
//	manager := plugin.NewManager()
//	manager.Register(myPlugin, pluginConfig)  // Register plugins before gateway starts
//	plugin, ok := manager.Get("myPlugin")     // Lookup during request handling
//
// Note: While Manager supports concurrent access, plugins are typically registered
// during application startup before the HTTP server starts serving requests.
type Manager struct {
	plugins        map[string]Plugin
	authenticators map[string]auth.Authenticator
	mu             sync.RWMutex // Protects concurrent access to both maps
}

// NewManager creates a new plugin manager
func NewManager() *Manager {
	return &Manager{
		plugins:        make(map[string]Plugin),
		authenticators: make(map[string]auth.Authenticator),
	}
}

// Register registers a plugin with its configuration
func (m *Manager) Register(plugin Plugin, cfg *config.PluginConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.plugins[plugin.Name()] = plugin

	// Clear any existing authenticator first
	delete(m.authenticators, plugin.Name())

	// Setup authentication from config if provided
	if cfg != nil && cfg.Auth != nil {
		authenticator := createAuthenticator(cfg.Auth)
		if authenticator != nil {
			m.authenticators[plugin.Name()] = authenticator
		}
	}
}

// RegisterWithAuthenticator registers a plugin with an authenticator instead
// of a configuration. A nil authenticator means no authentication.
func (m *Manager) RegisterWithAuthenticator(plugin Plugin, authenticator auth.Authenticator) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.plugins[plugin.Name()] = plugin
	delete(m.authenticators, plugin.Name())
	if authenticator != nil {
		m.authenticators[plugin.Name()] = authenticator
	}
}

// createAuthenticator creates an authenticator from config.
// The type is case-insensitive, matching config.AuthConfig.Validate.
//
// It returns nil, meaning no authentication, only for an empty or "none" type
// without credentials. Register does not validate the config, so any other
// config that cannot produce an authenticator gets one that rejects every
// request: a mistake must lock the plugin, not leave it open.
func createAuthenticator(authCfg *config.AuthConfig) auth.Authenticator {
	switch strings.ToLower(authCfg.Type) {
	case "basic":
		if authCfg.Basic != nil && authCfg.Basic.Username != "" && authCfg.Basic.Password != "" {
			return auth.NewBasicAuthenticator(authCfg.Basic.Username, authCfg.Basic.Password)
		}
	case "bearer":
		if authCfg.Bearer != nil && authCfg.Bearer.Token != "" {
			return auth.NewBearerAuthenticator(authCfg.Bearer.Token)
		}
	case "custom":
		if authCfg.Custom != nil && authCfg.Custom.Authenticator != nil {
			return authCfg.Custom.Authenticator
		}
	case "none", "":
		if authCfg.Basic == nil && authCfg.Bearer == nil && authCfg.Custom == nil {
			return nil
		}
	}
	return denyAll{}
}

// denyAll rejects every request. It stands in for an auth config that asks for
// authentication but cannot produce an authenticator.
type denyAll struct{}

func (denyAll) Authenticate(*http.Request) error {
	return errors.New("authentication is misconfigured for this plugin")
}

// GetAuthenticator retrieves the authenticator for a plugin by name
func (m *Manager) GetAuthenticator(name string) (auth.Authenticator, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	authenticator, ok := m.authenticators[name]
	return authenticator, ok
}

// Get retrieves a plugin by name
func (m *Manager) Get(name string) (Plugin, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	plugin, ok := m.plugins[name]
	return plugin, ok
}

// List returns all registered plugin names
func (m *Manager) List() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	names := make([]string, 0, len(m.plugins))
	for name := range m.plugins {
		names = append(names, name)
	}
	return names
}
