# SCIM Gateway

[![Go Version](https://img.shields.io/badge/Go-1.25+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/marcelom97/scimgateway)](https://goreportcard.com/report/github.com/marcelom97/scimgateway)

A production-ready SCIM 2.0 (System for Cross-domain Identity Management) gateway library for Go. This library provides a complete implementation of the SCIM protocol with a flexible plugin architecture that allows you to connect to any identity backend.

> **Inspired by**: This Go implementation is inspired by the popular Node.js [scimgateway](https://github.com/jelhub/scimgateway) project by Jarle Elshaug. We've reimagined the architecture for Go, bringing type safety, excellent performance, and the simplicity of Go's concurrency model to SCIM gateway implementations.

## Features

- **Full SCIM 2.0 Protocol Support** (RFC 7643 & 7644)
  - User and Group resource management
  - Advanced filtering with all operators (eq, ne, co, sw, ew, pr, gt, ge, lt, le)
  - Logical operators (and, or, not) with proper precedence
  - PATCH operations (add, remove, replace) with path expressions
  - Bulk operations with bulkId reference handling and circular dependency detection
  - Pagination with startIndex and count parameters
  - Sorting by any attribute
  - Attribute selection and exclusion
  - ETag support for optimistic concurrency control
  - Schema discovery endpoints

- **Flexible Plugin Architecture**
  - Simple plugin interface for connecting any backend
  - Plugins implement typed SCIM resources (*scim.User, *scim.Group)
  - Plugins can be simple (return all data) or optimized (process filters natively)
  - Multiple plugins can be registered simultaneously

- **Per-Plugin Authentication**
  - Each plugin can have its own authentication configuration
  - Basic authentication support
  - Bearer token authentication support
  - Custom authenticators via simple interface
  - No authentication (public access) option
  - Constant-time credential comparison for security

- **Observability & Validation**
  - Optional structured logging with `log/slog` integration
  - HTTP request logging middleware (method, path, status, duration, client IP)
  - Comprehensive configuration validation with detailed error messages
  - Validates port ranges, URLs, TLS config, authentication, and plugin setup
  - Automatic validation on gateway initialization

- **Production Ready**
  - Thread-safe operations
  - Comprehensive error handling; a panic in a request is a bug, and the fuzz tests look for them
  - Tested with unit, integration and race tests, fuzz targets, and a PostgreSQL job in CI
  - TLS support
  - Can run as standalone server or embedded HTTP handler
  - Fail-fast validation with clear error messages

## Why Choose This Library?

- **🚀 Production Ready**: Comprehensive error handling, request limits, and tests run with the race detector
- **🔌 Plugin Architecture**: Connect to any backend (LDAP, SQL, NoSQL, APIs) with a simple interface
- **✅ SCIM 2.0**: Implements RFC 7643 and 7644, with the exceptions listed in [Known Limitations](#known-limitations) and [COMPLIANCE.md](COMPLIANCE.md)
- **📊 Observable**: Built-in structured logging with `log/slog`, HTTP request tracking
- **🛡️ Secure by Default**: Constant-time auth comparison, automatic config validation, TLS support
- **⚡ High Performance**: Efficient filtering, thread-safe operations, optimized for Go
- **🎯 Type Safe**: Leverage Go's type system for compile-time safety
- **📖 Well Documented**: Clear examples, comprehensive tests, detailed API documentation

## Requirements

- Go 1.25 or higher

## Installation

```bash
go get github.com/marcelom97/scimgateway
```

## Quick Start

The gateway requires you to implement a custom plugin for your backend. See complete working examples in the `examples/` directory.

### Minimal Example Structure

```go
package main

import (
    "context"
    "log"
    
    "github.com/marcelom97/scimgateway"
    "github.com/marcelom97/scimgateway/config"
    "github.com/marcelom97/scimgateway/scim"
)

// Implement your plugin
type MyPlugin struct {
    name string
    // your backend connection (DB, LDAP, API client, etc.)
}

func NewMyPlugin(name string) *MyPlugin {
    return &MyPlugin{name: name}
}

func (p *MyPlugin) Name() string { return p.name }

func (p *MyPlugin) GetUsers(ctx context.Context, params scim.QueryParams) ([]*scim.User, error) {
    // Fetch users from your backend
    // Return as []*scim.User - adapter handles filtering if needed
    return []*scim.User{}, nil
}

func (p *MyPlugin) GetUser(ctx context.Context, id string, attributes []string) (*scim.User, error) {
    // Fetch single user by ID
    return &scim.User{}, nil
}

func (p *MyPlugin) CreateUser(ctx context.Context, user *scim.User) (*scim.User, error) {
    // Create user in your backend
    return user, nil
}

func (p *MyPlugin) ModifyUser(ctx context.Context, id string, patch *scim.PatchOp) error {
    // Apply PATCH operations
    return nil
}

func (p *MyPlugin) DeleteUser(ctx context.Context, id string) error {
    // Delete user from your backend
    return nil
}

// Implement Group methods similarly...
func (p *MyPlugin) GetGroups(ctx context.Context, params scim.QueryParams) ([]*scim.Group, error) { return nil, nil }
func (p *MyPlugin) GetGroup(ctx context.Context, id string, attributes []string) (*scim.Group, error) { return nil, nil }
func (p *MyPlugin) CreateGroup(ctx context.Context, group *scim.Group) (*scim.Group, error) { return nil, nil }
func (p *MyPlugin) ModifyGroup(ctx context.Context, id string, patch *scim.PatchOp) error { return nil }
func (p *MyPlugin) DeleteGroup(ctx context.Context, id string) error { return nil }

func main() {
    cfg := &config.Config{
        Gateway: config.GatewayConfig{
            BaseURL: "http://localhost:8080",
            Port:    8080,
        },
        Plugins: []config.PluginConfig{
            {
                Name: "myplugin",
                Auth: &config.AuthConfig{
                    Type: "basic",
                    Basic: &config.BasicAuth{
                        Username: "admin",
                        Password: "secret",
                    },
                },
            },
        },
    }
    
    gw := scimgateway.New(cfg)
    gw.RegisterPlugin(NewMyPlugin("myplugin"))
    
    if err := gw.Initialize(); err != nil {
        log.Fatal(err)
    }
    
    log.Println("Starting SCIM Gateway on :8080")
    if err := gw.Start(); err != nil {
        log.Fatal(err)
    }
}
```

**For complete working examples, see:**
- `examples/memory/` - In-memory reference implementation
- `examples/postgres/` - PostgreSQL backend
- `examples/sqlite/` - SQLite backend

Test your gateway:
```bash
# List users
curl -u admin:secret http://localhost:8080/myplugin/Users

# Create a user
curl -u admin:secret -X POST http://localhost:8080/myplugin/Users \
  -H "Content-Type: application/scim+json" \
  -d '{
    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    "userName": "john.doe",
    "name": {
      "givenName": "John",
      "familyName": "Doe"
    },
    "emails": [{"value": "john.doe@example.com", "primary": true}]
  }'

# Search with filter
curl -u admin:secret "http://localhost:8080/myplugin/Users?filter=userName%20eq%20%22john.doe%22"
```

## Usage Examples

### Embedded Mode (Use as HTTP Handler)

```go
gw := scimgateway.New(cfg)
gw.RegisterPlugin(NewMyPlugin("myplugin"))

if err := gw.Initialize(); err != nil {
    log.Fatal(err)
}

// Get the handler
handler, err := gw.Handler()
if err != nil {
    log.Fatal(err)
}

// Use as part of your existing HTTP server
mux := http.NewServeMux()
mux.Handle("/scim/", http.StripPrefix("/scim", handler))
http.ListenAndServe(":8080", mux)
```

The `Gateway` is itself an `http.Handler` once `Initialize` has succeeded, so `mux.Handle("/scim/", http.StripPrefix("/scim", gw))` works as well.

### Registering a Plugin with Its Authentication

`RegisterPluginWithAuth` binds a plugin and its authenticator in one call, without a configuration entry matched by name. It returns an error for a missing authenticator or a repeated plugin name:

```go
gw := scimgateway.New(&config.Config{
    Gateway: config.GatewayConfig{BaseURL: "https://scim.example.com"},
})
if err := gw.RegisterPluginWithAuth(NewMyPlugin("hr"), auth.NewBearerAuthenticator(token)); err != nil {
    log.Fatal(err)
}
// Serve a plugin without authentication on purpose:
// gw.RegisterPluginWithAuth(NewMyPlugin("public"), &auth.NoAuth{})
```

`Initialize` warns about a plugin served without authentication unless that is explicit, and fails when two plugins share a name.

### Stopping the Server

`Start` runs a server of its own; `Shutdown` stops it gracefully, and `Start` then returns nil:

```go
go func() {
    if err := gw.Start(); err != nil {
        log.Fatal(err)
    }
}()

<-ctx.Done() // for example, on SIGTERM
shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
defer cancel()
gw.Shutdown(shutdownCtx)
```

### Backend Errors

A plugin reports a missing resource with `scim.ErrNotFound`, a taken name with `scim.ErrUniqueness`, and any other client error with a `*scim.SCIMError`. An error of another type is logged and answered with a generic message; on GET, PATCH, PUT and DELETE of one resource it is answered 404 by default, which tells Entra ID and Okta that the resource does not exist although the backend may only be down. Set `StrictPluginErrors` to answer such errors with 500 everywhere, which v2 will make the only behaviour:

```go
cfg.Gateway.StrictPluginErrors = true
```

### Multiple Plugins with Different Authentication

Each plugin can have its own independent authentication configuration:

```go
cfg := &config.Config{
    Gateway: config.GatewayConfig{
        BaseURL: "http://localhost:8080",
        Port:    8080,
    },
    Plugins: []config.PluginConfig{
        {
            Name: "ldap",
            Auth: &config.AuthConfig{
                Type: "basic",
                Basic: &config.BasicAuth{Username: "admin", Password: "secret"},
            },
        },
        {
            Name: "database",
            Auth: &config.AuthConfig{
                Type: "bearer",
                Bearer: &config.BearerAuth{Token: "db-token-123"},
            },
        },
        {
            Name: "public",
            // No Auth field means no authentication required
        },
    },
}

gw := scimgateway.New(cfg)

// Register multiple backends (auth is configured per plugin)
gw.RegisterPlugin(NewLDAPPlugin("ldap"))
gw.RegisterPlugin(NewDatabasePlugin("database"))
gw.RegisterPlugin(NewPublicPlugin("public"))

if err := gw.Initialize(); err != nil {
    log.Fatal(err)
}

if err := gw.Start(); err != nil {
    log.Fatal(err)
}

// Access different backends with different auth:
// http://localhost:8080/ldap/Users       (requires basic auth: admin/secret)
// http://localhost:8080/database/Users   (requires bearer token: db-token-123)
// http://localhost:8080/public/Users     (no auth required)
```

Each `Name` must match the registered plugin's `Name()` exactly. `Initialize()` returns an error if authentication is configured for a plugin that is not registered.

### TLS Configuration

```go
cfg := &config.Config{
    Gateway: config.GatewayConfig{
        BaseURL: "https://localhost:8443",
        Port:    8443,
        TLS: &config.TLS{
            Enabled:  true,
            CertFile: "/path/to/cert.pem",
            KeyFile:  "/path/to/key.pem",
        },
    },
    Plugins: []config.PluginConfig{
        {
            Name: "myplugin",
            Auth: &config.AuthConfig{
                Type: "basic",
                Basic: &config.BasicAuth{Username: "admin", Password: "secret"},
            },
        },
    },
}
```

### Bearer Token Authentication (Per-Plugin)

Configure bearer token authentication for a specific plugin:

```go
cfg := &config.Config{
    Gateway: config.GatewayConfig{
        BaseURL: "http://localhost:8080",
        Port:    8080,
    },
    Plugins: []config.PluginConfig{
        {
            Name: "myplugin",
            Auth: &config.AuthConfig{
                Type: "bearer",
                Bearer: &config.BearerAuth{Token: "my-secret-token"},
            },
        },
    },
}

gw := scimgateway.New(cfg)
gw.RegisterPlugin(NewMyPlugin("myplugin"))
```

Test with:
```bash
curl -H "Authorization: Bearer my-secret-token" http://localhost:8080/myplugin/Users
```

### Custom Authentication

Implement the `auth.Authenticator` interface:

```go
type Authenticator interface {
    Authenticate(r *http.Request) error
}
```

Pass it via config:

```go
jwtAuth := &MyJWTAuthenticator{publicKey, audience, issuer}

cfg := &config.Config{
    Plugins: []config.PluginConfig{{
        Name: "myplugin",
        Auth: &config.AuthConfig{
            Type: "custom",
            Custom: &config.CustomAuth{Authenticator: jwtAuth},
        },
    }},
}
```

Optionally implement `auth.SchemeProvider` too, so that `401` responses and `/{plugin}/ServiceProviderConfig` tell clients how to authenticate:

```go
func (a *MyJWTAuthenticator) Schemes() []auth.Scheme {
    return []auth.Scheme{{
        Type:        "oauthbearertoken",
        Name:        "JWT",
        Description: "JWT bearer token",
        Challenge:   `Bearer realm="my-app"`, // WWW-Authenticate header
    }}
}
```

Without it, `401` responses carry a `Basic` challenge and `authenticationSchemes` is empty.

Implement `auth.PrincipalAuthenticator` as well to tell plugins who the caller is. The gateway then calls `AuthenticatePrincipal` instead of `Authenticate`, once per request, and stores the `auth.Principal` it returns in the request context, which every plugin call receives:

```go
func (a *MyJWTAuthenticator) AuthenticatePrincipal(r *http.Request) (auth.Principal, error) {
    claims, err := a.validate(r)
    if err != nil {
        return auth.Principal{}, err
    }
    return auth.Principal{Subject: claims.Subject, Scheme: "Bearer", Claims: claims.Map()}, nil
}

// In a plugin
if caller, ok := auth.FromContext(ctx); ok {
    log.Printf("created by %s", caller.Subject)
}
```

The built-in Basic, Bearer and Multi authenticators name the caller too. A type that embeds one of them and overrides `Authenticate` decides with its own `Authenticate`, as before, and gives no principal unless it implements `AuthenticatePrincipal` itself.

**Example:** `examples/jwt-auth/` - JWT with RSA signatures (~100 lines)

Only Basic and Bearer auth are built-in to keep the core minimal.

## Creating Custom Plugins

Implement the `plugin.Plugin` interface to connect your backend:

```go
package myplugin

import (
    "context"
    "time"

    "github.com/marcelom97/scimgateway/scim"
)

type MyPlugin struct {
    name string
    // your backend connection (database, LDAP client, API client, etc.)
}

func New(name string) *MyPlugin {
    return &MyPlugin{name: name}
}

func (p *MyPlugin) Name() string {
    return p.name
}

// GetUsers returns all users from your backend
// The adapter will handle filtering, pagination, sorting if you return all data
func (p *MyPlugin) GetUsers(ctx context.Context, params scim.QueryParams) ([]*scim.User, error) {
    // Simple approach: return all users as []*scim.User
    // The adapter handles filtering/pagination/sorting
    users := p.fetchAllUsersFromBackend()  // returns []*scim.User
    return users, nil

    // To filter, sort and page in your backend instead, keep GetUsers
    // returning every user and implement the optional scim.UserQuerier
    // (see PLUGIN_DEVELOPMENT.md)
}

// GetUser returns a single user by ID
func (p *MyPlugin) GetUser(ctx context.Context, id string, attributes []string) (*scim.User, error) {
    // Fetch user from your backend
    // The 'attributes' parameter can be used to optimize database queries (column projection)
    user := p.fetchUserByID(id)
    return user, nil
}

// CreateUser creates a new user in your backend
func (p *MyPlugin) CreateUser(ctx context.Context, user *scim.User) (*scim.User, error) {
    // user is *scim.User with fields: UserName, Name, Emails, Active, etc.
    // Create user in your backend and return the created user with ID and metadata
    now := time.Now()
    user.ID = generateID()
    user.Meta = &scim.Meta{
        ResourceType: "User",
        Created:      &now,
        LastModified: &now,
        Version:      "1",
    }
    
    p.saveUserToBackend(user)
    return user, nil
}

// ModifyUser applies PATCH operations to a user
func (p *MyPlugin) ModifyUser(ctx context.Context, id string, patch *scim.PatchOp) error {
    // Get existing user
    user := p.fetchUserByID(id)

    // Apply the PATCH operations to the user in place
    if err := scim.NewPatchProcessor().ApplyPatch(user, patch); err != nil {
        return err
    }

    p.saveUserToBackend(user)
    return nil
}

// DeleteUser removes a user from your backend
func (p *MyPlugin) DeleteUser(ctx context.Context, id string) error {
    return p.deleteUserFromBackend(id)
}

// Implement Group methods similarly:
// GetGroups, GetGroup, CreateGroup, ModifyGroup, DeleteGroup
```

**Key Points:**
- All methods return typed SCIM structs: `*scim.User`, `*scim.Group`
- The adapter handles SCIM protocol details (filtering, pagination, attribute selection)
- You can optimize by implementing filtering in your backend (SQL WHERE, LDAP filters, etc.)
- See `examples/custom-plugin/` for a complete template

## API Endpoints

The gateway provides standard SCIM 2.0 endpoints:

### Users
- `GET /{plugin}/Users` - List all users (supports filtering, pagination, sorting, attributes)
- `POST /{plugin}/Users` - Create a user
- `GET /{plugin}/Users/{id}` - Get a specific user
- `PUT /{plugin}/Users/{id}` - Replace a user
- `PATCH /{plugin}/Users/{id}` - Modify a user
- `DELETE /{plugin}/Users/{id}` - Delete a user

### Groups
- `GET /{plugin}/Groups` - List all groups
- `POST /{plugin}/Groups` - Create a group
- `GET /{plugin}/Groups/{id}` - Get a specific group
- `PUT /{plugin}/Groups/{id}` - Replace a group
- `PATCH /{plugin}/Groups/{id}` - Modify a group
- `DELETE /{plugin}/Groups/{id}` - Delete a group

### Search
- `POST /{plugin}/.search` - Search across resource types

### Bulk Operations
- `POST /{plugin}/Bulk` - Perform multiple operations in a single request

### Discovery
- `GET /{plugin}/ServiceProviderConfig` - Server capabilities and the plugin's authentication schemes
- `GET /{plugin}/Schemas` - Supported schemas
- `GET /{plugin}/Schemas/{id}` - One schema, by its URN
- `GET /{plugin}/ResourceTypes` - Resource type definitions
- `GET /{plugin}/ResourceTypes/{id}` - One resource type (`User` or `Group`)

Discovery endpoints are always public, even when the plugin has authentication configured, so clients can find out how to authenticate.

## Query Parameters

### Filtering
Use the `filter` parameter with SCIM filter expressions:

```bash
# Simple equality
filter=userName eq "john.doe"

# Contains
filter=emails co "example.com"

# Logical operators
filter=userName eq "john" and active eq true

# Complex attribute paths
filter=emails[type eq "work"].value co "example.com"
```

Supported operators: `eq`, `ne`, `co`, `sw`, `ew`, `pr`, `gt`, `ge`, `lt`, `le`, `and`, `or`, `not`

### Pagination
```bash
# Get items 11-20
?startIndex=11&count=10
```

### Sorting
```bash
# Sort by username ascending
?sortBy=userName&sortOrder=ascending
```

### Attribute Selection
```bash
# Return only specific attributes
?attributes=userName,emails,name

# Exclude attributes
?excludedAttributes=groups,roles
```

## PATCH Operations

PATCH requests support three operations:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [
    {
      "op": "add",
      "path": "emails",
      "value": [{"value": "new@example.com", "type": "work"}]
    },
    {
      "op": "replace",
      "path": "active",
      "value": false
    },
    {
      "op": "remove",
      "path": "emails[type eq \"work\"]"
    }
  ]
}
```

## Bulk Operations

Perform multiple operations in a single request:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
  "Operations": [
    {
      "method": "POST",
      "path": "/Users",
      "bulkId": "user1",
      "data": {
        "userName": "john.doe",
        "name": {"givenName": "John", "familyName": "Doe"}
      }
    },
    {
      "method": "POST",
      "path": "/Groups",
      "data": {
        "displayName": "Admins",
        "members": [{"value": "bulkId:user1"}]
      }
    }
  ]
}
```

The gateway automatically detects circular bulkId references and returns proper error responses.

## Testing

```bash
# Run all tests
go test ./...

# Run tests with coverage
go test ./... -cover

# Run specific package tests
go test ./scim -v
go test ./plugin -v
go test ./auth -v

# Using Makefile
make test      # tests with the race detector
make examples  # build and test every example module
make lint      # golangci-lint on the library and the examples
make all       # tidy, fmt, build, test, examples, lint
```

### Testing a Plugin

`scimtest.TestPlugin` checks that a plugin keeps the contract the gateway relies on (not-found errors, unique user names, copies, failed PATCH changing nothing), and replays against it the requests that Microsoft Entra ID, Okta and OneLogin send:

```go
func TestMyPlugin(t *testing.T) {
    scimtest.TestPlugin(t, func(t *testing.T) plugin.Plugin {
        return NewMyPlugin("myplugin") // a fresh, empty plugin for each check
    })
}
```

`scimtest.MemoryPlugin` is an in-memory plugin for tests and prototypes.

## Project Structure

```
.
├── auth/           # Authentication middleware and providers
├── config/         # Configuration types and defaults
├── examples/       # Example implementations
│   ├── memory/        # In-memory reference implementation
│   ├── postgres/      # PostgreSQL backend
│   ├── sqlite/        # SQLite backend
│   ├── jwt-auth/      # Custom JWT authentication
│   └── custom-plugin/ # Plugin template
├── internal/       # Test utilities (an in-memory plugin)
├── plugin/         # Plugin interface, registry and per-plugin authentication
├── scim/           # SCIM protocol implementation
│   ├── attributes.go     # Attribute selection and sorting
│   ├── bulk.go           # Bulk operations
│   ├── discovery.go      # Schemas, resource types, service provider config
│   ├── errors.go         # SCIM errors
│   ├── etag.go           # ETags and versions
│   ├── filter.go         # Filter parser and evaluator
│   ├── handler.go        # Response writing and query parameters
│   ├── limits.go         # Request limits and password rules
│   ├── patch.go          # PATCH operations
│   ├── plugin_results.go # Reading results from plugins
│   ├── query.go          # Optional QueryUsers/QueryGroups interfaces
│   ├── query_utils.go    # In-memory filtering, sorting and paging
│   ├── replace.go        # PUT, and the optional ReplaceUser/ReplaceGroup
│   ├── response.go       # Preparing resources for responses
│   ├── search.go         # POST /.search
│   ├── server.go         # HTTP routes and handlers
│   ├── types.go          # SCIM resource types
│   └── validation.go     # Input validation
├── test/           # HTTP-level integration and compliance tests
├── gateway.go      # Gateway: configuration, plugins, server
└── middleware.go   # Request logging
```

## SCIM 2.0 Compliance

This library implements the SCIM 2.0 specifications, with the exceptions in [Known Limitations](#known-limitations):

- **[RFC 7642](https://datatracker.ietf.org/doc/html/rfc7642)**: SCIM Definitions, Overview, Concepts, and Requirements
- **[RFC 7643](https://datatracker.ietf.org/doc/html/rfc7643)**: SCIM Core Schema - Defines User, Group, and other resource schemas
- **[RFC 7644](https://datatracker.ietf.org/doc/html/rfc7644)**: SCIM Protocol - Defines HTTP endpoints, filtering, pagination, bulk operations

### Compliance Features

**Filter Processing:**
- ✅ All comparison operators: `eq`, `ne`, `co`, `sw`, `ew`, `pr`, `gt`, `ge`, `lt`, `le`
- ✅ Logical operators: `and`, `or`, `not` with proper precedence
- ✅ Complex attribute paths: `emails[type eq "work"].value`
- ✅ Case-insensitive value comparisons, as RFC 7644 requires for attributes that are not case-exact; identifiers (`id`, and member and group references) compare with case (see COMPLIANCE.md)

**Query Parameters:**
- ✅ `attributes` and `excludedAttributes` with mutual exclusivity enforcement
- ✅ Sorting by any attribute (`sortBy`, `sortOrder`)
- ✅ Pagination with `startIndex` and `count`
- ✅ Nested attribute support (e.g., `name.familyName`, `emails.value`)

**Operations:**
- ✅ PATCH operations (`add`, `remove`, `replace`) with path expressions
- ✅ Bulk operations with `bulkId` reference resolution
- ✅ Circular dependency detection in bulk operations
- ✅ ETag support for optimistic concurrency control

**Error Handling:**
- ✅ Proper HTTP status codes (400, 404, 409, 500, etc.)
- ✅ SCIM error schema responses with `scimType`
- ✅ Detailed error messages

**Metadata:**
- ✅ `meta.created`, `meta.lastModified`, `meta.version`, `meta.location`
- ✅ `meta.resourceType` for resource identification

For detailed compliance test results and edge case handling, see [COMPLIANCE.md](COMPLIANCE.md).

## Logging and Observability

The gateway includes optional structured logging using Go's standard `log/slog` package:

```go
import "log/slog"

// JSON logging to stdout
logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
    Level: slog.LevelInfo,
}))
gw.SetLogger(logger)

// Text logging to a file
file, _ := os.OpenFile("gateway.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
logger := slog.New(slog.NewTextHandler(file, &slog.HandlerOptions{
    Level: slog.LevelWarn, // Only log warnings and errors
}))
gw.SetLogger(logger)

// No logging (default)
gw.SetLogger(nil) // Or simply don't call SetLogger()
```

**What gets logged:**
- Gateway initialization and startup events
- Plugin registration and lookup failures
- Configuration validation errors
- HTTP requests (method, path, status code, duration, client IP, user agent)
- Request failures and errors

**Log Levels:**
- `INFO`: Successful requests (status 2xx-3xx)
- `WARN`: Client errors (status 4xx)
- `ERROR`: Server errors (status 5xx), initialization failures

## Configuration Validation

The gateway automatically validates your configuration on initialization:

```go
cfg := &config.Config{
    Gateway: config.GatewayConfig{
        BaseURL: "invalid-url",  // ❌ Invalid
        Port:    99999,          // ❌ Out of range
    },
    Plugins: []config.PluginConfig{}, // ❌ No plugins
}

gw := scimgateway.New(cfg)
err := gw.Initialize()
// Returns detailed error:
// "invalid configuration: config validation failed with 3 errors:
//   1. config validation error [gateway.baseURL]: invalid URL format
//   2. config validation error [gateway.port]: port 99999 is out of range: must be between 1 and 65535
//   3. config validation error [plugins]: at least one plugin must be configured"
```

**Validation checks:**
- BaseURL format (must be valid http/https URL with host)
- Port range (1-65535)
- TLS configuration (cert and key files required when enabled)
- Per-plugin authentication configuration (credentials required for basic/bearer auth types)
- Plugin configuration (at least one plugin, no duplicates, valid names)
- Plugin registration (at least one plugin must be registered)

## Known Limitations

- **Case Sensitivity**: Attribute names are case-insensitive, as the spec requires. String values in filters compare case-insensitively, which RFC 7644 requires for attributes that are not case-exact. Identifiers, `id` and the values of member and group references, compare with case; the case-exact `externalId` is compared without case (see COMPLIANCE.md).

- **Filter Limits**: Filters are limited to 64 KiB, 64 levels of parentheses and 100 comparisons.

- **Request Limits**: By default, request bodies are limited to 10 MiB, bulk requests to 1 MiB and 1,000 operations, PATCH requests to 1,000 operations (the same limit), and pages to 1,000 results. The JSON values in a body and the work of a PATCH are limited too. Change the first five with `config.GatewayConfig.Limits`, or `scim.Server.SetLimits` when you use the `scim` package directly. See [SECURITY.md](SECURITY.md#operation-limits) for all limits.

- **ETag and Versioning**: The ETag is a hash of the resource as the gateway returns it, without `meta.version` and the password, and `meta.version` in single-resource responses holds the same value. It changes whenever a returned attribute changes, including `meta.lastModified`. The `If-Match` check and the write are separate plugin calls, so two concurrent writes with the same ETag can both succeed. `meta.version` holds the ETag, `W/"<hash>"`, in every response, including lists and search.

- **Schema Extensions**: The enterprise User extension is supported. Attributes of other extensions are dropped, and custom schemas cannot be added to `/Schemas` without code changes.

- **Internationalization**: String comparisons in filters use Go's default string comparison, which may not handle all Unicode normalization cases as expected.

## Performance Considerations

### Plugin Optimization
Plugins can return all data from `GetUsers` and let the adapter filter, sort and page it (simple approach). To do that work in your backend, implement the optional `scim.UserQuerier` and `scim.GroupQuerier`: the adapter then uses their page and `totalResults` as they are. `GetUsers` must still return every user. See [PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md#approach-2-optimized-process-filters-natively) and `examples/postgres`.

### Thread Safety
- All gateway operations are thread-safe
- Custom plugins should implement their own concurrency controls as needed
- Use `sync.RWMutex` for read-heavy workloads

## Examples

See the `examples/` directory for complete working examples:

- `examples/memory/` - In-memory storage reference implementation
- `examples/postgres/` - PostgreSQL backend with query builder
- `examples/sqlite/` - SQLite backend implementation
- `examples/jwt-auth/` - Custom JWT authentication example
- `examples/custom-plugin/` - Template for implementing custom plugins

## Contributing

Contributions are welcome! Please ensure:

1. All tests pass: `go test ./...`
2. Code is formatted: `go fmt ./...`
3. Changes comply with SCIM 2.0 specifications (RFC 7642 & 7643 & 7644)
4. New features include tests

## License

MIT License - see [LICENSE](LICENSE) file for details.

## Documentation

- [Security](SECURITY.md) - Security considerations and vulnerability reporting
- [Plugin Development](PLUGIN_DEVELOPMENT.md) - Guide to building custom plugins
- [Compliance](COMPLIANCE.md) - SCIM 2.0 RFC compliance status
- [Compatibility](COMPATIBILITY.md) - What a release may change, and versioning
- [Changelog](CHANGELOG.md) - Changes and upgrade notes for each release

## Links

### SCIM 2.0 Specifications
- [RFC 7642 - SCIM: Definitions, Overview, Concepts, and Requirements](https://datatracker.ietf.org/doc/html/rfc7642)
- [RFC 7643 - SCIM: Core Schema](https://datatracker.ietf.org/doc/html/rfc7643)
- [RFC 7644 - SCIM: Protocol](https://datatracker.ietf.org/doc/html/rfc7644)

## Support

- **Issues**: Report bugs or request features via [GitHub Issues](https://github.com/marcelom97/scimgateway/issues)
- **Questions**: Use [GitHub Discussions](https://github.com/marcelom97/scimgateway/discussions) for questions and community support

## Acknowledgments

This project was inspired by the excellent [Node.js SCIM Gateway](https://github.com/jelhub/scimgateway) by Jarle Elshaug. While this is a complete reimplementation in Go with different architectural decisions, we appreciate the pioneering work done in the Node.js ecosystem.
