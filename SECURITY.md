# Security Policy

This document describes security considerations for scimgateway and how to report vulnerabilities.

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |
| 0.x     | :x: (use latest)   |

We recommend always using the latest version.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them via GitHub's private vulnerability reporting:

1. Go to the [Security tab](https://github.com/marcelom97/scimgateway/security)
2. Click "Report a vulnerability"
3. Provide a detailed description

### What to Include

- Type of vulnerability
- Steps to reproduce
- Affected versions
- Potential impact
- Any suggested fixes (optional)

### Response Timeline

- **Initial response**: Within 48 hours
- **Status update**: Within 7 days
- **Fix timeline**: Depends on severity (critical: ASAP, high: 30 days, medium: 90 days)

## Security Features

### Authentication

scimgateway provides built-in authentication with security best practices:

**Constant-Time Comparison**

All credential comparisons use `crypto/subtle.ConstantTimeCompare` to prevent timing attacks:

```go
// Both basic auth and bearer token use constant-time comparison
subtle.ConstantTimeCompare([]byte(provided), []byte(expected))
```

**Generic Error Messages**

Authentication failures return generic messages to prevent user enumeration:
- Basic auth: "invalid credentials"
- Bearer token: "invalid token"

**Custom Authentication**

For advanced authentication (JWT, OAuth2, SAML), implement the `auth.Authenticator` interface. See `examples/jwt-auth/` for a secure JWT implementation.

### Operation Limits

Built-in limits prevent resource exhaustion. The server enforces them, and `ServiceProviderConfig` advertises the bulk and result limits. The request body, bulk and result limits can be changed with `config.GatewayConfig.Limits`; the values below are the defaults:

| Limit | Value | When exceeded |
|-------|-------|---------------|
| Request body | 10 MiB | 413 Payload Too Large |
| JSON values in a request body | 500,000; with a larger `MaxRequestBodyBytes` than the default, one for every 21 bytes of it | 413 Payload Too Large |
| Work of a PATCH, or of all operations of a bulk request | 55 million looks at a stored value, and in proportion more when `MaxBulkOperations` is raised; long values and comparisons without case count more, and in a bulk request each operation also counts the size and the values of the resource it reads | 413 Payload Too Large |
| Copies that a PATCH writes of the values it carries | 4 MiB | 413 Payload Too Large |
| Bulk MaxPayloadSize | 1 MiB | 413 Payload Too Large |
| Bulk MaxOperations | 1,000 | 413 Payload Too Large |
| Results per page (`count`) | 1,000 | `count` is lowered to 1,000 |
| Names in `attributes` or `excludedAttributes` | 200, and 16 KiB together | 400 |
| Length of an attribute name in these, in `sortBy` and in a filter | 1,024 bytes | 400 |
| Filter length | 64 KiB | 400 invalidFilter |
| Filter nesting | 64 levels of parentheses | 400 invalidFilter |
| Filter comparisons | 100, including those inside value paths | 400 invalidFilter |

`Gateway.Start()` serves with a 10 second `ReadHeaderTimeout`, a 20 second `ReadTimeout`, a 5 minute `WriteTimeout` and a 120 second `IdleTimeout`. When you embed the gateway with `Handler()`, configure timeouts on your own `http.Server`.

### Requests from Other Origins

A browser adds Basic credentials and client certificates to a request that a page of another origin makes. A `POST` whose `Sec-Fetch-Site` or `Origin` header names one is answered 403, unless its `Content-Type` is JSON: for that, and for `PUT`, `PATCH` and `DELETE`, a browser asks first, and your own CORS rules decide. Identity providers send neither header.

### Read-Only and Write-Only Attributes

- `password` is never returned (RFC 7643 section 4.1.1) and is not part of the ETag. Filters or `sortBy` on it are rejected with 400, because matching on it would let a client recover it. A PUT without a password keeps the stored one.
- `id` and `meta` are assigned by the service provider. A client-supplied `id` or `meta` is ignored on create. A PATCH path into them, in any casing and also when qualified with the core schema URN, is rejected with 400 `mutability` before the plugin sees the request, and they are removed from the value of a PATCH operation without a path.
- These checks recognise the spellings the gateway's own parsers understand. A plugin that parses PATCH paths, filters or `sortBy` itself must still refuse `id`, `meta` and `password` in its own grammar.

### Input Validation

scimgateway validates all inputs according to SCIM 2.0 specifications:

- **Schema validation**: Resources must include required schemas
- **Attribute validation**: Required attributes are enforced
- **Filter parsing**: Strict parsing with clear error messages
- **PATCH validation**: Operations validated before application

### Error Handling

Error responses follow SCIM 2.0 format without exposing internal details:

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
  "status": "400",
  "scimType": "invalidFilter",
  "detail": "Invalid filter syntax at position 15"
}
```

Internal errors (stack traces, file paths) are never exposed to clients. When a plugin returns an error that is not a `*scim.SCIMError`, the gateway logs it and sends a generic message. The `detail` of a `*scim.SCIMError` is sent as it is, so do not put backend error text in it.

The gateway discards its logs unless you call `SetLogger`, so set a logger in production to see these errors.

## SCIM-Specific Security Considerations

### Filter Complexity

Complex filter expressions can consume CPU resources. The filter parser handles this efficiently, but be aware:

- Filters are limited to 64 KiB, 64 levels of parentheses and 100 comparisons
- Complex filters on large datasets increase processing time
- Consider implementing filter support in your plugin for database-level optimization

**Mitigation**: The gateway filters, sorts and pages in memory, so a plugin that returns every resource from `GetUsers` is read in full on each list. For large datasets, implement the optional `scim.UserQuerier` and `scim.GroupQuerier` interfaces and filter and page in the backend, as the PostgreSQL example does.

### Bulk Operations

Bulk operations can process up to 1,000 operations in a single request:

- Each operation is processed sequentially
- Circular `bulkId` references are detected and rejected
- Failed operations don't roll back successful ones (per SCIM spec)

**Mitigation**: The operation and payload limits, 1,000 operations and 1 MiB by default, are enforced with 413 responses. The same operation limit, `MaxBulkOperations`, bounds the operations of one PATCH request, because each can walk a whole multi-valued attribute such as a group's members. What the operations cost together is bounded as well, also when a plugin applies them with `scim.PatchProcessor`: `ApplyPatch` then returns a `*scim.SCIMError` with status 413, which the plugin should return as it is. Set other limits with `config.GatewayConfig.Limits`; raising `MaxBulkOperations` also raises the `bulk.maxOperations` that ServiceProviderConfig advertises.

### Resource Size

Large resources (users with many group memberships, groups with many members) can impact:

- JSON parsing time
- Memory usage
- Response size

**Mitigation**: Implement pagination in your plugin for member lists. Use `attributes` parameter to request only needed fields.

## Plugin Developer Guidelines

When implementing a plugin, follow these security practices:

### Prevent SQL Injection

Always use parameterized queries:

```go
// CORRECT: Parameterized query
row := db.QueryRow("SELECT * FROM users WHERE id = $1", userID)

// WRONG: String concatenation (SQL injection risk!)
row := db.QueryRow("SELECT * FROM users WHERE id = '" + userID + "'")
```

### Validate Input

Validate all input before database operations:

```go
func (p *Plugin) GetUser(ctx context.Context, id string, attrs []string) (*scim.User, error) {
    // Validate ID format
    if !isValidUUID(id) {
        return nil, scim.ErrNotFound("User", id)
    }
    // ... proceed with database query
}
```

### Sanitize Errors

Don't expose internal details in error messages:

```go
// CORRECT: Generic error
if err != nil {
    logger.Error("database error", "error", err, "user_id", id)
    return nil, scim.ErrInternalServer("failed to retrieve user")
}

// WRONG: The detail of a *scim.SCIMError is sent to the client as it is
if err != nil {
    return nil, scim.ErrInternalServer(fmt.Sprintf("PostgreSQL error: %v", err))
}
```

### Secure Logging

Never log sensitive data:

```go
// CORRECT: Log operation without sensitive data
logger.Info("user authenticated", "user_id", user.ID)

// WRONG: Logs credentials
logger.Info("login attempt", "password", password)
```

### Authentication Context

The built-in authenticators do not pass the caller's identity to plugins, and nothing sets an `auth_info` context value. A custom `auth.Authenticator` can attach its own data to the request context, as the JWT example does with its claims (`examples/jwt-auth`), and a plugin can read it from the `ctx` it receives. Use such data for audit logging, not for trust decisions the gateway has already made.

## Dependencies

scimgateway maintains minimal dependencies to reduce attack surface:

| Dependency | Purpose | Security Notes |
|------------|---------|----------------|
| `github.com/google/uuid` | UUID generation | Well-maintained, widely used |

No other external dependencies. All functionality is implemented using Go standard library.

## Security Checklist

Before deploying to production:

- [ ] Use HTTPS (TLS 1.2+)
- [ ] Configure strong authentication (bearer token or custom auth)
- [ ] Use strong, random tokens (32+ bytes, cryptographically random)
- [ ] Secure database credentials (environment variables, secret manager)
- [ ] Implement rate limiting (external load balancer or middleware)
- [ ] Enable audit logging
- [ ] Review plugin code for SQL injection
- [ ] Test error responses don't leak internal details
- [ ] Configure appropriate timeouts
- [ ] Keep scimgateway updated

## Changelog

Security-related changes are documented in [CHANGELOG.md](CHANGELOG.md) with the `security` label.
