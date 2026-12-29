# Migrating from scimgateway v1 to v2

v2 is a new module, `github.com/marcelom97/scimgateway/v2`. It can be imported beside v1 while you move.

An application changes a few lines. A plugin becomes a **backend**, mostly by deletion: the gateway now applies PATCH and PUT, validates, filters what a store cannot, and answers with the version the store keeps.

How much work is that? The PostgreSQL example of v1.4 was 899 lines of code without its tests: the plugin, a query builder and `main`. Its port is about 540, and does more: many tenants in one database, members as rows of their own, and hashed passwords, where v1's example kept the clear text in its JSON column. The query builder is gone; `contrib/sqlfilter` does its work. The SQL was the easy part. The rest was what v1 let pass: comparing without case as the gateway does, for all letters; giving a group a new version when one of its members is deleted; and answering an id or a value the database refuses with 404 or 400 instead of 500. The test kit checks the first two.

## Contents

1. [Read this first: two things the compiler cannot find](#1-read-this-first-two-things-the-compiler-cannot-find)
2. [Two ways forward](#2-two-ways-forward)
3. [An application](#3-an-application)
4. [A plugin becomes a backend](#4-a-plugin-becomes-a-backend)
5. [A SQL plugin](#5-a-sql-plugin)
6. [Authentication and tenants](#6-authentication-and-tenants)
7. [Stored data](#7-stored-data)
8. [What changes on the wire](#8-what-changes-on-the-wire)
9. [Testing your backend](#9-testing-your-backend)
10. [Old to new, by identifier](#10-old-to-new-by-identifier)
11. [Checklist](#11-checklist)

## 1. Read this first: two things the compiler cannot find

### Errors

**In v2 an error your backend returns is a 500 unless it is one of the errors of package `scim`.** There is no fallback to 404 on any endpoint.

In v1 an error that was not a `*scim.SCIMError` became 404 on GET, PUT, PATCH and DELETE. Code like this worked by accident:

```go
// v1: a missing row answered 404 only because every unknown error did
if err := row.Scan(&user); err != nil {
    return nil, err // sql.ErrNoRows, and also "connection refused"
}
```

In v2 it answers 500 for a missing user. Search your backend for every `return err` and `return nil, err` on a path that reads one resource, and decide what each means:

```go
// v2
switch {
case errors.Is(err, sql.ErrNoRows):
    return nil, scim.ErrNotFound
case isConnectionError(err):
    return nil, scim.RetryAfter(scim.ErrUnavailable, 5*time.Second, err) // 503 with Retry-After
case err != nil:
    return nil, err // 500, logged with its text; the client sees a fixed body
}
```

Which error for an outage: `scim.ErrUnavailable` when trying again later can help; a plain error otherwise; `scim.ErrNotFound` only when you know the resource is not there.

| v1 | v2 |
| --- | --- |
| `scim.ErrNotFound("User", id)` | `scim.ErrNotFound`, or `fmt.Errorf("user %s: %w", id, scim.ErrNotFound)` |
| `scim.ErrUniqueness(detail)` | `scim.Errorf(scim.ErrUniqueness, "%s", detail)` |
| `scim.ErrInvalidFilter(detail)`, `scim.ErrInvalidValue(detail)` | `scim.Errorf(scim.ErrInvalidFilter, ...)`, `scim.Errorf(scim.ErrInvalidValue, ...)` |
| `scim.ErrForbidden()` | `scim.ErrForbidden` |
| `scim.ErrNotImplemented(feature)` | `scim.ErrNotSupported`; for a missing resource type, leave the field of `scim.Backend` nil |
| `scim.ErrInternalServer(detail)` | return the error; it is logged, and never sent |
| `scim.NewSCIMError(429, ...)`, `503` | `scim.RetryAfter(scim.ErrRateLimited, after, cause)`, `scim.RetryAfter(scim.ErrUnavailable, after, cause)` |
| `scim.IsNotFound(err)`, `scim.IsUniqueness(err)` | `errors.Is(err, scim.ErrNotFound)`, `errors.Is(err, scim.ErrUniqueness)` |
| `scim.ErrTooMany(detail)` | `scim.Errorf(scim.ErrTooMany, ...)` |
| `scim.ErrMutability`, `ErrNoTarget`, `ErrInvalidPath`, `ErrInvalidSyntax` from a plugin | Not returned by a backend any more: the gateway produces them |
| `*scim.SCIMError`, `StrictPluginErrors` | Gone. Strict is the only behaviour |

Two details:

- A resource that is `nil` with a `nil` error is a 500, where v1.3.1 and later answered 404.
- The kind of a `*scim.Error` decides the response, and its cause does not: `scim.RetryAfter(scim.ErrUnavailable, d, cause)` is 503 whatever `cause` wraps. `errors.Is` on such an error sees the kind only; read the cause from the `Err` field.

### Passwords

**Do not return a stored password, or its hash, in the `Password` field.** The gateway discards whatever comes back in it, so nothing leaks. But check what your `Replace` does with the field on the way in:

- A non-empty `Password` given to `Create` or `Replace` is **new clear text** from the client.
- An empty `Password` given to `Replace` means **keep the stored one**.

In v1 the gateway kept the stored password across a PUT for you (v1.2.0). In v2 that is your store's line:

```go
if next.Password == "" {
    next.Password = stored.Password // empty means "keep"
}
```

A store that hashes whatever arrives, without this line, wipes the password on every PATCH. `scimtest.TestBackend` with `scimtest.VerifyPassword` checks it.

## 2. Two ways forward

| Way | Work | You get |
| --- | --- | --- |
| **Port the plugin** (sections 4 and 5) | Mostly deleting | Everything |
| **Stay on v1.4.x** | None | Security fixes of high and critical severity for 6 months after v2.0.0, until the date in [SECURITY.md](../../SECURITY.md) |

**There is no adapter that runs a v1 plugin under v2.** It could not give the plugin what v2 is for: an atomic `If-Match`, versions of its own, extension data and `Retry-After`.

## 3. An application

### Before (v1.4)

```go
import (
    "github.com/marcelom97/scimgateway"
    "github.com/marcelom97/scimgateway/config"
)

cfg := &config.Config{
    Gateway: config.GatewayConfig{BaseURL: "http://localhost", Port: 8080},
    Plugins: []config.PluginConfig{{
        Name: "memory",
        Auth: &config.AuthConfig{
            Type:  "basic",
            Basic: &config.BasicAuth{Username: "admin", Password: "secret"},
        },
    }},
}
gw := scimgateway.New(cfg)
gw.SetLogger(logger)
gw.RegisterPlugin(memory.New("memory")) // joined to its auth by the name string
if err := gw.Initialize(); err != nil {
    log.Fatal(err)
}
if err := gw.Start(); err != nil { // owns the http.Server
    log.Fatal(err)
}
```

### After (v2)

```go
import (
    scimgateway "github.com/marcelom97/scimgateway/v2"
    "github.com/marcelom97/scimgateway/v2/auth"
    "github.com/marcelom97/scimgateway/v2/scimtest"
)

gw, err := scimgateway.New(scimgateway.Options{
    BaseURL: "http://localhost:8080",
    Logger:  logger,
})
if err != nil {
    log.Fatal(err)
}
// The authenticator is an argument of the call that makes the backend reachable.
// nil is refused; auth.None() serves openly, on purpose.
if err := gw.Mount("memory", scimtest.NewMemoryBackend().Backend(), auth.Basic("admin", "secret")); err != nil {
    log.Fatal(err)
}
srv := &http.Server{
    Addr:              ":8080",
    Handler:           gw, // or http.StripPrefix("/scim", gw)
    ReadHeaderTimeout: 10 * time.Second,
    IdleTimeout:       2 * time.Minute,
}
log.Fatal(srv.ListenAndServe())
```

| v1 | v2 |
| --- | --- |
| `config.Config`, `config.GatewayConfig`, `config.PluginConfig`, `config.AuthConfig` | `scimgateway.Options`; one `Mount` per backend |
| `New(cfg)`, `NewWithDefaults()` | `New(Options) (*Gateway, error)` |
| `RegisterPlugin`, `RegisterPluginWithAuth` | `Mount(name, backend, authenticator)` |
| `Initialize()` | Gone: `New` and `Mount` validate |
| `SetLogger` | `Options.Logger` |
| `config.Limits`, `SetLimits` | `Options.Limits`, with more limits; zero keeps a default |
| `StrictPluginErrors` | Gone: always |
| `Start()`, `Shutdown(ctx)`, `config.TLS`, `Port` | Your own `http.Server` |
| `Handler()` | The gateway is the handler |
| `Config()`, `PluginManager()` | Gone |

Things to know:

- **A plugin that was served without authentication because its name was missing from the configuration does not mount** until you write `auth.None()`. If that surprises you, v1 was serving it openly.
- **Empty credentials do not mount.** `auth.Basic(os.Getenv("SCIM_USER"), os.Getenv("SCIM_PASSWORD"))` with a variable unset makes `Mount` return an error that says so. v1 refused the same when the configuration was loaded.
- **URLs are unchanged:** `/{name}/Users`, `/{name}/Groups`, `/{name}/Bulk`, `/{name}/.search` and the discovery endpoints. `NewHandler` serves one backend without the name.
- **`BaseURL` includes the port** when there is one; there is no `Port` field.
- **Set the timeouts of your server.** v1's built-in server had `ReadHeaderTimeout` 10 s, `ReadTimeout` 20 s, `WriteTimeout` 5 minutes and `IdleTimeout` 2 minutes; an `http.Server` has none unless you set them. Without `IdleTimeout` a connection that says nothing stays open for ever. The body of a request has a limit in the gateway, `Limits.BodyReadTimeout`.
- **If you raised `MaxBulkOperations`** so that Okta's one-operation-per-member PATCH requests pass: in v2 the operations of one PATCH are counted against `Limits.MaxPatchOperations` (default 1000), and their values against `MaxPatchValues` (default 10,000). That holds for one operation too: a `replace` or `add` of `members` with more than 10,000 of them, which v1 took, is 413 until you raise `MaxPatchValues`. A POST or PUT of such a group is not affected.
- **To rotate a credential** without a restart: `auth.Bearer(old, new)` while both are valid, or `auth.Func` around a value your application swaps.
- A name with an underscore still works and logs a warning: Okta does not accept one in a base URL.

## 4. A plugin becomes a backend

A v1 plugin is one type with 11 to 15 methods; a v2 backend is one store per resource type with 6 methods each.

| v1 method | v2 |
| --- | --- |
| `Name()` | Deleted; the name is the mount's |
| `GetUser(ctx, id, attributes)` | `Get(ctx, id, scim.GetOptions)` |
| `GetUsers(ctx, params)` | Deleted |
| `QueryUsers(ctx, params)` (optional) | `List(ctx, scim.Query)`, required. For data in memory: `inmem.List(all, q)` |
| `CreateUser(ctx, user)` | `Create(ctx, user, scim.CreateOptions)` |
| `ModifyUser(ctx, id, patch)` | **Deleted.** The gateway applies the PATCH and calls `Replace` |
| `ReplaceUser(ctx, id, user)` (optional) | `Replace(ctx, id, user, scim.ReplaceOptions)`, required, and it compares the version |
| `DeleteUser(ctx, id)` | `Delete(ctx, id, scim.DeleteOptions)` |
| The same for groups | A second store type, or nothing: leave `Backend.Groups` nil |
| | `Capabilities()`: whether your `List` sorts, and your largest page |

### Before (v1.4): the write path of a plugin

```go
func (p *Plugin) GetUser(ctx context.Context, id string, attributes []string) (*scim.User, error) {
    p.mu.RLock()
    defer p.mu.RUnlock()
    user, ok := p.users[id]
    if !ok {
        return nil, scim.ErrNotFound("User", id)
    }
    return clone(user)
}

func (p *Plugin) ModifyUser(ctx context.Context, id string, patch *scim.PatchOp) error {
    p.mu.Lock()
    defer p.mu.Unlock()
    current, ok := p.users[id]
    if !ok {
        return scim.ErrNotFound("User", id)
    }
    patched, err := clone(current)
    if err != nil {
        return err
    }
    if err := scim.NewPatchProcessor().ApplyPatch(patched, patch); err != nil {
        return err
    }
    // The same rules as CreateUser: a PATCH must not remove userName
    if err := scim.NewValidator().ValidateUser(patched); err != nil {
        return err
    }
    if p.userNameTaken(patched.UserName, id) {
        return scim.ErrUniqueness(fmt.Sprintf("userName '%s' already exists", patched.UserName))
    }
    now := time.Now()
    patched.Meta.LastModified = &now
    p.users[id] = patched
    return nil
}

// plus GetUsers, and ReplaceUser or a PUT emulated through ModifyUser
```

### After (v2)

From [`examples/custom-backend`](../../examples/custom-backend/employees.go), an application with users of its own. This is how it reads and replaces:

<!-- from examples/custom-backend/employees.go -->
```go
func (p provisioning) Get(_ context.Context, id string, _ scim.GetOptions) (*scim.User, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	e, ok := p.byID[id]
	if !ok {
		return nil, scim.ErrNotFound
	}
	return toSCIM(e)
}
```

<!-- from examples/custom-backend/employees.go -->
```go
// Replace is called for PUT and for PATCH alike: the gateway has applied
// the operations, and u is what the employee should become
func (p provisioning) Replace(_ context.Context, id string, u *scim.User, o scim.ReplaceOptions) (*scim.User, error) {
	p.mu.Lock() // the comparison and the write are one step
	defer p.mu.Unlock()
	e, err := p.expect(id, o.ExpectedVersion)
	if err != nil {
		return nil, err
	}
	return p.write(e, u, time.Now().UTC())
}
```

<!-- from examples/custom-backend/employees.go -->
```go
// expect returns an employee if they have the version the caller knows
func (p provisioning) expect(id, version string) (Employee, error) {
	e, ok := p.byID[id]
	switch {
	case !ok:
		return e, scim.ErrNotFound
	case version != "" && version != strconv.Itoa(e.Revision):
		return e, scim.ErrVersionMismatch
	}
	return e, nil
}
```

`List` hands everything to `inmem.List`, which filters, sorts and pages with the gateway's own engine:

<!-- from examples/custom-backend/employees.go -->
```go
// List leaves filters, sorting and paging to inmem.List. That reads every
// employee for every request, which is fine for some thousands.
func (p provisioning) List(_ context.Context, q scim.Query) (scim.Page[scim.User], error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	all := make([]*scim.User, 0, len(p.byID))
	for _, e := range p.byID {
		u, err := toSCIM(e)
		if err != nil {
			return scim.Page[scim.User]{}, err
		}
		all = append(all, u)
	}
	return inmem.List(all, q)
}
```

`Capabilities` says that this `List` can sort. The other half of the example is the mapping between its own type and `scim.User`; a store that keeps `json.Marshal(user)` has none ([`examples/sqlite`](../../examples/sqlite/store.go)).

### What your backend now owes, and what it no longer does

| You now must | Why |
| --- | --- |
| Set `meta.version` on every resource you return, and change it whenever a full read would return something else | It is the ETag, and what makes PATCH safe. A counter, a column, an upstream ETag without its `W/` and quotes, or `inmem.ContentVersion(resource)` |
| Compare `ExpectedVersion` in `Replace` and `Delete`, in one step with the write; on a mismatch change nothing | The gateway retries a refused write, which is only correct if the attempt left no trace |
| Let `Get` see every write that is done: read where you write, not from a cache or a replica that lags | The gateway compares with what it read. From a stale read, "disable this user" can look done already: 200, and the user stays active |
| Return a missing resource as `scim.ErrNotFound` | Section 1 |
| Answer a list exactly, or return `scim.ErrInvalidFilter` | The gateway no longer filters, sorts or pages what you return |
| Change the version of a group that loses a deleted user | A foreign key with `ON DELETE CASCADE` removes the row and leaves the version, so a client that has the old ETag keeps the old members |
| Return everything you store for a `Get` with an empty projection | The gateway writes back what it read |
| Refuse a `userName` that another user has in another case, with `scim.ErrUniqueness` | A filter compares without case, so an identity provider would find two users for one |
| Keep the stored password when `Replace` gets none | Section 1 |
| Keep every other value that is never returned, when `Replace` gets none | The gateway never sees it. `scim.KeepNeverReturned(type, stored.Extensions, &next.Extensions)` does it for extensions kept as one document |

If your backend has no version (a REST API without ETags, a file): compute one with `inmem.ContentVersion` from the whole resource, with its lists in the same order each time, and compare it under a lock of your own, in the same step as the write. The lock protects the writes of one process. With several replicas, or other programs that write to that backend, a concurrent change can still be lost: only the backend itself can prevent that.

| You no longer | Because |
| --- | --- |
| Apply PATCH, or parse a PATCH path | The gateway does |
| Validate (`userName` required, `displayName` required, types of values) | The gateway validates every result |
| Refuse `id`, `meta`, `groups` or `password` in your own grammar | The schema table does, once |
| Set `schemas`, `meta.resourceType`, `meta.location`, `$ref` | The gateway sets them, and answers filters on them |
| Default `active` when a user is created | The gateway does, and a PUT without `active` keeps the stored one. `Replace` gets a nil only when a client takes the value away: that is neither true nor false, so keep what you have, and do not read through it |
| Return resources in a stable byte form (sorted e-mails, sorted members) | The ETag is your version, not a hash of the response, unless you compute it with `inmem.ContentVersion` |
| Lock around read-modify-write of a PATCH | The gateway queues the requests for one resource; your version check covers other replicas |
| Implement `GetUsers` beside `QueryUsers`, or PUT twice | One list call, one write |
| Write group stubs for a users-only backend | `scim.Backend{Users: s}` |

### Groups with many members

If a group can have thousands of members, set `Backend.Members`. The gateway then sends membership as a net change and does not load the list, as long as members are named by their id, which is what Entra ID and Okta do. An operation such as `remove` on `members[display eq "Ann"]` still reads the whole list and writes it back.

```go
func (m members) ChangeMembers(ctx context.Context, groupID string, c scim.MemberChange) (*scim.Group, error) {
    // one transaction:
    //   SELECT version FROM groups WHERE id = $1 FOR UPDATE            -- compare c.ExpectedVersion
    //   [UPDATE groups SET display_name = ... WHERE id = $1]            -- c.Attributes
    //   [DELETE FROM group_members WHERE group_id = $1]                 -- c.ReplaceAll
    //   DELETE FROM group_members WHERE group_id = $1 AND member_id = ANY($2)   -- c.Remove
    //   INSERT INTO group_members ... ON CONFLICT DO NOTHING             -- c.Add
    //   UPDATE groups SET version = version + 1 WHERE id = $1           -- only if a row changed
}
```

Three rules, each checked by the kit: a member that is present stays as it is stored (`DO NOTHING`, not `DO UPDATE`); a change that changes nothing leaves the version; member ids compare with case. [`examples/postgres`](../../examples/postgres/store.go) has the whole of it.

The gateway then sends every change of a stored group to `ChangeMembers`, one of its name alone too, and never calls your group store's `Replace`. That one still means what it says, the group and all its members: call `ChangeMembers` in it with `ReplaceAll`. If your v1 plugin parsed member operations itself to avoid loading the group, delete that parser: `c.Add` and `c.Remove` are what it produced.

A PATCH of such a group answers 204, not 200 with the group. Entra ID and Okta accept both.

### Attributes your backend owns or does not store

```go
t := scim.UserType()
t.Attr("title").Mutability = scim.ReadOnly // the HR system owns it: PATCH is refused, PUT keeps the stored value
t.Remove("x509Certificates")               // not stored: not in /Schemas, never passed to you
t.Remove("externalId")                     // the upstream has none
t.DropUnregistered = true                  // nowhere to keep extension data nobody registered
backend.UserType = t
```

You can remove, tighten, require and add extension schemas. You cannot add a core attribute, change a type, or relax what protects data; `Mount` refuses that.

## 5. A SQL plugin

On top of section 4:

| Change | Detail |
| --- | --- |
| **Add a version column** | `ALTER TABLE users ADD COLUMN version BIGINT NOT NULL DEFAULT 1` (and `groups`). Return it as `Meta.Version`, as text. v1's examples wrote a `meta.version` that nothing read. |
| **Compare it in the `UPDATE`** | `UPDATE users SET ..., version = version + 1 WHERE id = $1 AND ($2 = '' OR version::text = $2)`, and the same in the `DELETE`; zero rows means `scim.ErrVersionMismatch` if the row exists, `scim.ErrNotFound` if it does not. Compare as text: a client can write anything into `If-Match`, and `$2::bigint` would make that a 500. |
| **Give the filter to `contrib/sqlfilter`** | It translates what SQL can answer exactly, for PostgreSQL and SQLite, and returns the rest. With a rest, read what SQL narrowed down, without `LIMIT`, and hand it to `inmem.List(rows, q)`. Never return a superset. |
| **Write JSON documents of v1 anew, once** | Before `sqlfilter.JSON` reads them. Its SQL looks for the names and forms that v2 writes, and a row of v1 may have others: `"Title"`, or in the enterprise extension `"Department"`, a number for a text, a `manager` that is a string. Decode each row into a `scim.User`; if `e, err := user.Enterprise()` gives one, call `user.SetEnterprise(e)`, because decoding alone keeps an extension as it is; and store the user again. Log a row for which `Enterprise` returns an error, such as an object for `department`: it stays as it is and needs a decision. |
| **Or translate it yourself** | `Query.Filter` is a tree with bound paths: switch over `scim.And`, `scim.Or`, `scim.Not`, `scim.Compare`, `scim.Present` and `scim.ValuePath`, and refuse what you cannot answer with `scim.ErrInvalidFilter`. Read `Path.Leaf().CaseExact`: `userName` compares without case, `id` and `externalId` with it. |
| **Keep the folded name in a column** | `scim.Fold(user.UserName)`, with a unique index. `lower()` in the database is not the same: in SQLite it knows ASCII only, in PostgreSQL it follows the locale. |
| **Load what the query needs** | `q.Needs("members")`, not `q.Attributes.Wants("members")`: a filter can name an attribute that the response leaves out. |
| **`Count` 0** | Means "the total alone": run the `COUNT`, skip the `SELECT`. |
| **A JSON column for `Extensions`** | Only if you map users to columns. If you store `json.Marshal(user)`, extensions are already kept. The kit fails a store that drops them. |
| **The enterprise extension, if you have columns for it** | `e, err := user.Enterprise()` to read, `user.SetEnterprise(e)` to write. It is no longer a field. |
| **Tenants** | Delete the forwarding layer; see section 6. |

Two complete ports: [`examples/sqlite`](../../examples/sqlite/store.go), one JSON document per resource, and [`examples/postgres`](../../examples/postgres/store.go), with tenants and members as rows.

## 6. Authentication and tenants

| v1 | v2 |
| --- | --- |
| `Authenticate(r) error` | `Authenticate(r) (auth.Principal, error)` |
| `auth.PrincipalAuthenticator` (optional) | Gone: the return value |
| `auth.SchemeProvider` (optional) | `Schemes() []auth.Scheme`, required; may return nil |
| `auth.NewBasicAuthenticator(u, p)` | `auth.Basic(u, p)` |
| `auth.NewBearerAuthenticator(t)` | `auth.Bearer(t)`; `auth.Tokens(auth.Token{Value: t, Principal: p}, ...)` for a token per caller |
| `auth.NewMultiAuthenticator(a...)` | `auth.AnyOf(a...)` |
| `&auth.NoAuth{}`, `Type: "none"` | `auth.None()` |
| `Type: "custom"`, `CustomAuth{Authenticator: a}` | Pass `a` to `Mount`, or build one with `auth.Func` |
| `auth.Middleware` | Gone |
| `auth.WithPrincipal` | `auth.NewContext` |
| `auth.FromContext(ctx)` | The same, for auditing |
| `auth.AuthType` | Gone |

A custom authenticator changes one signature and gains one method:

```go
// v1
func (a *JWT) Authenticate(r *http.Request) error { ... }
func (a *JWT) AuthenticatePrincipal(r *http.Request) (auth.Principal, error) { ... } // optional, had to agree with the above

// v2
func (a *JWT) Authenticate(r *http.Request) (auth.Principal, error) {
    claims, err := a.verify(r) // your validator; examples/jwt-auth has a complete one
    if err != nil {
        return auth.Principal{}, err // 401; the text is logged, not sent
    }
    return auth.Principal{Subject: claims.Subject, Tenant: claims.Tenant, Scheme: "bearer"}, nil
}
func (a *JWT) Schemes() []auth.Scheme {
    return []auth.Scheme{{Type: "oauthbearertoken", Name: "OAuth Bearer Token", Challenge: `Bearer realm="scim"`}}
}
```

Return `auth.ErrUnauthenticated` (or any other error) for 401 and `auth.ErrForbidden` for 403. `auth.ErrForbidden` and `scim.ErrForbidden` are the same value. If the credentials cannot be checked, for example because a key server is down, return `scim.ErrUnavailable` for 503. An `*auth.Refusal` also tells the client what is wrong; see [Authentication](../authentication.md).

**If you wrap an authenticator,** the wrapper must have both methods. In v1 a wrapper that embedded `auth.Authenticator` compiled and lost the principal; in v2 embedding forwards both, and a wrapper that does not embed does not compile without them.

**Tenants.** If your plugin read the tenant from `auth.FromContext` in every method:

```go
// v1: fourteen methods like this one
func (p *Plugin) GetUser(ctx context.Context, id string, attrs []string) (*scim.User, error) {
    t, err := p.tenantOf(ctx) // and refuse when there is none, in every method
    if err != nil {
        return nil, err
    }
    return t.GetUser(ctx, id, attrs)
}

// v2: one function, and stores that are built for a tenant
func (s *Store) Resolve(_ context.Context, caller auth.Principal) (scim.Backend, error) {
    return s.For(caller.Tenant), nil // the gateway has already refused a caller without a tenant
}

err = gw.MountPerCaller("scim", scimgateway.PerCaller{
    Shape:   scim.ShapeOf(store.For("")), // what every tenant's backend looks like; discovery is served from it
    Resolve: store.Resolve,
}, tokens)
```

- A credential that names no tenant gets 403 before your resolver runs. If you resolve by something else (the subject, a claim), set `AllowNoTenant`.
- A `UserType` or `GroupType` of your own belongs into the `Shape` alone. The backend that the resolver returns leaves both nil, or each request is answered 500: `backend := s.For(tenant); backend.UserType, backend.GroupType = nil, nil`.
- Every tenant behind one mount has the same schema and the same base URL. Tenants with their own URL path get a mount each, with `auth.ForTenant(name, shared)` so that one tenant's token is refused under another's URL. `shared` must say which tenant a caller belongs to, as `auth.Tokens` does. `Mount` refuses an `auth.ForTenant` around credentials that never name that tenant, such as a plain `auth.Bearer`.

## 7. Stored data

- **A document stored by v1 decodes in v2 as it is, and stays usable.** This is tested against what the real v1.4.1 stores, including enterprise extensions with a number for `employeeNumber`, a string for `manager` and other types v1 never checked. Such a user is returned as stored, is found by a filter on the value's text, and takes a PATCH; the first write to its enterprise extension stores the value in the schema's form (`"701984"`, `{"value": "<id>"}`). No data migration is needed for stored JSON, unless SQL reads inside it: see `sqlfilter.JSON` in section 5.
- **New requests are checked.** A number for a string attribute of an extension, `"employeeNumber": 701984`, is stored as its text. Any other wrong type is 400 `invalidValue`.
- **The enterprise extension is in `User.Extensions`,** under its URN, like every other extension. `user.Enterprise()` gives a typed view that reads odd types leniently (a number as its text, a string manager as the manager's id); `user.SetEnterprise(e)` writes it back. v1's `user.EnterpriseUser["department"]` becomes:

  ```go
  e, err := user.Enterprise() // nil, nil when the user has none
  if e != nil { dept = e.Department }
  ```

- **`meta.version` in stored documents** was written by v1 plugins and never read. Do not use it as the version: keep a column or a counter and set `Meta.Version` when you load.
- **An id belongs to one resource.** A user and a group with the same id, as two tables that each count from 1 give out, are a finding of the test kit. Do not change the ids that are stored, since identity providers keep them: give the new ones of one table a prefix, such as `g-1`.
- **Go names that changed** (the JSON is the same): `User.PreferredLang` is `PreferredLanguage`; `Primary scim.Boolean` is `Primary bool`; `Email`, `Role` and the other five are distinct types.
- **Custom extensions are now kept** in `User.Extensions` and `Group.Extensions`. Data that v1 dropped is not recovered; new writes keep it. Read one with `scim.Extension[T](user.Extensions, urn)`.
- **Use `encoding/json`** for the resource types. Another encoder does not know the `embed` option and drops extensions.
- **A type of yours that embeds `scim.User`** keeps working, and keeps its own fields.
- **Rollback:** v1 reading a document written by v2 keeps the enterprise extension and drops custom ones, as v1 always did.
- **Go 1.27** or later, without `GOEXPERIMENT=nojsonv2`. With it, `scimgateway.New` and `scimtest.TestBackend` fail with a message that says why. A program that stores users and builds no gateway should call `scim.CheckEncoding()` at start-up.

## 8. What changes on the wire

The client fixtures of `scimtest`, 39 request sequences that Entra ID, Okta and OneLogin document, pass as they did against v1.4.1, and the one with a custom extension passes now as well. The one that does not is OneLogin's SCIM 1.1 dialect.

The words in *italics* are names in [`v1check`](../../v1check). It sends the same thousands of requests to v1.4.1 and to v2, and fails on a difference that has no name and on a name that is not in this section.

### For every client

| | v1.4.1 | v2 |
| --- | --- | --- |
| *the ETag* | A hash of the response | The backend's version. **Every ETag changes once:** a client that kept one gets 412 for its first `If-Match` |
| An unknown error of the backend | 404 on GET, PUT, PATCH and DELETE | 500 everywhere |
| The challenge of a 401 | `Bearer realm="SCIM Gateway"` | `Bearer realm="scim"`, with `error="invalid_token"` when a token was sent |
| A stale `If-Match` | 412 with the scimType `invalidVers` | 412 without a scimType: the RFC has none for it |
| `attributes` and `excludedAttributes` in one request | 400 `invalidFilter` | 400 `invalidValue` |
| `/Me` | 404 | 501 |
| A name nothing is mounted under | 404 `invalidPath` | 404 without a scimType |
| The text of an error, `detail` | | Other words nearly everywhere. Compare the status and the `scimType` |
| Overlapping writes to one resource | The last one wins, or your own lock | One after the other, none lost; 429 with `Retry-After` when one waits longer than `Limits.WriteContentionTimeout` (10 s) |
| *externalId in another case* | Found | Not found: it compares with case (RFC 7643 section 3.1), and *externalId sorts with case* |
| `sortBy` on a backend that cannot sort | Sorted in the gateway | 400, and ServiceProviderConfig says so |
| PATCH of a group on a backend with a member store | 200 with the group | 204 with the ETag; 200 when the request names `attributes` |
| A request body that takes longer than 30 s to arrive | Waited for | 408 (`Limits.BodyReadTimeout`) |

### PATCH and PUT

| | v1.4.1 | v2 |
| --- | --- | --- |
| *a PATCH that changes nothing* | A write, and a new `lastModified` | No write; the same ETag |
| *a second primary e-mail* | Both are primary | *a new primary value takes the flag* |
| `add` of a value that is stored under the same type | Added a second time | *a value that is there is completed, not added again* |
| `remove` with a value that says more than the stored one, such as a `display` | 200, nothing removed | Removed: *a value to remove is known by its value and type* |
| `remove` on a list with a text as value | 200, nothing removed | 400 `invalidValue`: *what to remove from a list is an object* |
| *remove a group's displayName* | 200, or 400 `invalidValue` | 400: *removing a required attribute is mutability* |
| *PATCH on schemas*, *PATCH on manager.displayName* | 200 | 400 `mutability` |
| A PATCH that names another manager | The old `displayName` stays | It goes: a client cannot write it, your store sets it |
| A PUT without `manager.displayName`, for the same manager | Removed | Kept |
| *remove the password* in a PATCH, or replace it with an empty one | 200, nothing changes | 400: *a password cannot be removed* |
| *an unknown attribute in a PATCH path*, *an unknown sub-attribute* | 400 or 200, by spelling | 200: *a name no schema describes changes nothing*, in every spelling |
| `{}`, or an object that holds only `null`, put through a filter that finds nothing | An entry made of the filter alone | *nothing to put creates nothing* |
| `{}`, `[]` or `""` as a value | Often kept as an empty one | *what holds nothing is no value* |
| `null` for a whole extension in an `add` | 400 | *null takes away an extension, also in an add* |
| A wrong value for a path that finds nothing | 400 `invalidValue`, sometimes `noTarget`; `primary` with a number was stored as an entry without a value | 400 `invalidValue`: *a wrong value is noticed before a missing target* |
| `If-Match` with a strong tag (`"3"`) or the bare version | 412 | The same as the weak tag |
| *If-Match: \* on a missing user* | 404 | 412 |
| *attributes on a PATCH response*, and on that of a PUT or POST | Ignored | Applied |
| A PUT that says nothing about `active` | The user had no `active` any more | *a PUT without active keeps it*: enabled or disabled as before. `"active": null` takes it away |
| A PUT that leaves out an extension nobody registered | Dropped | Kept, unless the PUT names it with `null` or `{}`. Register the extension to have a PUT clear it |
| The operations of one PATCH | Counted against `MaxBulkOperations` | Against `Limits.MaxPatchOperations`, and their values against `Limits.MaxPatchValues` |

New since v1.4.1, each with an answer of its own. v1.4.2 also bounds the work of a request, with other numbers, and refuses a query that cannot be read and a `POST` from another origin:

- 400 `invalidValue` when the URL has `filter`, `sortBy`, `sortOrder`, `startIndex` or `count` twice, and for a `filter` in the URL of a `/.search`.
- 413 when a body has more than `Limits.MaxBodyValues` values (500,000; a body of members reaches `MaxBodyBytes` first), or when the operations of one PATCH, or of one bulk request, look at stored values more than `Limits.MaxPatchComparisons` times (50 million; a value of more than 96 bytes counts more than once, and so does a comparison without case, such as `display eq`), or write one value into so many places that the copies are larger than `Limits.MaxBodyBytes`. In a bulk request, the operations after the first may together read resources of 40 times `Limits.MaxBodyBytes`, and never less than 400 MiB, where each value counts 32 bytes more than its text; one that comes after that is 413. Members that are removed by value are read once, however many operations name them.
- 400 `invalidFilter` when a filter in the path of a PATCH is beyond `Limits.MaxFilterBytes`, `MaxFilterDepth` or `MaxFilterComparisons`, as for any other filter.
- 400 `invalidValue` when the query of the URL cannot be read, such as one with a `%` that is not escaped. A `;` in it is a character like others.
- 400 `invalidValue` for a member whose value could not be the id of a resource: it has a control character, or a part between slashes that is `.` or `..`.
- 400 `invalidFilter` for a comparison that the gateway cannot answer: `meta.location` with another operator than `eq` and `ne`, and the `$ref` of a member. Compare the `value` instead.
- 403 when a page of another site makes a browser send a `POST` whose `Content-Type` is not JSON. For everything else that writes a browser asks first, and your CORS rules decide. Clients that are no browser are not asked for a `Content-Type`.

### What a request may hold

| | v1.4.1 | v2 |
| --- | --- | --- |
| *a custom extension* | Dropped | Kept and returned |
| *a string boolean in a POST* | 400 | Accepted, as in a PATCH: *a boolean may be text* |
| *primary: definitely* | Stored as false | 400: *primary is true or false* |
| A number for `employeeNumber` | Stored as a number | `"701984"`: *a number for an extension attribute is stored as text* |
| *a boolean for department* | Stored | 400: *a value of an extension is checked against the schema* |
| *a member the enterprise schema does not have* | Kept | Dropped, and in a PATCH *a part of a manager no schema describes is dropped* |
| A string for `manager` in a PATCH | Stored as it is | *a manager given as text is its value* |
| `[{"value": "<id>"}]` for `manager`, as Microsoft's tutorial has it | Stored as a list | *a manager in a list of one is that manager* |
| `"manager": ""` or `{"value": ""}`, as Entra ID and Okta may send for a manager that was cleared, with or without a `$ref` | Stored | *a manager without an id is none* |
| `manager` or `department` without the URN, as the path of a PATCH or in a filter | 400, or nobody | The attribute of the one extension that has it |
| `id`, `meta`, `groups` or `schemas` with a value of the wrong type | 400 | *a read-only attribute is ignored whatever it holds* |
| An empty name, list or entry | Kept empty, or refused | *an empty object, array or null is no value* |
| An entry of a list whose texts are all empty, as Okta sends for a phone number that was cleared, or that says only `"primary": true` | Stored | *an entry whose texts are all empty is none* |
| `schemas` in a response | What the client sent | *schemas says what the resource holds* |
| *$ref of a member* | Absent | *a member has a $ref* |
| A member without a value | Stored | 400 `invalidValue`: *a member needs a value* |
| One member twice in a request | Stored twice | *a member is named once* |
| Two values with `"primary": true` in a POST or a PUT | Both are primary | *of two primary values the last is primary* |
| A wrong JSON type | 400 `invalidSyntax` | *a value of the wrong type is invalidValue* |
| A PatchOp or a bulk request that is not one | 400 `invalidValue` | *a message that is not one is invalidSyntax* |
| An id with `..` between escaped slashes, `/Users/..%2Fkeys` | Your plugin is asked | 404 |
| An id with `/`, `?`, `#` or a space, in `Location` | Written raw | Escaped |
| A trailing slash, `/Users/` | 404 | As without it |

### Filters, lists and search

| | v1.4.1 | v2 |
| --- | --- | --- |
| `title lt "m"`, `externalId eq ""`, for a user without one | Matches | *what is not set equals nothing*, and an empty string is not set; `ne`, `not` and `eq null` match |
| `not userName eq "x"` | Accepted | 400: *not needs parentheses* |
| `active eq "maybe"` | Matches nobody, or everybody with `ne` | 400: *a boolean is not compared with text*, other than `"true"` and `"false"` |
| `profileUrl`, `photos.value`, `x509Certificates.value`, `manager.value` | Without case | *case counts where the schema says so* |
| `meta.location` and `meta.version` in a filter | Find nobody, unless the plugin sets them | Compared, with case, with what the response shows |
| *a filter on an extension URN* | Never matches | Finds who has the extension |
| *a malformed sortBy*, `emails[[[` | 200 | 400 `invalidPath`, which is also the answer to *sorting on the password* |
| *count=abc* | The default page | 400 |
| `attributes` with an entry that is no attribute path | Ignored | 400 `invalidPath` |
| `excludedAttributes=name.givenName`, for a name that has nothing else | An empty `name` | No `name` |
| The order without `sortBy` | `meta.created`, then `id` | Your store's own; the same with `inmem.List` |
| `/.search` over users and groups with `sortBy` | Sorted within a window | 400; search one type |
| A nil entry in your list | Dropped | 500 |

### Bulk and discovery

| | v1.4.1 | v2 |
| --- | --- | --- |
| A PATCH in a bulk request | 204 without a version | *a bulk PATCH answers as over HTTP, 200 with a version* |
| References that form a circle | 409 for the whole request | *a cycle fails its operations, not the request* |
| A stale `version` | 412 `invalidVers` | 412: *a stale version has no scimType* |
| A PATCH that adds a member which could not be created | 409 | 409: *an unresolved member leaves the location* |
| `/Schemas`, `/ResourceTypes`, ServiceProviderConfig | The same for every plugin | Describe the mounted backend |
| *the Group schema lists display* | No | Yes, for a member |

**Kept, where you might expect a change:** `userName` compares without case; an unescaped backslash in a filter value (`"DOMAIN\user"`) is a backslash; `add` without a value is 400; a PatchOp must name its schema; content after the JSON document is 400; a string for `manager` in a POST is accepted; a `bulkId` that refers to a later operation is 409; a filter on a discovery endpoint is ignored.

## 9. Testing your backend

```go
// v1
func TestPlugin(t *testing.T) {
    scimtest.TestPlugin(t, func(t *testing.T) plugin.Plugin { return myplugin.New("test") })
}

// v2
func TestBackend(t *testing.T) {
    var b *mybackend.Backend
    scimtest.TestBackend(t,
        func(*testing.T) scim.Backend { b = mybackend.New(); return b.Backend() },
        // if you store passwords: how the kit asks whether one verifies
        scimtest.VerifyPassword(func(id, password string) bool { return b.CheckPassword(id, password) }))
}
```

- The kit reads the `Backend` and its types: no group checks without `Groups`; member-store checks with `Members`; only attributes your schema keeps as read-write; no extension data if your type says `DropUnregistered`.
- `scimtest.RunClientFixtures` is a test of its own: it replays the client fixtures against the endpoint you serve, `scimgateway.NewHandler` over your backend for example. It skips those for users or groups you do not serve. A fixture that needs an attribute your schema leaves out goes into `ClientOptions.Skip`.
- For a tenant-bound backend, pass one tenant's backend. That is what the gateway serves.
- `Get` must see every write that is done, so read from the primary, not from a cache or a read replica: a stale read makes the gateway answer 200 to a change it did not make. `List` may lag; tell the kit how long to wait with `scimtest.Settle(wait)`.
- A backend with passwords needs `VerifyPassword`. If the test has no way to try one, say so with `WithoutPasswordCheck()`; if you store none, remove the attribute from your `UserType`.
- If you declare `Sort`: strings compare as the attribute's row says, and a resource without a value comes last ascending and first descending. SQLite and MySQL need `NULLS LAST` / `NULLS FIRST` or an `IS NULL` term for that.
- Checks a ported plugin tends to fail at first, each with a message that says what to do:
  - the version is set, can be an ETag, and changes;
  - `Replace` and `Delete` compare it, in one step with the write (eight writers with one expected version at the same moment; exactly one may win);
  - a refused write changes nothing;
  - a filter is answered exactly or refused; a lookup compares as the schema says;
  - no password comes back; a `Replace` without one keeps the stored one;
  - a full read returns every attribute and extension you were given;
  - returned values are copies.

## 10. Old to new, by identifier

| v1 | v2 |
| --- | --- |
| `import "github.com/marcelom97/scimgateway"` | `scimgateway "github.com/marcelom97/scimgateway/v2"` |
| `.../scimgateway/scim` | `.../scimgateway/v2/scim` |
| `.../scimgateway/auth` | `.../scimgateway/v2/auth` |
| `.../scimgateway/plugin`, `.../config` | Removed |
| `plugin.Plugin` | `scim.Backend` with `scim.Store[scim.User]`, `scim.Store[scim.Group]` |
| `scim.UserQuerier`, `GroupQuerier`, `UserReplacer`, `GroupReplacer` | Gone: `List` and `Replace` are required |
| `scim.QueryParams` | `scim.Query` |
| `scim.ListResponse[T]` | `scim.Page[T]` |
| `scim.ProcessListQuery(all, params)` | `inmem.List(all, q)` |
| `scim.NewFilterParser(s).Parse()` | `scim.ParseFilter(s, scim.ParseOptions{Type: t})` |
| `*scim.AttributeExpression`, `*scim.LogicalExpression`, `*scim.GroupExpression` | `scim.Compare`, `scim.Present`, `scim.ValuePath`, `scim.And`, `scim.Or`, `scim.Not` |
| `scim.ApplyResourceFilter` | `inmem.Match(f, v)` |
| `scim.NewPatchProcessor().ApplyPatch`, `scim.PatchOp`, `scim.PatchOperation` | Removed: no backend applies a PATCH |
| `scim.NewValidator()` | Removed: the gateway validates |
| `scim.MultiValuedAttribute[T]`, `scim.Boolean` | `scim.MultiValue`; `bool` |
| `User.EnterpriseUser` | `user.Enterprise()`, `user.SetEnterprise(e)` |
| `scim.NewServer`, `plugin.NewAdaptedManager`, `scim.Handler` | `scimgateway.NewHandler` |
| `scim.Limits`, `DefaultLimits` | `scimgateway.Limits` |
| `scim.GetEnterpriseUserSchema`, `SchemaDefinition`, `AttributeDefinition` | `scim.UserType()`, `scim.Schema`, `scim.Attribute` |
| `scimtest.TestPlugin`, `MemoryPlugin` | `scimtest.TestBackend`, `NewMemoryBackend` |


## 11. Checklist

1. Go 1.27 or later.
2. Rewrite the import paths.
3. Application: `New(Options)`, one `Mount` per backend with its authenticator, your own `http.Server` with its timeouts.
4. **Audit every bare `return err` on a read path** (section 1).
5. **Check what `Replace` does with an empty `Password`, and that no read returns one** (section 1).
6. Split the plugin into a store per resource type. Delete `ModifyUser`, `ModifyGroup`, `GetUsers`, `GetGroups`, `Name`, and the PATCH and validation code.
7. Add a version, set it on every returned resource, and compare `ExpectedVersion` in one step with the write in `Replace` and `Delete`.
8. `List`: answer exactly or return `scim.ErrInvalidFilter`; compare as the bound path says; handle `Count` 0. If SQL reads inside JSON documents of v1, write them anew once (section 5).
9. Write `Capabilities()`.
10. Large groups: `Backend.Members`.
11. Tenants: `MountPerCaller` and a resolver; delete the forwarding layer.
12. Custom authenticators: return the principal; add `Schemes()`.
13. Enterprise attributes: `user.Enterprise()`.
14. Run `scimtest.TestBackend` until it passes.
15. Read section 8 against what your clients do. Expect every ETag to change once.
16. Deploy to one tenant or one identity provider first.
