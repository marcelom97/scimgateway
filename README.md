# scimgateway

[![Go Reference](https://pkg.go.dev/badge/github.com/marcelom97/scimgateway/v2.svg)](https://pkg.go.dev/github.com/marcelom97/scimgateway/v2)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

SCIM 2.0 (RFC 7643, RFC 7644) for Go applications. Identity providers such as Microsoft Entra ID and Okta use it to create, change and disable your users and groups. You write where they are stored; this library does the protocol.

> **v2 is a release candidate.** Until v2.0.0 only mistakes are fixed; [COMPATIBILITY.md](COMPATIBILITY.md) says what that means. The stable version is [v1](https://pkg.go.dev/github.com/marcelom97/scimgateway), on the branch [`release-1.x`](https://github.com/marcelom97/scimgateway/tree/release-1.x). Coming from v1? Read the [migration guide](docs/migration/v1-to-v2.md).

```bash
go get github.com/marcelom97/scimgateway/v2
```

Go 1.27 or later. No dependencies.

## Use

A gateway is an `http.Handler`. Each backend is mounted under a name, with the authenticator that guards it.

<!-- from example_test.go -->
```go
gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com/scim"})
if err != nil {
	log.Fatal(err)
}
// The authenticator is an argument of the call that makes the backend
// reachable. nil is refused; auth.None() serves openly, on purpose.
if err := gw.Mount("hr", scimtest.NewMemoryBackend().Backend(), auth.Basic("admin", "secret")); err != nil {
	log.Fatal(err)
}
srv := &http.Server{
	Addr:              ":8443",
	Handler:           http.StripPrefix("/scim", gw),
	ReadHeaderTimeout: 10 * time.Second,
	IdleTimeout:       2 * time.Minute,
}
```

That serves `/scim/hr/Users`, `/scim/hr/Groups`, `/scim/hr/Bulk`, `/scim/hr/.search` and the discovery endpoints. An application with one backend can leave the name out: `scimgateway.NewHandler`.

To try it with a real client, run [`examples/memory`](examples/memory/main.go).

## Write a backend

A `scim.Backend` is a `scim.Store[scim.User]`, a `scim.Store[scim.Group]`, or both. A store has six methods:

| Method | Does |
| --- | --- |
| `Get` | Returns one resource, or `scim.ErrNotFound` |
| `List` | Returns one page of what matches a filter. `inmem.List` does all of it for resources in memory |
| `Create` | Stores a resource and gives it an id and a version |
| `Replace` | Stores the new state of a resource, if its version is still the expected one |
| `Delete` | The same, to remove it |
| `Capabilities` | Says whether `List` sorts and how large its pages are |

You do not see a PATCH, parse a path, validate a user or compute an ETag. Every rule a store must keep is in the documentation of `scim.Store`, and the test kit checks them:

<!-- from examples/custom-backend/employees_test.go -->
```go
func TestContract(t *testing.T) {
	scimtest.TestBackend(t, func(*testing.T) scim.Backend { return NewEmployees().Backend() })
}
```

`scimtest.RunClientFixtures` replays what Entra ID, Okta and OneLogin send, against the endpoint you serve.

Start from the example that is closest to what you have:

| Example | Shows |
| --- | --- |
| [`custom-backend`](examples/custom-backend/employees.go) | An application with users of its own, and a schema narrowed to what it keeps. **Start here** |
| [`sqlite`](examples/sqlite/store.go) | One JSON document per resource, filters in SQL |
| [`postgres`](examples/postgres/store.go) | Many tenants, members as rows |
| [`jwt-auth`](examples/jwt-auth/jwt.go) | An authenticator of your own: OAuth 2.0 with a token endpoint, and a post-quantum signature |

[All examples](examples/README.md).

**Also there when you need it:** `scim.MemberStore` for groups with many thousands of members, [extension schemas](scim/example_test.go) and read-only attributes through `scim.UserType()`, one backend per tenant with `MountPerCaller`, and [`contrib/sqlfilter`](contrib/sqlfilter/sqlfilter.go), a module that turns filters into SQL for PostgreSQL and SQLite.

## What the gateway takes care of

- **No lost updates.** PATCH and PUT are read, applied and written with the version that was read. Requests for one resource wait for each other, and one that loses to another process is applied again. `If-Match` works.
- **Large requests are bounded.** Bodies, operations, values, filters and pages have limits; see `scimgateway.Limits`.
- **Errors say what happened, and no more.** An error your store returns is a 500 with a fixed text and a log record, unless it is one of the errors of package `scim`. A database that is down is never "this user does not exist".
- **Passwords go one way.** No response, filter, sort or log has one, also when a store returns it by mistake.
- **Extension data is kept,** whether you registered its schema or not.
- **Clients as they are.** The request sequences that Entra ID, Okta and OneLogin document are tests here, and part of the test kit.

## Run it in production

- Serve it over TLS. Set `ReadHeaderTimeout` and `IdleTimeout` on your `http.Server`, or strangers can keep connections open. The gateway itself cuts off a request body that is too slow or too large.
- `Mount` refuses to serve without an authenticator. Use random tokens of 32 bytes or more; `auth.Bearer(next, current)` accepts two while you change them. Limit login attempts in front of the gateway.
- Identity providers are moving from fixed tokens to OAuth 2.0. [Authentication](docs/authentication.md) says what they ask for and how to write an authenticator for it.
- Give `Options.Logger` a logger. Without one the cause of a 500 is lost. Filter values, which can be personal data, are logged at debug level only.
- A middleware that wraps the `http.ResponseWriter` needs an `Unwrap() http.ResponseWriter` method, or slow request bodies are not cut off.
- Several replicas can share a store that compares versions in the same step as it writes, such as in the `WHERE` of an `UPDATE`. A store that compares them under a lock of its own is safe on one replica only.

## Not supported

- SCIM 1.1. A provider that offers both, such as OneLogin, needs its SCIM 2.0 connector.
- Pagination with cursors (RFC 9865), resource types other than User and Group, `/Me`, and rolling back a bulk request (the RFC has none).
- Sorting in `/.search` over users and groups together.

## Packages

| Package | For |
| --- | --- |
| [`scimgateway`](https://pkg.go.dev/github.com/marcelom97/scimgateway/v2) | `New`, `Mount`, `MountPerCaller`, `NewHandler` |
| [`scim`](https://pkg.go.dev/github.com/marcelom97/scimgateway/v2/scim) | Users, groups, the store contract, errors, schemas, filters |
| [`scim/inmem`](https://pkg.go.dev/github.com/marcelom97/scimgateway/v2/scim/inmem) | Filtering, sorting and paging in memory, as the gateway means them |
| [`auth`](https://pkg.go.dev/github.com/marcelom97/scimgateway/v2/auth) | Basic, bearer and per-tenant credentials, and who is calling |
| [`scimtest`](https://pkg.go.dev/github.com/marcelom97/scimgateway/v2/scimtest) | The test kit, and a backend in memory |

## Develop

```bash
make test    # every module, with the race detector
make lint    # golangci-lint
make fuzz    # 30 seconds for each fuzz target
make ci      # what a pull request must pass, but for the fuzzing
```

Changes are listed in [CHANGELOG.md](CHANGELOG.md), vulnerabilities are reported as [SECURITY.md](SECURITY.md) says.

The idea comes from the Node.js project [scimgateway](https://github.com/jelhub/scimgateway) by Jarle Elshaug.

[MIT](LICENSE)
