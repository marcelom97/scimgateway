# scimgateway v2 (in development)

> **This branch is v2 before its first alpha.** The API changes without notice. Use [v1](https://pkg.go.dev/github.com/marcelom97/scimgateway) for anything that matters.

SCIM 2.0 endpoints (RFC 7643, RFC 7644) for a Go application, in front of any backend.

```go
gw, err := scimgateway.New(scimgateway.Options{BaseURL: "https://id.example.com/scim"})
if err != nil {
	log.Fatal(err)
}
if err := gw.Mount("hr", backend, auth.Bearer(token)); err != nil {
	log.Fatal(err)
}
http.Handle("/scim/", http.StripPrefix("/scim", gw)) // /scim/hr/Users, /scim/hr/Groups, ...
```

`backend` is a `scim.Backend`: a `scim.Store[scim.User]` and, optionally, a `scim.Store[scim.Group]` and a `scim.MemberStore` for large groups.

## What changes from v1

- **A backend stores; the gateway does the protocol.** PATCH and PUT are applied by the gateway and written with the version it read, so concurrent changes are not lost.
- **An unknown backend error is 500,** never 404.
- **No open mounts by omission:** `Mount` refuses a missing authenticator and empty credentials.
- **Schema extensions are kept,** registered or not.
- **`externalId` compares with case,** as RFC 7643 section 3.1 says.
- **No `config` or `plugin` package,** no `Initialize`, no built-in server.

`v1check/differences.go` lists the answers that differ from v1.4.1 and why; a test keeps the list true.

## Packages

| Package | For |
| --- | --- |
| `scimgateway` | The gateway: `New`, `Mount`, `MountPerCaller`, `NewHandler` |
| `scim` | Resource types, the store contract, errors, schemas, filters |
| `scim/inmem` | Filtering, sorting and paging for stores that cannot |
| `auth` | Authenticators and the caller's identity |
| `scimtest` | A test kit for backends, and an in-memory backend |

## Not there yet

The examples of v1 are not ported yet (`examples/sqlish` is the only one), and neither are `CHANGELOG.md`, `COMPATIBILITY.md`, `SECURITY.md` and the release workflow, which still describe v1.

## Development

Go 1.27 or later, no dependencies.

```bash
make test    # the library and the v1 comparison, with the race detector
make lint    # golangci-lint
make all
```
