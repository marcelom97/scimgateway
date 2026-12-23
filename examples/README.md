# Examples

Each example but `sqlish` is a module of its own, so `go test ./...` in the root of the repository leaves them out. Run one with `go run .` in its directory; the comment at the top of `main.go` says what it needs.

| Example | Shows |
| --- | --- |
| [`custom-backend`](custom-backend/employees.go) | SCIM for an application that already has users in a form of its own: a narrowed schema, two mapping functions, one small store. **Start here** to write a backend. |
| [`memory`](memory/main.go) | A server to try the gateway with, and to point an identity provider or a validator at. |
| [`sqlite`](sqlite/store.go) | The smallest store on a real database: one generic table of JSON documents, filters in SQL, password hashes. |
| [`postgres`](postgres/store.go) | Many tenants in one database, the members of groups as rows, and indexes for what identity providers look up. |
| [`jwt-auth`](jwt-auth/jwt.go) | An authenticator that checks JWTs: signature, algorithm, expiry, audience, issuer and scope. |
| [`sqlish`](sqlish/sqlish.go) | The shape of a SQL store with tenants, without a database. It is part of the library's own tests. |

All stores pass the test kit, `scimtest.TestBackend`. The tests of `postgres` need a database they may write to:

```bash
SCIMGATEWAY_TEST_POSTGRES_DSN='postgres://postgres@127.0.0.1:5432/scimtest?sslmode=disable' go test ./...
```

`sqlite` and `postgres` turn filters into SQL with [`contrib/sqlfilter`](../contrib/sqlfilter/sqlfilter.go).
