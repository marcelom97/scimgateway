# Examples

Each example but `sqlish` is a module of its own, so `go test ./...` in the root of the repository leaves them out. Run one with `go run .` in its directory; the comment at the top of `main.go` says what it needs.

| Example | Shows |
| --- | --- |
| [`custom-backend`](custom-backend/employees.go) | SCIM for an application that already has users in a form of its own: a narrowed schema, two mapping functions, one small store. **Start here** to write a backend. |
| [`memory`](memory/main.go) | A server to try the gateway with, and to point an identity provider or a validator at. |
| [`sqlite`](sqlite/store.go) | The smallest store on a real database: one generic table of JSON documents, filters in SQL, password hashes. |
| [`postgres`](postgres/store.go) | Many tenants in one database, the members of groups as rows, and indexes for what identity providers look up. |
| [`jwt-auth`](jwt-auth/jwt.go) | OAuth 2.0 as Entra ID and Okta ask for it: a token endpoint for client credentials and workload identity federation, and an authenticator that checks its JWTs. Their signature is ML-DSA, which is post-quantum. |
| [`sqlish`](sqlish/sqlish.go) | The shape of a SQL store with tenants, without a database. It is part of the library's own tests. |

All stores pass the test kit, `scimtest.TestBackend`. The tests of `postgres` need a database they may write to:

```bash
SCIMGATEWAY_TEST_POSTGRES_DSN='postgres://postgres@127.0.0.1:5432/scimtest?sslmode=disable' go test ./...
```

`sqlite` and `postgres` turn filters into SQL with [`contrib/sqlfilter`](../contrib/sqlfilter/sqlfilter.go).

## Post-quantum cryptography

A large quantum computer would break RSA and elliptic curves. This is where the examples meet them:

- **Signatures of tokens:** `jwt-auth` uses ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) as [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html) defines it for JWTs, with keys of the largest size, ML-DSA-87. Cryptographers [advise the highest level an application can support](https://cirg.org/statements/1/). Whoever issues the token chooses its signature. If that is [a token endpoint of your own](../docs/authentication.md#two-parts), as it is with Entra ID and Okta, you can use ML-DSA now. The same advice asks for systems that can change their algorithm: here a token lives for an hour and the one who signs it also checks it, so a new algorithm is a new key.
- **TLS:** the examples speak plain HTTP on localhost, so put TLS in front of them before you use them anywhere else. Go's own TLS server prefers the post-quantum key exchange X25519MLKEM768 without any setting. If a proxy ends TLS for you, check that it does so too: what is recorded today can be decrypted later.
- **Passwords and shared tokens** need no change. PBKDF2 and SHA-256 are not what a quantum computer breaks.
