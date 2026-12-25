# Compatibility policy

scimgateway follows [semantic versioning](https://semver.org/). Four things can change under you: the Go API, what a backend must do, what clients see, and what the test kit demands. This says when each may.

## Before v2.0.0

- **Alpha:** anything may change.
- **Beta:** the Go API and the contract of `scim.Store` are meant to stay. A change that breaks one of them needs a new beta, and is at the top of its release notes.
- **Release candidate:** fixes only. The last candidate becomes v2.0.0 unchanged, apart from documents.

## From v2.0.0

**Go API.** A minor release only adds; a patch release adds nothing. `gorelease` checks each release against the one before. Two kinds of addition can still reach your code:

- Structs may get new fields: write `scim.Backend{Users: users}`, with field names. Those that may get a field of any kind cannot be compared with `==`. A new ability of a backend is a new field that may stay empty.
- No method is ever added to `scim.Store`, `scim.MemberStore` or `auth.Authenticator` in a minor release.
- `inmem.Resource` may get more types than `scim.User` and `scim.Group`. `gorelease` calls that incompatible; calls of the functions in `inmem` stay as they are.

**What a backend must do.** The contract is the documentation of `scim.Store` and `scim.MemberStore`. A minor release does not add to it.

**What a backend has stored.** The JSON of `scim.User` and `scim.Group` that one release writes, every later one reads. `inmem.ContentVersion` may compute another version for the same resource in a minor release: the ETags of a backend that uses it then change once, and the release notes say so.

**The test kit.** `scimtest.TestBackend` may get a new check of something the contract already says, in a minor release. Your tests can then fail with a mistake that was there before. `scimtest.RunClientFixtures` may get new sequences of a client, also in a minor release; `ClientOptions.Skip` leaves one out. The text of a finding is for people and may change at any time.

**What clients see.** Statuses, bodies and headers change only to fix a mistake, to follow the RFCs more closely, or because a client such as Entra ID or Okta needs it. Each change is listed under **Upgrade notes**. The answers to all documented client sequences are kept in this repository as files, so that none changes unnoticed.

**Limits and logs.** The default of a limit may be lowered only to fix a vulnerability. Log records are for people and may change in any release.

## Go versions

The Go version in `go.mod` and the latest Go release are both tested. The minimum is raised in a minor release, and not before the Go team has stopped supporting it.

## Security fixes

They are patch releases with nothing else in them. When a fix cannot be made without a change that clients or backends notice, the release notes say so. See [SECURITY.md](SECURITY.md).

## Modules

| Module | Versions |
| --- | --- |
| `github.com/marcelom97/scimgateway/v2` | As above |
| `github.com/marcelom97/scimgateway/contrib/sqlfilter` | v0: a minor release may break the Go API. That it answers filters exactly is not negotiable |
| `examples/*`, `v1check`, `tools` | Not released |

## A bad release

A published version is never moved or deleted. The next patch release retracts it in `go.mod`, with the reason, and its notes say what to do.
