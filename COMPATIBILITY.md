# Compatibility policy

scimgateway follows [semantic versioning](https://semver.org/). This document says what that means for the three things a release can change: the Go API, what plugins must do, and what clients see on the wire.

## Go API

- **Patch releases** (v1.x.Y) do not change exported identifiers.
- **Minor releases** (v1.X.0) only add: new functions, methods, types, fields and optional interfaces. Code that compiled against an earlier v1 release keeps compiling. Each release is checked with `apidiff` against the previous one.
- **Major releases** (v2.0.0) may remove or change identifiers, under a new module path (`github.com/marcelom97/scimgateway/v2`), so v1 and v2 can be used side by side.
- **Deprecated** identifiers (marked `// Deprecated:` in their documentation) keep working until the next major release. Their documentation says what to use instead.

## Plugin obligations

The contract a plugin must keep is described on `plugin.Plugin`, in [PLUGIN_DEVELOPMENT.md](PLUGIN_DEVELOPMENT.md), and checked by `scimtest.TestPlugin`.

- A minor release does not add obligations for existing plugins. New capabilities come as optional interfaces that a plugin may implement, such as `scim.UserQuerier`.
- When a fix needs plugins to change, the release notes say so under **Upgrade notes**.

Before v1.4.0 this was not always so: v1.2.0 required `ModifyUser` to enforce the same rules as `CreateUser`, because the gateway began applying PUT through it.

## Wire behaviour

What clients see (statuses, response bodies, headers) changes in a minor or patch release only to fix a bug, to follow RFC 7643 and RFC 7644 more closely, or to work with a client such as Microsoft Entra ID or Okta. Each such change is listed under **Upgrade notes** in the release notes and in [CHANGELOG.md](CHANGELOG.md).

A change that clients could notice but that is not a fix is opt-in in v1, such as `StrictPluginErrors`, and may become the default in v2.

## Runtime behaviour

A minor release may make the gateway refuse, at startup, a setup that silently misbehaved, such as two plugins registered under one name. It says so under **Upgrade notes**. Warnings in the log are not a compatibility promise and may change in any release.

## Security fixes

Security fixes are released as patch releases, with a GitHub security advisory (see [SECURITY.md](SECURITY.md)). They are kept apart from behaviour changes where possible, so that a fix can be taken on its own.

## Go versions

The minimum Go version in `go.mod` is tested in CI together with the latest Go release. The minimum is raised in a minor release at the earliest, when that Go version is no longer supported by the Go team.

## After v2

When v2.0.0 is released, its release notes will say for how long v1 receives security fixes.
