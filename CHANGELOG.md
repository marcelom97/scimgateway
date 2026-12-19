# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v1.1.1] - 2026-12-19


## Changelog
### Bug Fixes
* fix(config): reject auth credentials without an auth type (@marcelom97)
* fix(examples): make the JWT example build and run (@marcelom97)
* fix(examples): require exp and accept audience arrays in the JWT example (@marcelom97)
* fix(examples): stop SQL injection and error leaks in the SQL plugins (@marcelom97)
* fix(gateway): set server timeouts in Start (@marcelom97)
* fix(scim): check PATCH at the gateway and close the remaining bypasses (@marcelom97)
* fix(scim): enforce request limits and stop exposing passwords and errors (@marcelom97)
* fix(scim): recognise every spelling of id, meta and password at the gateway (@marcelom97)
* fix(scim): reject malformed and read-only PATCH paths (@marcelom97)
* fix(scim): stop malformed filters from crashing the process (@marcelom97)
* fix: fail closed on unusable auth configs and stalled request bodies (@marcelom97)
### Others
* ci: build and test the examples (@marcelom97)
* ci: run tests on pull requests (@marcelom97)
* ci: run tests with the race detector (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v1.1.0...v1.1.1

[v1.1.1]: https://github.com/marcelom97/scimgateway/compare/v1.1.0...v1.1.1


## [v1.1.0] - 2026-12-17

### Security
* Plugins could be served without authentication in two cases: when the auth `Type` was not lowercase (for example `"Bearer"`), and when the `Name` in the plugin config did not exactly match the registered plugin. All earlier versions are affected, so please upgrade.

### Upgrade notes
* `Initialize()` now returns an error if authentication is configured for a plugin that is not registered.
* `GET /{plugin}/ServiceProviderConfig`, `/ResourceTypes` and `/Schemas` no longer require credentials.
* `WWW-Authenticate` and `authenticationSchemes` now reflect the plugin's own authentication. Custom authenticators can implement the new optional `auth.SchemeProvider` interface to describe themselves; without it, `authenticationSchemes` is empty.

## Changelog
### Bug Fixes
* fix(auth): make discovery public and report each plugin's auth schemes (@marcelom97)
* fix(gateway): reject auth config that matches no registered plugin (@marcelom97)
* fix(plugin): match auth type case-insensitively (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v1.0.0...v1.1.0

[v1.1.0]: https://github.com/marcelom97/scimgateway/compare/v1.0.0...v1.1.0


## [v1.0.0] - 2026-02-01


## Changelog

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v1.0.0-rc.2...v1.0.0

[v1.0.0]: https://github.com/marcelom97/scimgateway/compare/v1.0.0-rc.2...v1.0.0


## [v1.0.0-rc.2] - 2026-01-15

### Features
* feat: make port optional for embedded mode ([#1](https://github.com/marcelom97/scimgateway/issues/1)) (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v1.0.0-rc.1...v1.0.0-rc.2

[v1.0.0-rc.2]: https://github.com/marcelom97/scimgateway/compare/v1.0.0-rc.1...v1.0.0-rc.2

## [v1.0.0-rc.1] - 2026-01-03


## Changelog
### Performance
* perf: add comprehensive performance benchmarks (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v0.3.0...v1.0.0-rc.1

[v1.0.0-rc.1]: https://github.com/marcelom97/scimgateway/compare/v0.3.0...v1.0.0-rc.1

## [v0.3.0] - 2026-01-03

### Features
- Custom authentication support via `config.CustomAuth`
- JWT example with RS256 validation (`examples/jwt-auth/`)

### Improvements
- Consolidate memory plugin and test infrastructure
- Building-block focused documentation

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v0.2.3...v0.3.0

[v0.3.0]: https://github.com/marcelom97/scimgateway/compare/v0.2.3...v0.3.0


## [v0.2.3] - 2026-01-01


## Changelog
### Features
* feat(examples): add PostgreSQL plugin with query optimization (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v0.2.2...v0.2.3

[v0.2.3]: https://github.com/marcelom97/scimgateway/compare/v0.2.2...v0.2.3


## [v0.2.2] - 2025-12-31


## Changelog
### Bug Fixes
* fix: clean up CHANGELOG.md formatting and improve release automation (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v0.2.1...v0.2.2

[v0.2.2]: https://github.com/marcelom97/scimgateway/compare/v0.2.1...v0.2.2


## [v0.2.1] - 2025-12-31

### Features
* feat: automate CHANGELOG.md updates on release (@marcelom97)

[v0.2.1]: https://github.com/marcelom97/scimgateway/compare/v0.2.0...v0.2.1

## [v0.2.0] - 2025-12-31

### Breaking Changes
* feat!: remove unused Type and BaseEntity fields from PluginConfig (@marcelom97)
* feat!: remove unused baseEntity parameter from Plugin interface (@marcelom97)

### Features
* feat: add GoReleaser integration for automated releases (@marcelom97)
* feat: add thread safety and comprehensive documentation to plugin package (@marcelom97)

### Performance
* perf(scim): optimize SortResources with value caching (@marcelom97)

### Refactoring
* refactor: rename root package to scimgateway for consistency with module path (@marcelom97)

### Documentation
* docs: add comprehensive PLUGIN_DEVELOPMENT.md guide (@marcelom97)

### Tests
* test: add integration tests for single resource attribute selection (@marcelom97)

[v0.2.0]: https://github.com/marcelom97/scimgateway/compare/v0.1.0...v0.2.0

## [v0.1.0] - 2025-10-26

### Features
* feat: initial implementation of SCIM Gateway
* feat: add support for string bool
* feat: implement SCIM-compliant error handling with proper status codes
* feat: support boolean-to-string comparison in SCIM filters
* feat: create array elements for ADD/REPLACE with filtered paths
* feat: add case-insensitive filtering for Microsoft SCIM compatibility

### Bug Fixes
* fix: support PATCH operations on filtered array sub-attributes
* fix: support SCIM enterprise extension attributes in PATCH operations

[v0.1.0]: https://github.com/marcelom97/scimgateway/releases/tag/v0.1.0
