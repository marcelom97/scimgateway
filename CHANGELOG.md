# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [v2.0.0-rc.1] - 2026-12-29

The first release candidate of v2.0.0. From here on only mistakes are fixed, and the last candidate becomes v2.0.0 unchanged, apart from documents. What is new since v1 is in the notes of [v2.0.0-beta.1](https://github.com/marcelom97/scimgateway/releases/tag/v2.0.0-beta.1), and how to get there in the [migration guide](https://github.com/marcelom97/scimgateway/blob/main/docs/migration/v1-to-v2.md).

### Security
* **One small `PATCH` could keep a core busy for half a minute.** It took a client that is allowed to use the gateway, and a stored object with hundreds of thousands of names in an extension that no schema describes: each `null` in an operation read all the names again. That now counts against `Limits.MaxPatchComparisons`, and beyond it the answer is 413. All betas of v2 are affected, v1.4.2 is not.

### Fixed
A review of what changed during the beta found cases that the fixes for Entra ID and Okta had left out.

* **A manager goes as a whole.** A request that took the id away and left a `$ref`, such as `"manager": {"value": "", "$ref": ""}` or a `PATCH` of `manager.value`, left a manager with an empty id for the backend.
* **A `PATCH` that takes the last thing out of an entry of a list takes the entry away.** `remove` on `phoneNumbers[value eq "1"].value` left a phone number that is none. A member of a group is still not removed like this: the request is refused.
* **A `replace` of phone numbers, addresses and the like with a list of nothing clears them,** as `[]` and a `PUT` do: `[{"value": null}]`, or an empty entry with a name in it that no schema describes. The answer was 200, and nothing had changed.
* **A `PATCH` refuses an empty text for `primary` again,** and for a date or a number in a list, as a `PUT` does. v2.0.0-beta.4 took it for an empty entry.
* **A `PATCH` that removes all of an immutable attribute is refused,** with 400 and `mutability`: a list, or the last part of an object. For a single value it was already. The answer was 200, and nothing had changed. Only backends that declare such an attribute see this.
* **`null` for a stored immutable part is refused** in an `add` to entries that a filter selects, and in an object that is a single value. An `add` to `members[value eq "7"]` with `{"$ref": null}` took the `$ref` away. A `replace` of a whole entry still may: it is another entry then.
* **A request leaves the read-only parts of lists it does not touch alone.** A backend that makes a part of a list read-only, say `emails.display`, could be handed the part of another entry with the same `value`, or none for an entry without a `value`.
* **The text of a filter keeps a large number.** `4611686018427387904.5` is rounded to a whole number when it is read, and `Filter.String` then cut its last digits, which is another number. Backends that use this text see it, and so does a filter that names an attribute of an extension without its URN.

### Tested with
Each on PostgreSQL and on SQLite, during the beta.

* **Okta:** users and groups, created, changed, disabled and removed.
* **Microsoft Entra ID:** users, created, changed, disabled and removed.
* **Microsoft's SCIM Validator,** against v2.0.0-beta.2: users and groups, 21 of 24 tests pass. The other three are left on purpose: it sends `manager` as plain text, it looks for `roles`, `entitlements` and `x509Certificates` by `primary`, and it sends a `PATCH` without operations.

**Not tested: groups from a real Entra ID tenant.** `scimtest.RunClientFixtures` replays what Microsoft documents for them. If you provision groups from Entra ID, please try this candidate, and [say what goes wrong](https://github.com/marcelom97/scimgateway/issues).

## [v2.0.0-beta.4] - 2026-12-29

What the first requests from a real Okta organization showed.

### Fixed
* **A phone number or an address that is cleared in Okta is gone.** Okta sends an entry whose texts are all empty, `"phoneNumbers": [{"primary": true, "type": "", "value": ""}]`. v2.0.0-beta.3 stored it, and the backend was handed a phone number that is none. Such an entry of a list is now left out, in a POST, a PUT and a PATCH, and so is one that says only `"primary": true`. An entry that a PATCH empties is taken away. One that says anything else stays, and a member without an id is still refused.

### Added
* **`scimtest.RunClientFixtures` replays what Okta sent:** `okta/captured-user-and-group-lifecycle.json`, two users and a group from their creation to their end, with made-up names. It needs users and groups, addresses, phone numbers and the enterprise extension, and its manager is not the id of a user; if your backend cannot store that, name it in `ClientOptions.Skip`.

## [v2.0.0-beta.3] - 2026-12-29

What the first requests from a real Entra ID tenant showed.

### Fixed
* **An empty text takes the manager of a user away.** Entra ID sends `"manager": ""` too, at times right before it sets the same manager again. v2.0.0-beta.2 stored a manager with an empty id, which a backend with a foreign key has to refuse. It holds in a POST, a PUT and a PATCH, for `manager.value` too, and for every attribute of an extension that names one resource.

### Added
* **`scimtest.RunClientFixtures` replays what Entra ID sent,** beside what it documents: `microsoft-entra/captured-user-lifecycle.json`, with made-up names. It needs addresses, phone numbers and the enterprise extension; if your schema leaves one of them out, name it in `ClientOptions.Skip`.

## [v2.0.0-beta.2] - 2026-12-28

Two mistakes of the first beta that Microsoft's SCIM Validator found.

### Fixed
* **`/Schemas` names the values of `type` again,** such as `work` and `home` for an e-mail address, as RFC 7643 section 8.7.1 and v1 have them. v2.0.0-beta.1 had lost them. Microsoft's SCIM Validator builds its requests from them.
* **`$ref` is written last in a member, a group of a user and a manager,** not first. Newtonsoft.Json, which many .NET clients use, refuses an object that starts with `$ref` and has more in it, so such a client could not read a group with members.

## [v2.0.0-beta.1] - 2026-12-27

v2 is a new module, `github.com/marcelom97/scimgateway/v2`, with a new way to connect a backend. The [migration guide](https://github.com/marcelom97/scimgateway/blob/main/docs/migration/v1-to-v2.md) has every step, and what changes for a client.

### Highlights
* **A backend stores; the gateway does the protocol.** `scim.Store` has six methods. The gateway applies PATCH and PUT, validates, and writes with the version it read, so no concurrent change is lost.
* **Backends own their versions.** The ETag is the store's version, `If-Match` is checked by the store in one step with the write, and a read of a group can leave out its members. A backend without a version computes one with `inmem.ContentVersion`.
* **An error of a backend is a 500,** unless it is one of the errors of package `scim`. It is never "not found" by accident.
* **Extension data is kept,** registered or not, and `/Schemas` describes what a backend really stores.
* **Authenticators of your own** can say what is wrong with a token (`auth.Refusal`), and that they could not check it, which is a 503 and no longer looks like a wrong password. [Authentication](https://github.com/marcelom97/scimgateway/blob/main/docs/authentication.md) has what identity providers ask for.
* **Tenants:** `MountPerCaller` gives each caller the backend of their tenant.
* **Large groups:** a backend with a `scim.MemberStore` gets every change of a stored group as the attributes to set and the members to add and to remove, and the list is not loaded. Only an operation that names members by something else than their id, such as `members[display eq "Ann"]`, reads and writes all of it.
* **`contrib/sqlfilter`,** a module of its own, turns filters into SQL for PostgreSQL and SQLite and says what SQL cannot answer exactly.
* **`scimtest.TestBackend`** checks the whole contract, including about 2,200 filters. **`scimtest.RunClientFixtures`** replays the sequences of Entra ID, Okta and OneLogin against the endpoint you serve.
* **One request has bounds.** `scimgateway.Limits` covers bodies, filters, pages, PATCH operations and what they do to long lists.
* **Mistakes are found at startup.** A schema that contradicts itself, a token that is there twice, a `BaseURL` that cannot start a link and credentials that could never name a tenant are refused, before a request comes in.

### Upgrade notes
* Go 1.27 or later. The library has no dependencies.
* The packages `plugin` and `config`, `Initialize`, `Start` and the built-in server are gone. `Mount` takes a name, a backend and its authenticator, and your own `http.Server` serves the gateway.
* There is no adapter for v1 plugins. v1.4 gets security fixes for 6 months after v2.0.0.
* Every ETag changes once.
* `externalId` compares with case (RFC 7643 section 3.1).
* Whole numbers in filters compare exactly. Two that differ by one no longer look the same above 2^53.
* A PUT that does not mention `active` leaves a user enabled or disabled as they were. In v1 it took the attribute away.
* An empty string is no value: `title eq ""` finds nobody, as `title pr` never found them.

[v2.0.0-rc.1]: https://github.com/marcelom97/scimgateway/releases/tag/v2.0.0-rc.1
[v2.0.0-beta.4]: https://github.com/marcelom97/scimgateway/releases/tag/v2.0.0-beta.4
[v2.0.0-beta.3]: https://github.com/marcelom97/scimgateway/releases/tag/v2.0.0-beta.3
[v2.0.0-beta.2]: https://github.com/marcelom97/scimgateway/releases/tag/v2.0.0-beta.2
[v2.0.0-beta.1]: https://github.com/marcelom97/scimgateway/releases/tag/v2.0.0-beta.1

## [v1.4.2] - 2026-12-27

### Highlights
A security release. It changes no exported identifier.
* **A single request could keep a core busy for minutes.** What a PATCH and a bulk request may cost is now bounded as a whole, and a PATCH that removes many members of a large group is several times cheaper.
* **A filter that could not be read was dropped, and the list answered with everybody.** It is now answered 400.
* **A page of another origin could send a `POST` with the credentials of a browser.** It is now answered 403.

All but the last need a client that is allowed to use the gateway. See [GHSA-2j45-fjjm-mxc4](https://github.com/marcelom97/scimgateway/security/advisories/GHSA-2j45-fjjm-mxc4).

### Upgrade notes
* **The work of a PATCH, and of all operations of a bulk request together, is bounded.** v1.4.1 bounded the number of operations, but operations, comparisons, stored values and their length multiply.
  * The bound is 55 million looks at a stored value; beyond it the answer is 413. Removing 1,000 members by value from a group of 20,000 takes 20 million. Long values, and comparisons without case such as `display co "x"`, count more than once.
  * In a bulk request each operation also counts the size and the values of the resource it reads. A thousand operations that each add one member to a group of 1,000 pass; on a much larger group the later ones are answered 413, and the client can send them again in another request.
  * Raising `Limits.MaxBulkOperations` above 1,000 raises the bound in proportion.
  * A plugin should pass on the `*scim.PatchOp` it was given. If it applies a copy, the operations of a bulk request count per PATCH instead of together.
* **New limits for a request:**
  * 500,000 JSON values in a body (413). It grows with a larger `Limits.MaxRequestBodyBytes`.
  * 4 MiB for what a PATCH writes into further places than it names, such as one text into every member (413).
  * 1,024 bytes for an attribute name in a filter, in `sortBy`, `attributes` and `excludedAttributes` (400).
  * 200 names, with 16 KiB together, in `attributes` or `excludedAttributes` (400).
* **A query string that cannot be read is answered 400.** A `;` is now an ordinary character, so `filter=userName eq "a;b"` works. A `%` that is no valid escape is 400. Both used to drop the parameter without an error.
* **A `POST` from another origin is answered 403,** unless its `Content-Type` is JSON. Only browsers send the headers this goes by, `Sec-Fetch-Site` and `Origin`; identity providers and scripts are not affected. For JSON, and for `PUT`, `PATCH` and `DELETE`, a browser asks first, and your CORS rules decide as before.
* **API:** unchanged.


## Changelog
### Bug Fixes
* fix(scim): a single PATCH may change a resource of any size (@marcelom97)
* fix(scim): bound names, copies and operations on large resources (@marcelom97)
* fix(scim): bound what a request costs, and drop no filter (@marcelom97)
* fix(scim): count every read of a bulk request, and text without case (@marcelom97)
* fix(scim): count long names and the values of a resource (@marcelom97)
* fix(scim): keep what clients and plugins could do before (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v1.4.1...v1.4.2

[v1.4.2]: https://github.com/marcelom97/scimgateway/compare/v1.4.1...v1.4.2


## [v1.4.1] - 2026-12-21

### Highlights
Three fixes, and nothing else:
* **A member removal could remove the wrong member.** Identifiers now compare with case.
* **One PATCH request could keep a core busy for minutes.** Its operations are now bounded, and on large groups much cheaper when removed by value filter.
* **A plugin that changed the objects it returned could crash the process.** Responses now get their own copy of the plugin's data, taken right after the plugin call.

### Upgrade notes
* **Identifiers compare with case.** Filters compared every string without case, including identifiers. A PATCH that removed a member by value filter, such as `members[value eq "0015000000Abcde"]`, also removed a member whose id differed only in case, as two Salesforce ids can.
  * `id`, which RFC 7643 section 3.1 makes case-exact, now compares with case, and so do the `value` and `$ref` of member and group references.
  * RFC 7643 section 8.7.1 marks those reference values `caseExact: false`. Comparing them with case is a deliberate deviation, because they hold ids. The value-list form of a removal already compared them exactly.
  * This holds for every operator (`eq`, `ne`, `co`, `sw`, `ew`, `gt`, `ge`, `lt`, `le`), in sorting, and in every spelling: `id eq "x"`, `members[value eq "x"]`, `members.value eq "x"`, `members eq "x"` and `members[type eq "User"].value eq "x"`, in list filters and in PATCH paths.
  * Other strings, such as `userName`, `displayName` and `externalId`, still compare without case.
  * A removal whose id differs in case from the stored member now succeeds and removes nothing.
  * The PostgreSQL example compares `id` with case too. Its `id pr`, `id co` and `id sw` filters are now evaluated in memory.
* **The work of one PATCH is bounded.**
  * The operations of one PATCH request count against `MaxBulkOperations` (default 1,000), as a bulk request's operations do. This applies over HTTP and in bulk. A request over the limit is answered 413, as for bulk.
  * Okta removes group members with one operation per member. A removal of more than 1,000 members in one request is therefore now 413; raise `Limits.MaxBulkOperations` if a client sends more. That also raises the `bulk.maxOperations` that ServiceProviderConfig advertises.
  * A removal by value filter on a group of 20,000 members no longer encodes each member as JSON. Each further operation costs about 5 ms instead of about 36 ms. Removals with a value list, and adds, cost what they did.
* **Responses get their own copy of the plugin's data.**
  * A response used to be a shallow copy of the plugin's user or group. Its lists and its enterprise extension map were the plugin's own, and were encoded after the plugin call returned. A plugin that changed a returned object meanwhile, for example during a concurrent request, could make Go stop the process with "concurrent map read and map write".
  * Responses now copy the lists, the name, the active flag, meta's times, and the extension data with any maps and lists inside it, right after the plugin call. That shortens the window but cannot close it: a plugin must still not change an object it has returned, as the plugin guide says. PUT still reads the plugin's current object directly.
* **API:** unchanged.


## Changelog
### Bug Fixes
* fix(scim): bound the response copy, and copy every kind of extension value (@marcelom97)
* fix(scim): bound the work of one PATCH request (@marcelom97)
* fix(scim): every spelling of a reference compares with case (@marcelom97)
* fix(scim): find cycles in the response copy; keep nil values nil (@marcelom97)
* fix(scim): responses share no data with the plugin's objects (@marcelom97)
* fix: compare identifiers with case in filters (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v1.4.0...v1.4.1

[v1.4.1]: https://github.com/marcelom97/scimgateway/compare/v1.4.0...v1.4.1


## [v1.4.0] - 2026-12-20

### Highlights
* **Backend failures can answer 500 instead of 404.** With the new `StrictPluginErrors` setting, a plugin error that is not a `*scim.SCIMError` is 500 everywhere. Without it, such an error on one resource is still 404, which Okta and Entra ID read as "the user was deleted", and the gateway now logs how to fix it.
* **Plugins can see who is calling.** Authenticators can name the caller through `auth.PrincipalAuthenticator`; plugins read it with `auth.FromContext(ctx)`.
* **`scimtest`, a test kit for plugin authors.** `scimtest.TestPlugin` checks a plugin against the gateway's contract and replays 39 request sequences that Microsoft Entra ID, Okta and OneLogin document.
* **Registration and lifecycle:** `RegisterPluginWithAuth`, `Shutdown`, and the `Gateway` as an `http.Handler`.

### Upgrade notes
* **Errors**
  * New, off by default: `config.GatewayConfig.StrictPluginErrors`, or `scim.Server.SetStrictPluginErrors`. With it, a plugin error that is not a `*scim.SCIMError` is 500 on every endpoint and in bulk. Without it, nothing changes, except that each 404 fallback logs a warning. v2 will make strict the only behaviour.
  * `scim.IsNotFound` and `scim.IsUniqueness` recognise SCIM errors, also wrapped. `(*SCIMError).Is` matches by status, and by scimType when the target has one, so `errors.Is(err, scim.ErrNotFound("", ""))` matches any 404, as `IsNotFound` does. `errors.Is` between two different `*SCIMError` values with the same status and scimType, such as two 400 `invalidValue` errors, is now true.
  * Only RFC 7644 `scimType` values are sent: a 500 has none, where it had `"internalError"`, and a 405 from `/.search` or `/Bulk` none, where it had `"invalidMethod"`.
  * A validation error keeps its `scimType`: `remove` without a path is 400 `noTarget` (RFC 7644 section 3.5.2.2), where it was `invalidValue`.
  * A path no route matches, or a method an endpoint does not take, is answered with a SCIM JSON error (404 or 405, with `Allow`) instead of the router's plain text.
* **Caller identity:** `auth.Principal`, the optional `auth.PrincipalAuthenticator`, `auth.FromContext` and `auth.WithPrincipal`. For a `PrincipalAuthenticator` the authentication middleware calls `AuthenticatePrincipal` instead of `Authenticate`, once per request, and stores the principal in the request context. The built-in authenticators name the caller without that method: `BasicAuthenticator` the user, `BearerAuthenticator` only the scheme, and `MultiAuthenticator` whatever the authenticator that accepted the request gives. Authenticators that implement only `Authenticate` work as before, including types that embed a built-in authenticator and override `Authenticate`: their own `Authenticate` decides, and they give no principal unless they implement `AuthenticatePrincipal`. The JWT example uses it instead of overwriting the request.
* **Registration**
  * `Gateway.RegisterPluginWithAuth(plugin, authenticator)` registers a plugin with its authenticator; such a plugin needs no configuration entry. It returns an error for a nil plugin or authenticator, a missing or repeated name, and a plugin whose configuration also sets authentication. `&auth.NoAuth{}` serves a plugin openly on purpose. `RegisterPlugin` with the name of such a plugin, for example to replace it with a new instance after `Initialize`, keeps the plugin's current authenticator; a later `Initialize` then fails, because the name is registered twice. Registration and `Initialize` are safe for concurrent calls.
  * **`Initialize` fails when a plugin name is registered more than once**; the later registration replaced the earlier one silently.
  * `Initialize` warns about a plugin served without authentication unless that is explicit (`Type: "none"` or `auth.NoAuth`), and about plugin names with an underscore, which Okta does not accept in a SCIM base URL.
* **Lifecycle:** `Gateway.ServeHTTP` makes the gateway an `http.Handler`; it answers 503 until `Initialize` has finished, also while it runs. `Gateway.Shutdown(ctx)` stops the server `Start` runs, waiting for requests in progress; `Start` then returns nil. After `Shutdown`, `Start` returns nil at once without serving, and a second `Start` while one runs returns an error.
* **Nil plugin results** are logged as warnings: a resource that is `nil` without an error, and nil entries in a list.
* **`scimtest`** (new package)
  * `TestPlugin(t, newPlugin)` checks that missing resources are `scim.ErrNotFound`; that `userName` is unique without case on create and rename; that a PATCH cannot remove `userName`; that returned resources are copies; and that a failed PATCH changes nothing. It then replays the client fixtures.
  * `RunClientFixtures` replays the fixtures against any SCIM endpoint, and checks after a DELETE that the resource is gone; 37 of the 39 pass. `KnownClientFailures()` lists the two the gateway does not pass yet, which are logged rather than failed: a custom schema extension (v2), and OneLogin's SCIM 1.1 dialect.
  * `MemoryPlugin` is the in-memory reference plugin.
  * `scimtest/clients/INDEX.md` lists each fixture's source. Okta's and OneLogin's documentation carries no license, so their fixtures keep only request shapes, statuses and assertions, and Okta's Runscope test files are not transcribed.
* **Examples:** the memory, SQLite and PostgreSQL plugins pass `scimtest.TestPlugin`. Their `ModifyUser` rejects a PATCH that removes `userName` or leaves it blank, as `CreateUser` does.
* **Deprecated**, still working until v2, each with what to use instead:
  * `scim`: `ApplyPagination`, `FilterByFilter`, `SanitizeInput`, `ValidateQueryParams`, `Resource`, `Path`, `PathSegment`, `(*Handler).ExtractPluginAndID`, `ErrInvalidVersion`;
  * `auth.AuthType` and its constants;
  * `config.PluginConfig.Config`, `config.DefaultConfig`, `NewWithDefaults`.
* **Documentation**
  * Package documentation and runnable examples.
  * `COMPATIBILITY.md` says what a release may change.
  * `COMPLIANCE.md` correctly states which case comparisons RFC 7644 requires: comparing `userName` without case is correct; comparing `id` and `externalId` without case is the deviation.
* **CI:** every example's `go.mod` must be tidy.
* **API:** additions only.


## Changelog
### Features
* feat(auth): pass the caller's identity to plugins (@marcelom97)
* feat(scim): warn when a plugin returns nil results (@marcelom97)
* feat(scimtest): a test kit for plugin authors (@marcelom97)
* feat: an error contract clients can rely on (@marcelom97)
* feat: register plugins with their authenticator, and stop the server (@marcelom97)
### Bug Fixes
* fix(auth): Authenticate decides, also for embedded authenticators (@marcelom97)
* fix(auth): embedding a built-in authenticator works as before v1.4 (@marcelom97)
* fix(examples): ModifyUser enforces CreateUser's rules (@marcelom97)
* fix(scim): errors.Is with a SCIM error target ignores scimType when the target has none (@marcelom97)
* fix(scimtest): a DELETE fixture checks that the resource is gone (@marcelom97)
* fix(scimtest): fixtures that can fail, a read-only known-failure list (@marcelom97)
* fix: keep plugins' authenticators, and serve while initializing safely (@marcelom97)
* fix: re-registration keeps the current authenticator; Initialize is serialised (@marcelom97)
### Tests
* scimtest: keep unlicensed vendor prose out of the Okta and OneLogin fixtures (@marcelom97)
### Others
* ci: check that every example's go.mod is tidy (@marcelom97)
* feat(examples/jwt-auth): give plugins the token's subject and claims (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v1.3.1...v1.4.0

[v1.4.0]: https://github.com/marcelom97/scimgateway/compare/v1.3.1...v1.4.0


## [v1.3.1] - 2026-12-20

### Highlights
* **Plugins that return `nil, nil` no longer crash requests.** A missing resource reported that way is 404, and lists drop nil entries.
* **ETags stay valid with `?attributes=`.** An ETag read from a GET with `attributes` failed `If-Match` with 412 for plugins that followed the documented attributes hint.
* **Sorting follows RFC 7644 section 3.4.2.3.** A resource with no value for `sortBy` comes last when ascending and first when descending, and a multi-valued attribute sorts by its primary value.
* **Logging:** rejected requests (401) are logged, and filter values, which can be personal data, are logged only at DEBUG.
* **The examples are safer to copy.** The in-memory reference plugin no longer has a data race, and the PostgreSQL and SQLite examples keep names unique under concurrent writes.

### Upgrade notes
* **Plugin results**
  * A plugin that returns no resource and no error from `GetUser` or `GetGroup` gets 404 on GET, PATCH, PUT and DELETE, also in bulk. Before, GET and PATCH panicked and PUT answered 500. DELETE answered 204 and still called the plugin's delete; it no longer calls it. A nil list is empty, and nil entries in a list are left out; `totalResults` is the plugin's own and still counts them.
  * `GetUser` and `GetGroup` always receive nil `attributes`. The gateway selects attributes after computing the ETag, which covers the whole resource. A plugin that returned only the requested attributes gave a second ETag, and `If-Match` with it failed with 412.
  * Responses carry `schemas`, `meta.resourceType` and `meta.location` when a plugin leaves them out: the core schema, plus the enterprise schema when the user has enterprise attributes. A list response always has the ListResponse schema. A plugin that left them out produced `"schemas": null`, no `meta`, or `"resourceType": ""`. For such a plugin the ETag of every resource changes once, so a client's `If-Match` with an ETag from before the upgrade fails once with 412. Filters do not see these defaults: `meta.resourceType eq "User"` still matches only what the plugin stores.
* **Sorting:** resources with no value for `sortBy` (or an empty string) moved from first to last in ascending order, and to first in descending order. A multi-valued attribute sorts by the value marked `primary`, or else the first; it used the first. An empty primary value counts as no value.
* **PATCH and `groups`:** a user's `groups` is read-only for clients (RFC 7643 section 4.1.2). A client's PATCH whose path is a user's `groups` is rejected with 400 `mutability`, and the whole PATCH is not applied. `groups` inside a value without a path is ignored, as `id` and `meta` are. Change membership through the group's `members`. `PatchProcessor.ApplyPatch`, which plugins call, still writes `groups`, so a backend can keep membership up to date, and PATCH on a group is unchanged.
* **Logging**
  * Requests that authentication rejects are logged (401 at WARN), without the credentials. Authentication ran outside the request log. Unauthenticated clients can now add log lines, as authenticated ones could.
  * The query string is logged only when the logger is enabled for DEBUG. Its filter values can be personal data, such as `userName eq "alice@example.com"`.
  * `SetLogger` works after `Initialize`; it was silently ignored.
* **Encoding failures:** a response that cannot be encoded is a 500 SCIM error without the resource's `ETag` and `Location`. It was sent with its intended status and an empty or truncated body.
* **`config.DefaultConfig`:** its base URL includes its port, `http://localhost:8880`, so resource locations no longer point at port 80. ETags cover `meta.location`, so they change once for a gateway that used the default base URL.
* **In-memory example (`examples/memory`)**, the reference for plugin authors:
  * It stores and returns copies; returning its stored structs was a data race with PATCH.
  * It applies a PATCH to a copy and stores it only when the whole PATCH succeeds.
  * It returns `scim.ErrNotFound` for missing resources.
  * It rejects a duplicate `userName`, without case, on create and on a rename through PATCH or PUT, with 409.
* **PostgreSQL example**
  * `userName` and group `displayName` have unique indexes without case, so two creates or renames at the same time cannot both store a name; the second gets 409 `uniqueness`.
  * **Creating the indexes fails at startup if a table already holds names that differ only in case.** Find them with `SELECT LOWER(username) FROM users GROUP BY 1 HAVING COUNT(*) > 1` and `SELECT LOWER(display_name) FROM groups GROUP BY 1 HAVING COUNT(*) > 1`, and resolve them first.
  * Sorting matches the gateway: strings without case, missing values last when ascending. Attributes that are not strings, multi-valued attributes and unknown attributes are sorted in memory, which reads every row, and `sortBy` text no longer reaches SQL.
  * A `pr` filter on a path past a simple attribute, such as `userName.foo pr`, panicked the request.
* **SQLite example**
  * Every connection sets a busy timeout and WAL mode, so concurrent writes wait instead of failing with 500. WAL mode keeps `-wal` and `-shm` files next to the database.
  * It has the same unique indexes as the PostgreSQL example, with the same note about existing duplicates; SQLite's `LOWER` folds ASCII letters only.
  * It has tests now.
  * It requires `golang.org/x/sys` v0.44.0, which fixes GO-2026-5024 (Windows only; the example did not call the affected function).
* **Documentation:**
  * The README and `COMPLIANCE.md` no longer claim complete compliance, "no panics" or out-of-date coverage figures.
  * The plugin guide's code samples compile again.
  * `SECURITY.md` no longer describes an `auth_info` context value that nothing sets.
  * The `plugin.Plugin` documentation describes what the gateway does for plugins and what it needs from them.
* **CI**
  * golangci-lint, including gofmt, and govulncheck run on the library and on every example, on the latest Go.
  * Tests run on Go 1.25 and on the latest Go.
  * The library's `go.mod` must be tidy.
  * New `make` targets `examples`, `lint` and `vuln` run the same checks as CI; `make all` runs all of them but `vuln`.
* **API:** no change to exported identifiers.


## Changelog
### Bug Fixes
* fix(postgres): enforce unique names in the database and sort as the gateway (@marcelom97)
* fix(scim): PATCH cannot change a user's groups (@marcelom97)
* fix(scim): answer 500 when a response cannot be encoded (@marcelom97)
* fix(scim): keep groups read-only for clients only (@marcelom97)
* fix(scim): read plugin results safely and keep ETags whole (@marcelom97)
* fix(scim): sort as RFC 7644 section 3.4.2.3 specifies (@marcelom97)
* fix(sqlite): handle concurrent writes and enforce unique names (@marcelom97)
* fix: log rejected requests, keep filter values out of INFO logs (@marcelom97)
* fix: small review findings (@marcelom97)
### Refactoring
* refactor(scim): remove dead path parsing, keep test helpers out of builds (@marcelom97)
### Others
* ci: check formatting and go.mod tidiness; make the Makefile match CI (@marcelom97)
* ci: lint on current Go, test on the oldest and the latest (@marcelom97)
* ci: run golangci-lint and govulncheck on the library and every example (@marcelom97)
* fix(examples/memory): make the reference plugin safe to copy (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v1.3.0...v1.3.1

[v1.3.1]: https://github.com/marcelom97/scimgateway/compare/v1.3.0...v1.3.1


## [v1.3.0] - 2026-12-20

### Highlights
* **Filters follow RFC 7644.** Dates and strings compare with `gt`/`ge`/`lt`/`le`, multi-valued attributes match when any value does (`emails co "example.com"`), value filters can hold any character, schema-qualified names work, and a value path alone is a filter.
* **Usernames can hold any characters** except control characters, including Microsoft Entra ID guest UPNs (`#EXT#`), `+`, apostrophes and spaces.
* **Discovery follows RFC 7644 section 4**, with `/Schemas/{id}` and `/ResourceTypes/{id}`, the enterprise extension schema and complete User attributes.
* **Request limits are configurable** with `config.GatewayConfig.Limits`.

### Upgrade notes
* **Filters**
  * `gt`, `ge`, `lt` and `le` compare strings (ignoring case) and DateTime values chronologically; they matched only numbers. `eq` on a DateTime compares instants, so other time zones match.
  * A multi-valued attribute matches when any value does, and a complex multi-valued attribute without a sub-attribute compares its `value`. `ne` matches when no value is equal, so `emails.type ne "work"` excludes a user with any work e-mail.
  * `x eq null` matches when `x` has no value, the same as `not (x pr)`, and `x ne null` when it has one. `pr` counts `false` and `0` as values, also inside extension attributes; an empty string, list or object is not present, nor is a zero value the JSON form omits, such as `primary: false` on an e-mail.
  * Value filters may hold any character inside quoted strings, and a value path alone, such as `emails[type eq "work"]`, is a filter.
  * Names may be qualified with a schema URN, for core and extension attributes.
  * String values are JSON strings: the escapes `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t` and `\uXXXX` are decoded, so `\\` now means one backslash. A backslash that starts no escape is kept as it is, so an unescaped `"DOMAIN\user"` works as in v1.2.0, but `"DOMAIN\bob"` holds a backspace and `"c:\temp"` a tab, and a value ending in a single backslash is rejected as unterminated. Clients should escape backslashes. A raw control character is rejected with 400 `invalidFilter`.
  * Input after a complete filter is rejected with 400 `invalidFilter`; it was ignored.
  * Attribute names follow RFC 7644: they start with a letter and hold letters, digits, `_`, `-` and `$ref`. They match JSON names only; a Go field name that differs from its JSON name, such as `preferredLang`, no longer matches.
  * The same rules apply to value filters in PATCH paths, such as `members[value eq "..."]`.
  * A filter that names `password` anywhere in a path, including a sub-attribute, a value filter or an extension attribute, is rejected with 400.
  * Filters and sorting read plugin types that embed `scim.User` or `scim.Group`, including through an embedded struct of an unexported type, and values whose type has its own `MarshalJSON`, through their JSON form.
* **userName** has no character rule any more, except that it must not be empty, only whitespace, or contain control characters.
* **Sorting** ignores case and is stable, and it also sorts booleans, multi-valued attributes (by their first value) and schema-qualified names.
* **List order:** `ProcessListQuery` orders resources by `meta.created`, then `id`, before applying `sortBy`, so pages are consistent and resources with equal sort keys keep their order. Resources without `meta.created` come last. The order in which a plugin returned resources is not kept.
* **`count=0`**, or a negative count, returns `totalResults` and no resources, on GET and `/.search`; it returned the default page. `"count": null` means the default.
* **Discovery**
  * `/Schemas` and `/ResourceTypes` return a ListResponse; `/Schemas` returned a bare array, and `/ResourceTypes` an object with only `Resources`.
  * `/Schemas/{id}` and `/ResourceTypes/{id}` are new and public for GET and HEAD, like the other discovery endpoints.
  * `/Schemas` lists the enterprise User extension, and the User schema describes every attribute the gateway supports.
* **POST /Users and bulk POST** ignore `groups`, which is read-only (RFC 7643 section 4.1.2); membership is set on groups. `active` defaults to true when the request has no `active` attribute in any case, or sets it to null.
* **Attribute selection:** `attributes` and `excludedAttributes` accept schema-qualified names.
* **Authorization:** the scheme is case-insensitive (`bearer`, `basic`).
* **Lists:** an empty list is `"Resources": []` rather than null.
* **Locations:** a base URL ending in `/` no longer produces `//` in locations. ETags cover the location, so they change once for such deployments.
* **Limits:** `config.GatewayConfig.Limits`, `scim.Limits` and `Server.SetLimits` set the request body, bulk and page size limits; ServiceProviderConfig advertises them.
* **PostgreSQL example:** SQL filters select the same rows as the gateway's filter. Names are matched without case; multi-valued attributes, comparisons with null, `pr` on complex attributes and sorting by a multi-valued attribute are handled in memory; `ne` and `not` match missing attributes; and sorting breaks ties by creation time and id.
* **New API, additions only:** `scim.Limits`, `scim.DefaultLimits`, `(*scim.Server).SetLimits`, `scim.GetEnterpriseUserSchema`, `SchemaDefinition.Schemas`, `SchemaDefinition.Meta`, `ResourceTypeDefinition.Meta`, `config.Limits` and `config.GatewayConfig.Limits`.
* **Not in this release:** attributes of custom schema extensions other than the enterprise extension are still dropped; keeping them needs a JSON change to `scim.User` that is planned for v2. PATCH does not yet treat `groups` as read-only.


## Changelog
### Features
* feat(scim): parse and evaluate filters as RFC 7644 specifies (@marcelom97)
* feat(scim): serve discovery as RFC 7644 section 4 specifies (@marcelom97)
* feat: make the request limits configurable (@marcelom97)
### Bug Fixes
* fix(postgres): leave pr on complex attributes to the gateway (@marcelom97)
* fix(postgres): make SQL filters match the gateway's (@marcelom97)
* fix(postgres): sort by multi-valued attributes in memory (@marcelom97)
* fix(scim): accept schema-qualified names in attribute selection (@marcelom97)
* fix(scim): evaluate filters on embedded and custom-JSON resources (@marcelom97)
* fix(scim): null, presence and JSON-form comparisons in filters (@marcelom97)
* fix(scim): sort without case, keep list order stable, honour count=0 (@marcelom97)
* fix: accept any userName, and fix location, active and empty lists (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v1.2.0...v1.3.0

[v1.3.0]: https://github.com/marcelom97/scimgateway/compare/v1.2.0...v1.3.0


## [v1.2.0] - 2026-12-20

### Highlights
* **PATCH no longer loses data and is atomic** (RFC 7644 section 3.5.2). Replacing a multi-valued attribute replaces it, a value filter selects every matching value, `add` without a path appends, and a failed operation leaves the resource unchanged.
* **PUT never deletes the resource.** It used to delete and re-create it, so a rejected PUT lost the user and every PUT reset `meta.created`.
* **Lists and `/.search` page correctly.** Plugins that page in their backend can say so with the new optional `scim.UserQuerier` and `scim.GroupQuerier`.
* **Bulk operations behave like the HTTP endpoints**, with real status codes and SCIM error responses.

### New optional interfaces
* `scim.UserReplacer` / `scim.GroupReplacer`: replace a resource in one call on PUT. Without them, the gateway applies PUT through `ModifyUser` / `ModifyGroup` as one atomic PATCH.
* `scim.UserQuerier` / `scim.GroupQuerier`: filter, sort and page in your backend and report `totalResults`. `examples/postgres` implements both.

### Upgrade notes
* **PATCH**
  * `replace` on a multi-valued attribute without a filter replaces all values; it appended.
  * A value filter applies to every matching value, and a sub-attribute after a filter is set on every match.
  * `add` without a path appends to multi-valued attributes; it overwrote them. Adding a value that is already present makes no change.
  * `remove` with a value on a multi-valued path removes only those values, as Microsoft Entra ID sends it; it cleared the attribute.
  * Path filters may use `and`, `or` and `not` again.
  * `"True"`/`"False"` strings are accepted for booleans, and path-less keys such as `"name.givenName"` or `"<extension URN>:department"` are applied instead of ignored.
  * Attribute names are case-insensitive, and extension attributes can have a sub-attribute.
  * `add` and `replace` on a complex attribute such as `name` merge the given sub-attributes (RFC 7644 section 3.5.2.3); they replaced the whole object.
  * A sub-attribute path without a filter on a multi-valued attribute, such as `emails.type`, applies to every value.
  * A value filter that matches nothing on `add` or `replace` creates a value with the filter's `eq` attributes.
  * Group members are de-duplicated by `value`; other values only when equal.
  * `add` requires a `value` (400), also from the exported `Validator.ValidatePatchOp`. A `replace` with a path and a `null` value unassigns whatever the path targets (RFC 7643 section 2.5): an attribute, all values of a multi-valued attribute, the values a filter selects, a sub-attribute or an extension. v1.1.1 left multi-valued attributes unchanged. A `replace` with null on an unknown attribute or sub-attribute changes nothing and returns 200, as `remove` does; v1.1.1 returned 400 `noTarget`.
  * Paths must use RFC 7644 attribute names and schema URNs without spaces (400 `invalidPath`). A filter followed by more input, such as `emails[type eq "work"][primary eq true]`, gets 400.
  * Path-shaped keys of a path-less value that do not parse, or that name an unknown schema, attribute or sub-attribute, are ignored, as plain unknown keys are.
  * Plugins that apply PATCH themselves can now receive `and`/`or`/`not` path filters.
  * PATCH cost grows with the size of the resource, because the operations are applied to its JSON representation: on a group with 20,000 members, one operation takes 30 to 60 ms.
* **`PatchProcessor.ApplyPatch`** works on the resource's JSON representation: the resource must be a non-nil pointer to a struct. `Meta` and other pointers become new objects, exported fields tagged `json:"-"` are kept, unexported fields are reset, and numbers in extension maps become `float64`. `scim.Path` and `scim.PathSegment` are deprecated.
* **PUT**
  * PUT keeps `id`, `meta.created` and `groups`. A PUT without a password keeps the stored one.
  * PUT no longer calls `DeleteUser` and `CreateUser`, so their side effects no longer run. Without `ReplaceUser`, PUT reaches `ModifyUser` as `remove` operations plus one path-less `replace`, so `ModifyUser` must be implemented and must enforce the same rules as `CreateUser`, such as a unique `userName`.
  * `ReplaceUser` gets the stored `groups`, and the password `GetUser` returned when the client sent none.
  * Bulk PUT now replaces the resource; it merged the data.
* **Lists**
  * `GetUsers` and `GetGroups` must return every resource. A plugin that paged inside them was paged a second time; implement `UserQuerier` / `GroupQuerier` instead.
  * `/Users/.search` and `/Groups/.search` return only their resource type and pass paging through. `/.search` without `sortBy` pages through users and then groups; with `sortBy` it merges both types within the first 10,000 results (400 `tooMany` beyond). `/.search` answers plugin errors with an error response instead of 200 with no results.
  * Lists and search ask the plugin for whole resources: `Attributes` and `ExcludedAttr` are empty on list calls, and the gateway applies them itself.
* **`meta.version`** is the ETag, `W/"<hash>"`, in every response, including lists, so it works in `If-Match`. `UpdateResourceVersion` stores the ETag as it is.
* **Bulk**
  * A failed operation keeps the status of its `*scim.SCIMError` (for example 409) and its `response` is a SCIM error. Other plugin errors are 500, or 404 for PUT, PATCH and DELETE (they were 400).
  * Unknown resource types or methods, and paths with a missing or extra id, get 400.
  * Created users and groups are validated like POST, and users default to active.
  * `bulkId` references must match exactly. A reference no earlier operation resolved fails with 409.
  * `version` is checked like `If-Match` (412).
  * Results carry `location`, except for a failed POST.
  * Circular `bulkId` references get 409 instead of 400.
* **Examples:** the SQL examples enforce a unique `userName` and group `displayName`, ignoring case, also when a resource is modified. The PostgreSQL example implements the querier interfaces and filters in memory when a filter cannot be expressed in SQL, including comparisons with numbers, which answered 500.

## Changelog
### Features
* feat(scim): let plugins page lists themselves and fix search paging (@marcelom97)
* feat(scim): replace resources in place on PUT instead of deleting them (@marcelom97)
### Bug Fixes
* fix(examples): filter numeric comparisons in memory and ignore name case (@marcelom97)
* fix(examples): keep names unique when the SQL plugins modify a resource (@marcelom97)
* fix(examples): page PostgreSQL lists once and report correct totals (@marcelom97)
* fix(scim): accept bracketed filter values and null replace values again (@marcelom97)
* fix(scim): apply PATCH as RFC 7644 specifies, atomically (@marcelom97)
* fix(scim): do not pass client groups to ReplaceUser; update the docs (@marcelom97)
* fix(scim): keep id and meta read-only in every PATCH spelling (@marcelom97)
* fix(scim): keep plugin.Adapter's attribute selection (@marcelom97)
* fix(scim): make meta.version the ETag and locate failed bulk operations (@marcelom97)
* fix(scim): process bulk operations like the HTTP endpoints (@marcelom97)
* fix(scim): scope search by route and page without huge requests (@marcelom97)
* fix(scim): treat replace with null as unassigning its target (@marcelom97)
### Others
* ci: run the PostgreSQL example's end-to-end tests against PostgreSQL (@marcelom97)

**Full Changelog**: https://github.com/marcelom97/scimgateway/compare/v1.1.1...v1.2.0

[v1.2.0]: https://github.com/marcelom97/scimgateway/compare/v1.1.1...v1.2.0


## [v1.1.1] - 2026-12-19

### Security
All earlier versions are affected, so please upgrade.

* A small filter such as `emails[] pr`, or deeply nested parentheses, crashed the whole process with a stack overflow, which Go cannot recover from. Malformed filters and PATCH paths now get 400.
* Request bodies, bulk requests and page sizes had no limits, although `ServiceProviderConfig` advertised them.
* Passwords were returned in every response, could be recovered through `filter` or `sortBy`, and fed into the ETag hash, where guesses could be checked offline.
* A client could set `id` on create, overwriting another resource in plugins that keep a given id, and could replace `id` or change `meta` with PATCH, also through plugins that apply PATCH themselves and through bulk.
* PATCH paths with a dot inside a filter value panicked, and a remove whose filter did not parse or combined comparisons cleared every value of the attribute.
* The text of plugin errors, which can describe the backend, was sent to clients.
* Auth config with credentials but an empty or `"none"` type, auth added to the config after `RegisterPlugin`, an unusable config passed to `plugin.Manager.Register`, or an empty `auth.MultiAuthenticator` left the plugin unauthenticated.
* `Start()` ran without server timeouts, so a client could hold connections open without credentials.
* Examples: the PostgreSQL example was open to SQL injection through `sortBy`, the SQL examples sent database errors to clients, and the JWT example accepted tokens without `exp`. If you copied them, apply the same fixes.

### Upgrade notes
* Limits, answered with 413: request bodies 10 MiB, bulk requests 1 MiB and 1,000 operations. `count` is capped at 1,000. Filters are limited to 64 KiB, 64 levels of parentheses and 100 comparisons (400 `invalidFilter`).
* `password` is never returned and is not part of the ETag, also from `scim.ETagGenerator.Generate`; `filter` or `sortBy` on it get 400. Any `sortBy` containing the token `password` gets 400, and so does a filter the built-in parser cannot fully read that contains the word `password` anywhere, even inside a string value. A PUT without a password keeps the one `GetUser` returned, so if you store hashes, return an empty `Password` from `GetUser`.
* `id` and `meta` sent on create are ignored. A PATCH path into `id` or `meta`, in any casing and with or without the core schema URN, gets 400 `mutability` before your plugin is called, also in bulk; without a path, `id` and `meta` are removed from the value. If your plugin parses PATCH paths, filters or `sortBy` itself, it must still refuse `id`, `meta` and `password` in its own grammar.
* PATCH and bulk PATCH paths are validated at the gateway for every plugin, so malformed paths get 400 even if your plugin applies operations itself. Bulk PATCH gets the same validation as PATCH: empty `Operations`, or a `schemas` list without the PatchOp schema, now gets 400; `schemas` may still be omitted in bulk PATCH data.
* Bulk PUT passes your plugin a `map[string]any` of the attributes the client sent, not a `scim.User` or `scim.Group` struct.
* PATCH paths with unbalanced brackets, an unparseable filter, or a filter combining comparisons with `and`/`or` now get 400 instead of being applied. A filter on a single-valued attribute gets 400, and a value of the wrong type gets 400 `invalidValue`.
* Plugin errors that are not a `*scim.SCIMError` are logged and replaced by a generic message; status codes are unchanged. A wrapped `*scim.SCIMError` now keeps its status. Return `*scim.SCIMError` values for errors clients should see, and keep backend details out of their text.
* `meta.location` is set on every response, and the gateway no longer writes into the objects plugins return. ETags no longer include the password, so they change once after upgrading.
* `config.Validate()`, and therefore `Initialize()`, rejects auth credentials whose type is empty or `"none"`. `Initialize()` also fails when auth was added to the config after `RegisterPlugin`. `plugin.Manager.Register` installs an authenticator that rejects every request when the config cannot produce one (unknown type, missing or empty credentials). An empty `auth.MultiAuthenticator` rejects every request; use `auth.NoAuth` for a plugin without authentication.
* `Handler.WriteSCIMError` answers 500 for a nil error or a status outside 400–599 instead of panicking.
* `Start()` uses a 10 second `ReadHeaderTimeout`, a 20 second `ReadTimeout`, a 5 minute `WriteTimeout` and a 120 second `IdleTimeout`.
* The gateway discards its logs unless you call `SetLogger`. Set a logger to see plugin errors.
* Request bodies must be a single JSON document; trailing content after it is now rejected with 400.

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
