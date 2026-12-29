# SCIM client request fixtures

41 fixtures: 25 microsoft-entra, 14 okta, 2 onelogin. 39 are what the vendors document, retrieved 2026-12-20. Two are captured: what Entra ID and Okta sent.

Each file records one request sequence that a vendor documents or ships in its own test suite, or that its product [sent](#captured-requests). `scimtest.RunClientFixtures` replays them against any SCIM endpoint; the gateway's own tests run them over the in-memory backend and over one with a member store.

## File format

| Field | Meaning |
|---|---|
| `vendor`, `name`, `title` | Identity of the fixture. `title` is the heading of the source section where there is one. |
| `source_url` | The page or file the requests come from. A step can override it with its own `source_url`. |
| `source_kind` | `official-docs`, `vendor-test-suite` (the vendor's test file) `vendor-test-suite-description` (the vendor's prose list of what its validator does) or `captured` (see [Captured requests](#captured-requests)). |
| `client_mode` | The client setting that produces this shape, such as the Entra feature flag `aadOptscim062020` or an Okta OIN versus AIW integration. |
| `preconditions` | Resources that must exist before the steps run. `as` names the variable; `from_fixture` names the fixture that creates it. |
| `notes` | Quirks and quotes from the source, and every place where something was filled in that the source does not show. |
| `steps[].request` | `method`, `path` (without the base URL), `query` (decoded), `raw_query` (as printed, when the source shows it encoded), `headers` that the source shows, and `body`. |
| `steps[].request.doc_literal_*` | The literal id or value printed in the source, where `path` or `body` uses a `{{variable}}` so the step can be replayed. |
| `steps[].expect.status` | The status the source shows. `status_any_of` lists every status the source says the client accepts. |
| `steps[].expect.body` | The documented response body. Server-chosen values (`id`, timestamps) are examples; assert with `assertions`. `body_envelope` holds only the list envelope. |
| `steps[].expect.assertions` | Checks on the response: `{path, op, value}`. `assertions_after_get` are checked on a following `GET` of the resource, for requests that may answer 204. |
| `steps[].capture` | Variables to take from the response for later steps. |
| `steps[].request_documented: false` | The body is a documented resource representation, not a documented request. |

Assertion operators: `equals`, `nonEmpty`, `absent`, `absentOrEmpty` (missing, null, empty string or empty list), `isNumber`, `hasValue` (the array holds the value), `contains`, `length`, `maxLength`, `isArrayWhenTotalResultsAtLeast1`. Paths use SCIM notation, including value filters such as `members[value eq "..."]`; an extension attribute is written `<schema URN>.<attribute>`.

Transcription rules: request bodies are copied from the source. Trailing commas in documented JSON were removed and are mentioned in `notes`. Where a source shows a body but no path or no response, the missing part is filled in from the same vendor's matching example and the fixture's `notes` say so.

## Captured requests

A fixture of the kind `captured` holds what the vendor's product sent to a test server that runs this gateway, in the order in which it came. Names, addresses and ids are replaced by made-up ones. Its statuses and assertions are this project's, and so is its license: nothing in it is the vendor's text.

## Licensing

Each fixture names its source in `source_url`. The Microsoft Entra ID fixtures, but for the captured one, come from Microsoft's documentation (CC BY 4.0, code samples MIT) and its MIT-licensed SCIM reference code, and keep their annotations. Okta's and OneLogin's documentation carries no license, so their fixtures keep only the request shapes, the documented statuses, assertions written for this project, and the source; the vendors' wording, test names and documented response bodies are left out. Okta's two Runscope test files, which carry no license, are not transcribed here.

The notice that both licenses ask for: the Microsoft Entra ID fixtures are © Microsoft Corporation. They are changed: transcribed into the format above, with checks of this project beside them. What comes from the text of the documentation is under [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/), without warranties. For the code samples and the reference code:

```text
MIT License

Copyright (c) Microsoft Corporation.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Microsoft Entra ID (25)

| File | Sequence | Requests | Source |
|---|---|---|---|
| `microsoft-entra/captured-user-lifecycle.json` | A user from its creation to its deletion | GET /Users, POST /Users, GET /Users, POST /Users, GET /Users/{{userId}}, GET /Users, eight times PATCH /Users/{{userId}}, GET /Users, PATCH /Users/{{userId}} | [captured](#captured-requests) on 2026-12-28 |
| `microsoft-entra/group-create.json` | Create Group | POST /Groups | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#create-group) |
| `microsoft-entra/group-delete.json` | Delete Group | DELETE /Groups/{{groupId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#delete-group) |
| `microsoft-entra/group-get-excluded-members.json` | Get Group and Get Group by displayName, both with excludedAttributes=members | GET /Groups/{{groupId}}, GET /Groups | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#get-group) |
| `microsoft-entra/group-members-add.json` | Update Group [Add Members] | PATCH /Groups/{{groupId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#update-group-add-members) |
| `microsoft-entra/group-members-remove.json` | Update Group [Remove Members]: default form with a value array, and feature-flag form with a filter path | PATCH /Groups/{{groupId}}, PATCH /Groups/{{groupId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#update-group-remove-members) |
| `microsoft-entra/group-patch-displayname.json` | Update Group [Non-member attributes] | PATCH /Groups/{{groupId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#update-group-non-member-attributes) |
| `microsoft-entra/schema-discovery.json` | Discover schema | GET /Schemas | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#schema-discovery) |
| `microsoft-entra/user-create-duplicate-409.json` | SCIM Validator: Create Duplicate User | POST /Users, POST /Users | [vendor description of its test suite](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/scim-validator-tutorial#note-validations-performed-by-scim-validator) |
| `microsoft-entra/user-create.json` | Create User | POST /Users | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#create-user) |
| `microsoft-entra/user-custom-extension-representation.json` | Resource representation with a custom schema extension | POST /Users | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/customize-application-attributes#provisioning-a-custom-extension-attribute-to-a-scim-compliant-application) |
| `microsoft-entra/user-delete.json` | Delete User (hard delete) | DELETE /Users/{{userId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#delete-user) |
| `microsoft-entra/user-disable-legacy-string-false.json` | Disable User, default (non-flag) behaviour: active as the string "False" | PATCH /Users/{{userId}}, PATCH /Users/{{userId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/application-provisioning-config-problem-scim-compatibility#flags-to-alter-the-scim-behavior) |
| `microsoft-entra/user-disable.json` | Disable User (soft delete) | PATCH /Users/{{userId}}, GET /Users | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#disable-user) |
| `microsoft-entra/user-get-by-id.json` | Get User: found and not found | GET /Users/{{userId}}, GET /Users/5171a35d82074e068ce2 | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#get-user) |
| `microsoft-entra/user-patch-add-single-value.json` | Add a single-value string attribute, with and without the feature flag | PATCH /Users/{{userId}}, PATCH /Users/{{userId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/application-provisioning-config-problem-scim-compatibility#flags-to-alter-the-scim-behavior) |
| `microsoft-entra/user-patch-multivalued-and-name.json` | Update User [Multi-valued properties] | PATCH /Users/{{userId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#update-user-multi-valued-properties) |
| `microsoft-entra/user-patch-replace-multiple-flag.json` | Replace multiple attributes with feature flag aadOptscim062020: path-less replace with dotted and URN keys | PATCH /Users/{{userId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/application-provisioning-config-problem-scim-compatibility#flags-to-alter-the-scim-behavior) |
| `microsoft-entra/user-patch-replace-multiple-legacy.json` | Replace multiple attributes, default (non-flag) behaviour: one operation per attribute | PATCH /Users/{{userId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/application-provisioning-config-problem-scim-compatibility#flags-to-alter-the-scim-behavior) |
| `microsoft-entra/user-patch-username.json` | Update User [Single-valued properties] | PATCH /Users/{{userId}}, GET /Users | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#update-user-single-valued-properties) |
| `microsoft-entra/user-query-by-username.json` | Get User by query, with and without a match | GET /Users, GET /Users | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups#get-user-by-query) |
| `microsoft-entra/user-roles-patch.json` | Provisioning roles: POST and PATCH shapes of the roles attribute | POST /Users, PATCH /Users/{{roleUserId}}, PATCH /Users/{{roleUserId}} | [vendor documentation](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/customize-application-attributes#provisioning-a-role-to-a-scim-app) |
| `microsoft-entra/validation-template-manager-patch.json` | Gallery validation template: SCIM_Update_Manager_Test (set, change, remove manager) | PATCH /Users/{{userId}}, PATCH /Users/{{userId}}, PATCH /Users/{{userId}}, PATCH /Users/{{userId}} | [vendor test suite file](https://github.com/AzureAD/SCIMReferenceCode/blob/master/Microsoft.SCIM.LogicAppValidationTemplate/StandardLogicApp/SCIMTests_Workflow.json) |
| `microsoft-entra/validation-template-null-update.json` | Gallery validation template: SCIM_Null_Update_Test (empty string, then null) | PATCH /Users/{{userId}}, PATCH /Users/{{userId}} | [vendor test suite file](https://github.com/AzureAD/SCIMReferenceCode/blob/master/Microsoft.SCIM.LogicAppValidationTemplate/StandardLogicApp/SCIMTests_Workflow.json) |
| `microsoft-entra/validation-template-pagination.json` | Gallery validation template: credential check and SCIM_User_Pagination_Test | GET /Users, GET /Users, GET /Users | [vendor test suite file](https://github.com/AzureAD/SCIMReferenceCode/blob/master/Microsoft.SCIM.LogicAppValidationTemplate/StandardLogicApp/SCIMTests_Workflow.json) |

## Okta (14)

| File | Sequence | Requests | Source |
|---|---|---|---|
| `okta/captured-user-and-group-lifecycle.json` | Two users and a group from their creation to their end | 30 requests: the test of the connection, lookups by user name, POST /Users, PUT and PATCH /Users/{{userId}}, POST, PATCH and DELETE /Groups/{{groupId}}, and an import | [captured](#captured-requests) on 2026-12-29 |
| `okta/group-create.json` | group-create | POST /Groups | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-delete.json` | group-delete | DELETE /Groups/{{groupId}} | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-get.json` | group-get | GET /Groups/{{groupId}} | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-lookup-by-displayname.json` | group-lookup-by-displayname | GET /Groups | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-membership-patch.json` | group-membership-patch | PATCH /Groups/{{groupId}} | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-membership-replace-patch.json` | group-membership-replace-patch | PATCH /Groups/{{groupId}} | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-rename-patch.json` | group-rename-patch | PATCH /Groups/{{groupId}} | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-update-put.json` | group-update-put | PUT /Groups/{{groupId}} | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/user-create-conflict-409.json` | user-create-conflict-409 | POST /Users | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/user-deactivate-patch.json` | user-deactivate-patch | PATCH /Users/{{userId}} | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/user-lookup-then-create.json` | user-lookup-then-create | GET /Users, POST /Users | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/user-update-put.json` | user-update-put | GET /Users/{{userId}}, PUT /Users/{{userId}} | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/users-list-pagination.json` | users-list-pagination | GET /Users, GET /Users | [source](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |

## OneLogin (2)

| File | Sequence | Requests | Source |
|---|---|---|---|
| `onelogin/connection-check-and-user-lookup.json` | connection-check-and-user-lookup | GET /Users | [source](https://developers.onelogin.com/scim/implement-scim-api) |
| `onelogin/group-membership-patch-scim11.json` | group-membership-patch-scim11 | PATCH /Groups/{{groupId}}, PATCH /Groups/{{groupId}} | [source](https://developers.onelogin.com/scim/implement-scim-api) |

## Vendors without fixtures

| Vendor | Why there is no fixture | What the vendor does document |
|---|---|---|
| Google Workspace | The custom SCIM profile page (beta) shows no request or response. | SCIM 2.0, bearer token only, `POST`, `GET`, `PATCH` with fallback to `PUT`, `DELETE`; suspend is `PATCH` or `PUT` with `active: false`; hard delete is `DELETE /Users/{id}`; create must answer `201 Created`. [Source](https://knowledge.workspace.google.com/admin/users/advanced/automated-user-provisioning-with-custom-scim-profiles?hl=en) |
| Ping Identity | The PingOne and PingFederate pages describe settings, not requests. | Filter expression `userName Eq "%s"` with a configurable identifier; PingFederate uses PUT for groups unless 'Use PATCH for Group Updates' is selected and does not use PATCH for users; remove action is Disable (default) or Delete. [PingOne](https://docs.pingidentity.com/pingone/integrations/p1_create_scim_connection.html), [PingFederate](https://docs.pingidentity.com/integrations/scim/setup/pf_scim_connector_scim_connector_settings_reference.html) |
| JumpCloud | The 'Integrate with Custom SCIM' page answered 403 to the fetch and was not read. | From the troubleshooting page only: `id` must be a JSON string, and group management needs group create, update and delete. [Source](https://jumpcloud.com/support/troubleshoot-custom-scim-integrations) |
