# SCIM client request fixtures

41 fixtures, retrieved 2026-12-20: 24 microsoft-entra, 15 okta, 2 onelogin.

Each file records one request sequence that a vendor documents or ships in its own test suite. They are meant for the v1.4 client-sequence test suite and for v2 planning. None of them has been run against scimgateway yet.

## File format

| Field | Meaning |
|---|---|
| `vendor`, `name`, `title` | Identity of the fixture. `title` is the heading of the source section where there is one. |
| `source_url` | The page or file the requests come from. A step can override it with its own `source_url`. |
| `source_kind` | `official-docs`, `vendor-test-suite` (the vendor's test file) or `vendor-test-suite-description` (the vendor's prose list of what its validator does). |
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

## Licensing

Each fixture names its source in `source_url`. The Microsoft Entra ID fixtures come from Microsoft's documentation (CC BY 4.0, code samples MIT) and its MIT-licensed SCIM reference code, and keep their annotations. Okta's and OneLogin's documentation carries no license, so their fixtures keep only the requests, the documented statuses and assertions, and the source; their annotations are left out.

## Microsoft Entra ID (24)

| File | Sequence | Requests | Source |
|---|---|---|---|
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

## Okta (15)

| File | Sequence | Requests | Source |
|---|---|---|---|
| `okta/group-create.json` | Create Groups (Group Push) | POST /Groups | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-delete.json` | Delete a specific Group | DELETE /Groups/{{groupId}} | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-get.json` | Retrieve specific Groups | GET /Groups/{{groupId}} | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-lookup-by-displayname.json` | Retrieve Groups: look a group up by displayName | GET /Groups | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-membership-patch.json` | Update specific Group membership (PATCH): remove one member, add another | PATCH /Groups/{{groupId}} | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-membership-replace-patch.json` | Update specific Group membership (PATCH): full push with replace | PATCH /Groups/{{groupId}} | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-rename-patch.json` | Update a specific Group name (PATCH) | PATCH /Groups/{{groupId}} | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/group-update-put.json` | Update specific Group membership (PUT) | PUT /Groups/{{groupId}} | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/spec-test.json` | Okta SCIM 2.0 SPEC test (Runscope): the required checks before OIN submission | 12 requests: GET, POST | [vendor test suite file](https://developer.okta.com/standards/SCIM/SCIMFiles/Okta-SCIM-20-SPEC-Test.json) |
| `okta/user-create-conflict-409.json` | Create Users: the user already exists | POST /Users | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/user-deactivate-patch.json` | Update a specific User (PATCH): deactivate | PATCH /Users/{{userId}} | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/user-lifecycle-crud-test.json` | Okta SCIM 2.0 CRUD test (Runscope): what Okta checks on the SCIM server after each lifecycle change | GET /Users, GET /Users/{{scim_id}}, GET /Users/{{scim_id}}, GET /Users/{{scim_id}}, GET /Users/{{scim_id}} | [vendor test suite file](https://developer.okta.com/standards/SCIM/SCIMFiles/Okta-SCIM-20-CRUD-Test.json) |
| `okta/user-lookup-then-create.json` | Create Users: determine if the user exists, then create | GET /Users, POST /Users | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/user-update-put.json` | Update a specific User (PUT): GET, then PUT the whole resource | GET /Users/{{userId}}, PUT /Users/{{userId}} | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |
| `okta/users-list-pagination.json` | Retrieve Users (import) | GET /Users, GET /Users | [vendor documentation](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/) |

## OneLogin (2)

| File | Sequence | Requests | Source |
|---|---|---|---|
| `onelogin/connection-check-and-user-lookup.json` | Initial connection check and Get User with userName filter | GET /Users | [vendor documentation](https://developers.onelogin.com/scim/implement-scim-api) |
| `onelogin/group-membership-patch-scim11.json` | Patch a user into or out of a group (SCIM 1.1 shape) | PATCH /Groups/{{groupId}}, PATCH /Groups/{{groupId}} | [vendor documentation](https://developers.onelogin.com/scim/implement-scim-api) |

## Vendors without fixtures

| Vendor | Why there is no fixture | What the vendor does document |
|---|---|---|
| Google Workspace | The custom SCIM profile page (beta) shows no request or response. | SCIM 2.0, bearer token only, `POST`, `GET`, `PATCH` with fallback to `PUT`, `DELETE`; suspend is `PATCH` or `PUT` with `active: false`; hard delete is `DELETE /Users/{id}`; create must answer `201 Created`. [Source](https://knowledge.workspace.google.com/admin/users/advanced/automated-user-provisioning-with-custom-scim-profiles?hl=en) |
| Ping Identity | The PingOne and PingFederate pages describe settings, not requests. | Filter expression `userName Eq "%s"` with a configurable identifier; PingFederate uses PUT for groups unless 'Use PATCH for Group Updates' is selected and does not use PATCH for users; remove action is Disable (default) or Delete. [PingOne](https://docs.pingidentity.com/pingone/integrations/p1_create_scim_connection.html), [PingFederate](https://docs.pingidentity.com/integrations/scim/setup/pf_scim_connector_scim_connector_settings_reference.html) |
| JumpCloud | The 'Integrate with Custom SCIM' page answered 403 to the fetch and was not read. | From the troubleshooting page only: `id` must be a JSON string, and group management needs group create, update and delete. [Source](https://jumpcloud.com/support/troubleshoot-custom-scim-integrations) |
