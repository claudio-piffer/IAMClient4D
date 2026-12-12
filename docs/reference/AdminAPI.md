# Keycloak Admin API: user management

**English** | [Italiano](AdminAPI.it.md)

This reference describes the user management API in IAMClient4D 3.1. It covers users, passwords, required actions, realm and client roles, groups, federated identities and sessions within a single realm, using the Keycloak Admin REST API (`{BaseURL}/admin/realms/{realm}`).

Identity providers have their own manager (`IIAM4DIdentityProviderManager`) on the same base URL; see [IdentityBrokering.md](IdentityBrokering.md). For authentication and token management, see [Core.md](Core.md). The [Keycloak setup guide](KeycloakSetup.md) explains how to configure the admin client, while [MIGRATION_3.1.md, section 6](../MIGRATION_3.1.md#6-admin-api) covers the changes since 2.x.

## Contents

- [Units](#units)
- [Admin token](#admin-token)
- [Construction](#construction)
- [Data types](#data-types)
- [Users](#users)
- [Batch operations](#batch-operations)
- [Passwords, emails and required actions](#passwords-emails-and-required-actions)
- [Account state](#account-state)
- [Realm roles](#realm-roles)
- [Clients and client roles](#clients-and-client-roles)
- [Groups](#groups)
- [Federated identities](#federated-identities)
- [Sessions](#sessions)
- [Errors](#errors)
- [Validation](#validation)
- [Helpers](#helpers)
- [Examples](#examples)

## Units

| Unit | Content |
|------|---------|
| `IAMClient4D.UserManagement.Core` | Records (`TIAM4DUser`, `TIAM4DRole`, `TIAM4DGroup`, ...), `IIAM4DUserManager` (sync), `IIAM4DUserManagerAsync` |
| `IAMClient4D.UserManagement.Keycloak` | `TIAM4DKeycloakUserManager` (sync implementation); aliases of the auth providers |
| `IAMClient4D.UserManagement.Keycloak.Async` | `TIAM4DKeycloakUserManagerAsync` (async wrapper) |
| `IAMClient4D.UserManagement.Validation` | `TIAM4DUserManagementValidator` |
| `IAMClient4D.UserManagement.Helpers` | Record helpers (JSON, validation, filters), `TIAM4DRoleLookupCache` |
| `IAMClient4D.UserManagement.Constants` | Limits, page size, batch size |
| `IAMClient4D.Admin.Keycloak.Base` | `TIAM4DKeycloakAdminBase` (constructors, HTTP pool, errors), `IKeycloakAuthProvider`, `TClientBasedAuthProvider`, `TTokenBasedAuthProvider` |
| `IAMClient4D.Exceptions` | Exceptions |

The library provides implementations of `IIAM4DUserManager` and `IIAM4DUserManagerAsync`. These interfaces are not intended as extension points, as new methods may be added in minor releases. If you need to customise their behaviour, wrap an instance of `TIAM4DKeycloakUserManager` instead.

## Admin token

Every request includes the bearer token supplied by the authentication provider. Keycloak checks the following before granting access to the requested operation:

- **Roles**: the token must contain the appropriate client roles from `realm-management`: `view-users` / `query-users` for read operations, `manage-users` for modifying users, or `realm-admin` for full administrative access. If the required role is missing, Keycloak returns HTTP 403. See [KeycloakSetup.md](KeycloakSetup.md#admin-rest-api-client).
- **Audience (Keycloak 26.8.2 and later)**: the token must include the audience provided by the `kc-admin-api` client scope. By default, this scope is assigned only to `admin-cli` and `security-admin-console`. Add it as a default client scope to the client that obtains the token (*Clients* > client > *Client scopes* > *Add client scope* > `kc-admin-api`, *Default*). Without it, every Admin API request returns HTTP 401 (`EIAM4DHTTPClientErrorException`).

In the [sample environment](../../Docker/README.md), the public client `iam4d-sample-app` already includes `kc-admin-api` among its default scopes, and the user `demo` (password `demo`) has the `realm-admin` role. This means that an application using `iam4d-sample-app` and authenticated as `demo` can call all the methods described here. The confidential client `iam4d-sample-service`, on the other hand, has no `realm-management` role.

## Construction

The constructors are defined in the `IAMClient4D.Admin.Keycloak.Base` unit and inherited by `TIAM4DKeycloakUserManager`.

| Constructor | Token |
|-------------|-------|
| `Create(AClient: IIAM4DClient; ABaseURL = ''; ARealm = ''; AAllowInsecureHTTP = False)` | Uses `TClientBasedAuthProvider`, which calls `AClient.GetAccessToken` before each operation and refreshes the token when necessary. HTTP clients are created through `AClient.CreateHTTPClient`, using its TLS settings. If the base URL or realm is omitted, it is derived from `AClient.Issuer` (`{BaseURL}/realms/{realm}`, using the last `/realms/` segment). Plain HTTP outside the loopback requires `AAllowInsecureHTTP` or a matching host covered by the client's `AllowInsecureHTTP` setting, as described below. |
| `Create(AAccessToken, ABaseURL, ARealm)` | Uses `TTokenBasedAuthProvider` with a static token that is never refreshed and the default HTTP configuration. |
| `Create(AAccessToken, ABaseURL, ARealm, AHTTPConfig: TIAM4DHTTPClientConfig; AAllowInsecureHTTP = False)` | Uses a static token and the timeouts and SSL validation mode specified in `AHTTPConfig`. |
| `Create(AAuthProvider: IKeycloakAuthProvider; ABaseURL, ARealm; AAllowInsecureHTTP = False)` | Uses a custom authentication provider that implements `GetAccessToken` and `CreateHTTPClient`. |

`ABaseURL` is the Keycloak URL, including its relative path (for example, `http://localhost:18180/auth`), but without `/realms`. The constructor raises `EIAM4DInvalidConfigurationException` if the client or provider is nil, the token, base URL or realm is empty, or the base URL is not a well-formed `http://` or `https://` URL with a host. Enabling insecure HTTP does not bypass URL validation. When the client constructor derives `ABaseURL` or `ARealm` from the issuer, the same exception is raised if the client has not been configured (the issuer is empty) or if the issuer does not contain `/realms/`.

Because every request includes the admin token, plain HTTP is rejected outside the loopback (`localhost`, `127.0.0.0/8`, `[::1]`) unless explicitly enabled. There are two ways to enable it:

- Pass `AAllowInsecureHTTP` to the constructor.
- When constructing the manager from a `TIAM4DKeycloakClient`, use the client's existing `AllowInsecureHTTP` configuration. The manager checks this setting at construction time through `AllowsInsecureHTTPTo`. It applies only when the manager's base URL matches the host of the client's `BaseURL` or issuer and that URL uses `http`. For example, a base URL derived from an `http` issuer is covered by this setting.

If discovery has failed and both the base URL and realm are supplied explicitly, only the host of the client's `BaseURL` is considered. The client cannot provide an access token for that failed configuration, so no request is sent until `Configure` succeeds.

The manager reads this permission once, during construction. Reconfiguring the client later with `Configure` to use another host does not change it: the manager will send the tokens from the new client configuration to its own base URL.

Host names are compared case-insensitively, without considering the port (`http://kc.test` and `http://kc.test:9090` both refer to the host `kc.test`). An `https` `BaseURL` or issuer does not allow plain HTTP to the same host. To use a different host, you must pass `AAllowInsecureHTTP` explicitly, even if the client itself allows insecure HTTP.

Use these options only in test environments.

`TIAM4DKeycloakUserManagerAsync` provides the `Create(ASyncManager: IIAM4DUserManager)` constructor, the client-based constructor described above, and `Create(AAccessToken, ABaseURL, ARealm; AAllowInsecureHTTP = False)`, which uses a static token and the default HTTP configuration. To specify a different HTTP configuration or a custom authentication provider, create the synchronous manager first and pass it to the asynchronous wrapper.

**HTTP clients.** Each manager maintains its own pool of HTTP clients. An operation borrows a client from the pool and returns it when finished, allowing connections and TLS sessions to be reused. The pool retains up to 4 idle clients, so it is preferable to keep a single manager for a service or batch rather than creating one for every call. Concurrent operations on the same manager use separate HTTP clients.

Idle clients are not retained when a `TClientBasedAuthProvider` reports `ReusesHTTPClients` as False. This is the case when the underlying client is not a `TIAM4DKeycloakClient`, or when it uses a custom SSL validator with pinned keys. When a `TClientBasedAuthProvider` uses a `TIAM4DKeycloakClient`, changes to the client configuration or its pinned keys cause idle HTTP clients to be discarded. Subsequent operations use clients created with the current timeouts and SSL validation mode.

The pool relies on the following public members of `TClientBasedAuthProvider`: `CreateHTTPClientOf(out AGeneration)`, which returns an HTTP client together with the generation of the configuration used to create it; `ReusesHTTPClients`; and `HTTPClientGeneration`. The latter two reflect the corresponding properties of `TIAM4DKeycloakClient`, including configuration and pin changes. For other client implementations, they return False and 0 respectively.

HTTP redirects are not followed, since doing so could forward the bearer token to another destination. A 3xx response raises `EIAM4DInvalidConfigurationException`.

The HTTP configuration's `ResponseTimeout` limits the duration of each request. On macOS, iOS and Android, it limits the wait for data rather than the total duration of the request. Exceeding the timeout raises `EIAM4DNetworkTimeoutException`.

The manager's `MaxResponseBytes` property limits response body size, regardless of the HTTP status code. The default is `IAM4D_ADMIN_MAX_RESPONSE_BYTES` (16 MiB). This is particularly relevant because roles, role mappings, groups and mapper types are not paginated. If a response exceeds the limit, the library raises `EIAM4DResponseTooLargeException` and stops the download. On macOS, iOS and Android, responses with a status of 300 or higher are read to the end and their bytes discarded. Neither oversized responses nor timed-out requests are retried.

If a realm returns lists larger than the default limit, increase `MaxResponseBytes`, or set it to 0 to disable the limit. Negative values raise `EArgumentOutOfRangeException`. You can change this property at any time; requests already in progress retain their original limit. The property is declared on the class, not on the interface, so it can be set as follows: `(LUserManager as TIAM4DKeycloakUserManager).MaxResponseBytes := 64 * 1024 * 1024`.

An asynchronous manager created with `Create(ASyncManager)` uses the synchronous manager's limit. The other constructors retain the default. To customise the limit, create and configure the synchronous manager before passing it to the wrapper. If you derive your own class from `TIAM4DKeycloakAdminBase`, use the protected `AdminExecute` method to apply both the request timeout and the response size limit.

**Sync or async.** Methods on `IIAM4DUserManager` are blocking, making them suitable for worker threads, DMVC actions, services and console applications. `IIAM4DUserManagerAsync` executes the corresponding synchronous method in a task (`TAsyncCore.New`) and returns a promise. By default, callbacks are dispatched to the main thread (see [AsyncCore.md](AsyncCore.md)). Each operation holds its own reference to the synchronous manager, so the wrapper can be released (for example, when a form is closed) while operations are still running. Asynchronous methods also copy the arrays passed to them.

**URLs.** IDs, names and aliases are percent-encoded individually as path segments. Spaces become `%20`, and `+`, `/`, `?`, `#` and `%` are escaped. Empty segments, `.` and `..` raise `EIAM4DInvalidConfigurationException` before any request is sent. This prevents, for example, an empty user ID from turning an `UnlockUser` request into an operation that unlocks the entire realm. Query parameters are form-encoded (`mario+test@example.com` becomes `email=mario%2Btest%40example.com`).

## Data types

All the following types are defined in `IAMClient4D.UserManagement.Core`. They are records, so there are no objects to free.

### TIAM4DUser

| Field | Read | Create (`CreateUser`) | Update (`UpdateUser`) |
|-------|------|-----------------------|-----------------------|
| `ID` | yes | Sent if not empty; usually left empty, so that Keycloak assigns the ID | required |
| `Username` | yes | sent | Omitted when empty, leaving the value unchanged |
| `Email`, `FirstName`, `LastName` | yes | sent when not empty | Always sent; an empty field clears the value |
| `Enabled`, `EmailVerified` | yes | always sent | always sent |
| `CreatedTimestamp` | Unix time in ms | sent when greater than 0 | sent when greater than 0 |
| `Attributes[Name]`, `AllAttributes` | yes | sent when any | Sent when attributes are present, replacing the existing attributes; otherwise omitted |
| `RequiredActions` | actions of `TIAM4DRequiredAction` | sent with `OtherRequiredActions` when any | Always sent together with `OtherRequiredActions` |
| `OtherRequiredActions` | other actions as Keycloak names them (`VERIFY_PROFILE`, `webauthn-register`, custom) | as above | As above; updating a user does not discard these actions |
| `TemporaryPassword`, `RequirePasswordChange` | no | password credential, `temporary` = `RequirePasswordChange` | ignored |
| `FederationLink` | ID of the user storage provider (LDAP, Kerberos); empty for a local user | never sent | never sent |

`TIAM4DUser.Create(AUsername, AEmail, AFirstName = '', ALastName = '', AEnabled = True)` initialises `RequirePasswordChange` to True, `EmailVerified` to False and `CreatedTimestamp` to the current Unix time in milliseconds, as used by Keycloak. `Default(TIAM4DUser)` initialises all fields to empty values or False.

The record provides `AddAttribute(Name, Values)` (to add or replace an attribute), `RemoveAttribute`, `TryGetAttribute`, `AddRequiredAction`, `AddRequiredActions` (without duplicates), `RemoveRequiredAction` and `HasRequiredAction`. Attribute names are compared case-insensitively.

`TIAM4DRequiredAction` defines the following actions: `raVerifyEmail` (`VERIFY_EMAIL`), `raUpdatePassword` (`UPDATE_PASSWORD`), `raConfigureOTP` (`CONFIGURE_TOTP`), `raUpdateProfile` (`UPDATE_PROFILE`) and `raTermsAndConditions` (`TERMS_AND_CONDITIONS`). Its helper provides `ToString`, `FromString` (which raises `EArgumentException` for an unrecognised value) and `TryFromString`.

### Other records

| Type | Fields |
|------|--------|
| `TIAM4DUserSearchCriteria` | `Username`, `Email`, `FirstName`, `LastName`, `Search`, `Enabled` with `FilterByEnabled`, `FirstResult`, `MaxResults`. `Create(ASearch = '', AFirstResult = 0, AMaxResults = 100)`: no enabled filter |
| `TIAM4DRole` | `ID`, `Name`, `Description`, `Composite`, `ContainerID` (internal UUID of the client, empty for a realm role), `ClientID` (`clientId` of the client, empty for a realm role) |
| `TIAM4DGroup` | `ID`, `Name`, `Path` (full path, e.g. `/sales/italy`) |
| `TIAM4DRealmClient` | `ID` (UUID), `ClientID`, `Name`, `Description`, `Enabled`, `Roles`; `TryGetRoleByName` (case-sensitive), `TryGetRoleByID`, `HasRole`. `TIAM4DRealmClientArray` has `TryGetRoleByName`, `TryGetRoleAndClientByName`, `HasRole` |
| `TIAM4DFederatedIdentity` | `IdentityProvider` (alias), `UserID`, `UserName` (the account at that provider) |
| `TIAM4DUserSession` | `SessionID`, `IPAddress`, `UserAgent`, `Started`, `LastAccess` (Unix ms), `Clients` (client IDs of the session) |
| `TIAM4DUserTryResult`, `TIAM4DRoleTryResult`, `TIAM4DGroupTryResult` | `Found` and `User` / `Role` / `Group` (empty when not found) |
| `TIAM4DPasswordReset` | `UserID`, `Password`, `Temporary`; `Create(AUserID, APassword, ATemporary = True)` |
| `TIAM4DRoleAssignment` | `UserID`, `Roles`; `Create(AUserID, ARoles)` |
| `TIAM4DOperationResult` | `Identifier`, `Success`, `ErrorMessage` |
| `TIAM4DUsersCreateResult` | `Username`, `ID` (empty on failure), `ErrorMessage`; `Success` = empty `ErrorMessage` |
| `TIAM4DUserGetResult` | `UserID`, `User`, `ErrorMessage`; `Success` = empty `ErrorMessage` |

## Users

All request paths below are relative to `{BaseURL}/admin/realms/{realm}`. Each method has a corresponding `...Async` method in `IIAM4DUserManagerAsync`. Asynchronous procedures return an `IAsyncVoidPromise`, while functions return an `IAsyncPromise<T>`.

| Method | Request | Notes |
|--------|---------|-------|
| `CreateUser(AUser): string` | `POST users` | Returns the new ID from `Location`. A `TemporaryPassword` must pass `ValidatePassword`. HTTP 409 raises `EIAM4DUserAlreadyExistsException`. |
| `GetUser(AUserID)` | `GET users/{id}` | 404: `EIAM4DHTTPNotFoundException` |
| `GetUserByUsername(AUsername)`, `TryGetUserByUsername` | `GET users?username=&exact=true` | If no user is found, raises `EIAM4DUserNotFoundException` or returns `Found` as False. Calls `ValidateUsernameLookup` first. |
| `GetUserByEmail(AEmail)`, `TryGetUserByEmail` | `GET users?email=&exact=true` | As above, but calls `ValidateEmail` first. Both methods raise `EIAM4DInvalidUserDataException` if multiple users share the email address (in realms that allow duplicate emails). |
| `GetUsersByIDs(AUserIDs, ACancellationToken = nil)` | `GET users/{id}` per item | Returns one `TIAM4DUserGetResult` per ID, in input order. See [Batch operations](#batch-operations). |
| `SearchUsers(ACriteria)` | `GET users?...&first=&max=` | Sends only the criteria that have been set, including `enabled` only when `FilterByEnabled` is set. Calls `ValidatePaging` first. |
| `GetUsersCount: Integer` | `GET users/count` | Raises `EIAM4DException` if the response body is not numeric. |
| `UpdateUser(AUser)` | `PUT users/{id}` | Replaces the profile according to the table above. Retrieve the user with `GetUser`, modify the record and then update it. Keycloak preserves data omitted from the request (credentials, federation link and attributes when the record contains none). When attributes are sent, they replace the existing attributes, except for unmanaged attributes hidden by the user profile (verified on Keycloak 26.8). An empty `ID` raises `EIAM4DInvalidConfigurationException`. |
| `DeleteUser(AUserID)` | `DELETE users/{id}` | |
| `CreateUsers`, `UpdateUsers`, `DeleteUsers` | one request per item | Batches |

## Batch operations

| Sync (`IIAM4DUserManager`) | Async | Item result |
|----------------------------|-------|-------------|
| `CreateUsers(AUsers, ACancellationToken)` | `CreateUsersAsync(AUsers)` | `TIAM4DUsersCreateResult` |
| `GetUsersByIDs(AUserIDs, ACancellationToken)` | `GetUsersByIDsAsync(AUserIDs)` | `TIAM4DUserGetResult` |
| `UpdateUsers(AUsers, ACancellationToken)` | `UpdateUsersAsync(AUsers)` | `TIAM4DOperationResult` (`Identifier` = username) |
| `DeleteUsers(AUserIDs, ACancellationToken)` | `DeleteUsersAsync(AUserIDs)` | `TIAM4DOperationResult` (user ID) |
| `SetPasswords(APasswordResets, ACancellationToken)` | `SetPasswordsAsync(APasswordResets)` | `TIAM4DOperationResult` (user ID) |
| `AssignRolesToUsers(ARoleAssignments, ACancellationToken)` | `AssignRolesToUsersAsync(...)` | `TIAM4DOperationResult` (user ID), realm roles |
| `AssignClientRolesToUsers(ARoleAssignments, ACancellationToken)` | `AssignClientRolesToUsersAsync(...)` | `TIAM4DOperationResult` (user ID), client roles |

- **Size**: a batch must contain between 1 and 1000 items (`IAM4D_MIN_BATCH_SIZE`, `IAM4D_MAX_BATCH_SIZE`). Otherwise, the manager raises `EIAM4DException` before sending any request (reported through `OnError` in the asynchronous API).
- **Order and independence**: items are processed sequentially using a single HTTP client. The result array contains one entry per item, in the same order as the input. If an item fails, its error message is recorded and processing continues with the next item. The message includes the item's position and username or ID, except for `GetUsersByIDs`, which records `User not found: {id}`, `HTTP {status}: {status text}` or `{exception class}: {message}` without the position. Batch operations are not atomic: successful items are not rolled back if a later item fails.
- **Token**: the bearer token is set again before processing each item. `TClientBasedAuthProvider` refreshes it when necessary, while a static token remains unchanged.
- **Validation per item**: an invalid `TemporaryPassword` or password (according to `ValidatePassword`), an update without an `ID`, or a client role without an `ID`/`ContainerID`/`ClientID` is reported as an error for that item, without sending a request. An assignment containing no roles succeeds without sending a request.
- **Conflicts**: `CreateUsers` records HTTP 409 in the item's `ErrorMessage` rather than raising `EIAM4DUserAlreadyExistsException`. `GetUsersByIDs` reports HTTP 404 as `User not found: {id}`.
- **Cancellation**: synchronous methods check `ACancellationToken.IsCancellationRequested` before processing each item. Asynchronous methods pass their own operation as the cancellation token, so calling `Cancel` on the operation returned by `Run` has the same effect. The item already in progress is allowed to complete. Any remaining items are marked with `Success` set to False and `ErrorMessage` set to `IAM4D_OPERATION_CANCELLED` (`'Operation cancelled'`). Once the task has started, the promise still completes with the full result array through `OnSuccess`. If `Cancel` is called before the task starts, the operation ends in the Cancelled state without calling `OnSuccess`.

## Passwords, emails and required actions

| Method | Request | Notes |
|--------|---------|-------|
| `SetPassword(AUserID, APassword, ATemporary = False)` | `PUT users/{id}/reset-password` | Calls `ValidateUserID` and `ValidatePassword` first. Keycloak then enforces the realm password policy (HTTP 400 if it fails). Setting `ATemporary` requires the user to change the password at the next login. |
| `SetPasswords(APasswordResets, ...)` | per item | Batch |
| `SendPasswordResetEmail(AUserID)` | `PUT users/{id}/execute-actions-email` with `["UPDATE_PASSWORD"]` | Requires SMTP to be configured for the realm. |
| `SendVerifyEmail(AUserID)` | `PUT users/{id}/send-verify-email` | |
| `GetUserRequiredActions(AUserID)` | `GET users/{id}` | Returns only actions defined in `TIAM4DRequiredAction`. Other actions are available through `GetUser(...).OtherRequiredActions`. |
| `SetUserRequiredActions(AUserID, AActions)` | `PUT users/{id}` with `requiredActions` | Replaces all required actions, including those not defined in `TIAM4DRequiredAction`. |
| `RemoveUserRequiredActions(AUserID, AActions)` | `GET` then `PUT users/{id}` | Removes `AActions` while preserving all other actions, including unrecognised ones. |

## Account state

| Method | Request | Notes |
|--------|---------|-------|
| `EnableUser(AUserID)`, `DisableUser(AUserID)` | `PUT users/{id}` with `enabled` only | |
| `IsUserLocked(AUserID): Boolean` | `GET attack-detection/brute-force/users/{id}` | Returns the value of `disabled`, which indicates a temporary lockout by brute force detection. Returns False on HTTP 404 (no record); other errors raise an exception. |
| `UnlockUser(AUserID)` | `DELETE attack-detection/brute-force/users/{id}` | Clears the brute force detection record for the specified user. |

## Realm roles

Role names are case-sensitive, in line with Keycloak's behaviour. A lookup using a different combination of upper- and lower-case letters will not find the role.

| Method | Request | Notes |
|--------|---------|-------|
| `GetRealmRoles` | `GET roles` | |
| `GetRoleByName(ARoleName)`, `TryGetRoleByName` | `GET roles/{name}` | 404: `EIAM4DRoleNotFoundException` / `Found` False |
| `GetUserRoles(AUserID)` | `GET users/{id}/role-mappings/realm` | Direct realm role mappings |
| `HasRole(AUserID, ARoleName)` | as `GetUserRoles` | Checks for an exact role name among the direct mappings. |
| `AssignRolesToUser(AUserID, ARoles)`, `RemoveRolesFromUser` | `POST` / `DELETE users/{id}/role-mappings/realm` | Sends the `id`, `name` and `description` of each role. Pass roles retrieved from Keycloak. |
| `AssignRoleByName(AUserID, ARoleName)`, `RemoveRoleByName` | `GET roles/{name}`, then `POST` / `DELETE` | Retrieves the individual role rather than the full role list. If the role is missing or the case does not match, raises `EIAM4DRoleNotFoundException`. |
| `GetUsersWithRole(ARoleName, AFirstResult = 0, AMaxResults = 100)` | `GET roles/{name}/users?first=&max=` | Calls `ValidatePaging` first. |
| `AssignRolesToUsers(ARoleAssignments, ...)` | per item | Batch |

## Clients and client roles

`AClientID` refers to the client's `clientId` (for example, `api-server`). The manager resolves it through `GET clients?clientId=`, using the first match. If the client does not exist, it raises `EIAM4DHTTPNotFoundException` (`Client "..." not found`). Roles returned by these methods have both `ContainerID` and `ClientID` populated.

| Method | Request | Notes |
|--------|---------|-------|
| `GetClients: TIAM4DRealmClientArray` | `GET clients`, then `GET clients/{uuid}/roles` per client | Returns every client together with its roles. |
| `GetClientByClientID(AClientID)` | lookup, `GET clients/{uuid}`, `GET clients/{uuid}/roles` | |
| `GetClientRolesByClientID(AClientID)` | lookup, `GET clients/{uuid}/roles` | Returns roles that can be passed directly to `AssignClientRolesToUser`. |
| `GetUserClientRolesByClientID(AUserID, AClientID)` | lookup, `GET users/{id}/role-mappings/clients/{uuid}` | Direct mappings |
| `HasClientRoleByClientID(AUserID, AClientID, ARoleName)` | as above | Checks for an exact role name. |
| `AssignClientRolesToUser(AUserID, ARoles)` | `POST users/{id}/role-mappings/clients/{ContainerID}`, one per client | Validates every role before sending any request. A role missing `ID`, `ContainerID` or `ClientID` raises `EIAM4DInvalidConfigurationException`. Roles are grouped by client, and clients are processed in the order in which their first role appears. |
| `AssignClientRoleByClientID(AUserID, AClientID, ARoleName)` | lookup, `GET clients/{uuid}/roles/{name}`, `POST` | Raises `EIAM4DRoleNotFoundException` if the role is not found. |
| `RemoveClientRoleByClientID(AUserID, AClientID, ARoleName)` | lookup, `GET` role, lookup again, `DELETE` | |
| `RemoveClientRolesFromUserByClientID(AUserID, AClientID, ARoles)` | lookup, `DELETE users/{id}/role-mappings/clients/{uuid}` | |
| `AssignClientRolesToUsers(ARoleAssignments, ...)` | per item | Batch |

An empty user ID, client ID, role name or role array raises `EIAM4DInvalidConfigurationException` before any request is sent. The exceptions to this rule are `AssignClientRoleByClientID` and `RemoveClientRoleByClientID`: these methods resolve the client and retrieve the role first, so an empty user ID is rejected after those requests.

## Groups

Group paths begin with `/` and identify each level of the hierarchy (for example, `/sales/italy`). Like role names, they are case-sensitive.

| Method | Request | Notes |
|--------|---------|-------|
| `GetGroups` | `GET groups`, then `GET groups/{id}/children?first=&max=100` for each group with children | Returns the complete group hierarchy as a flat list, including subgroups. Inline `subGroups` (Keycloak versions before 23) are read directly. |
| `GetGroupByPath(APath)`, `TryGetGroupByPath` | `GET group-by-path/{segment}/{segment}...` | Sends a single request, encoding each path segment separately and adding a leading `/` if needed. If the returned path does not match exactly, including case, the method raises `EIAM4DGroupNotFoundException` or returns `Found` as False. An empty path raises `EIAM4DInvalidConfigurationException`. |
| `GetUserGroups(AUserID)` | `GET users/{id}/groups` | Direct memberships |
| `IsMemberOfGroup(AUserID, AGroupPath)` | as `GetUserGroups` | Checks for an exact full path among direct group memberships. |
| `AddUserToGroupByPath(AUserID, AGroupPath)`, `RemoveUserFromGroupByPath` | path lookup, `PUT` / `DELETE users/{id}/groups/{groupId}` | Raises `EIAM4DGroupNotFoundException` if the group does not exist. |
| `GetUsersInGroupByPath(AGroupPath, AFirstResult = 0, AMaxResults = 100)` | path lookup, `GET groups/{id}/members?first=&max=` | Calls `ValidatePaging` before looking up the group. |

## Federated identities

Federated identities link a user to accounts at the realm's external identity providers (identity brokering; see [IdentityBrokering.md](IdentityBrokering.md)). These links are distinct from the user storage link represented by `TIAM4DUser.FederationLink`.

| Method | Request | Notes |
|--------|---------|-------|
| `GetUserFederatedIdentities(AUserID)` | `GET users/{id}/federated-identity` | |
| `IsUserFederated(AUserID)` | as above | Returns True if the user has at least one federated identity link. |
| `LinkFederatedIdentity(AUserID, AFederatedIdentity)` | `POST users/{id}/federated-identity/{alias}` | Requires `IdentityProvider`, `UserID` and `UserName` (otherwise raises `EIAM4DInvalidConfigurationException`), as well as the `manage-users` role. An existing link raises `EIAM4DHTTPConflictException`. |
| `UnlinkFederatedIdentity(AUserID, AIdentityProvider)` | `DELETE users/{id}/federated-identity/{alias}` | Raises `EIAM4DHTTPNotFoundException` if the identity is not linked. |

`TIAM4DFederatedIdentity.Create(AIdentityProvider, AUserID, AUserName)` is provided by a record helper in `IAMClient4D.UserManagement.Helpers`. Include this unit in your `uses` clause to access the method.

## Sessions

| Method | Request | Notes |
|--------|---------|-------|
| `GetUserSessions(AUserID)`, `GetUserSessionCount` | `GET users/{id}/sessions` | Regular sessions only (no offline sessions) |
| `RevokeUserSession(AUserID, ASessionID)` | `GET users/{id}/sessions`, then `DELETE sessions/{sessionId}` | Ends a single session belonging to the specified user. If the session ID is not in the user's session list, raises `EIAM4DHTTPNotFoundException` without sending the `DELETE`, which could otherwise end any session in the realm. Only regular sessions are supported. An offline session, whose separate ID is not returned by `GetUserSessions`, raises `EIAM4DHTTPNotFoundException` and remains active. Use `RevokeUserConsent` to end a client's offline sessions. |
| `RevokeUserConsent(AUserID, AClientID)` | `DELETE users/{id}/consents/{clientId}` | Pass the client's `clientId` as `AClientID`, not its internal ID. Revokes the user's consent for that client and the associated offline tokens; their refresh tokens are subsequently rejected (Keycloak 26.8.2). Regular sessions remain active (see `LogoutUser` and `RevokeUserSession`). Raises `EIAM4DHTTPNotFoundException` if there is neither consent nor an offline token to revoke for that client, or if the user or client is unknown. |
| `LogoutUser(AUserID)` | `POST users/{id}/logout` | Ends the user's regular sessions. Offline sessions remain active, and their refresh tokens continue to work (Keycloak 26.8.2). |

## Errors

The exceptions are defined in `IAMClient4D.Exceptions`. The following HTTP error handling rules apply to both the user manager and the identity provider manager:

| Status | Exception | Properties |
|--------|-----------|------------|
| 403 | `EIAM4DInsufficientPermissionsException` | `StatusCode`, `ResponseBody` |
| 404 | `EIAM4DHTTPNotFoundException` | as above |
| 409 | `EIAM4DHTTPConflictException` | as above |
| other 4xx (400, 401, ...) | `EIAM4DHTTPClientErrorException` (ancestor of the three above) | as above |
| 5xx | `EIAM4DHTTPServerErrorException` | `StatusCode`, `ResponseBody`, `RetryAfterSeconds` (delay-seconds form of `Retry-After`, else 0) |
| other (3xx) | `EIAM4DInvalidConfigurationException` | none; usually the base URL does not point to the Admin API |
| any, body over `MaxResponseBytes` (default `IAM4D_ADMIN_MAX_RESPONSE_BYTES`, 16 MiB) | `EIAM4DResponseTooLargeException` | `Endpoint` (without the query string), `MaxBytes` |

The exception message includes the operation, HTTP status and up to 500 characters of the response body. If the body is empty, the status text is used instead. Where the HTTP method and URL are available, they are also included, with the query string removed from the URL. The complete response body is available through `ResponseBody`.

The library also provides more specific exception classes:

| Exception | Ancestor | Raised by |
|-----------|----------|-----------|
| `EIAM4DUserNotFoundException` (`ErrorCode` `ecUserNotFound`, `UserIdentifier`) | `EIAM4DHTTPNotFoundException` | `GetUserByUsername`, `GetUserByEmail` |
| `EIAM4DRoleNotFoundException` (`ecRoleNotFound`) | `EIAM4DHTTPNotFoundException` | `GetRoleByName`, `*RoleByName`, `*ClientRoleByClientID` |
| `EIAM4DGroupNotFoundException` (`ecGroupNotFound`) | `EIAM4DHTTPNotFoundException` | `GetGroupByPath`, `*ByPath` |
| `EIAM4DHTTPNotFoundException` | | `GetUser` and the other requests by ID (404), client lookups by `clientId`, `RevokeUserSession`, `RevokeUserConsent`, `UnlinkFederatedIdentity` |
| `EIAM4DUserAlreadyExistsException` (`ecUserAlreadyExists`, `ConflictingField` `'username'` or `'email'`, `Value`) | `EIAM4DHTTPConflictException` | `CreateUser` |
| `EIAM4DInvalidUserDataException` | `EIAM4DException` | `ValidateUsername`, `ValidateUsernameLookup`, `ValidateEmail`, `ValidatePassword`; duplicate email in `GetUserByEmail` / `TryGetUserByEmail` |
| `EIAM4DInvalidConfigurationException` | `EIAM4DException` | Empty or invalid arguments (IDs, names, paths, paging), roles without client data, constructors |
| `EIAM4DException` | | Batch size, non-numeric `GetUsersCount` |

All "not found" errors, whether Keycloak returns HTTP 404 or a name cannot be found in a list, are represented by an `EIAM4DHTTPNotFoundException` or one of its subclasses, with `StatusCode` set to 404. This allows you to handle them with a single exception handler and distinguish individual cases using `ErrorCode` or the exception class. Asynchronous methods report the same exception classes through `OnError`.

## Validation

The `TIAM4DUserManagementValidator` class is defined in `IAMClient4D.UserManagement.Validation`. Its class methods are thread-safe, with regular expression evaluation protected by a lock. The manager performs these checks before sending requests, and applications can also use the methods to validate their own input.

| Method | Rule | Exception |
|--------|------|-----------|
| `ValidateUserID`, `ValidateClientID`, `ValidateContainerID`, `ValidateGroupPath`, `ValidateGroupID`, `ValidateRoleName`, `ValidateSessionID` | not empty | `EIAM4DInvalidConfigurationException` |
| `ValidateRolesArray(ACount)` | at least one role | `EIAM4DInvalidConfigurationException` |
| `ValidatePaging(AFirst, AMax)` | `AFirst` 0 or more, `AMax` 1 or more (Keycloak drops the limit for a negative max) | `EIAM4DInvalidConfigurationException` |
| `ValidateUsername` | 3 to 255 characters; letters, digits, `.`, `_`, `-`, `@`, `+` | `EIAM4DInvalidUserDataException` |
| `ValidateUsernameLookup` | not empty, at most 255 characters (format left to Keycloak) | `EIAM4DInvalidUserDataException` |
| `ValidateEmail` | not empty, at most 320 characters, simplified RFC 5322 pattern | `EIAM4DInvalidUserDataException` |
| `IsValidUsername`, `IsValidEmail` | the rules of `ValidateUsername` and `ValidateEmail`; overload with `out AErrorMessage`, the message they would raise | none: `Boolean` |
| `ValidatePassword` | 8 to 4096 characters | `EIAM4DInvalidUserDataException` |

`CreateUser` does not call `ValidateUsername`, allowing Keycloak to enforce the username rules defined in the realm's user profile. The validation limits are defined in `IAMClient4D.UserManagement.Constants` (`IAM4D_MIN_PASSWORD_LENGTH`, `IAM4D_MAX_PASSWORD_LENGTH`, `IAM4D_MIN_USERNAME_LENGTH`, `IAM4D_MAX_USERNAME_LENGTH`, `IAM4D_MAX_EMAIL_LENGTH`), along with `IAM4D_DEFAULT_PAGE_SIZE` (100) and the batch size limits.

## Helpers

The `IAMClient4D.UserManagement.Helpers` unit provides record helpers. Delphi allows only one active helper per type: the helper from the last applicable unit in the `uses` clause takes precedence.

| Helper | Members |
|--------|---------|
| `TIAM4DUserHelper` | `ToJSON`, `FromJSON`, `IsValid` (username and, if set, email, with the rules and messages of `TIAM4DUserManagementValidator`), `HasValidEmail` (empty is valid), `HasValidUsername`, `Clone`, `WithEmail`, `WithFirstName`, `WithLastName`, `WithEnabled`, `WithEmailVerified`, `WithTemporaryPassword`, `WithAttribute`, `WithRequiredAction` (copies), `FullName`, `HasAttribute` |
| `TIAM4DUserAttributeHelper` | `GetValue`, `AddValue`, `ToArray`, `Count`, `IsEmpty`, `Create`, `ToJSON` |
| `TIAM4DRoleHelper` | `IsRealmRole` / `IsClientRole` (empty or set `ContainerID`), `Equals`, `SameAs`, `Clone`, `CreateRealmRole`, `CreateClientRole`, `WithDescription`, `DisplayName` |
| `TIAM4DGroupHelper` | `ToJSON`, `FromJSON`, `ParentPath`, `Level`, `IsRootGroup`, `IsSubGroupOf`, `Equals`, `Clone`, `Create` |
| `TIAM4DUserArrayHelper` (`TArray<TIAM4DUser>`) | `TryFindByID`, `TryFindByUsername`, `TryFindByEmail` (case-insensitive), `FilterByEnabled`, `FilterByAttribute`, `FilterByRequiredAction`, `Count` |
| `TIAM4DRoleArrayHelper` (`TArray<TIAM4DRole>`) | `TryFindByName`, `Contains` (case-sensitive), `FilterByRealmRole`, `FilterByClientRole`, `FilterByClientID`, `FilterByContainerID`, `Count` |
| `TIAM4DFederatedIdentityHelper` | `Create`, `ToJSON`, `FromJSON`, `IsValid` (all three fields), `Clone`, `DisplayString` |
| `TIAM4DUserSessionHelper` | `DurationInSeconds`, `IdleTimeInSeconds`, `StartedDateTime`, `LastAccessDateTime`, `HasAccessedClient`, `ClientCount`, `IsActive(AIdleThresholdSeconds = 1800)`, `Clone`, `DisplayString`, JSON |
| `TIAM4DPasswordResetHelper` | `IsValid`, `HasValidPasswordLength`, `Clone`, `WithTemporary` |
| `TIAM4DOperationResultHelper`, `TIAM4DOperationResultArrayHelper` | `CreateSuccess`, `CreateFailure`, `DisplayString`; `SuccessCount`, `FailureCount`, `AllSucceeded`, `AllFailed`, `GetFailures`, `GetSuccesses`, `SummaryString` |
| `TIAM4DJSONHelper` (class) | Class functions. A key of a `TJSONObject`: `GetString`, `GetBool`, `GetInt64` (`ADefault` when the key is missing or null, or for `GetBool` not a boolean), `GetArray` (`nil` when not an array). Others: `MapArray<T>` (`TJSONArray` to `TArray<T>` with a mapper), `TryGetScalar` (a string, number or boolean as text; False for nil, null, an object or an array) |
| `TIAM4DRoleLookupCache` (class) | Provides dictionary-based lookups on a role array: `TryGetRoleByName` (case-sensitive), `TryGetRoleByID` (case-insensitive) and `HasRole`. The cache must be freed explicitly. |

## Examples

The following examples assume that `LClient` is an `iam4d-sample-app` client authenticated as `demo` (see [Admin token](#admin-token)), and that `LUserManager` is declared as `IIAM4DUserManager`.

Create a manager using either an authenticated client or a static access token:

<!-- snippet ver=3.0 kind=body ctx=client,umgr -->
```delphi
// Base URL and realm from LClient.Issuer; the token is refreshed by LClient
LUserManager := TIAM4DKeycloakUserManager.Create(LClient);

// Static token (e.g. received from another service): never refreshed
LUserManager := TIAM4DKeycloakUserManager.Create(LClient.GetAccessToken,
  'http://localhost:18180/auth', 'iamclient4d');
```

Create a user with a temporary password, assign a realm role, add the user to a group and send a verification email. Run this synchronous example on a worker thread:

<!-- snippet ver=3.0 kind=body ctx=umgr -->
```delphi
var LUser := TIAM4DUser.Create('mario.rossi', 'mario.rossi@example.com', 'Mario', 'Rossi');
LUser.TemporaryPassword := 'Welcome#2026';   // RequirePasswordChange is True
LUser.AddAttribute('department', ['sales']);
try
  var LUserID := LUserManager.CreateUser(LUser);
  LUserManager.AssignRoleByName(LUserID, 'offline_access');
  LUserManager.AddUserToGroupByPath(LUserID, '/sales/italy');  // an existing group
  LUserManager.SendVerifyEmail(LUserID);
except
  on E: EIAM4DUserAlreadyExistsException do
    Writeln('Already exists: ', E.ConflictingField, ' ', E.Value);
  on E: EIAM4DHTTPNotFoundException do
    Writeln('Missing role or group: ', E.Message);
  on E: EIAM4DInsufficientPermissionsException do
    Writeln('Missing realm-management roles');
end;
```

To update a user, retrieve the existing record, modify the relevant fields and save it. Empty profile fields clear the corresponding values in Keycloak:

<!-- snippet ver=3.0 kind=body ctx=umgr -->
```delphi
var LUser := LUserManager.GetUserByUsername('student');
LUser.LastName := '';
LUser.AddRequiredAction(raUpdateProfile);
LUserManager.UpdateUser(LUser);
```

Search for users and process the results one page at a time:

<!-- snippet ver=3.0 kind=body ctx=umgr -->
```delphi
var LCriteria := TIAM4DUserSearchCriteria.Create('example.com', 0, 50);
LCriteria.FilterByEnabled := True;
LCriteria.Enabled := True;
repeat
  var LPage := LUserManager.SearchUsers(LCriteria);
  for var LUser in LPage do
    Writeln(LUser.Username);
  if Length(LPage) < LCriteria.MaxResults then
    Break;
  LCriteria.FirstResult := LCriteria.FirstResult + LCriteria.MaxResults;
until False;
```

Assign, check and remove a client role belonging to `api-server`:

<!-- snippet ver=3.0 kind=body ctx=umgr -->
```delphi
var LUser := LUserManager.GetUserByUsername('student');
LUserManager.AssignClientRoleByClientID(LUser.ID, 'api-server', 'calculator-advanced');
if LUserManager.HasClientRoleByClientID(LUser.ID, 'api-server', 'calculator-advanced') then
  LUserManager.RemoveClientRoleByClientID(LUser.ID, 'api-server', 'calculator-advanced');
```

Import a batch of users from a form using the asynchronous manager, with support for cancellation:

<!-- snippet ver=3.0 kind=body ctx=umgr,ui uses=IAMClient4D.UserManagement.Keycloak.Async -->
```delphi
var LAsync: IIAM4DUserManagerAsync := TIAM4DKeycloakUserManagerAsync.Create(LUserManager);
var LUsers: TArray<TIAM4DUser>;
SetLength(LUsers, 100);
for var I := 0 to High(LUsers) do
begin
  LUsers[I] := TIAM4DUser.Create(Format('user%.3d', [I]), Format('user%.3d@example.com', [I]));
  LUsers[I].TemporaryPassword := 'Welcome#2026';
end;

var LOperation := LAsync.CreateUsersAsync(LUsers)
  .OnSuccess(
    procedure(const AResults: TArray<TIAM4DUsersCreateResult>)
    begin
      for var LResult in AResults do
        if not LResult.Success then
          ShowMessage(LResult.ErrorMessage);  // 'Operation cancelled' for the items not run
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      ShowMessage(AException.Message);        // e.g. more than 1000 items
    end)
  .Run;
// Later, e.g. from a Cancel button
LOperation.Cancel;
```

Link a local user to an account at an external identity provider and list the user's federated identities:

<!-- snippet ver=3.0 kind=body ctx=umgr uses=IAMClient4D.UserManagement.Helpers -->
```delphi
var LUser := LUserManager.GetUserByEmail('mario.rossi@example.com');
LUserManager.LinkFederatedIdentity(LUser.ID,
  TIAM4DFederatedIdentity.Create('entra', '00000000-0000-0000-0000-000000000000', 'mario.rossi@example.com'));
for var LLink in LUserManager.GetUserFederatedIdentities(LUser.ID) do
  Writeln(LLink.IdentityProvider, ': ', LLink.UserName);
```
