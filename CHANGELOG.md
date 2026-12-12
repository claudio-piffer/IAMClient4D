# Changelog

**English** | [Italiano](CHANGELOG.it.md)

This file documents all notable changes to IAMClient4D.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html), with one exception: minor releases may introduce breaking changes. These are listed in the *Breaking* section, and the [migration guide](docs/MIGRATION_3.1.md) explains how to update existing code.

## [3.1.0] - 2026-12-12

### Highlights

- **A unified authenticated user model:** `IIAM4DUser` gives applications a consistent way to access user information. Client applications can retrieve it from the ID token and UserInfo endpoint (`GetUser`, `LoadUser`), DMVC applications can access it through `Context.IAMUser`, using the access token and UserInfo, and services that receive an access token from a client can use `TIAM4DUserInfoClient`. Custom claims mapped in Keycloak, such as the Italian fiscal code provided by SPID and CIE, are exposed as attributes.
- **Access tokens without personal data:** a realm can keep personal data out of access tokens (protocol mappers with "Add to access token" off). In DMVC the username is retrieved from UserInfo in every load mode, and the other user information with `ulmAuto` or `ulmAlwaysUserInfo`; outside DMVC, `TIAM4DUserInfoClient` does the same for an access token received from a client.
- **DLL support:** `TAsyncCore.ThreadPool` allows the library to be unloaded without hanging or leaving threads behind.
- **Improved concurrency in the Keycloak client:** more reliable handling of `Configure` while the client is in use, simultaneous logins, token storage failures and application shutdown.
- **Security hardening:** validation of `at_hash`, response size limits for protocol endpoints, discovery, JWKS and the Admin API, scheme-based checks for plain HTTP (including the Admin API), rejection of duplicate JSON member names in JWTs, standard AES-256-CBC in the LockBox3 provider, monotonic clocks for internal intervals, and backoff for JWKS refreshes.
- **Code organization:** `IAMClient4D.Keycloak.pas` has been split into smaller units, the DMVC units have moved to `src\DMVC`, and the DelphiCSPRNG dependency has been removed.

### Breaking

The entries below describe each breaking change in detail. Chapter 11 of the [migration guide](docs/MIGRATION_3.1.md#11-from-30-to-31) also includes before-and-after code examples.

- Requirements: the DMVC integration now requires the final release of DMVCFramework 3.5.0, and `IAM4D_TMS` requires TMS Cryptography Pack 1.5.1. Update the search path from `src\DMVCMiddleware` to `src\DMVC` and remove `src\Lib\DelphiCSPRNG\src`.
- Custom implementations of the following interfaces must be updated to include their new methods or properties: `IIAM4DClient` (`GetUser`, `LoadUser`, `LoadUserAsync`, `User`), `IIAM4DClientConfigBuilder` (`WithUser*`, `WithSSLValidator`, `WithConnectionTimeout`, `WithResponseTimeout`, `WithCallbackPages`), `IIAM4DUserManager` and `IIAM4DUserManagerAsync` (`RevokeUserConsent`, `RevokeUserConsentAsync`), and `IIAM4DHttpCallbackServer` (`SetPageTexts`). `IIAM4DCallbackHandler` no longer includes `SetOnAuthorizationComplete` or `SetOnAuthorizationError`. The protected methods `NotifyAuthorizationComplete` and `NotifyAuthorizationError` have also been removed from `TIAM4DCallbackHandlerBase`.
- Login now calls UserInfo by default and fails if that request fails. Use `WithUserLoadMode(ulmTokenOnly)` to work with the token alone. A UserInfo response with status 401 during `GetUserInfo`, `LoadUser` or login raises `EIAM4DSessionEndedException`. When using `GetUserInfo` or `LoadUser`, the client first retries once with a renewed access token, then clears the stored session if the request still fails with 401.
- DMVC: `LoggedUser.UserName` now contains the username rather than the email address or subject. If the token does not contain a username, UserInfo is queried; if it is missing there too, the protected action returns 403. An empty role list is rejected by `RequireAllRoles([])` and `HasAllRoles([])`, just as it is by `RequireAnyRole([])` and `HasAnyRole([])`.
- Login flow: `Logout` and `RevokeTokens` no longer cancel an ongoing login. `CompleteAuthorizationFlow` is now restricted to external callback mode, and `GenerateAuthURL` requires a call to `InitializeAuthorizationFlow` before each login. The default local callback page texts have also changed.
- Plain HTTP: an Admin API base URL pointing to a non-loopback host requires `AAllowInsecureHTTP`, except when the URL uses the host of the `BaseURL` or issuer of a `TIAM4DKeycloakClient` configured with `AllowInsecureHTTP` and passed to `Create(AClient, ...)` (see *Changed* for the scheme requirements). A loopback realm whose discovery document advertises plain HTTP endpoints on another host requires `WithAllowInsecureHTTP`.
- JWT and JWKS: duplicate member names in the header or payload are rejected. RSA keys must have `kty` set to `RSA`, and every key parameter must use canonical base64url encoding. An unusable key results in `EIAM4DJWKSKeyNotFoundException`. Claim handling is now consistent across the library: `null` is treated as absent, `1` no longer represents true, and a NumericDate must be a JSON number.
- SSL validation: a single `TIAM4DSSLCertificateValidator` cannot be shared by configurations with different validation modes. A custom validator must implement `SetValidationMode` correctly and report the active mode through `GetValidationMode`.
- Token storage: if `SaveTokens` raises an exception, the previously stored tokens must remain unchanged. A read failure ends the session.
- Responses exceeding 1 MiB (protocol endpoints, discovery and JWKS) or 16 MiB (Admin API) raise `EIAM4DResponseTooLargeException`, `EIAM4DJWKSUnavailableException` (JWKS provider) or `EIAM4DDiscoveryFailedException` (Keycloak client discovery).
- Calling `Logout` without either a refresh token or an ID token now raises `EIAM4DException`.
- The LockBox3 storage provider uses a new frame format and cannot read frames encrypted by previous versions.
- `WithAuthRequestOptions` and `WithPrompt` now validate `prompt`. `TIAM4DUserHelper.IsValid` returns the validation messages produced by `TIAM4DUserManagementValidator`.

### Added

- **`IIAM4DUser`** (unit `IAMClient4D.User`): a unified, immutable representation of the authenticated user. `Sub`, `Issuer` and `Key` identify the account. Standard claims defined in OpenID Connect Core 5.1 are available as optional properties (`Username`, `FullName`, `GivenName`, `FamilyName`, `Email`, `EmailVerified`, `Locale`, `PhoneNumber`, `Address`, ...). Custom claims mapped in Keycloak are exposed as dynamic attributes (`AttributeNames`, `Attributes[Name]`), such as the Italian fiscal code mapped to `fiscal_code`. The interface also exposes `Roles`, `AuthTime`, `Source` and raw claims, including support for nested paths. User information is kept in memory only and is never persisted in token storage.
- **Client user loading:** `GetUser` (also available through the `User` property) returns the current user without making a network request. `LoadUser` and `LoadUserAsync` explicitly reload user information. During login, the client loads the user before saving the tokens. Three loading modes are available:
  - `ulmAlwaysUserInfo` (default): makes one UserInfo request and merges the response with the ID token claims. UserInfo takes precedence for personal data unless a value is `null` or a blank string. Protocol claims remain those of the ID token, and claims present only in the ID token are preserved.
  - `ulmAuto`: uses the ID token alone if it contains all required data (username, given name and family name by default, plus any required claims).
  - `ulmTokenOnly`: uses the ID token alone.

  A token refresh preserves the user, while logout clears it. `LoadUser` queries UserInfo again, or reads the stored ID token in token-only mode. Configuration is available through the builder methods `WithUserLoadMode`, `WithUserClaim`, `WithUserClaimMap`, `WithUserRequiredProperties`, `WithUserRequiredClaims` and `WithUserOptions`, or directly through `TIAM4DClientConfig.UserOptions`. Each property can be mapped to a specific claim, including a nested path (`TIAM4DClaimRef.Path`). There is no implicit fallback between claims.
- `EIAM4DSessionEndedException` (`ecSessionEnded`, 1004), derived from `EIAM4DRefreshTokenExpiredException`, indicates that UserInfo returned HTTP 401.
- **DMVC authenticated user:** `Context.IAMUser` is populated from the access token or UserInfo. When UserInfo is used, the bearer token from the request is forwarded, and the response is cached with a TTL. The cache key includes issuer, subject, client (`azp`) and token scopes, because the returned claims depend on the client and scopes. Concurrent requests for the same cache entry share a single UserInfo request.

  Configure this behavior through `TIAM4DJWTMiddlewareConfig.User`. The default is token-only mode, although a token without a username still triggers a UserInfo request (see *Changed*). A failed load produces one of the following HTTP responses: 401 if UserInfo returns 401 (session ended) or a different subject; 403 if UserInfo returns 403; 500 `server_error` if no usable UserInfo endpoint is available (a configuration error); or 503 if the service is unavailable, rate limited or returns a response larger than 1 MiB (`Retry-After` is capped at 30 seconds).

  A `LoadMode` that requires UserInfo must specify either `Issuer` or `User.UserInfoEndpoint`; otherwise, creating the authenticator raises `EIAM4DInvalidConfigurationException`. `User.AllowInsecureHTTP` (False by default) allows an explicit `User.UserInfoEndpoint` to use plain HTTP on a non-loopback host. This option is intended for development and testing only and produces a startup warning.

  `Context.IAMUserProvider` and `TIAM4DJWTAuthenticator.UserProvider` provide cache invalidation using the `Issuer` and `Sub` of `Context.IAMUser`. Authenticators with the same configuration share the cache, so an `Invalidate` call applies to all WebBroker web modules.
- **`TIAM4DUserInfoClient`** (unit `IAMClient4D.UserInfo`, interface `IIAM4DUserInfoClient`): retrieves the user associated with an access token received from a client, without requiring a session, client secret or DMVC integration. `GetUser(AccessToken, Options)` validates the token using the supplied JWT validator, then sends it as a bearer token to UserInfo and merges the response with the token claims. No request is made in `ulmTokenOnly`, or in `ulmAuto` when the required data is already available in the token. `FetchClaims` returns the raw response after checking its `sub`. A second constructor, which takes only the issuer, provides access to `FetchClaims`.

  The endpoint can be supplied explicitly or obtained through issuer discovery. The discovered issuer is checked, and an HTTPS issuer requires HTTPS endpoints. By default, the endpoint must use HTTPS or loopback HTTP, unless the issuer itself uses plain HTTP on a non-loopback host. An unspecified issuer is treated as HTTPS. `AAllowInsecureHTTP` (False by default in both constructors, for development and testing only) permits an explicitly supplied non-loopback HTTP endpoint, or one discovered from a loopback issuer. Otherwise, `EIAM4DInvalidConfigurationException` is raised during construction or discovery.

  Failed discovery attempts are not repeated for 10 seconds. During that period, calls receive a 503 (`EIAM4DHTTPServerErrorException`) with the remaining seconds in `Retry-After`, or the original `EIAM4DInvalidConfigurationException` if the problem is a configuration error. Discovery does not wait for a server-supplied `Retry-After`; if the header is absent or zero, it retries once after approximately 100 ms. Discovery and UserInfo responses are limited to 1 MiB (`IAM4D_METADATA_MAX_RESPONSE_BYTES`, `IAM4D_PROTOCOL_MAX_RESPONSE_BYTES`).

  The client is thread-safe, does not cache user information and reuses HTTP connections (up to 8 idle clients). UserInfo errors follow the same conventions as the Keycloak client: 401 raises `EIAM4DSessionEndedException`, while 429 and 5xx raise `EIAM4DHTTPServerErrorException`. Exception messages never include the token or response body. The DMVC user provider now uses this client as well, sharing the implementation and reusing connections rather than creating a new HTTP client for each request. A token without `sub` is rejected with 401 before UserInfo is called.
- The sample realm now maps the user attribute `fiscalNumber` (SPID, CIE) to the claim `fiscal_code` in both the ID token and UserInfo for the client `iam4d-sample-app`. The VCL, FMX and uniGUI samples demonstrate `GetUser`, while the DMVC calculator uses `Context.IAMUser` in `/api/me`.
- `TIAM4DSSLCertificateValidator.ValidateCertificateInMode` and `TIAM4DHTTPClientSSLHelper.HandlerFor` allow certificates to be validated in a specified SSL mode using the current pins.
- `TIAM4DKeycloakClient.CreateHTTPClientOf` and `HTTPClientGeneration`, also exposed through `TClientBasedAuthProvider`, associate an HTTP client with the configuration generation in which it was created. Connection pools can use this information to discard clients from earlier configurations. The generation also changes whenever the SSL validator's pins are modified, even by another component sharing that validator (`TIAM4DSSLCertificateValidator.PinsVersion`), because an existing connection was validated against the pins in effect at the time.

  `TIAM4DKeycloakClient.ReusesHTTPClients` returns False while a custom validator with pins is in use, since changes to its pins cannot be detected. `TClientBasedAuthProvider.ReusesHTTPClients` follows the Keycloak client's setting and returns False for an `IIAM4DClient` that is not a `TIAM4DKeycloakClient`. The Admin API does not reuse HTTP clients while this property is False.
- `TAsyncCore.ThreadPool` lets applications supply the thread pool used by Async.Core and IAMClient4D for login, local server callbacks and background JWKS refreshes. The default, `nil`, continues to use `TThreadPool.Default`. When using the library in a DLL, assign the pool at startup and free it before `FreeLibrary`, once all operations have completed. Otherwise, the RTL terminates the default pool threads with `TerminateThread` during unload, leaving their objects allocated. `TAsyncCore.RunTask` schedules work on the configured pool. The `tests/Async/DllUnload` test covers DLL unloading with and without a dedicated pool.
- `TIAM4DJWKReader` (unit `IAMClient4D.Security.Core`) provides the same JWK key type and binary parameter handling used by the built-in signature verifiers, for use in custom verifiers. It exposes `HasKeyType`, `TryGetBytes` and `IsCanonicalBase64URL`, along with whole-key helpers `TryGetRSAPublicKey`, `TryGetECPublicKey`, `ECCoordinateSize` and `IsUsablePublicKey`.
- `TIAM4DJWKSProvider.CachedKeyCount` exposes the number of cached keys for diagnostic purposes.
- `TAsyncCore.JitterRandom` provides the random value used by `ExponentialJitter` for custom retry loops. It is thread-safe, seeded per process, independent of `RandSeed` and not intended for cryptographic use.
- `TIAM4DHTTPClientFactory.EncodeFormBody(Form)` encodes a form as an `application/x-www-form-urlencoded` request body, producing the same bytes as `THTTPClient.Post` without leaving copies of the values in freed memory. The caller is responsible for wiping the returned buffer.
- `TIAM4DPlatformUtils.MonotonicMilliseconds` returns the time in milliseconds from a monotonic clock that includes time spent in system sleep. It uses Windows `GetTickCount64`, Linux and Android `CLOCK_BOOTTIME`, and macOS and iOS `mach_continuous_time`. Use it for intervals that must remain unaffected by changes to the system clock.
- `TIAM4DPlatformUtils.ReplaceOpenURLHandler(Expected, New)` atomically updates `OpenURLHandler` only if it still references `Expected`. Components can use it to restore a previously installed handler without overwriting one registered later.
- `TIAM4DUserFactory.ReadText` (and `ValueText`) and `ReadInteger` join `ReadString`, `ReadBoolean` and `ReadNumericDate` as the shared claim readers used throughout the library. Claim names are literal keys, not JSON paths (`.`, `/` and `[` are part of the name). A `null` value is treated as absent. Strings are returned unchanged, numbers and booleans as their JSON text, and objects and arrays as compact JSON. If a name appears more than once, the first value is retained.
- DMVC: `TIAM4DUserProviderConfig.UsernameFallbackToSubject` (available through `TIAM4DJWTMiddlewareConfig.User`, False by default) provides an optional fallback for tokens without usernames, such as client credentials tokens from identity providers that do not supply `preferred_username`. Without querying UserInfo, it sets `LoggedUser.UserName` to `sub:` followed by the subject (`SubjectClaimName`, or `sub`), or, if unavailable, `client:` followed by `azp` (constants `IAM4D_USERNAME_FALLBACK_SUBJECT_PREFIX` and `IAM4D_USERNAME_FALLBACK_CLIENT_PREFIX`). The prefixes prevent a client or subject named `admin` from being mistaken for the user `admin` (Keycloak's default user profile disallows `:` in usernames). `Context.IAMUser.Username` remains absent. In `ulmTokenOnly`, `Context.IAMUser` is populated exclusively from the token.
- `TIAM4DKeycloakClient.AllowsInsecureHTTPTo(URL)` returns True if the current configuration enables `AllowInsecureHTTP` and the URL host matches that of its `BaseURL` or issuer, provided the matching configured URL uses `http`. The configuration is read once, host names are compared case-insensitively and ports are ignored. An `https` `BaseURL` or issuer does not authorize plain HTTP requests to that host. After a discovery failure, only the `BaseURL` is considered, and the configuration cannot provide an access token. Admin API clients created from the Keycloak client use this method to determine whether their base URL is covered by the opt-in.
- User manager: `RevokeUserConsent(AUserID, AClientID)` and `RevokeUserConsentAsync` revoke a user's consent for a client and its offline tokens using `DELETE users/{id}/consents/{clientId}`. Supply the logical `clientId`, not the internal client ID. The revoked refresh tokens are subsequently rejected (Keycloak 26.8.2), while regular sessions remain active. If there is no consent to revoke, or the user or client is unknown, the methods raise `EIAM4DHTTPNotFoundException`. Custom implementations of `IIAM4DUserManager` and `IIAM4DUserManagerAsync` must add the new method.
- **Custom local callback pages:** use `TIAM4DClientConfig.WithCallbackPages` and `CallbackPages`, or the builder method `WithCallbackPages(TIAM4DCallbackPages.Create(SuccessTitle, SuccessMessage, ErrorTitle, ErrorMessage))`, to customize the titles and messages of the accepted callback and error pages. `TIAM4DCallbackPages` is defined in `IAMClient4D.Server.Callback.Core`. Values are plain text and are HTML-escaped; empty values retain the defaults. Related APIs include `TIAM4DLocalCallbackHandler.SetCallbackPages`, `TIAM4DCallbackPageTexts.WithPages` and `EscapeHTML`. `IIAM4DHttpCallbackServer.PageTexts` is now writable through the thread-safe `SetPageTexts` method. The Indy server builds each response using the texts available when the request arrived. Custom implementations of `IIAM4DHttpCallbackServer` and `IIAM4DClientConfigBuilder` must add their respective new methods.
- `TIAM4DHTTPClientFactory.Execute` and `GetWithRetry` now accept `AMaxResponseBytes` (0 by default, meaning unlimited). A larger response body, regardless of HTTP status, raises `EIAM4DResponseTooLargeException` (`ecResponseTooLarge`, 2020; `Endpoint`, `MaxBytes`) and is never retried. `TIAM4DHTTPClientFactory.TryParseRetryAfter` parses `Retry-After` as decimal seconds. `GetWithRetry` also accepts `AMaxRetryAfterSeconds` (default `IAM4D_POST_RETRY_AFTER_MAX_SECONDS`, 30), the longest `Retry-After` it waits for; with a longer one the response is returned at once. A value of 0 disables waiting for this header.
- `TIAM4DTokenExpiry` (unit `IAMClient4D.Storage.Core`) exposes the expiry logic used by the AES token storage so that custom storage implementations can use the same checks. `IsValid(Expiry, LifetimeSeconds, BufferSeconds)` caps the buffer at half the token lifetime and treats negative buffers as 0. `AccessLifetimeSeconds` and `RefreshLifetimeSeconds` retrieve the respective lifetimes from a `TIAM4DTokens` value.
- `TIAM4DUserManagementValidator.IsValidUsername` and `IsValidEmail` (unit `IAMClient4D.UserManagement.Validation`) apply the rules of `ValidateUsername` and `ValidateEmail` without raising exceptions. An overload returns the validation message that would otherwise be raised.
- `TIAM4DClientConfig.IsWellFormedHTTPURL(URL)` returns True for URLs using `http://` or `https://` with a host. Scheme matching is case-insensitive, and surrounding whitespace is trimmed.
- `IAM4D_ADMIN_MAX_RESPONSE_BYTES` (16 MiB) defines the default maximum response size for Keycloak Admin API user and identity provider managers (see *Security*). Adjust `MaxResponseBytes` on a manager (`TIAM4DKeycloakAdminBase`) to override the limit, or set it to 0 for no limit. An async manager created from an existing manager inherits its limit; the other constructors use the default. The protected method `TIAM4DKeycloakAdminBase.AdminExecute` allows derived classes to execute an Admin API request with a whole-request deadline and the configured response limit.
- `TIAM4DAuthorizedHTTPClient.MaxResponseBytes` (0 by default, meaning unlimited) limits the response body size regardless of status. An oversized response raises `EIAM4DResponseTooLargeException`, including a 401 response, which is not retried with a renewed token. When a limit is configured, requests use `TIAM4DHTTPClientFactory.Execute`. The `ResponseTimeout` of `HTTPClient` then applies to the whole request, and network failures raise library-specific exceptions (`EIAM4DNetworkTimeoutException`, `EIAM4DSSLCertificateException`, `EIAM4DNetworkUnreachableException`) instead of `ENetException`. Behavior is unchanged when no limit is set.
- The builder method `WithSSLValidator(Validator)` and the `ASSLValidator` parameter of `TIAM4DKeycloakClient.Create` allow a client to use a supplied certificate validator for all requests (the default, nil, still creates a dedicated validator). An `OnCertificateValidation` handler registered before `Build` also receives discovery certificate validation events. A `TIAM4DSSLCertificateValidator` can be shared with a JWKS provider or UserInfo client using the same SSL mode, subject to the validation mode claims (`ClaimValidationMode`, see below). Custom implementations of `IIAM4DSSLCertificateValidator` are also accepted; their mode is set at each configuration but is not held by a claim.

  The client applies the configured mode and adds the configured pins to the validator. Pins added later, including by another component sharing it, apply to the next request. With a supplied validator, discovery and JWKS downloads always use that validator rather than the discovery cache or a shared JWKS provider. As with other validators, `THTTPClient` does not invoke it in `svmStrict` without pins, except on Android. Custom implementations of `IIAM4DClientConfigBuilder` must add the new method.
- The builder now provides separate methods for connection and response timeouts: `WithConnectionTimeout(Milliseconds)` and `WithResponseTimeout(Milliseconds)`. This avoids accidentally swapping the two values. Values of zero or less raise `EArgumentOutOfRangeException` without changing the configuration. Custom implementations of `IIAM4DClientConfigBuilder` must add both methods.
- `ecAccessTokenHashMismatch` (6021) identifies an ID token whose `at_hash` does not match the access token in the same response (see *Security*). `ComputeOIDCTokenHash(AAlg, AValue)` in `IAMClient4D.Security.JWT` computes the `at_hash` for a token and a given `alg`, as specified in OpenID Connect Core 3.1.3.6.
- `TIAM4DJWKSProvider.Create(AHTTPConfig, ASSLValidator, AHoldSSLMode)` now accepts `AHoldSSLMode`. By default (True), the provider holds the validator's SSL mode (see *Changed*). If False, the caller already holds the validator's mode, which must match the mode of `AHTTPConfig`; otherwise, the constructor raises `EIAM4DInvalidConfigurationException`. In that case, the provider neither sets nor holds the validator's mode, and its `SetSSLValidationMode` affects only its own downloads.
- `TIAM4DSSLCertificateValidator` now provides `ClaimValidationMode(Mode)`, which sets and holds the mode for the lifetime of the returned claim (see *Changed*); `ChangeClaimedValidationMode(Claim, Mode)`, which lets the holder change the mode unless another component also holds it; and `ClaimValidationModeOf(Validator, Mode)`, which obtains a claim for a `TIAM4DSSLCertificateValidator`. For other implementations of `IIAM4DSSLCertificateValidator`, the latter calls `SetValidationMode` without returning a claim.
- `TIAM4DUserInfoResponse` (unit `IAMClient4D.User`) centralizes error handling for received UserInfo responses, shared by the Keycloak client and `TIAM4DUserInfoClient`. It exposes `BearerChallengeError`, `RetryAfterSeconds`, `RaiseError` and `CheckContentType`.
- `TIAM4DCallbackHandlerBase.ReplaceOAuthContext(State, Context)` updates the OAuth context under a single lock, but only if the existing context still belongs to the flow identified by that state. The client uses it to update an ongoing login. The protected method `TakeOAuthContext(State)` is available to custom handlers derived from the base class: under the same lock, it returns the current context and clears it if it belongs to the flow identified by the supplied state.
- `TIAM4DJSONHelper.TryGetScalar` (unit `IAMClient4D.UserManagement.Helpers`) returns a string, number or boolean as text. It returns False for nil, `null`, objects and arrays.

### Changed

- Keycloak client: `Logout`, `RevokeTokens` and session cleanup after a failed refresh or UserInfo request now end only the session, not an ongoing login. Previously, they stopped the callback server and cleared the state, nonce and PKCE verifier, leaving the login promise unresolved. The login now continues waiting for its callback. To cancel it explicitly, call `CancelAuthorizationFlow`.
- Background JWKS refreshes now use the library's thread pool (`TAsyncCore.RunTask`) instead of a dedicated thread. A DLL that frees its pool before unloading therefore also waits for pending refreshes.
- Discovery documents for loopback realms (`http://localhost...`) are now subject to the same plain HTTP restrictions as the realm itself. Without `AllowInsecureHTTP`, endpoints on non-loopback hosts must use HTTPS; otherwise, configuration raises `EIAM4DInvalidConfigurationException`. This check also applies to documents cached by a client that enabled the opt-in. A local realm advertising another hostname over plain HTTP, such as a container's internal hostname, requires `WithAllowInsecureHTTP`.
- Login now queries UserInfo by default (`ulmAlwaysUserInfo`). In `ulmAuto`, the request is made only if the ID token lacks a required property (username, given name and family name by default) or required claim. If UserInfo fails, login fails without saving its tokens, the newly opened Keycloak session is ended, and any previous session is preserved. Cancelling a login while user information is loading also ends the new session.
- The Keycloak client now takes shared SSO sessions into account when cleaning up Authorization Code sessions whose tokens are not stored, for example after a failed or cancelled login or a refresh that cannot be saved. A second login in the same browser may reuse the same Keycloak SSO session, even with `prompt=login`, so ending one session would also end the other. The client therefore compares the `sid` claim in the ID token (for a refresh, the ID token of the session being refreshed). It does not end the session if the stored session has the same `sid` or either ID token lacks `sid`. It does end the session if the IDs differ, there is no stored session, or the stored tokens still belong to the session being ended because storage refused to clear them. Password grant sessions do not use a browser session and are always ended.
- UserInfo errors during login, `LoadUser` and `GetUserInfo` now raise specific exceptions. A 401 raises `EIAM4DSessionEndedException` (when a session is stored, the client retries once with a renewed access token before clearing the session). Other 4xx responses raise `EIAM4DHTTPClientErrorException`; 5xx and 429 raise `EIAM4DHTTPServerErrorException`, with `RetryAfterSeconds` taken from `Retry-After`. Redirects, other unexpected statuses and signed or encrypted responses (`application/jwt`) raise `EIAM4DException`. For unsupported JWT responses, the message explains that the client should be configured to return JSON. A 429, transient 5xx (500, 502, 503, 504) or connection error is retried once before raising an error; timeouts are not retried. This prevents a temporary failure from unnecessarily aborting login. Messages contain the status, the `error` from `WWW-Authenticate` and the `Location` of a redirect, rather than the response body.
- DMVC configurations with a custom validator now also apply `SSLValidator`, `SSLValidationMode` and their HTTP timeouts to UserInfo requests. Startup warnings identify `PinnedPublicKeys` (which are not used in this case) and, when a UserInfo client is created, `svmAllowSelfSigned` (which allows any certificate for that endpoint).
- A `TIAM4DSSLCertificateValidator` supplied to a `TIAM4DJWKSProvider` or `TIAM4DUserInfoClient` (including through the `SSLValidator` of a DMVC authenticator) now retains the component's `SSLValidationMode` throughout its lifetime. `ClaimValidationMode` returns a claim that is released only when the holder releases it; one component cannot release another component's claim. Sharing a validator across configurations with different modes now raises `EIAM4DInvalidConfigurationException` when the second component is created, rather than silently changing the first component's validation mode. The same applies to `SetSSLValidationMode` on a JWKS provider whose validator is held by another component, and `SetValidationMode` on a held validator.

  The Keycloak client holds the mode of its `SSLValidator` in the same way. A configuration that attempts to change the mode while another component holds it is rejected. Once configured, calling `SSLValidator.SetValidationMode` with a different mode is also rejected; reconfigure the client instead. The claim is acquired on the first configuration and released if configuration fails. Clients configured with the same mode can share a validator, although using one validator per configuration is recommended.

  A custom `IIAM4DSSLCertificateValidator` implementation that is not a `TIAM4DSSLCertificateValidator` must apply `SetValidationMode` and report the active mode through `GetValidationMode`. A client whose configured mode differs from the validator's current mode rejects every certificate (see *Fixed*).
- `IAM4D_TMS` now requires TMS Cryptography Pack 1.5.1 or later. The storage provider creates `TAESModes` using the constructor that accepts an owner (`nil`), as required by 1.5.1. Tested with DMVCFramework 3.5.0 and TaurusTLS 1.1.0.61.
- The FMX `IdentityBrokeringMobile` sample no longer targets 32-bit Android. The `.deployproj` contains only Android64, and `build.bat Android` has been removed.
- Samples and tests locate DMVCFramework, TaurusTLS and TMS through the MSBuild properties `DMVCDir`, `TaurusTLSSource` and `TMSDir`. By default, these point to the repository folders `src\Lib\delphimvcframework`, `src\Lib\TaurusTLS\Source` and `src\Lib\TMS`, which are ignored by Git. TaurusTLS is no longer a submodule: as with DMVCFramework, use your own copy (1.1.0.61 or later for `IAM4D_TAURUSTLS`).
- Samples now reject self-signed Keycloak certificates by default. Note that `svmAllowSelfSigned` checks neither the hostname nor the certificate chain. In the DMVC ScientificCalculator sample, `IAM4D_ALLOW_SELF_SIGNED` defaults to `false` rather than `true`; set it explicitly in `.env` when using the `tls` profile in `Docker/`. The VCL KeycloakClient sample now uses the constant `ACCEPT_SELF_SIGNED_CERTIFICATE` (`False`), instead of accepting any certificate. The uniGUI KeycloakWebApp sample uses strict validation for both its JWT validator and client.
- DMVC: `LoggedUser.UserName` now represents the username, using the claim configured in `User.ClaimMap` (`preferred_username` by default), rather than the email address or subject. For access tokens that omit this claim, such as those issued by realms that keep personal data out of access tokens, the user is retrieved from UserInfo after authorization on a protected action. This applies even in `ulmTokenOnly` (in that case, the UserInfo data is obtained from the cache when available). If UserInfo does not contain a username either, the action returns 403 `insufficient_scope` and logs a warning identifying the claim.

  Protected actions therefore require a username. A claim map that disables it (`WithUsername('')`), or machine-to-machine tokens from an identity provider that supplies no `preferred_username`, will be rejected unless a suitable alternative is configured. Map the username to an available claim, assign `LoggedUser.UserName` in a claims transformer, or enable `User.UsernameFallbackToSubject`. Public actions and anonymous requests do not make a UserInfo call. Existing code that used `UserName` to read the email address or subject should now use `Context.IAMUser.Email` and `Context.IAMUser.Sub`, or continue using `LoggedUser` through `CustomData['email']` and `CustomData['sub']`.
- `CompleteAuthorizationFlow` and `CompleteAuthorizationFlowAsync` are now available only in external callback mode. Calling them with a local callback server (`cbmLocalServer`) or app redirect (`cbmAppRedirect`) raises `EIAM4DException`. Previously, they exchanged the code and saved the tokens without completing the login initiated by `StartAuthorizationFlowAsync`, leaving its promise unresolved, its callback server running and its state reusable. A login started with `StartAuthorizationFlowAsync` must be completed by its callback.
- `IIAM4DTokenStorage.SaveTokens` now explicitly requires that a failed save leave the previously stored tokens unchanged. The client relies on this contract to preserve the previous session and user if a new login cannot save its tokens. Custom storage implementations that clear or partially overwrite the existing entry on failure must be updated.
- The local callback server sends the accepted callback page before the authorization code is exchanged, so its default text no longer says "Authorization Successful". Instead, the title and heading are "Return to the application", and the message is "Go back to the application to continue." The application reports the final login result. The previous instruction, "You can close this browser window and return to the application.", has been removed. The page texts can be customized through the configuration (see *Added*, `WithCallbackPages`).
- `TIAM4DHTTPClientFactory.PostFormUrlEncodedWithRetry` now repeats a POST only after a 429 or 503, honoring `Retry-After` in decimal seconds or using backoff when the header is absent. Previously, it retried network errors and all transient 5xx responses, even though the server might already have processed the request, and ignored `Retry-After`. The response is returned immediately if the header exceeds `IAM4D_POST_RETRY_AFTER_MAX_SECONDS` (30), is not expressed in decimal seconds (an HTTP date, or values such as `0x1E`, `$1E` or `+5`, which `TryStrToInt` would read as numbers), or requires a wait longer than the remaining `ResponseTimeout` budget for the call.
- `TIAM4DHTTPClientFactory.GetWithRetry` now handles 429 and transient 5xx responses in the same way as `PostFormUrlEncodedWithRetry`, honoring `Retry-After` and returning immediately when the requested wait cannot be performed (the header is not decimal seconds, exceeds 30 seconds or would exceed `ResponseTimeout`). Previously it ignored the header and retried after 100 ms and 200 ms, with ±20% jitter. Within the library, this method is used by `TIAM4DJWKSProvider`, the Keycloak client's UserInfo requests and discovery in `TIAM4DUserInfoClient`. The JWKS provider never waits for a `Retry-After` of one second or more: discovery or refresh immediately raises `EIAM4DJWKSUnavailableException` rather than blocking requests waiting for that issuer. Without the header, it still retries after 100 ms and 200 ms.
- `TIAM4DJWKSProvider` now uses exponential backoff after failed discovery or JWKS refresh attempts. Consecutive failures delay the next attempt by 1, 2, 4... seconds, or by the identity provider's `Retry-After` if it is longer. Both are capped by the refresh interval (`SetMinRefreshIntervalSeconds`, 30 seconds by default). An interval of 0 allows another attempt on the next request. After a timeout, the full interval still applies, since each refresh can block waiting requests for up to the timeout. A successful refresh resets the backoff.

  During this period, cached keys remain available, even if expired. Requests without a cached key immediately raise `EIAM4DJWKSUnavailableException`, with `RetryAfterSeconds` reporting the time remaining until the next attempt (initially 1 second or the server's `Retry-After`, rather than the entire refresh interval; 0 when the interval is 0). Background refreshes of expired keys follow the same backoff. Previously, any failure blocked refreshes for the whole interval: even a one-second 503 during a Keycloak restart could leave a newly started server, or one encountering a new `kid`, without keys for 30 seconds.
- `RetryAfterSeconds` on `EIAM4DHTTPServerErrorException` (Admin API and UserInfo) now accepts only decimal seconds from `Retry-After`. Values such as `0x1E`, `$1E`, `+5` and HTTP dates return 0.
- DMVC: middleware 503 responses now cap `Retry-After` at 30 seconds (new constant `IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS`). If the JWKS provider reports a longer delay through `RetryAfterSeconds` (bounded by its `SetMinRefreshIntervalSeconds` setting), the middleware sends 30 instead. A client may retry before the provider attempts another refresh and receive another 503 with the remaining delay.
- `TIAM4DClientConfig.WithAuthRequestOptions` and the builder's `WithPrompt` now validate `prompt` consistently with `TIAM4DAuthRequestOptions.WithPrompt`, rather than accepting arbitrary text. Allowed values are space-separated `none`, `login`, `consent`, `select_account` and `create`; `none` must appear alone. Invalid values raise `EArgumentException`. `TIAM4DAuthRequestOptions.WithPrompt` also accepts `create` (new constant `IAM4D_PROMPT_CREATE`, which requests the registration page defined by Initiating User Registration via OpenID Connect 1.0), including combinations with `login`, `consent` or `select_account`. The specification recommends using `create` alone but leaves the meaning of combinations to the server.
- Signature verifiers now require RS* and PS* keys to have `kty` set to `RSA`. This was not previously checked, so a key supplied through `SetManualKey` without `kty` is now rejected. The `n`, `e`, `x` and `y` parameters must be JSON strings encoded using canonical base64url (RFC 7515 2). Padding, base64 characters (`+`, `/`), spaces and nonzero unused bits in the last character are rejected. The previous decoder skipped or discarded them, allowing different strings to represent the same key.
- `TIAM4DJWTValidator`, and therefore the DMVC middleware and `TIAM4DUserInfoClient`, now rejects JWT headers or payloads containing duplicate names within the same JSON object, at any nesting level (for example, two `roles` or two `alg` members). It raises `EIAM4DSecurityValidationException` before signature verification (RFC 7515 4, RFC 7519 4). Previously, the first value was used. Names are compared case-sensitively: `roles` and `Roles` are distinct claims.
- `TIAM4DJWKSProvider` now limits discovery and JWKS responses to 1 MiB (`IAM4D_METADATA_MAX_RESPONSE_BYTES`), regardless of status. An oversized response raises `EIAM4DJWKSUnavailableException`, stops the download and is not retried. On macOS, iOS and Android, error responses (status 300 or higher) are read to completion while their bytes are discarded. Previously, there was no size limit. Keycloak client discovery applies the same limit and raises `EIAM4DDiscoveryFailedException` on failure.
- Keycloak client: responses from the token, UserInfo, revocation and end session endpoints are now limited to 1 MiB (new constant `IAM4D_PROTOCOL_MAX_RESPONSE_BYTES`), regardless of status. An oversized response raises `EIAM4DResponseTooLargeException`, stops the download and is not retried. Previously, there was no limit. If this happens during a refresh, the stored tokens are preserved, just as they are after a network error.
- `TIAM4DJWKSProvider` now caches only keys that the signature verifiers can use (`TIAM4DJWKReader.IsUsablePublicKey`). It skips RSA keys with invalid `n` or `e`, including keys below `TIAM4DRSAPublicKey.MinModulusBits`, and EC keys with invalid `x` or `y` coordinates or curves other than P-256, P-384 and P-521, just as it skips keys marked `"use":"enc"`. Previously, an unusable key listed first could take precedence over a valid key in lookups with or without a `kid`, causing token validation to fail. A token whose key is unusable now raises `EIAM4DJWKSKeyNotFoundException` instead of `EIAM4DJWTSignatureInvalidException`.
- `TIAM4DJWTValidator.ClearTokenCache` also prevents tokens whose validation was already in progress from entering the cache after it has been cleared.
- The LockBox3 storage provider (`TIAM4DLockBox3StorageCryptoProvider`, `TLB_AES256CBC`) now uses standard AES-256-CBC with a random 16-byte IV and PKCS#7 padding. The frame format is IV (16 bytes) || ciphertext (whole blocks with 1 to 16 bytes of padding) || HMAC-SHA256 tag (32 bytes). Previously, the IV consisted of an 8-byte random seed followed by 8 zero bytes (64 random bits, the LockBox3 format), and ciphertext had the same length as the plaintext (LockBox3 ciphertext stealing). Frames from earlier versions cannot be read. The AES token storage keeps frames only in memory, but any frames persisted by custom application code must be encrypted again. `TLB_AES256CBC.Decrypt` (parameter `CipherWithIV`) raises `EAES256RawException` for invalid padding or a length that is not at least two whole blocks. Always authenticate before decrypting, as the storage provider does.
- `TIAM4DJWKSProvider` and `TIAM4DJWTValidator` now use a monotonic clock (`TIAM4DPlatformUtils.MonotonicMilliseconds`) instead of UTC time for internal intervals. This covers key TTL and stale windows, refresh intervals, discovery TTL, LRU, negative caching, cache cleanup, the 300-second cached-token limit and jti TTL. The `exp`, `nbf` and `iat` claims, cached-token expiry and certificate validity still use UTC. Time spent in system sleep continues to count.
- Additional caches now use `TIAM4DPlatformUtils.MonotonicMilliseconds` instead of `TThread.GetTickCount64`, which stops during system sleep on Linux and Android. These include the `TIAM4DDiscoveryCache` TTL, the DMVC claims transformation cache, the DMVC rejected-token warning interval (`RejectedTokenWarningIntervalSec`) and the validated-token cache LRU. Entries on Linux and Android no longer remain valid beyond their TTL by the duration of system sleep. In-progress request waits (HTTP retry deadlines, waiting for a JWKS refresh and stopping the callback server) continue to use `TThread.GetTickCount64`.
- All units now read claims consistently through `TIAM4DUserFactory`, using the same rules as `IIAM4DUser`:
  - `null` is treated as absent: `TIAM4DIDTokenClaims.GetClaim` returns '' instead of `null`, `HasClaim` returns False, and the DMVC `TryGetCustomClaim` returns False.
  - Objects and arrays are returned as compact JSON by `TIAM4DUserInfo.GetCustomClaims` and the DMVC `GetCustomClaim` / `TryGetCustomClaim`, rather than an empty or missing value.
  - DMVC `GetCustomClaimAsInteger` accepts a JSON number with an integer value or a string of decimal digits. A boolean, `1.5` or a value outside the `Integer` range returns the default.
  - Boolean readers (`Context.JWT.EmailVerified`, `GetCustomClaimAsBoolean`, `TIAM4DUserInfo.EmailVerified`) accept `true`/`false` or their case-insensitive string equivalents. `1` and "1" no longer represent true.
  - NumericDate claims (`exp`, `iat`, `nbf`, `auth_time`, `updated_at`) must be JSON numbers, with or without a fraction. Strings are no longer accepted. `GetCustomClaimAsDateTime` also continues to accept integers as before, including negative values or strings of digits.
  - String properties (`sub`, `email`, `Context.JWT.Subject`, ...) return the textual representation if supplied as a number. The `scope` and `scp` claims are recognized only as strings or arrays of strings.
- Admin API clients (`TIAM4DKeycloakUserManager`, `TIAM4DKeycloakIdentityProviderManager` and their async wrappers) now reject plain HTTP base URLs on non-loopback hosts at construction with `EIAM4DInvalidConfigurationException`, consistent with the client's `BaseURL` restrictions. Previously, the admin token could be transmitted in clear text with every request. For test environments, the new `AAllowInsecureHTTP` parameter (False by default) is available on `Create(AAuthProvider, ...)`, `Create(AAccessToken, ABaseURL, ARealm, AHTTPConfig, ...)` and `Create(AClient, ...)`, and on the client and static-token constructors of `TIAM4DKeycloakUserManagerAsync` and `TIAM4DKeycloakIdentityProviderManagerAsync`.

  With `Create(AClient, ...)`, the `AllowInsecureHTTP` setting of a `TIAM4DKeycloakClient` is read at construction and covers a base URL whose host matches that of the client's `BaseURL` or issuer, provided the matching URL uses `http`. These are hosts to which the client already sends credentials in clear text. This includes the default base URL derived from an `http` issuer, as well as an internal `BaseURL` such as `http://keycloak:8080` when the issuer uses a different host (`KC_HOSTNAME`). Ports are not compared. An `https` `BaseURL` or issuer does not authorize plain HTTP on the same host, and any other host requires its own `AAllowInsecureHTTP` opt-in.
- When an Admin API client is created from an IAM client without an explicit base URL or realm, both are now derived from the last `/realms/` segment in the issuer. Using the first segment was incorrect when the base URL itself contained `/realms/` in its path.
- The user manager's `GetClients` and `GetGroups` now retrieve the current token before each request (one per client or per page of child groups), as batch operations already do. Previously, a long-running traversal could outlast its original token. The identity provider manager's `GetIdentityProviders` also retrieves the token before each page.
- `IAMClient4D.Keycloak.pas` has been split into smaller implementation units used internally by `TIAM4DKeycloakClient`:
  - `IAMClient4D.Keycloak.Setup`: configuration snapshots used by requests.
  - `IAMClient4D.Keycloak.IDToken`: ID token validators and checks.
  - `IAMClient4D.Keycloak.HTTP`: HTTP clients and requests to Keycloak endpoints.
  - `IAMClient4D.Keycloak.Session`: stored tokens and user information.
  - `IAMClient4D.Keycloak.AuthURL`: browser URLs and callback handling.

  This is a code organization change; it does not alter the public API or behavior. All new units are located in `src`, which is already on the search path.
- The DMVC units have moved from `src\DMVCMiddleware` to `src\DMVC`. Unit names are unchanged; DMVCFramework projects only need to update their search paths.
- The DMVC integration now requires the final release of DMVCFramework 3.5.0 (`3.5.0-silicon`) or later, replacing the previous minimum of 3.5.0-silicon-rc10.
- External callback mode: `GenerateAuthURL` now requires `InitializeAuthorizationFlow` before every login. When a login completes, fails or is cancelled, its state, nonce and PKCE verifier are wiped. Calling `GenerateAuthURL` afterwards raises `EIAM4DException` with the message "not initialized", rather than returning a URL containing the state of the ended login, which no callback could complete. Applications that display the login link again after a failed login must first call `InitializeAuthorizationFlow`.
- DMVC: empty role lists are now rejected consistently. `Context.RequireAllRoles([])` returns 403 `insufficient_scope`, just like `RequireAnyRole([])`, and `TIAM4DJWTClaims.HasAllRoles([])` returns `False`, just like `HasAnyRole([])`. Previously, the all-roles checks allowed every authenticated user through, so an empty configured list of required roles could unintentionally expose a protected action.
- `TIAM4DUserHelper.HasValidUsername`, `HasValidEmail` and `IsValid` now share the validation rules and compiled regular expressions of `TIAM4DUserManagementValidator`, rather than creating a new expression on each call. `IsValid(out AErrorMessage)` returns the validator's messages (for example, `Username cannot be empty` instead of `Username is required`). The username format message now includes `@` and `+`, which were already accepted.

### Deprecated

- `GetUserInfo` / `GetUserInfoAsync`, `TIAM4DUserInfo` and the personal information fields of `TIAM4DIDTokenClaims` (`PreferredUsername`, `Email`, `Name`) and `Context.JWT` are deprecated in favor of `GetUser` and `Context.IAMUser`. For now, the deprecation is documented only. The `deprecated` directive will be added in a later minor release, with removal planned for a major release.
- `TIAM4DClientConfig.Create`, `CreateForAuthorizationCode`, `CreateForClientCredentials` and `CreateForPassword` are deprecated (warning W1000) and will be removed in 4.0.0. These methods take up to 13 positional parameters, including adjacent `Integer` values (the two timeouts followed by the token expiry buffer) that can be accidentally swapped without a compiler error. Use `TIAM4DClientConfigBuilder.New.ForAuthorizationCode`, `ForClientCredentials` or `ForPassword`, followed by the relevant `With*` methods and `Config` to obtain the record. The original methods remain available until 4.0.0.
- The builder method `WithTimeouts(ConnectionMs, ResponseMs)` is deprecated (warning W1000) and will be removed in 4.0.0. Use `WithConnectionTimeout` and `WithResponseTimeout` instead.
- `cpCustom` (`TIAM4DCryptoProviderType`) and `scpCustom` (`TIAM4DStorageCryptoProviderType`) will be removed in 4.0.0. The factories currently raise `EArgumentException` for these values. Supply a provider instance instead, using the overloads of `TIAM4DJWTValidatorFactory.CreateValidator` that accept `IIAM4DCryptoProvider`, or `TIAM4DAESMemoryTokenStorageRawKey32.Create` with an `IIAM4DStorageCryptoProvider`. This deprecation is documented only because Delphi does not support a `deprecated` directive on individual enumeration values.
- DMVC: `TIAM4DJWTMiddleware`, deprecated since 3.0.0, will be removed in 4.0.0. Its W1000 warning now explicitly states that it does not protect Minimal API routes and specifies the removal version. Use `IAM4DJWTBundle` instead.
- The following symbols, deprecated in 3.0.0, are scheduled for removal in 4.0.0. Their W1000 warnings now specify the removal version: exceptions that are never raised (`EIAM4DAccessTokenExpiredException`, `EIAM4DTokenInvalidException`, `EIAM4DInvalidAuthCodeException`, `EIAM4DPKCEValidationException`, `EIAM4DAuthorizationCancelledException`, `EIAM4DAuthorizationTimeoutException`, `EIAM4DEndpointsNotConfiguredException`, `EIAM4DUnknownRequiredActionException`) and the DMVC constants `CONTEXT_KEY_STD_JSON`, `CONTEXT_KEY_KC_JSON`, `CACHE_KEY`, `KC_CACHE_KEY`.

### Removed

- Removed `IIAM4DCallbackHandler.SetOnAuthorizationComplete` and `SetOnAuthorizationError`, together with `NotifyAuthorizationComplete` and `NotifyAuthorizationError` from `TIAM4DCallbackHandlerBase`. The client never registered or invoked these callbacks: login completion is reported through the promise returned by `StartAuthorizationFlowAsync`.
- Removed the DelphiCSPRNG dependency (`src\Lib\DelphiCSPRNG`). `TIAM4DCryptoUtils.GenerateSecureRandomBytes` now uses native operating system facilities: Windows `BCryptGenRandom` with the system-preferred RNG, iOS `SecRandomCopyBytes`, macOS `getentropy`, Linux `getrandom` (falling back to `/dev/urandom` when the kernel or a seccomp filter rejects the call), and Android `/dev/urandom`. Failures raise `EIAM4DCryptoUtilsException` with the system status or errno rather than the generic `Exception` previously raised on Windows and POSIX. Remove `src\Lib\DelphiCSPRNG\src` from your project search paths.

### Fixed

- Form requests containing passwords, secrets or tokens could leave copies of these values in freed memory. `TIAM4DHTTPClientFactory.PostFormUrlEncodedWithRetry` previously freed the encoded body without wiping it and rebuilt it for every attempt. It now encodes the body once (with the same bytes and `Content-Type` as before) and wipes it after the final attempt. The client's token, revocation and logout requests already wiped their bodies, but encoding left intermediate strings and buffers behind, including copies of names, values, escaped forms and discarded `TStringBuilder` buffers. Both paths now use `EncodeFormBody`. The body also escapes `@`, `$`, `!`, `'`, `(`, `)` and `~` in the same way as `THTTPClient.Post`, without changing the decoded values.
- HTTP retry backoff (`GetWithRetry`, `PostFormUrlEncodedWithRetry`) now uses `TAsyncCore.JitterRandom` rather than the global `Random`. Previously, unless the application called `Randomize`, separate processes used identical delays, causing instances restarted together to retry in sync. The library no longer consumes the application's random sequence. Delays remain 100 ms, 200 ms, 400 ms and so on, with ±20% jitter.
- Keycloak client: `Logout` and password logins that replace an existing session now send a back-channel logout whenever a refresh token is stored. Previously, the request was skipped when the token was due to expire within `TokenExpiryBufferSeconds` (120 seconds by default), even though this buffer is intended for refresh operations. With a 60-second refresh token, for example, the server session remained open until its idle timeout. Keycloak rejecting an expired or revoked refresh token is still not treated as an error.
- AES token storage now caps the expiry buffer (`TokenExpiryBufferSeconds`, `WithTokenExpiryBuffer`) at half the token lifetime. Previously, tokens with a lifetime shorter than twice the buffer were considered expired immediately. With the default 120-second buffer, a 60-second refresh token caused `IsAuthenticated` to return `False` immediately after login and `GetAccessToken` to raise `EIAM4DRefreshTokenExpiredException` rather than refresh. A 60-second access token was renewed on every call to `GetAccessToken`. The new buffer is never greater than the previous one, so no token expires earlier. Custom storage implementations can use the same check through `TIAM4DTokenExpiry` (unit `IAMClient4D.Storage.Core`).
- Async.Core: fixed several problems when unloading a DLL after using timers (`Delay`, `RunWithTimeout`, `RunWithRetry` waits or timeout tokens). The timer thread was previously terminated while still running its loop, occasionally leaving an allocated block behind. It now exits its loop first (within one second at most) and is then terminated. A process exiting without `FreeLibrary` does not wait, because the operating system has already terminated the thread.

  DLL unload could also hang if the thread was terminated while exiting and holding the process heap lock (approximately one unload in 200), or before it had started, for example when `FreeLibrary` immediately followed the first timer or when loading failed after starting a timer. In the latter case, the RTL waited indefinitely for the thread to start. The thread now stops in a wait state after its loop. The first timer in a DLL waits for the thread to start (up to one second; the full second is waited only when the timer is started during DLL initialization, because the thread cannot start while the loader lock is held). A thread that never started is not freed.
- When two password logins run concurrently on the same client, each now ends the Keycloak session it actually replaced. Previously, both could read the same stored session before either saved its new tokens, causing them to end the same session and leave the first new session open until the server's idle timeout.
- Keycloak client: `Configure` can now safely replace the configuration, discovered endpoints, scopes and callback server as a single operation while the client is in use. Each request uses the configuration with which it started. Previously, another thread could read partially updated configuration data and send the client ID and secret from one configuration to an endpoint belonging to another. A failed discovery now leaves the client unconfigured; previously, with pinned keys, it could retain old endpoints and send new credentials to them. Until configuration completes, or after it fails, token requests raise `EIAM4DException` ("Client not configured").

  A request superseded by a new configuration fails rather than validating its ID token with the new configuration's validator. A login or client credentials request sent before `Configure` cannot store its tokens afterwards, even if its ID token has already been validated. Subsequent requests associated with that flow (UserInfo and cleanup of the unstored session) use an HTTP client from the original configuration, so the session can be ended even if the new configuration uses a different SSL mode. Concurrent logins no longer leave their callback server running.
- Certificate validation with shared validators (Keycloak client and `TIAM4DJWKSProvider`) now uses the SSL mode for which each HTTP client was created. Previously, reconfiguration or a call to `SetSSLValidationMode` could change the validator's mode while a request was in progress, potentially allowing a self-signed certificate in a strict configuration. A custom validator that is not a `TIAM4DSSLCertificateValidator` cannot validate in an explicitly specified mode, so a client rejects the certificate if its own mode differs from the validator's current mode. Custom validators must implement `SetValidationMode` and report the active mode through `GetValidationMode`; a fixed-mode validator now rejects certificates for clients configured with a different mode.
- Simultaneous logins on the same Keycloak client are now initialized sequentially. Previously, the second login could overwrite the state, nonce and PKCE verifier between registration of the first login and creation of its context, causing the active login to reject its callback. Registration, context creation, callback server setup and URL generation now run as a single serialized sequence. `CancelAuthorizationFlow` waits for any login initialization in progress. `Configure` and `ConfigureAsync` also wait before clearing the context, and `InitializeAuthorizationFlow` and `GenerateAuthURL` use the same serialization.
- Fixed a race in the Keycloak client when a new login starts while the previous login is completing. Previously, the previous login could stop the callback server after the new login had found it listening and reused it, leaving the new login unresolved. The old flow now skips the stop if a newer flow has started, and new flows wait for any stop already in progress. A failing local callback no longer stops the server of a newer flow. In `TIAM4DIndyHttpCallbackServer`, `Start` and `SetCallbackHandler` now wait for a pending `Stop`, which previously could clear the newly assigned callback. Connection threads also read the callback under a lock.
- Concurrent Keycloak session reads are now consistent. `IsAuthenticated` checks token presence and validity under a single lock without loading the tokens. `GetIDTokenClaims` and `GetGrantedScopes` read the stored tokens and their validity together, avoiding a mixture of sessions when another thread logs in or calls `Logout`. `AuthenticateClient` returns the token obtained by its own request, rather than whichever token is stored when it returns.
- The Keycloak client now ends the local session if token storage cannot read its tokens. Operations that read tokens (`GetAccessToken` and its callers, including UserInfo, `LoadUser`, `GetIDTokenClaims`, `GetGrantedScopes`, `GenerateLogoutURL`, `InvalidateAccessToken`, `Logout`, `RevokeTokens`) raise the original storage error. A password login replacing that session also clears it and continues. Tokens are cleared, `GetUser` returns nil, and an in-progress `LoadUser` cannot store its result. The next access attempt raises `EIAM4DRefreshTokenExpiredException`, allowing the application to request a new login. Previously, custom storage implementations could raise the same error on every call; the default storage cleared its own tokens.

  `IsAuthenticated` now also ends the session and returns `False` if `HasTokens` or the validity check raises, rather than propagating the storage error. The `IIAM4DTokenStorage` contract, documented in `IAMClient4D.Storage.Core` and `docs/reference/Storage.md`, requires implementations to raise only when data cannot be read. They must handle transient failures, such as a locked file, by retrying internally, since a propagated read error logs the user out.
- Admin API managers using `TClientBasedAuthProvider` now discard idle HTTP clients after the underlying IAM client is reconfigured. Previously, they could continue using the old clients' timeouts and SSL settings, including accepting a self-signed certificate after switching to strict validation.
- An unconfigured Keycloak client (before configuration, while it is in progress or after it fails) now reports "Client not configured" from `GenerateLogoutURL`, UserInfo and `RevokeTokens`, rather than reporting missing discovery endpoints. `GenerateLogoutURL` also checks the end session endpoint and post-logout redirect before reading stored tokens, so a storage error no longer masks these configuration issues.
- Fixed a race in which a refresh (`GetAccessToken`, UserInfo), `Logout` or `RevokeTokens` could capture the configuration before `Configure`, then read tokens belonging to a login under the new configuration and send them to the old endpoints with the old credentials. `Logout` and `RevokeTokens` could also clear that new local session while leaving it active on the server. These calls now raise `EIAM4DException` without sending or clearing the new tokens. `Logout` and `RevokeTokens` also preserve any login stored while they were running, and the logout URL contains the ID token of the session actually being ended.
- If `TIAM4DKeycloakClient.Create` fails, for example because the random key or default storage cannot be created, the original constructor error is now propagated. Previously, the destructor accessed a lock that had not yet been created, masking the original exception with an access violation.
- `TIAM4DIndyHttpCallbackServer.Create` now correctly propagates `EIAM4DServerCallbackException` for an empty redirect path. The destructor previously attempted to stop a server that had not been created, replacing the original exception with an access violation.
- `GetUserInfo` now validates the response subject against the ID token associated with the access token sent in the request. Previously, it used the ID token stored when the response arrived, so a concurrent login by another person could cause the error "its subject (sub) is not the one of the ID Token". The method now returns the response for the session it originally queried.
- Improved handling of refresh responses with an invalid ID token. If the ID token represents a different identity (issuer, subject, audience or nonce differs from the existing ID token, or `azp` identifies another client), or if its `at_hash` does not bind it to the response's access token, the client clears the stored tokens and ends the Keycloak session using the refresh token from that response (unless a stored session has the same `sid`, as described below). If storage refuses to clear its tokens, the client still drops the session and ends it on Keycloak. The original ID token error is raised, with the storage exception class and message in its `Context` (key `token_storage_error`, constant `IAM4D_CONTEXT_TOKEN_STORAGE_ERROR`). Previously, with refresh token rotation, only the refresh operation knew the new token and the server session remained open until its idle timeout.

  If the ID token has the same identity but fails a check that may be explained by clock differences or cached keys (signature, unknown `kid`, `exp`, `iat`, `nbf`), the session is preserved. The new access and refresh tokens are saved with the previous ID token, and the ID token error (`EIAM4DSecurityValidationException`) is raised. Previously, the session was cleared and the rotated refresh token was lost. Failure to retrieve signing keys continues to preserve the session without raising an error.
- If storage cannot save refreshed tokens, or if saving during `InvalidateAccessToken` fails, the client now clears the session, ends it on the server (using the newly issued refresh token) and raises the storage error. Previously, the old tokens remained stored: with rotation, the old refresh token was no longer usable, and an invalidated access token could still be returned. A refresh response arriving after `Configure`, a new login or local session termination also triggers server-side cleanup of its unstored session, as described in the next entry.
- The Keycloak client no longer reuses tokens belonging to a locally ended session when storage refuses to clear them. This covers `ClearTokens` failures during `Logout`, `RevokeTokens`, rejected or unsaved refreshes, unsaved `InvalidateAccessToken` operations, failed reads and refreshed ID tokens with a different identity.

  `IsAuthenticated` remains `False` and `GetUser` returns nil until a new login is saved. With the Authorization Code flow and the password grant, `GetAccessToken` and its callers raise `EIAM4DRefreshTokenExpiredException`. With Client Credentials, the client requests a new token to establish a new session. A later successful clear (`Logout`, `RevokeTokens` or reconfiguration) also allows storage to be read again.

  Previously, leftover tokens could reappear on the next read: `IsAuthenticated` could become `True` after logout, and `GetAccessToken` could refresh the session that had just been ended. The old tokens remain in storage until a clear succeeds; a new client created with that storage clears them first.
- A login that fails ID token validation during code exchange or the password grant now ends the Keycloak session it opened, using the refresh token from the response. For Authorization Code, this cleanup is skipped if a stored session has the same `sid` (see *Changed*). Previously, the tokens were discarded but the server session remained open until its idle timeout.
- The default token storage (`TIAM4DAESMemoryTokenStorageRawKey32`) now preserves existing tokens if a save fails because the crypto provider raises an exception. Previously, a failed save cleared the previous session.
- External callback mode: `CompleteAuthorizationFlow` no longer clears the flow context at the end of code exchange. Previously, after consuming its own context, it could clear a newer context created by `InitializeAuthorizationFlow`, causing the newer callback to fail with "No authorization flow is waiting". Callback completion now compares the state and clears the matching context atomically, preventing it from removing a context initialized concurrently. A call to `GenerateAuthURL` with a different `max_age` also no longer restores a context that a callback has just consumed.
- Refresh tokens without a lifetime (`refresh_expires_in` equal to 0 or absent, as with Keycloak offline tokens) now have no local expiration. `RefreshTokenExpiry` is set to the new constant `IAM4D_NO_TOKEN_EXPIRY` (9999-01-01 UTC), and the token is used until the server rejects it. Previously, these tokens expired locally after 10 days, causing `IsAuthenticated` to return False, `GetAccessToken` to require another login, and `Logout` to stop ending the server session. Custom storage implementations that compare `RefreshTokenExpiry` with the clock require no changes. For responses without a refresh token, `RefreshTokenExpiry` now equals `AccessTokenExpiry` instead of defaulting to 10 days; a non-renewable Authorization Code or password session therefore ends when its access token expires.
- The local callback server now treats a callback containing both `error` and `code` as an error response and returns the error page (400). Previously, it returned the accepted callback page (200), even though the login failed.
- `TIAM4DOAuth2URLParser.ParseQueryString` no longer leaks its list if a name or value contains invalid percent-encoding (`%zz`), for example in an app redirect (`scheme:/path`).
- When `TIAM4DJWKSProvider` is shared by multiple issuers, the cache limit now counts keys rather than lookup entries. Previously, a key with a `kid` occupied four entries, so a limit of 100 allowed only 25 keys. Beyond that limit, one issuer could evict another issuer's keys, causing its tokens to be rejected until the next JWKS refresh (no earlier than the refresh interval, 30 seconds by default). `SetMaxCachedKeys` (100 by default) counts actual keys across all issuers, and evicting a key removes all of its lookup entries, both with and without `kid`.
- Fixed PS256, PS384 and PS512 verification in projects compiled with range checking (`{$R+}`). The LockBox3 provider raised `ERangeError`, while the TMS provider rejected every signature because `EMSA_PSS_Verify` constructed a bit mask that did not fit in a byte. TaurusTLS was unaffected. Crypto tests now compile with both range and overflow checking enabled.
- The LockBox3 storage provider no longer raises `ERangeError` when decrypting empty plaintext in projects compiled with range checking.
- `TLB_AES256CBC.Decrypt` (LockBox3 storage provider) now wipes the buffers containing plaintext. Previously, plaintext remained in a freed LockBox3 stream.
- When `TIAM4DJWKSProvider` evicts a key because of the cache limit, tokens without `kid` from the same issuer now use the first remaining cached key of their key type, just as they would after a refresh. Previously, such tokens were rejected until the next permitted JWKS refresh, even though other usable keys were still cached.
- Fixed `TIAM4DJWKSProvider` timing issues caused by system clock adjustments (NTP or virtual machine time synchronization). The refresh interval, key TTL and LRU previously used UTC time, so clock jumps could shorten or extend them, triggering two refreshes within the same interval for an unknown kid or rejecting or retaining a key incorrectly. This also caused intermittent Linux64 JWT test failures under WSL.
- `svmAllowSelfSigned` now compares certificate validity dates with UTC rather than local time. `THTTPClient` reports these dates in UTC on all platforms. Previously, systems east of UTC could reject a certificate shortly before expiry and accept it before its validity started, while systems west of UTC could accept it for hours after expiry. Rejection messages now explicitly identify UTC.
- Fixed a race in `TIAM4DJWTValidator` when a policy setter (`SetAllowedAlgs`, `SetExpectedAzp`, `SetClockSkewSeconds`, ...) ran during token validation. A token accepted under the previous policy could enter the cache after the setter cleared it and remain available for up to five minutes. Setters also modified strings and arrays while validators read them without locking. Validation now uses a policy snapshot taken under the token cache lock and caches the result only if no setter has been called in the meantime.
- `TIAM4DJWKSProvider` now continues to serve an expired cached key when a background refresh cannot be scheduled, for example because the thread pool has shut down or resources are unavailable. Previously, the thread pool error caused validation to fail even though a cached key was available. Another refresh is attempted after the backoff for a failed refresh (see *Changed*).
- Async.Core: fixed shutdown issues caused by threads that outlive the unit and access its timer queue, exception cloners or their lock after finalization. In an EXE, the RTL waits for outstanding pool tasks after unit finalization. Previously, a task ending or starting a timer at that point could raise an access violation or hang. Affected operations included `Delay`, `CreateCancellationTokenWithTimeout`, waiting for a retry in `RunWithRetry`, completion of a `RunWithTimeout` task, `Cancel` for an operation with a timer, and `GetException` and `WaitForResult` for a faulted operation.

  Finalization now waits up to 3 seconds for threads already executing these calls. Subsequent calls detect that the unit is closed: `Delay` and timeout tokens return an operation already `Cancelled`; a failed `RunWithRetry` attempt ends as `Faulted` with its original error and no retry; `RunWithTimeout` executes its task without a timeout; exceptions are copied with their class and message only; `RegisterExceptionCloner` does nothing; and `PendingTimerCount` returns 0.

  Pending timers still never fire during finalization. However, a `Delay` (or timeout token) and a `RunWithRetry` waiting for another attempt now become `Cancelled` and release any waiting threads, without invoking callbacks (`OnCompletion`, `OnCancelled`, `OnError` or subsequent combinators). The associated retry task is also released. Previously, a pool task waiting indefinitely for one of these operations could prevent the application from exiting.

  If a DLL host exits without `FreeLibrary` while a DLL thread is inside Async.Core, finalization no longer stops at a lock held by that thread. Previously, the operating system could terminate the process at that point, skipping the remaining finalization. After waiting for the thread, finalization now continues, leaving the resources protected by that lock allocated.
- Calls made during or after unit finalization no longer access already freed locks or objects. This includes requests still being served and clients configured or freed by threads that outlive the unit. As in Async.Core, finalization waits up to 3 seconds for calls already in progress. If a call does not finish, the protected objects and managed globals remain allocated: interfaces, strings, anonymous methods and regular expressions retain a reference that the RTL does not release (`TIAM4DUnitGate.Keep`). Subsequent calls detect that the unit has closed:
  - `TIAM4DSharedJWKSProviders.Acquire` returns nil, as when sharing is disabled (the client creates its own provider); `Count` returns 0 and `Enabled` returns False.
  - `TIAM4DJWKSProvider.GetInstance` raises `EIAM4DSecurityValidationException`.
  - Starting an app redirect callback handler (`cbmAppRedirect`) raises `EIAM4DCallbackHandlerException`, immediately failing the login; `TIAM4DAppRedirect.HandleURL` returns False.
  - `TIAM4DPlatformUtils.OpenURLHandler` is nil, and attempts to set it are ignored.
  - `TIAM4DDiscoveryCache` is disabled: nothing is stored or found, and `Count` returns 0.
  - HTTP clients created by `TIAM4DHTTPClientFactory` in `svmAllowSelfSigned` reject every certificate rather than invoking a freed shared validator.
  - `TIAM4DUserManagementValidator` continues to validate using its own regular expression.
  - `TIAM4DOpenSSL.EnsureLoaded` raises `EIAM4DOpenSSLException` (see the next entry).

  Previously, the discovery cache, validator and OpenSSL freed their locks without clearing them, and the HTTP client factory freed its certificate handler, causing later calls to raise access violations.
- TaurusTLS providers now coordinate OpenSSL operations with library unloading (`GetOpenSSLLoader.Unload` or TaurusTLS finalization). Previously, a signature verification, `Encrypt` or `Decrypt` could invoke OpenSSL during `OPENSSL_cleanup` or after its libraries had been freed. Existing providers could call unbound functions (`ETaurusTLSLibraryNotLoaded`), `TIAM4DOpenSSL.EnsureLoaded` could incorrectly report success, and cached keys could be freed after `OPENSSL_cleanup`. Threads that outlived the provider unit could also access its key cache while finalization was freeing it.

  OpenSSL calls from both providers now pass through a gate that is closed during unload by a TaurusTLS lifecycle action (`Register_SSLLoaderAction`, called before `OPENSSL_cleanup` in both linking models). It waits up to 3 seconds for active calls, then frees cached keys. While OpenSSL is unloaded, provider operations raise `EIAM4DOpenSSLException`; `ClearKeyCache` and `KeyCacheCapacity` do nothing. When OpenSSL is reloaded by TaurusTLS or `EnsureLoaded` (which now reloads it, as do a new provider and `VersionNumber`), the gate reopens and existing providers work again.

  If an active call does not finish within the wait, the gate remains closed while it is running. Cached keys from the unloaded OpenSSL instance are not freed at that point, but are discarded without invoking OpenSSL before a subsequent load reopens the gate. If that call is still active when OpenSSL is loaded again, the gate remains closed. After it exits, the first `EnsureLoaded` (including through a new provider or `VersionNumber`) discards the old keys and reopens the gate. An unload before that point also discards them. Until then, only the outstanding call may still access keys from the unloaded OpenSSL instance. Once the provider units begin finalization, the gate remains closed permanently and `EnsureLoaded` raises an exception.

  The new `TIAM4DOpenSSL` members used by the providers are `EnterCalls`, `TryEnterCalls`, `LeaveCalls`, `CloseCalls` and `SetUnloadHandler`.
- `TIAM4DAppRedirectListener` on iOS with `ilbAuthenticationSession`: opening a login page from another thread while `Uninstall` or another `Install` ran on the main thread could read the previous open URL handler from a freed listener. The handler now retains its own copy of the previous handler and accesses the listener only on the main thread while that listener is installed. A new listener allocated at the same address is no longer mistaken for the old one, either in the URL handler on both platforms or in the queued Android launch intent processing. Session completion is independent of the original listener and is delivered to whichever listener is installed when it runs (see the next entry).
- `TIAM4DAppRedirectListener` on iOS with `ilbAuthenticationSession`: the `ASWebAuthenticationSession` completion handler was an instance method, so completion after `Uninstall` could invoke a freed listener. An `OnURL` callback that called `Uninstall` or started another login could also release the session while its completion handler was still executing.

  Completion now goes to the currently installed listener, just as a Safari redirect does. The listener identifies its own session using the state in the callback URL. If completion provides no URL or no state, the completed session is released by the next login or `Uninstall`. Session release, and cancellation requested inside the completion handler, are deferred to the main queue until the handler has returned. Each login previously also consumed a slot in the RTL Objective-C block table (`TObjCBlocks`) without releasing it; a single block now serves all sessions in the process. On both platforms, `Uninstall` and a subsequent `Install` restore the previous open URL handler only if the listener's own handler is still installed, preserving handlers assigned later.
- DMVC: `[IAM4DPublic]` on overloaded actions is now evaluated across all overloads sharing the same method name. Previously, the attribute from the first overload was cached by name, potentially exposing a protected overload without a token. Overloaded actions are now public only if every overload has the attribute.
- `TIAM4DUserInfo.GetCustomClaims` no longer raises `EListError` for duplicate claim names or returns '' for objects and arrays. `GetCustomClaim` now treats the claim name as a literal key rather than a JSON path, so names such as `https://app.example.com/tenant` and `a.b` can be retrieved correctly.
- DMVC `Context.JWT` now handles fractional `exp`, `iat`, `nbf` and `auth_time` values correctly, as permitted by RFC 7519. Previously, they returned 0.
- DMVC Swagger/OpenAPI security injection, in both the middleware and bundle, now leaves non-2xx responses to document paths unchanged. This covers missing routes, 401 responses and errors from inner HTTP filters, which DMVCFramework 3.5.0 returns within the filter chain. Previously, these responses were parsed as documents and logged the warning "Swagger security injection skipped".
- `TIAM4DUser.FromJSON` (Admin API) now handles `enabled` and `emailVerified` correctly when parsed with `UseBool` (`TJSONBool` rather than `TJSONTrue`). Previously, both were read as False. A `null` username, attribute value or required action is no longer converted into the literal text `null`, and null attributes are omitted. `enabled` is True only when absent or explicitly `true`; `null` and other types are treated as False.
- User manager: user retrieval (`GetUser`, `GetUserByUsername`, `GetUserByEmail` and searches) now follows the same rules as `TIAM4DUser.FromJSON` through `TIAM4DJSONHelper.TryGetScalar`. A `null` attribute value or required action is treated as absent rather than the string `null`, and a scalar attribute is retained as a single value rather than being discarded because it is not an array.
- `TIAM4DUser.Clone` now creates an independent copy of `OtherRequiredActions`. Previously, changing an element in the clone also changed the original.
- `TIAM4DAppRedirectListener` on Android now delivers the launch intent only once, on the first `Install` that reads it. Previously, every `Install` delivered the original redirect again because the launch intent remains unchanged throughout the activity's lifetime. Reopening the app from recent apps could also deliver it again. Although `HandleURL` rejected the stale state, `OnURL` still received the redirect.

  Before delivery, login redirects (URLs containing a `state` parameter) are recorded in the app's `IAMClient4D.AppRedirect` preferences. Only the SHA-256 hash is recorded, not the URL containing the code, and the last 8 hashes are retained. The same redirect is not delivered again if the activity is recreated within the same process, or restored from recent apps even after process termination, when Android supplies the original launch intent without `FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY`. If preferences cannot be read, the URL is delivered; `HandleURL` rejects it and `OnURL` receives `ATaken` False. Other URLs using the same scheme, such as fixed application links, are not recorded and remain deliverable on every startup. Once the unit has finalized, `Install` does nothing.
- User manager: `GetUserByUsername`, `TryGetUserByUsername`, `GetUserByEmail` and `TryGetUserByEmail` now raise `EIAM4DJSONParseException` if the returned user is not a JSON object, instead of `EInvalidCast`. `CreateUsers` now builds each item's request within that item's exception-handling block.
- Async.Core: when `RunWithRetry` cannot schedule the delay before a retry because the timer cannot be created (for example, due to insufficient threads or memory), the operation now becomes `Faulted` with the original attempt's exception, as it does after unit finalization. Previously, the operation remained `Running` indefinitely and its exception was never freed.
- `TIAM4DAppRedirectListener` on Android with Custom Tabs and iOS with `ilbAuthenticationSession`: the open URL handler used `Synchronize` to wait for the main thread when called from a background thread. During shutdown, once unit finalization had started and the main thread no longer processed the queue, this could block indefinitely, including any finalizer waiting for that thread.

  Once finalization begins, the handler no longer waits or opens a browser itself: `OpenURL` returns False (on iOS, the previous handler is still called). Before finalization, the handler continues to wait. After `Application.Run` returns, a finalizer that executes before this unit's finalizer must therefore not wait for a thread that might be inside `OpenURL`, such as a login started on a background thread. This also applies to an application unit that frees the pool assigned to `TAsyncCore.ThreadPool`, since the pool destructor waits for its threads.
- `TIAM4DAppRedirectListener` on Android with Custom Tabs: a previously saved open URL handler could continue opening Custom Tabs after `Uninstall`, for example when invoked by an application-provided wrapper. As on iOS, it now opens a Custom Tab only while its listener remains installed. Afterwards, it delegates to the previous handler or opens the URL using the default behavior of `TIAM4DPlatformUtils.OpenURL` when no handler is installed.
- `TIAM4DKeycloakClient` now limits the response text included in exceptions from failed token revocation or back-channel logout requests to 512 characters, consistent with other requests. Previously, an HTML proxy error page could fill the exception and every log entry containing it. An end session endpoint consisting only of whitespace in the discovery document is also treated as missing, so logout skips the request rather than attempting to use a blank URL.
- Login secrets are now explicitly wiped by `TIAM4DOAuthContext.Clear`, including the state, nonce and PKCE pair. The library clears all copies of the login context it owns: the client context, callback handler contexts when replaced, consumed or freed, copies used for code exchange, and its own parameters when login completes, fails or is cancelled. Previously, clearing reference-counted Delphi strings merely released the references, leaving the PKCE verifier in memory after login. Applications remain responsible for clearing any copies they obtain through `OAuthContext` or `GetPKCEVerifier`. As a result, calling `GenerateAuthURL` after login ends raises "not initialized", rather than returning a URL containing the state of the ended login, which no callback could complete. Call `InitializeAuthorizationFlow` for every login.

### Security

- The local callback server now applies a 15-second timeout to each read. Previously, a connection that sent no data or stalled midway through a request could occupy an Indy thread until the server stopped, because Indy waits indefinitely by default. Every response also includes `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'` and `X-Frame-Options: DENY`. HTML configured through `TIAM4DCallbackPageTexts` can no longer execute scripts or load images, stylesheets or fonts; only inline styles are permitted.
- `TIAM4DOAuth2URLParser.ParseOAuth2Callback` no longer includes the original `TURI` error message in `EIAM4DOAuth2CallbackException` when a callback URL cannot be parsed. The original message could contain the entire URL, including the authorization code, and therefore expose it in application logs, for example when using `WithExternalCallback`. The new message identifies only the exception class. The built-in callback handlers already used a fixed error message for malformed URLs.
- Plain HTTP checks now use the URI scheme rather than relying on a literal `http://` prefix. Previously, the RTL interpreted backslashes as slashes, so malformed HTTP URLs such as `http:\\host` or `http:/\host` could bypass `IsInsecureHTTPURL` and the checks on discovery endpoints of an `https` realm. Authorization codes, tokens and client secrets could consequently be transmitted in clear text without `AllowInsecureHTTP`. The Keycloak client and Admin API `BaseURL`, issuer and UserInfo endpoint of `TIAM4DUserInfoClient`, discovered endpoints and post-logout redirect URI must now use `http://` or `https://` and contain a host. Invalid values raise `EIAM4DInvalidConfigurationException` identifying the value, even with `AllowInsecureHTTP`. A `BaseURL` without a scheme, or with another scheme such as `ftp://`, fails during configuration rather than on the first request.
- Keycloak Admin API user and identity provider managers now enforce `IAM4D_ADMIN_MAX_RESPONSE_BYTES` (16 MiB) for response bodies of any status. Previously, an unrestricted response from a hostile or faulty server or proxy could exhaust process memory. An oversized response raises `EIAM4DResponseTooLargeException` (`Endpoint`, `MaxBytes`), stops the download and is not retried. On macOS, iOS and Android, error responses are read to completion and their bytes discarded. The limit is higher than the 1 MiB used for protocol endpoints because roles, role mappings, groups and mapper types are not paginated. For realms with larger lists, increase the manager's `MaxResponseBytes` value (0 disables the limit).
- `TIAM4DKeycloakClient` now validates the `at_hash` claim of the ID token when present, ensuring that it matches the access token from the same response. Previously, an ID token could be paired with an access token from another response. The check applies to code exchange, password, refresh and client credentials flows (OpenID Connect Core 3.1.3.8). A mismatch raises `EIAM4DSecurityValidationException` with `ecAccessTokenHashMismatch` and rejects the tokens, as with other ID token validation failures. During refresh, it also clears the local session and ends it on Keycloak, just as for an ID token belonging to another identity, since clock differences or cached keys cannot explain the mismatch. ID tokens without `at_hash` remain accepted because the claim is optional in the code flow.
- `TIAM4DKeycloakClient.Logout` without a refresh token (Authorization Code flow) now sends a form POST to the end session endpoint instead of a GET. Previously, the ID token appeared as `id_token_hint` in the URL and could be recorded by Keycloak or proxy access logs. The same parameters (`client_id`, `id_token_hint`) are now sent in the request body, as supported by OpenID Connect RP-Initiated Logout 1.0, section 2. `GenerateLogoutURL` remains unchanged because the browser needs a URL to navigate to. If neither a refresh token nor an ID token is available, for example because custom storage omitted the ID token (a login itself rejects a response without one), no request is sent. Previously, Keycloak returned a 200 confirmation page for a request containing only `client_id`, and `Logout` reported success even though the session was not ended. It now raises `EIAM4DException` and clears the local tokens, as with other logout errors.
- `TIAM4DJWKSProvider` now determines whether to install its certificate callback before each discovery or JWKS download, using the validator's current SSL mode and pins. Previously, in `svmStrict` (except on Android), pins added after provider construction or after `SetSSLValidationMode` were not checked if no pins existed when the callback decision was made.
- Admin API requests through `TClientBasedAuthProvider` now discard pooled HTTP clients whenever the pins of `TIAM4DKeycloakClient` change (`HTTPClientGeneration`, see *Added*). Previously, pins added through `AddPinnedPublicKeys` were not checked by idle clients reused by the managers in `svmStrict` (except on Android), because those clients had been created without a certificate callback.

### Notes

- Keycloak includes realm roles only in the access token by default. To expose them through `IIAM4DUser.Roles` in client applications, enable "Add to ID token" on the `realm roles` mapper.
- SPID may supply the Italian fiscal code as `TINIT-<code>`. If the prefix is not needed, remove it in the Keycloak mapper; the library preserves the value as received. The claim is optional. With the default load mode, it is retrieved from UserInfo without additional library configuration. In `ulmAuto`, applications that require it should use `WithUserRequiredClaims(['fiscal_code'])`.
- The 403 warning produced by the DMVC `Require*` helpers includes `LoggedUser.UserName`. If a realm maps a personal identifier to `preferred_username`, that identifier will therefore appear in the log.
- The documentation now describes the locking requirements for application code invoked by the Keycloak client (`IIAM4DTokenStorage`, `TIAM4DCertificateValidationEvent`, and the Storage, Security and Core references in `docs/reference`). Token storage runs under the token lock, sometimes together with the configuration, login or refresh lock. `OnCertificateValidation` runs under the configuration or refresh lock and, on macOS and iOS, on an `NSURLSession` thread while the request waits. Application code must not wait for the main thread or another thread that may call the client, because this can cause a deadlock. It must not call `Configure` (which inverts lock ordering), and should avoid calling the client at all. On the same thread, such calls re-enter the ongoing operation because the locks are re-entrant; from a certificate event on macOS or iOS, they deadlock. The library does not detect these calls. `OpenURLHandler`, by contrast, runs without holding client locks.
- TLS protocol versions and cipher suites are determined by the platform, as now documented in the README (Requirements and platforms) and `docs/reference/Security.md`. The library does not set a minimum TLS version or cipher suites. Configure the operating system if TLS 1.2 or later is required. `THTTPClient.SecureProtocols` on a custom HTTP client (`IIAM4DClient.CreateHTTPClient`, `TIAM4DAuthorizedHTTPClient.HTTPClient`) applies on Windows, macOS and iOS. In the Delphi 13 RTL, it is ignored on Linux and has no effect on Android.

## [3.0.0] - 2026-11-22

### Highlights

- **Library-wide security review:** ID tokens are fully validated, the authorization response `iss` is checked (RFC 9207), HTTP redirects are not followed, plain `http://` is rejected outside loopback, and certificate pins are enforced in strict mode. JWT and JWKS validation now follows the relevant RFCs more strictly.
- **Mobile apps:** login now supports redirects using a private-use URI scheme (RFC 8252), with Custom Tabs on Android and `ASWebAuthenticationSession` on iOS.
- **Identity brokering:** applications can initiate login directly with `kc_idp_hint` and manage identity providers through the Admin REST API. Dedicated builders support Entra ID, Microsoft accounts, Google, Facebook, LinkedIn, GitHub, GitLab, generic OIDC, SAML and OAuth 2.0, SPID and CIE.
- **DMVCFramework 3.5:** a new filter bundle protects both controllers and Minimal API routes. Access tokens using the RFC 9068 type (`at+jwt`) are supported.
- **Session API:** per-login options (`prompt`, `max_age`, `acr_values`, `login_hint`), access to ID token claims and granted scopes, token revocation (RFC 7009), RP-Initiated Logout URLs, password grant support and an HTTP client for protected APIs.
- **Cryptography and errors:** added a TaurusTLS (OpenSSL 3.x/4.x) crypto provider and ES256/ES384/ES512 signature verification. Typed exceptions with error codes are available throughout the library.
- **Platforms and samples:** builds are available for Win32, Win64, Linux64, Android, Android64 and iOS. A shared Docker environment (`Docker/`) supports all samples.

### Breaking

The [migration guide](docs/MIGRATION_3.1.md) explains each breaking change and how to update existing code.

- Requirements: Delphi 12 or later (tested with Delphi 13), DMVCFramework 3.5.0-silicon-rc10 or later for the DMVC integration, and Keycloak 25 or later. With Keycloak 26.8.2 or later, the Admin API client also requires the `kc-admin-api` client scope.
- Non-loopback `http://` URLs are rejected for `BaseURL` and external callbacks unless explicitly enabled with `WithAllowInsecureHTTP` for test environments. An `https` realm with an `http` endpoint in its discovery document is rejected.
- None of the library's HTTP clients follows redirects. A 3xx response raises an error identifying the `Location` header.
- The authorization response `iss` must match the issuer whenever the discovery document advertises `authorization_response_iss_parameter_supported`, as Keycloak 26 does.
- ID tokens are validated during code exchange, refresh and Client Credentials requests. Validation covers the signature through JWKS, `iss`, `aud`, `azp`, `typ`, `exp`/`iat` with a 300-second tolerance, nonce and `auth_time` against `max_age`. A clock difference of more than five minutes or an unreachable JWKS endpoint causes login to fail.
- JWT validation now compares `alg` exactly, rejects RSA keys smaller than 2048 bits and headers containing `crit`, accepts only canonical base64url and numeric time claims, enforces the JWK's `alg`, ignores encryption keys and checks the discovered issuer.
- TLS: pinned public keys are now enforced in `svmStrict`, including for JWKS requests. On Android, the platform's validation result is taken into account; on Linux, pinning raises `ENotSupportedException`. `IIAM4DSSLCertificateValidator.ValidateCertificate` now receives the platform's validation result, and `crrStrictModeBypass` has been renamed to `crrSystemValidationFailed`.
- Network failures now raise `EIAM4DNetworkTimeoutException`, `EIAM4DSSLCertificateException` or `EIAM4DNetworkUnreachableException`, instead of the RTL's `ENetHTTP*` exceptions.
- A refresh rejected with `invalid_grant` raises `EIAM4DRefreshTokenExpiredException` and clears the tokens. Other refresh failures preserve them.
- A cancelled login now ends in the Cancelled state (`OnFinally` runs, but `OnError` does not). OAuth2 error responses raise `EIAM4DOAuth2CallbackException`.
- `TIAM4DPlatformUtils.OpenURL` opens only `http` and `https` URLs.
- Admin API: HTTP errors now raise typed exceptions for 403, 404, 409, other 4xx and 5xx responses instead of `EIAM4DInvalidConfigurationException`. A missing resource raises a 404 exception. `UpdateUser` replaces the profile, clearing empty fields. Role and group names are case-sensitive, `GetGroups` returns the complete hierarchy, and duplicate emails, pagination values and temporary passwords are validated.
- Exception hierarchies have changed: Admin API exceptions now derive from the HTTP exceptions, and `EIAM4DStorageCryptoException` derives from `EIAM4DException`. Check the ordering of your `except` blocks.
- Async.Core: `RunWithTimeout` now ends with `EAsyncTimeoutException`, `dmQueue` always queues callbacks through `ForceQueue`, and an exception raised by a callback no longer changes the operation's state.
- DMVC: `TIAM4DJWTMiddleware` is deprecated in favor of `IAM4DJWTBundle`, since the middleware does not protect Minimal API routes. Empty `Issuer` or `TokenHeaderName` values, or an empty `Audience` when audience validation is enabled, are configuration errors. OPTIONS and Swagger paths now require authentication, and `AllowAnonymous` rejects invalid tokens. The payload `typ` must be `Bearer`, and client roles are taken only from `Audience`/`ExpectedAzp`. Roles, scopes, groups and claim names are case-sensitive. `GetCustomClaim` reads top-level keys, dates in `LoggedUser.CustomData` use ISO 8601 UTC, and `CONTEXT_KEY_*_JSON` values are no longer populated.
- Custom implementations of `IIAM4DClient`, `IIAM4DClientConfigBuilder`, `IIAM4DUserManager`, `IIAM4DUserManagerAsync` and `IIAM4DSSLCertificateValidator` must implement their new methods. `TIAM4DLocalCallbackHandler.SetOnCodeReceived` now receives the authorization code, state and `kc_action_status`.

### Added

- **Mobile apps:** the new callback mode `cbmAppRedirect` and `WithAppRedirect(URI)` support private-use URI schemes, with redirects handled by `TIAM4DAppRedirect.HandleURL`. The `src/FMX` folder provides `TIAM4DAppRedirectListener` for Android intents and iOS `OpenURL`, Android Custom Tabs support, and the iOS browser selector `TIAM4DIOSLoginBrowser` (`ilbSafari`, `ilbAuthenticationSession`).
- **Login options:** `TIAM4DAuthRequestOptions` allows applications to configure individual login requests (`acr_values`, `prompt`, `max_age`, `ui_locales`, `login_hint`, `kc_idp_hint` and other parameters). Additional methods include `WithPrompt`, `WithMaxAge`, `WithKeycloakAction`, `GetKeycloakActionStatus`, `WithCallbackPort`, `WithLoopbackRedirectHost` (`127.0.0.1`, RFC 8252 8.3) and `WithAppActivation` (Windows). `ForAuthorizationCode` also supports a client secret.
- **Session API:** retrieve ID token claims using `GetIDTokenClaims` (`TIAM4DIDTokenClaims`) and granted scopes using `GetGrantedScopes` / `HasGrantedScope`. The new API also provides `InvalidateAccessToken`, `RevokeTokens` / `RevokeTokensAsync` (RFC 7009) and the public `GenerateLogoutURL` method for RP-Initiated Logout.
- **Password grant:** `ForPassword` and `AuthenticatePassword(Async)` support password-based authentication, with dedicated exceptions `EIAM4DInvalidCredentialsException`, `EIAM4DAccountNotFullySetUpException` and `EIAM4DAccountDisabledException`.
- **`TIAM4DAuthorizedHTTPClient`**: an HTTP client for calling APIs protected by tokens from an `IIAM4DClient`. It automatically renews expired bearer tokens, retries once after a 401, requires HTTPS and does not follow redirects.
- **Discovery cache:** `TIAM4DDiscoveryCache` caches discovery documents for one hour per realm URL and SSL mode.
- **`TIAM4DPlatformUtils.OpenURLHandler`**: allows applications to replace the system browser handler, for example in tests or when using an embedded browser.
- **Identity brokering:** `WithIdentityProvider` and the `AIdpHint` arguments (`kc_idp_hint`, `IAM4D_IDP_HINT_NONE`) allow direct selection of an identity provider. `IIAM4DIdentityProviderManager` provides synchronous and asynchronous operations for providers, mappers, mapper types, `ImportConfig`, SP metadata and pagination. Dedicated builders are available for Entra ID, Microsoft, Google, Facebook, LinkedIn, GitHub (including Enterprise), GitLab, generic OIDC, SAML 2.0, OAuth 2.0, SPID and CIE. Their secure defaults cannot be disabled through `WithConfig`.
- **Admin API:** added `LinkFederatedIdentity` / `UnlinkFederatedIdentity`, `TIAM4DUser.FederationLink` and the typed exceptions `EIAM4DHTTPNotFoundException` and `EIAM4DHTTPConflictException`.
- **DMVCFramework 3.5:** introduced `IAM4DJWTBundle`, `IAM4DJWTEndpointFilter` for Minimal API route groups, `IAM4DSwaggerSecurityHTTPFilter`, `[IAM4DPublic]` and `IIAM4DJWTAuthenticator`, which can be shared by multiple filters. OpenAPI 3 security information is injected automatically. An unavailable identity provider results in a 503 with `Retry-After` (`EIAM4DJWKSUnavailableException`). New `TIAM4DJWTMiddlewareConfig` settings include `JWKS_URL`, `PinnedPublicKeys`, `SSLValidator` and `AllowedHeaderTypes`.
- **JWT:** added `SetAllowedHeaderTypes` (including RFC 9068 `at+jwt`), `SetExpectedTokenType`, ES256/ES384/ES512 support (`IAMClient4D.Security.JWT.Verifiers.ECDSA`), `TIAM4DJWKSProvider.SetJWKSUri` and `TIAM4DRSAPublicKey.MinModulusBits`.
- **TaurusTLS (OpenSSL 3.x/4.x) crypto provider** (`IAM4D_TAURUSTLS`): supports RS*, PS* and ES* signature verification, AES-256-GCM token storage and public key caching.
- **Storage:** `TIAM4DAESMemoryTokenStorageRawKey32.Create(ACryptoProvider, AAAD)` accepts a custom crypto provider. The granted scope is now stored alongside the tokens.
- **Async.Core:** introduced the `dmInline` dispatch mode, `FromOperation`, `RegisterExceptionCloner` (to copy exceptions with all their fields), `AShouldRetry` and `ExponentialJitter` for `RunWithRetry`, `ADispatchMode` on combinators, and `PendingTimerCount`.
- **HTTP:** `TIAM4DHTTPClientFactory.Execute` executes a request with `ResponseTimeout` applied to the whole request.
- **Version constants**: `IAM4D_VERSION`, `IAM4D_VERSION_MAJOR`, `IAM4D_VERSION_MINOR`, `IAM4D_VERSION_PATCH`.
- **Samples:** all samples now share a single Docker environment (`Docker/`) containing Keycloak 26.8 with SPID and CIE extensions, PostgreSQL, SPID and CIE simulators and a TLS gateway. New samples include `samples/VCL/IdentityBrokering`, `samples/FMX/IdentityBrokering` (Android and iOS), and `samples/DMVC/ScientificCalculator` (controller and Minimal API servers, plus a web client). The VCL KeycloakClient sample demonstrates ID token claims, granted scopes and token revocation. The web client demonstrates browser-based logout.
- **Tests:** console test suites for Win32, Win64 and Linux64 cover `JWT`, `Crypto`, `TLS`, `HTTPTimeout`, `Async`, `KeycloakClient`, `DMVC/RuntimeTest` and `IdentityProvider` (tested against a real Keycloak instance).

### Changed

- Each client now uses a pool of `THTTPClient` instances, allowing requests from the same client to run concurrently. `ResponseTimeout` applies to the whole request.
- `Logout` sends the refresh token to the end session endpoint using a back-channel POST, always clears the stored tokens and restores the configured scopes.
- `Build` / `BuildAsync` configure on the calling thread without the previous fixed 30-second limit. Configuration failures propagate the original exception.
- `GetUserInfo` rejects responses whose `sub` differs from the ID token subject. Claim names in `TIAM4DUserInfo.GetCustomClaims` are now case-sensitive.
- `state` and `nonce` are generated using the CSPRNG. Each callback authorization code can be exchanged only once, and in external callback mode a failed exchange cannot be retried with the same state.
- Each JWKS refresh replaces the entire key set for the issuer. An unknown `kid` triggers at most one refresh every 30 seconds, and a cached key remains available while it is refreshed in the background.
- Clients without pins share one JWKS provider per process.
- Error messages are limited to 512 characters, and URLs included in them no longer contain query parameters.
- Error codes are now more consistent. The JWT validator sets `ecJWTExpired`, `ecJWTNotYetValid` and `ecJWTAudienceMismatch`. An invalid ID token preserves the code of the failed check (`ecTokenInvalid` if none is available), and an incorrect or missing `nonce` produces `ecNonceValidationFailed`.
- A discovery document that cannot be read because of an HTTP error, redirect or invalid JSON raises `EIAM4DDiscoveryFailedException` (`ecDiscoveryFailed`), including its URL.
- The JWT header `typ` now accepts `application/jwt`.
- DMVC: the default HTTP timeouts are 10 and 15 seconds. Rejected tokens are logged at most once per `RejectedTokenWarningIntervalSec`, and 403 responses contain only the message "Insufficient permissions".
- The builder's `WithScopes`, `WithTimeouts` and SSL methods now preserve `TokenExpiryBufferSeconds`. Calling another `For*` method resets the previous flow's settings.
- HTTP clients now identify themselves with the User-Agent `IAMClient4D/3.0.0`.

### Fixed

- Restored Linux64, Android and iOS builds. Version 2.1 compiled only for Windows.
- Fixed case-sensitive hash comparisons that caused pinning in `svmAllowSelfSigned` to reject every certificate.
- Fixed concurrent LockBox3 operations that rejected valid tokens, along with nonfunctional TMS token storage and ECDSA verification.
- Login: an error response of the authorization server no longer leaves the promise of the login pending, and a second login or `ConfigureAsync` no longer leaves the first one pending. `Cancel` now stops the callback server, and the server's `Stop` operation no longer hangs.
- Refresh responses without `refresh_token` or `scope` no longer cause the session to be lost. A late refresh response can no longer overwrite a newer session.
- Admin API: fixed `GetUserByEmail`, `TryGetUserByEmail` and `IsUserLocked` not reaching Keycloak, required actions being freed twice, client roles being assigned to the client of the first role, path-based group lookups missing subgroups, and role names containing spaces not being found. Batch operations no longer reuse one token for every item.
- Async.Core: fixed combinators blocking in console applications, services and DMVC servers; `Delay` and retry waits occupying pool threads; `WhenAll` never completing when an operation had no result; and a memory leak in `TAsyncTaskCompletionSource`.
- Fixed UTC conversion from local time, which could be off by one hour at the end of daylight saving time.
- `TIAM4DUser.Create` now sets `CreatedTimestamp` in milliseconds rather than seconds.
- DMVC: fixed ignored `JWKS_URL`, `RolesClaimName` and `SubjectClaimName` settings, incorrect claim selection by `RequireAnyRole` / `RequireAllRoles` (the claim is not sent by Keycloak), and `SetExpectedAzp('')` failing to reset the expected value.

### Security

- The callback server now validates the `Host` header to prevent DNS rebinding, ignores callbacks with a different state and serves pages with `no-store`.
- Form request bodies containing secrets or passwords are wiped after sending.
- An empty expected issuer now causes token validation to fail without contacting the issuer specified in the token.
- The `jti` replay check and registration are now performed atomically. The validated-token cache never retains a token beyond `iat` plus `SetIatMaxAge` or after its signing key is removed.
- `RevokeUserSession` now verifies that the session belongs to the specified user. Empty, `.` and `..` path segments are rejected before any request is sent; previously, `UnlockUser('')` unlocked the entire realm.
- Identity provider builders enable PKCE, signature checks and issuer checks by default. Trusting email addresses is disallowed when the provider does not verify them (nOAuth).
- LockBox3 now uses the CSPRNG to seed the IV.
- The builder's copy of the storage key is wiped once storage has been created.

### Deprecated

- The following symbols are deprecated (warning W1000) and will be removed in a later major release: `TIAM4DJWTMiddleware`, `CONTEXT_KEY_STD_JSON`, `CONTEXT_KEY_KC_JSON`, and exceptions that are never raised (`EIAM4DAccessTokenExpiredException`, `EIAM4DInvalidAuthCodeException`, `EIAM4DPKCEValidationException`, `EIAM4DAuthorizationTimeoutException`, `EIAM4DEndpointsNotConfiguredException`, `EIAM4DUnknownRequiredActionException`, `EIAM4DTokenInvalidException`, `EIAM4DAuthorizationCancelledException`).

### Removed

- Removed `IAMClient4D.Common.TokenValidator` (`TIAM4DTokenValidator`, `IAM4D_DEFAULT_TOKEN_EXPIRATION_BUFFER_SECONDS`), since expiry is now checked by token storage.
- Removed the unused `IAM4D_OAUTH2_CALLBACK_PORT_MIN` / `IAM4D_OAUTH2_CALLBACK_PORT_MAX` constants.
- Removed `TValidatedTokenCacheEntry`, an internal record that was inadvertently made public.
- Removed `IEventWrapper` / `TEventWrapper`, internal `Async.Core` helpers.
- Replaced the protected `TAsyncOperationController<T>.SetResult` method with `TrySetResult`.

## [2.1.0] - 2026-03-21

### Added

- **Public URI scheme helper**
  - Added `TIAM4DPlatformUtils.TryGetURIScheme` to validate and extract URI schemes without relying on Delphi-version-specific `TURI` properties.

- **Recursive group path resolution in User Management**
  - Nested Keycloak groups are now resolved through `subGroups`, so path-based APIs work correctly for hierarchical groups.
  - Affects lookup, membership operations, and user listing by group path.

- **Explicit JWT audience validation flag**
  - Added `IIAM4DJWTValidatorConfigurable` for advanced validator settings without breaking the base validator interface.
  - Audience (`aud`) validation can now be disabled explicitly while preserving the secure default (`True`).
  - Intended for legacy/custom JWT access token profiles, not as the recommended setting for OIDC ID Tokens.

### Changed

- **Platform URI launcher behavior**
  - `TIAM4DPlatformUtils.OpenURL` now opens generic URIs through the default system handler instead of allowing only HTTP(S).
  - Dangerous schemes such as `file:`, `javascript:`, and `data:` are still rejected.
  - Desktop Authorization Code flow continues to require `http` / `https` authorization URLs explicitly.

#### User Management API Cleanup (Breaking Change)

- **Breaking DTO cleanup for client roles**
  - `TIAM4DRole.ContainerID` now stores the internal Keycloak client UUID (`containerId`).
  - `TIAM4DRole.ClientID` now stores the logical Keycloak `clientId`.
  - `TIAM4DRole.ClientName` has been removed.
  - Client-role helper APIs, JSON mapping, and README examples were updated to use the new semantics.

- **Breaking API rename for client-specific helpers**
  - `AssignClientRoleByName` / `AssignClientRoleByNameAsync` -> `AssignClientRoleByClientID` / `AssignClientRoleByClientIDAsync`
  - `RemoveClientRoleByName` / `RemoveClientRoleByNameAsync` -> `RemoveClientRoleByClientID` / `RemoveClientRoleByClientIDAsync`
  - `GetClientRolesByName` / `GetClientRolesByNameAsync` -> `GetClientRolesByClientID` / `GetClientRolesByClientIDAsync`
  - `GetUserClientRolesByName` / `GetUserClientRolesByNameAsync` -> `GetUserClientRolesByClientID` / `GetUserClientRolesByClientIDAsync`
  - `RemoveClientRolesFromUserByName` / `RemoveClientRolesFromUserByNameAsync` -> `RemoveClientRolesFromUserByClientID` / `RemoveClientRolesFromUserByClientIDAsync`
  - `HasClientRoleByName` / `HasClientRoleByNameAsync` -> `HasClientRoleByClientID` / `HasClientRoleByClientIDAsync`
  - `GetClients(const AClientName)` / `GetClientsAsync(const AClientName)` -> `GetClientByClientID` / `GetClientByClientIDAsync`
  - `GetUserClientRolesByClientID` now returns roles with both `ContainerID` and `ClientID` populated.

#### Crypto Provider Selection (Breaking Change)

- **Compile-time provider selection**: LockBox3 and TMS are now mutually exclusive at compile time
  - Default: LockBox3 (without define).
  - With `{$DEFINE IAM4D_TMS}`: TMS only, LockBox3 excluded.

- **Simplified enums**:
  - `TIAM4DCryptoProviderType`: now `cpDefault`, `cpCustom` (removed `cpLockBox3`, `cpTMS`).
  - `TIAM4DStorageCryptoProviderType`: now `scpDefault`, `scpCustom` (removed `scpLockBox3`, `scpTMS`).

- **Updated factories**:
  - `TIAM4DCryptoProviderFactory.CreateProvider` automatically uses the compiled provider.
  - New method `GetDefaultProviderName` to identify the active provider.

#### Migration Guide

| API v2.0.0 | Current API |
|------------|-------------|
| `CreateProvider(cpLockBox3)` | `CreateProvider(cpDefault)` or `CreateProvider()` |
| `CreateProvider(cpTMS)` | `CreateProvider(cpDefault)` (with `IAM4D_TMS` define) |
| `scpLockBox3` | `scpDefault` |
| `scpTMS` | `scpDefault` (with `IAM4D_TMS` define) |

#### OAuth2 / OIDC Flow Hardening

- **Builder bootstrap alignment**
  - Certificate pinning is now applied before discovery/configuration requests in both sync and async builder flows.
  - Builder completion now propagates async configuration failures instead of returning partially configured clients.

- **Consistent UTC token handling**
  - Token expiry values are now stored and validated consistently in UTC across serializer, storage, and validator code paths.

- **Safer URL generation**
  - Authorization and logout URLs now use proper percent-encoding for query parameters instead of `DelimitedText`.

- **Isolated HTTP request state**
  - UserInfo requests now send `Authorization` as per-request headers instead of mutating the shared `THTTPClient`.
  - Token endpoint calls restore the previous `ContentType` after form submissions.

- **DMVC middleware cache behavior**
  - Cached claims now preserve and reuse the raw JWT payload instead of reparsing DTO JSON as if it were the original token payload.
  - JWKS provider configuration is now isolated per middleware instance.
  - Middleware configuration now exposes an explicit audience-validation flag and propagates it to compatible validators.

- **Authorization flow cleanup**
  - Desktop Authorization Code flow now rolls back listener state and OAuth context if browser launch or URL generation fails.
  - Cancelling the authorization flow also clears the in-memory OAuth context.

- **POSIX browser launcher quoting**
  - macOS/Linux URL launch now quotes the target URL safely before invoking `open` / `xdg-open`.

### Fixed

- **AES memory token storage deadlock**
  - Fixed a deadlock caused by lock re-entry when clearing invalid or undecryptable token blobs.
  - Token loading no longer calls public clearing logic while already holding internal storage locks.

- **Token expiry timezone bugs**
  - Fixed access/refresh token validity checks that compared UTC expiries against local time.

- **JWT validation and JWKS caching**
  - Fixed issuer validation order so untrusted `iss` values are rejected before discovery/JWKS fetch.
  - Fixed replay protection bypass where cached tokens skipped `jti` reuse validation.
  - `ClearCache()` now clears the negative `kid` cache as documented.
  - Manual JWKS keys now correctly override prior negative-cache misses.

- **Callback server robustness**
  - Fixed nil-callback dereferences in the Indy callback server on non-IAM, root and 404 requests.
  - Fixed DMVC authentication error handling when `RawWebResponse` is not assigned.

- **OAuth / HTTP request correctness**
  - Fixed malformed `Authorization: Bearer` header generation in UserInfo requests. Thanks to **LACH Christophe**.
  - Fixed stale bearer headers leaking across shared `THTTPClient` requests.

- **User Management behavior**
  - Fixed path-based group lookup for nested groups.
  - Fixed `GetUsersInGroupByPath`, add/remove membership by path, and related group path APIs for hierarchical groups.
  - `GetClients` and `GetClientByClientID` no longer hide role-loading failures by silently returning incomplete client data.
  - `GetUsersCount` now raises on invalid non-numeric responses instead of silently returning `0`.
  - `TIAM4DRoleHelper.ToJSON` now emits `containerId` consistently for client roles.

- **DMVC JWT helper consistency**
  - Fixed cache-hit paths so helper methods rebuild JWT/Keycloak DTOs from the original cached claims payload.

- **Crypto utility validation**
  - `GenerateSecureRandomBytes()` now validates `ACount` before allocating the result buffer, so invalid values raise the documented exception.

- **Async retry and cancellation semantics**
  - `RunWithRetry` now propagates `EAsyncCancelException` immediately instead of retrying cancelled work.
  - Final retry failures now re-raise the original exception instead of wrapping it in a generic `EAsyncException`.

- **SSL validator callback reentrancy**
  - `OnCertificateValidation` is now invoked after releasing the internal validator lock, preventing callback-induced deadlocks during TLS validation.

- **Local callback error notification lifetime**
  - Fixed exception forwarding in the local callback handler to avoid invalid exception ownership and use-after-free risks on error paths.

- **Hash computation edge cases**
  - TMS, LockBox3, and RSA JWT verifier hash helpers now compute digests with a single shared code path per call.
  - Empty input buffers are handled correctly without dereferencing `AData[0]` / `AMessage[0]`.
  - Unsupported hash algorithms now fail consistently across providers instead of returning silent empty results.

### Security

- **Sensitive OAuth error data redaction**
  - State and nonce mismatch errors no longer expose secret correlation values in exception messages.

- **JWT / network trust boundaries**
  - Prevented outbound issuer-driven discovery/JWKS fetches before expected issuer validation.
  - Restored `jti` replay checks even when token validation is served from cache.

- **Certificate pinning bootstrap coverage**
  - Initial discovery/configuration HTTPS requests are now covered by configured public key pinning.

- **Shell injection hardening**
  - Hardened POSIX browser launch code against shell metacharacters in authorization URLs.

---

## [2.0.0] - 2026-01-07

This release provides a Delphi client library for Keycloak and OAuth2/OpenID Connect integration, with security features for enterprise applications.

### Added

#### JWT Validation Factory

- **`TIAM4DJWTValidatorFactory`** (`IAMClient4D.Security.JWT.Factory.pas`)
  - Factory class for creating `IIAM4DJWTValidator` instances.
  - Returns interface references for automatic lifetime management.
  - 11 overloaded `CreateValidator` methods covering all common use cases.
  - Supports pluggable crypto providers (LockBox3, TMS, custom).

#### Crypto Provider System

- **`TIAM4DCryptoProviderFactory`** (`IAMClient4D.Security.Crypto.Factory.pas`)
  - Factory for creating `IIAM4DCryptoProvider` instances.
  - Compile-time crypto library selection (LockBox3 default, TMS with `IAM4D_TMS` define).

- **`TIAM4DCryptoProviderType`** (`IAMClient4D.Security.Crypto.Interfaces.pas`)
  - Enumeration: `cpDefault`, `cpCustom`.
  - `cpDefault` uses the compiled provider automatically.

- **TMS Cryptography Pack Support** (`IAMClient4D.Security.Crypto.TMS.pas`)
  - Optional provider enabled via `{$DEFINE IAM4D_TMS}` in `IAMClient4D.Config.inc`.
  - ECDSA support: ES256, ES384, ES512 (not available in LockBox3).
  - RSA PKCS#1 v1.5: RS256, RS384, RS512.
  - RSA-PSS: PS256, PS384, PS512.
  - Uses constant-time operations for security.
  - Compiles as an empty stub when TMS is not available.

- **Configuration Include File** (`IAMClient4D.Config.inc`)
  - Centralized conditional compilation symbols.
  - Simple enable/disable for optional features.

#### Pluggable Storage Crypto Providers

- **`IIAM4DStorageCryptoProvider`** (`IAMClient4D.Storage.Crypto.Interfaces.pas`)
  - Interface for storage encryption abstraction.
  - `TIAM4DStorageCryptoProviderType` enum: `scpDefault`, `scpCustom`.

- **`TIAM4DStorageCryptoProviderFactory`** (`IAMClient4D.Storage.Crypto.Factory.pas`)
  - Factory for creating storage crypto provider instances.

- **LockBox3 Storage Provider** (`IAMClient4D.Storage.Crypto.LockBox3.pas`)
  - AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC).
  - Default provider, always available.
  - Frame format: [IV 16B][Ciphertext][HMAC Tag 32B].

- **TMS Storage Provider** (`IAMClient4D.Storage.Crypto.TMS.pas`)
  - AES-256-GCM (Authenticated Encryption with Associated Data).
  - Requires `IAM4D_TMS` define.
  - Frame format: [Nonce 12B][Ciphertext][Tag 16B].
  - Compiles as an empty stub when TMS is not available.

#### Synchronous API for Server Contexts

The library now provides a complete synchronous API for server applications, including DMVCFramework and web applications, where code already runs on worker threads. This avoids the unnecessary overhead of scheduling additional asynchronous work.

**Core Operations** (`IAMClient4D.Core.pas`):
- `GetAccessToken`: Returns a valid token, refreshing it automatically if needed
- `AuthenticateClient`: Authenticates using the Client Credentials flow
- `CompleteAuthorizationFlow(ACode, AState)`: Completes the Authorization Code flow
- `GetUserInfo`: Retrieves user information from the UserInfo endpoint
- `Logout`: Logs out and clears stored tokens

**User Management** (`IAMClient4D.UserManagement.Keycloak.pas`):

| Category | Methods |
|----------|---------|
| **Users** | `CreateUser`, `GetUser`, `GetUserByUsername`, `GetUserByEmail`, `UpdateUser`, `DeleteUser`, `SearchUsers` |
| **Passwords** | `SetPassword`, `SendPasswordResetEmail`, `SendVerifyEmail` |
| **Roles** | `GetRealmRoles`, `GetUserRoles`, `AssignRolesToUser`, `RemoveRolesFromUser`, `AssignRoleByName`, `RemoveRoleByName` |
| **Client Roles** | `GetClientRolesByClientID`, `AssignClientRoleByClientID`, `RemoveClientRoleByClientID`, `HasClientRoleByClientID` |
| **Groups** | `GetGroups`, `GetUserGroups`, `AddUserToGroupByPath`, `RemoveUserFromGroupByPath`, `IsMemberOfGroup` |
| **Sessions** | `GetUserSessions`, `LogoutUser`, `RevokeUserSession`, `GetUserSessionCount` |
| **State** | `EnableUser`, `DisableUser`, `UnlockUser`, `IsUserLocked`, `IsUserFederated` |
| **Queries** | `HasRole`, `GetRoleByName`, `GetGroupByPath`, `GetUsersWithRole`, `GetUsersInGroupByPath` |

**Usage Example** (DMVCFramework controller):
```pascal
procedure TMyController.CreateUserEndpoint;
var
  LUser: TIAM4DUser;
begin
  // Already in worker thread - use sync API directly
  LUser := TIAM4DUser.Create('john.doe', 'john@example.com', 'John', 'Doe');
  try
    var LUserID := FUserManager.CreateUser(LUser);  // Sync call
    FUserManager.AssignRoleByName(LUserID, 'user'); // Sync call
    Render(201, TJSONObject.Create.AddPair('id', LUserID));
  except
    on E: EIAM4DUserManagementException do
      Render(E.HttpStatusCode, E.Message);
  end;
end;
```

### Algorithm Support by Provider

| Algorithm | LockBox3 | TMS |
|-----------|----------|-----|
| RS256/384/512 | Yes | Yes |
| PS256/384/512 | Yes | Yes |
| ES256/384/512 | No | Yes |
| AES-256-CBC | Yes | Yes |
| AES-256-GCM | No | Yes |

### Storage Encryption Comparison

| Feature | LockBox3 (CBC+HMAC) | TMS (GCM) |
|---------|---------------------|-----------|
| Algorithm | AES-256-CBC + HMAC-SHA256 | AES-256-GCM |
| Authentication | Encrypt-then-MAC | Native AEAD |
| IV/Nonce Size | 16 bytes | 12 bytes |
| Tag Size | 32 bytes (HMAC) | 16 bytes |
| Performance | Two-pass | Single-pass |
| Availability | Always | Requires `IAM4D_TMS` |

---

### Security Fixes

#### Critical

- **ID Token Nonce Validation**: Fixed vulnerability where nonce was extracted from ID Token without signature verification. The library now uses `TIAM4DJWTValidator` to verify JWT signature before extracting claims.
  - File: `IAMClient4D.Keycloak.pas`

- **RSA-PSS Support**: Implemented full RSA-PSS signature verification (PS256, PS384, PS512) per RFC 8017.
  - New file: `IAMClient4D.Security.JWT.Verifiers.RSAPSS.pas`
  - Uses Windows CNG API on Windows, pure Pascal implementation on other platforms.

- **RSA Timing Attack**: Removed optimized small exponent path in RSA verification to prevent timing side-channel attacks.
  - File: `IAMClient4D.Security.JWT.Verifiers.RSA.pas`

- **SecureZero Compiler Optimization**: Fixed `SecureZero()` to use a volatile write pattern that prevents dead-store elimination across all platforms.
  - File: `IAMClient4D.Common.SecureMemory.pas`

#### High Priority

- **Token Memory Zeroing**: Added `Clear()` method to `TIAM4DTokens` record to securely wipe tokens from memory.
- **SSL Validator Documentation**: Added comprehensive documentation clarifying singleton vs per-instance SSL validator patterns.
- **Callback Threading Comment**: Fixed misleading comment about main thread execution in async callbacks.
- **JWKS Cache Refresh**: Added automatic JWKS cache refresh on signature verification failure to handle key rotation.

#### Medium Priority

- **Builder Pattern Refactoring**: Eliminated code duplication in `With*()` methods.
- **HTTP Exception Mapping**: HTTP errors now raise specific exception types (`EIAM4DHTTPClientErrorException` for 4xx, `EIAM4DHTTPServerErrorException` for 5xx).
- **Sleep() Documentation**: Documented the implications of blocking `Sleep()` in retry methods.
- **JWT jti/iat Validation**: Added optional JWT ID replay prevention and token age validation.
- **Timing-Safe String Compare**: Added `SecureStringEquals()` for constant-time string comparison.
- **Interface Segregation**: Split `IIAM4DClient` into specialized interfaces while preserving backward compatibility.

#### Low Priority

- **Authorization Flow Timeout**: Added configurable timeout (default: 5 minutes).
- **State Format Documentation**: Added documentation explaining the 32-character hexadecimal state format.
- **Hash Collision Fix**: Added a check in claim caching to detect hash collisions.

---

[3.1.0]: https://github.com/claudio-piffer/IAMClient4D/compare/v3.0.0...HEAD
[3.0.0]: https://github.com/claudio-piffer/IAMClient4D/compare/v2.1.0...v3.0.0
[2.1.0]: https://github.com/claudio-piffer/IAMClient4D/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/claudio-piffer/IAMClient4D/releases/tag/v2.0.0
