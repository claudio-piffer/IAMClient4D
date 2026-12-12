# IAMClient4D 3.1 Migration Guide (from 2.x and 3.0)

**English** | [Italiano](MIGRATION_3.1.it.md)

This guide explains what to update and what to check when migrating an application from IAMClient4D 2.x or 3.0 to version 3.1. Most existing code will compile against 3.1 without modification. The main changes to look out for are stricter behaviours introduced in 3.x: your code may still compile, but behave differently at runtime.

How to use this guide:

- If you are upgrading from 2.x, read the entire guide. Chapters 1 to 10 cover the changes introduced in 3.0 that still apply to 3.1, while [chapter 11](#11-from-30-to-31) covers the changes specific to 3.1.
- If you are upgrading from 3.0, start with [chapter 11](#11-from-30-to-31) and continue with the [checklist](#12-checklist) from item 11 onwards.
- Where code changes are needed, you will find a **before** (2.1 or 3.0) and an **after** (3.1) example, together with a **what to do** note.
- The "after" snippets compile against 3.1. The "before (2.1)" snippets compile against 2.1, except for the DMVC examples. The 2.1 middleware requires a version of DMVCFramework older than 3.5, which is not supported by 3.x, so those examples have only been checked against the 2.1 declarations. The "before (3.0)" snippets compile against both 3.0 and 3.1, but their runtime behaviour differs.
- The changes introduced in 3.1 are documented in the [CHANGELOG](../CHANGELOG.md#310---2026-12-12).

Contents:

1. [Requirements](#1-requirements)
2. [Security: stricter behaviours](#2-security-stricter-behaviours)
3. [Interfaces](#3-interfaces)
4. [Removed and deprecated](#4-removed-and-deprecated)
5. [Errors and exceptions](#5-errors-and-exceptions)
6. [Admin API](#6-admin-api)
7. [Async.Core](#7-asynccore)
8. [Data: dates, scope, logout](#8-data-dates-scope-logout)
9. [DMVCFramework](#9-dmvcframework)
10. [What you gain](#10-what-you-gain)
11. [From 3.0 to 3.1](#11-from-30-to-31)
12. [Checklist](#12-checklist)

---

## 1. Requirements

| | 2.x | 3.1 |
|---|---|---|
| Delphi | 12.3 or later (not verified) | Delphi 12 or later, tested with Delphi 13. `IAMClient4D.Config.inc` raises a fatal compilation error on older compilers |
| DMVCFramework | 3.4 or later | **3.5.0 or later**: the middleware uses `TMVCUser` and the filter bundles |
| Keycloak | 22 or later | 25 or later, tested with 25.0, 26.7 and 26.8 |
| Crypto provider | LockBox3 (default) or TMS | LockBox3 (default), TMS (1.5.1 or later), or TaurusTLS/OpenSSL 3.x-4.x. TMS and TaurusTLS cannot be enabled together |
| Platforms | Win32, Win64 | Win32, Win64, Linux64, Android, iOS, macOS |

**What to do:**

- Update your project search paths as described in the [README](../README.md#installation). The DMVC units are now in `src\DMVC`, and `src\Lib\DelphiCSPRNG\src` is no longer required ([11.1](#111-requirements-and-search-path)).
- Upgrade to DMVCFramework 3.5.0 or later before updating the middleware. The 2.x middleware does not compile against DMVC 3.5, and the 3.x middleware does not compile against 3.4.
- Starting with Keycloak 26.8.2, Admin REST API tokens must include the audience provided by the `kc-admin-api` client scope. Add it to the default client scopes of the client that calls the Admin API; otherwise, every request will return HTTP 401.
- Public key pinning is not supported on Linux. Both `AddPinnedPublicKeys` and `WithPinnedPublicKeys` raise `ENotSupportedException` on this platform.

---

## 2. Security: stricter behaviours

If your application and server are already configured correctly, these changes should not require any code modifications. However, they may affect existing test environments and misconfigured servers, so it is worth reviewing each one.

### 2.1 Plain `http://` is refused outside the loopback

`BaseURL`, external callback URLs and all endpoints published in the discovery document must use `https`, unless the host is `localhost`, `127.0.0.0/8` or `::1`. An `http` endpoint in the discovery document of an `https` realm is also rejected. Invalid configurations raise `EIAM4DInvalidConfigurationException`.

Before (2.1), this configuration was accepted:

<!-- snippet ver=2.1 kind=body ctx=client -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://keycloak.test.lan:8080', 'demo', 'demo_public')
  .Build;
```

After (3.1), the following configuration is intended for test servers only:

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://keycloak.test.lan:8080', 'demo', 'demo_public')
  .WithAllowInsecureHTTP // test environments only: tokens travel in clear
  .Build;
```

**What to do:** use `https` in production. Enable `WithAllowInsecureHTTP` only in test environments, and never include it in production deployments.

### 2.2 HTTP redirects are not followed

HTTP clients in the library no longer follow 3xx redirects. In 2.x, a 307 response caused the form data, including the client secret, to be sent to the destination specified in the `Location` header. A 3xx response now raises an error that identifies the `Location` instead.

**What to do:** configure `BaseURL` with the final Keycloak URL. If a reverse proxy redirects requests (for example, from `http` to `https`, or to a URL with a trailing `/`), correct the URL or the proxy configuration.

### 2.3 The `iss` of the authorization response is checked (RFC 9207)

When the discovery document declares `authorization_response_iss_parameter_supported`, as Keycloak 26 does, the callback must include an `iss` parameter matching the issuer configured for the client. The library checks this automatically when using the local callback server or an app redirect. A missing or incorrect `iss` causes the login to fail with `EIAM4DCallbackHandlerException`.

In external callback mode, typically used by web applications, your application reads the callback parameters and must therefore pass `iss` to the library as well.

Before (2.1):

<!-- snippet ver=2.1 kind=decl ctx=client -->
```delphi
procedure HandleCallback(const ACode, AState: string);
begin
  LClient.CompleteAuthorizationFlow(ACode, AState);
end;
```

After (3.1):

<!-- snippet ver=3.0 kind=decl ctx=client -->
```delphi
procedure HandleCallback(const ACode, AState, AIss: string);
begin
  // AIss: the iss query parameter of the callback URL ('' when absent)
  LClient.CompleteAuthorizationFlow(ACode, AState, AIss);
end;
```

**What to do:** pass the `iss` query parameter from the callback URL. If `AIss` is empty, external callback mode skips this check and the login proceeds without RFC 9207 protection.

In external callback mode, the authorization flow context is consumed before the authorization code is exchanged. If `CompleteAuthorizationFlow` fails, you cannot retry with the same `state`. You must start a new login.

### 2.4 The id_token is fully validated

In 2.x, validation of the ID token was limited to checking its `nonce`. Starting with 3.0, the library validates the ID token as a JWT during the authorization code exchange, on every refresh and during the Client Credentials flow whenever an ID token is present. The following checks are performed:

- The signature is verified against the realm's JWKS.
- `iss` must match the issuer, `aud` must match the client ID, and `azp`, when present, must match the client ID.
- `typ` must be `ID`.
- `exp` and `iat` are validated with a clock skew tolerance of 300 seconds.

After a refresh, `sub`, `aud` and `nonce` must also match the values from the original login.

Validation failures now raise `EIAM4DSecurityValidationException` rather than the generic `EIAM4DException`.

**What to do:**

- Ensure that the client can reach the realm's JWKS endpoint. A login now requires an additional GET request, and fails with `EIAM4DJWKSUnavailableException` if the JWKS cannot be downloaded.
- Keep the client and Keycloak clocks synchronised. A difference of more than five minutes causes the login to fail.

### 2.5 JWT: exact `alg`, RSA keys of 2048 bits or more

- The `alg` header is case-sensitive, as required by RFC 7515: `rs256` is no longer treated as RS256. Use the registered algorithm names in `SetAllowedAlgs`.
- If a JWK declares `alg`, its value must match the token's `alg` header. Keys with `use: enc` are no longer used for signature verification.
- RSA keys must have a modulus between 2048 and 16384 bits and a valid exponent. Using a smaller key results in `EIAM4DJWTSignatureInvalidException`.
- Tokens containing a `crit` header, non-canonical base64url encoding or non-numeric `exp`/`nbf`/`iat` claims are rejected.
- Refreshing the JWKS replaces the issuer's entire key set. A key that Keycloak has stopped publishing can no longer be used for validation after the next refresh.
- The `issuer` in the discovery document must match the requested issuer. A Keycloak frontend URL or reverse proxy that changes the issuer will cause validation to fail.

If you must support a legacy identity provider that cannot be updated, you can explicitly allow 1024-bit keys:

<!-- snippet ver=3.0 kind=body ctx=jwt uses=IAMClient4D.Security.Crypto.Interfaces -->
```delphi
// Process-wide: set it at startup, before any token is validated
TIAM4DRSAPublicKey.MinModulusBits := TIAM4DRSAPublicKey.LOWEST_MIN_MODULUS_BITS; // 1024
```

**What to do:** make sure `SetAllowedAlgs` contains registered, uppercase algorithm names such as `RS256`, `PS256` and `ES256`. Keycloak uses keys of at least 2048 bits by default.

### 2.6 TLS: pins are enforced in strict mode

- In 2.x, `svmStrict` did not install a certificate callback, so pinned public keys were never checked. In 3.0, pinning is enforced after system certificate validation, including when downloading the JWKS.
- On Android, `svmStrict` now respects the platform's certificate validation result: certificates issued by an untrusted CA and expired certificates are rejected.
- In `svmAllowSelfSigned`, a bug in 2.x caused every certificate to be rejected whenever a pin was configured. Pin comparisons are now case-insensitive, and pinning works as intended.

**What to do:** if you use public key pinning, verify that the pins contain the SHA-256 hashes of the current certificate keys. Add the hash of the replacement key before rotating the certificate key.

### 2.7 Other stricter checks

- `TIAM4DPlatformUtils.OpenURL` only opens `http` and `https` URLs. It returns False for all other schemes, including `mailto:` and custom protocols.
- `GetUserInfo` raises `EIAM4DSecurityValidationException` if the `sub` claim in the response does not match the subject of the ID token.
- The local callback server returns HTTP 400 if the `Host` header is not `localhost`, `127.0.0.1` or `[::1]`, if the callback contains an incorrect `state` (the login remains pending), or if a second callback is received for the same `state`.
- Both `state` and `nonce` are generated using a CSPRNG.

### 2.8 Login cancelled: no more `OnError`

Calling `CancelAuthorizationFlow`, destroying the client during a login or starting a new login that replaces a pending one now completes the pending promise with the **Cancelled** state. The `OnFinally` callback is invoked, but `OnError` is not.

Before (2.1), cancelling a login invoked `OnError`:

<!-- snippet ver=2.1 kind=body ctx=client,ui -->
```delphi
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      ShowMessage('Logged in');
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      ShowMessage('Login failed or cancelled: ' + AException.Message);
    end)
  .Run;
```

After (3.1), handle completion of the authorization flow in `OnFinally`:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      ShowMessage('Logged in');
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      // Not called when the login is cancelled
      ShowMessage('Login failed: ' + AException.Message);
    end)
  .OnFinally(
    procedure
    begin
      // Success, error or cancellation: restore the UI here
    end)
  .Run;
```

Error handling has also changed for responses from the authorization server. An OAuth2 error response containing the `state` of the current flow (`error=access_denied`, `login_required`) now completes the login with `EIAM4DOAuth2CallbackException`. Its `Context` contains `error` and `error_description`. In 2.x, the promise would remain pending indefinitely.

---

## 3. Interfaces

### 3.1 New methods: implementers only

If your application only uses these interfaces, existing calls will still compile: changes to existing methods are limited to additional optional parameters or overloads. If you **implement** any of these interfaces, for example in test doubles or decorators, you will need to add the new members:

| Interface | New or changed members |
|---|---|
| `IIAM4DClient` | `AuthenticatePassword(Async)`, `CompleteAuthorizationFlow(Async)` with `AIss`, `GenerateAuthURL` and `StartAuthorizationFlowAsync` overloads, `InitializeAuthorizationFlow(AOptions)`, `GenerateLogoutURL`, `RevokeTokens(Async)`, `InvalidateAccessToken`, `GetIDTokenClaims`, `GetGrantedScopes`, `HasGrantedScope`, `GetKeycloakActionStatus`, `GetRedirectURI`, `CancelAuthorizationFlow` |
| `IIAM4DClientConfigBuilder` | `ForPassword`, `ForAuthorizationCode` with `AClientSecret`, `WithAllowInsecureHTTP`, `WithAppRedirect`, `WithAppActivation`, `WithCallbackPort`, `WithLoopbackRedirectHost`, `WithIdentityProvider`, `WithKeycloakAction`, `WithPrompt`, `WithMaxAge` |
| `IIAM4DUserManager` | `LinkFederatedIdentity`, `UnlinkFederatedIdentity` |
| `IIAM4DUserManagerAsync` | `LinkFederatedIdentityAsync`, `UnlinkFederatedIdentityAsync` |
| `IIAM4DSSLCertificateValidator` | `HasPinnedPublicKeys`; `ValidateCertificate` has a new parameter (3.3) |

The GUIDs of `IIAM4DUserManager` and `IIAM4DStorageCryptoProvider` have changed. This only affects code that stores or uses the GUIDs as strings.

`IIAM4DUserManager` is not designed to be an extension point. If you need to customise its behaviour, wrap `TIAM4DKeycloakUserManager` rather than implementing the interface from scratch.

### 3.2 Authorization request options

You can now specify login options for individual authorization requests using `TIAM4DAuthRequestOptions`. Existing 2.x calls continue to compile; use the record when you need to supply multiple hints or options in the same request.

Before (2.1):

<!-- snippet ver=2.1 kind=body ctx=client -->
```delphi
LClient.StartAuthorizationFlowAsync.Run;
```

After (3.1):

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient.StartAuthorizationFlowAsync(
  TIAM4DAuthRequestOptions.Create
    .WithLoginHint('john.doe@example.com')
    .WithIdpHint('google')
    .WithPrompt('login'))
  .Run;
```

### 3.3 Custom certificate validators

`ValidateCertificate` now receives the platform's certificate validation result, and the interface includes `HasPinnedPublicKeys`. The `crrStrictModeBypass` value of `TIAM4DCertificateRejectionReason` has been renamed to `crrSystemValidationFailed`.

Before (2.1):

<!-- snippet ver=2.1 kind=decl ctx=security -->
```delphi
type
  TMyValidator = class(TInterfacedObject, IIAM4DSSLCertificateValidator)
  private
    FMode: TIAM4DSSLValidationMode;
  public
    procedure SetValidationMode(AMode: TIAM4DSSLValidationMode);
    function GetValidationMode: TIAM4DSSLValidationMode;
    procedure AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
    procedure ClearPinnedPublicKeys;
    function ValidateCertificate(const Certificate: TCertificate): Boolean;
  end;

procedure TMyValidator.SetValidationMode(AMode: TIAM4DSSLValidationMode);
begin
  FMode := AMode;
end;

function TMyValidator.GetValidationMode: TIAM4DSSLValidationMode;
begin
  Result := FMode;
end;

procedure TMyValidator.AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
begin
end;

procedure TMyValidator.ClearPinnedPublicKeys;
begin
end;

function TMyValidator.ValidateCertificate(const Certificate: TCertificate): Boolean;
begin
  Result := Certificate.Expiry > Now;
end;
```

After (3.1):

<!-- snippet ver=3.0 kind=decl ctx=security -->
```delphi
type
  TMyValidator = class(TInterfacedObject, IIAM4DSSLCertificateValidator)
  private
    FMode: TIAM4DSSLValidationMode;
  public
    procedure SetValidationMode(AMode: TIAM4DSSLValidationMode);
    function GetValidationMode: TIAM4DSSLValidationMode;
    procedure AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
    procedure ClearPinnedPublicKeys;
    function HasPinnedPublicKeys: Boolean;
    function ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
  end;

procedure TMyValidator.SetValidationMode(AMode: TIAM4DSSLValidationMode);
begin
  FMode := AMode;
end;

function TMyValidator.GetValidationMode: TIAM4DSSLValidationMode;
begin
  Result := FMode;
end;

procedure TMyValidator.AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
begin
end;

procedure TMyValidator.ClearPinnedPublicKeys;
begin
end;

function TMyValidator.HasPinnedPublicKeys: Boolean;
begin
  Result := False;
end;

function TMyValidator.ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
begin
  // In svmStrict the verdict of the platform must be kept
  Result := ((FMode <> svmStrict) or ASystemAccepted) and (Certificate.Expiry > Now);
end;
```

### 3.4 `SetOnCodeReceived` of the callback handlers

The callback now receives a third argument containing `kc_action_status` from the authorization response (used by Keycloak application-initiated actions). The method has moved to `TIAM4DRedirectCallbackHandlerBase`.

Before (2.1):

<!-- snippet ver=2.1 kind=decl uses=IAMClient4D.Callback.Handler.Local -->
```delphi
procedure HookCallback(AHandler: TIAM4DLocalCallbackHandler);
begin
  AHandler.SetOnCodeReceived(
    procedure(ACode, AState: string)
    begin
      // exchange the code
    end);
end;
```

After (3.1):

<!-- snippet ver=3.0 kind=decl uses=IAMClient4D.Callback.Handler.Local -->
```delphi
procedure HookCallback(AHandler: TIAM4DLocalCallbackHandler);
begin
  AHandler.SetOnCodeReceived(
    procedure(ACode, AState, AKeycloakActionStatus: string)
    begin
      // exchange the code; AKeycloakActionStatus is '' outside Keycloak actions
    end);
end;
```

---

## 4. Removed and deprecated

### 4.1 Removed

| Removed | Replacement |
|---|---|
| Unit `IAMClient4D.Common.TokenValidator` (`TIAM4DTokenValidator`, `IAM4D_DEFAULT_TOKEN_EXPIRATION_BUFFER_SECONDS`) | `IIAM4DTokenStorage.IsAccessTokenValid` / `IsRefreshTokenValid`, or the expiry fields of `TIAM4DTokens` (UTC) |
| `IAM4D_OAUTH2_CALLBACK_PORT_MIN` / `IAM4D_OAUTH2_CALLBACK_PORT_MAX` | None: these constants were unused. Use `WithCallbackPort` to specify a fixed port |
| `TValidatedTokenCacheEntry` | None: this was an internal type exposed publicly by mistake |
| `IEventWrapper` / `TEventWrapper` (Async.Core) | None: both have moved to the implementation section |
| `TAsyncOperationController<T>.SetResult` (protected) | `TrySetResult`, for subclasses |
| `TIAM4DCertificateRejectionReason.crrStrictModeBypass` | `crrSystemValidationFailed` (same ordinal) |

In 2.x, `TIAM4DTokenValidator` interpreted an expiry value of 0 as "never expires". Starting with 3.0, token storage validation treats an expiry value of 0 as expired.

Before (2.1):

<!-- snippet ver=2.1 kind=decl uses=IAMClient4D.Core,IAMClient4D.Common.TokenValidator -->
```delphi
function NeedsRefresh(const ATokens: TIAM4DTokens): Boolean;
begin
  Result := not TIAM4DTokenValidator.IsAccessTokenValid(ATokens, 30);
end;
```

After (3.1):

<!-- snippet ver=3.0 kind=decl uses=IAMClient4D.Core,System.DateUtils -->
```delphi
function NeedsRefresh(const ATokens: TIAM4DTokens): Boolean;
begin
  // AccessTokenExpiry is UTC; 0 means no token
  Result := (ATokens.AccessToken = '') or
    (ATokens.AccessTokenExpiry <= TDateTime.NowUTC + 30 / SecsPerDay);
end;
```

In most applications, neither approach is necessary. `GetAccessToken` automatically refreshes the token when it is about to expire, using the buffer configured with `WithTokenExpiryBuffer`.

### 4.2 Deprecated (warning W1000)

| Deprecated | Use instead |
|---|---|
| `TIAM4DJWTMiddleware` | `IAM4DJWTBundle` (section 9.1). The middleware does not protect Minimal API routes |
| `CONTEXT_KEY_STD_JSON`, `CONTEXT_KEY_KC_JSON` | `Context.JWT`, `Context.Keycloak`: the keys are no longer populated |
| `CACHE_KEY`, `KC_CACHE_KEY` | No replacement: these constants are no longer used |
| `EIAM4DAccessTokenExpiredException`, `EIAM4DInvalidAuthCodeException`, `EIAM4DPKCEValidationException`, `EIAM4DAuthorizationTimeoutException`, `EIAM4DEndpointsNotConfiguredException`, `EIAM4DUnknownRequiredActionException`, `EIAM4DTokenInvalidException`, `EIAM4DAuthorizationCancelledException` | These exceptions are no longer raised. Remove the corresponding `except` branches (see section 2.8 for login cancellation) |

---

## 5. Errors and exceptions

### 5.1 Refresh: `EIAM4DRefreshTokenExpiredException`

In 2.x, any refresh error caused the tokens to be cleared, and an `invalid_grant` response was reported as a generic `EIAM4DException` ("Token endpoint failed: 400"). Starting with 3.0, the library distinguishes between an expired session and a temporary failure:

- `invalid_grant` (the session has ended or the refresh token has expired or been revoked) raises `EIAM4DRefreshTokenExpiredException` and clears the tokens.
- Network errors, timeouts and 5xx responses leave the tokens intact. `IsAuthenticated` remains True, allowing a later call to retry the refresh.

Before (2.1):

<!-- snippet ver=2.1 kind=body ctx=client,ui -->
```delphi
try
  LClient.GetAccessToken;
except
  on E: EIAM4DException do
    ShowMessage('Please log in again'); // any error ended the session
end;
```

After (3.1):

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
try
  LClient.GetAccessToken;
except
  on E: EIAM4DRefreshTokenExpiredException do
    ShowMessage('Please log in again'); // session over, tokens cleared
  on E: EIAM4DNetworkUnreachableException do
    ShowMessage('Identity provider unreachable, retry later'); // tokens kept
end;
```

### 5.2 Network errors are library exceptions

The RTL exceptions `ENetHTTPClientException` and `ENetHTTPRequestException` are no longer propagated to callers. Instead, the library raises one of the following exceptions:

- `EIAM4DNetworkTimeoutException` (`ResponseTimeout` now applies to the entire request).
- `EIAM4DNetworkUnreachableException`.
- `EIAM4DSSLCertificateException`.

The HTTP retry helpers (`GetWithRetry`, `PostFormUrlEncodedWithRetry`) no longer retry timeouts or certificate errors. After the final attempt, they return the 429/5xx response rather than raising an exception.

Before (2.1):

<!-- snippet ver=2.1 kind=body ctx=client,ui -->
```delphi
try
  LClient.GetUserInfo;
except
  on E: ENetHTTPClientException do
    ShowMessage('Network error: ' + E.Message);
end;
```

After (3.1):

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
try
  LClient.LoadUser; // 3.1: reads the UserInfo endpoint (GetUserInfo is deprecated)
except
  on E: EIAM4DNetworkTimeoutException do
    ShowMessage('Timeout: ' + E.Message);
  on E: EIAM4DNetworkUnreachableException do
    ShowMessage('Network error: ' + E.Message);
end;
```

### 5.3 Hierarchy changes

The order of your `except` branches is important because several exception classes now inherit from different base classes:

| Class | 2.x ancestor | 3.0 ancestor |
|---|---|---|
| `EIAM4DUserNotFoundException`, `EIAM4DRoleNotFoundException`, `EIAM4DGroupNotFoundException` | `EIAM4DException` | `EIAM4DHTTPNotFoundException` |
| `EIAM4DUserAlreadyExistsException` | `EIAM4DException` | `EIAM4DHTTPConflictException` |
| `EIAM4DInsufficientPermissionsException` | `EIAM4DException` | `EIAM4DHTTPClientErrorException` |
| `EIAM4DStorageCryptoException` | `Exception` | `EIAM4DException` |

For example, placing `on E: EIAM4DHTTPClientErrorException` first also catches "not found", "already exists" and HTTP 403 errors. Similarly, an `on E: EIAM4DException` branch placed before the storage-specific handler also catches storage encryption errors.

Other exception changes:

- OAuth2 callback errors are now reported as `EIAM4DOAuth2CallbackException`, which is a sibling class of `EIAM4DCallbackHandlerException`.
- JWT errors are reported through specific subclasses of `EIAM4DSecurityValidationException`: `EIAM4DJWTIssuerMismatchException`, `EIAM4DJWTSignatureInvalidException`, `EIAM4DJWKSKeyNotFoundException` and `EIAM4DJWKSUnavailableException`.
- Exceptions re-raised by `WaitForResult` retain their `ErrorCode`, `Context` and `StatusCode` properties.
- `ErrorCode` now provides more specific information. An expired JWT, a JWT that is not yet valid or one with an incorrect audience reports `ecJWTExpired`, `ecJWTNotYetValid` or `ecJWTAudienceMismatch`, respectively, instead of `ecUnknown`. A rejected ID token retains the error code of the failed validation check and uses `ecTokenInvalid` only if no specific code is available. An incorrect `nonce` reports `ecNonceValidationFailed`. If your code checks `ErrorCode = ecTokenInvalid` to identify ID token validation failures, check for `EIAM4DSecurityValidationException` instead.
- If the discovery document cannot be read, the library raises `EIAM4DDiscoveryFailedException` (`ecDiscoveryFailed`), which still inherits from `EIAM4DException`.

---

## 6. Admin API

### 6.1 Typed HTTP errors, "not found" is 404

In 2.x, every HTTP status other than 200, 201 or 204 raised `EIAM4DInvalidConfigurationException`. Starting with 3.0, HTTP errors are mapped to specific exception classes:

| Status | Exception |
|---|---|
| 403 | `EIAM4DInsufficientPermissionsException` |
| 404 | `EIAM4DHTTPNotFoundException`, or its subclasses `EIAM4DUserNotFoundException`, `EIAM4DRoleNotFoundException`, `EIAM4DGroupNotFoundException` |
| 409 | `EIAM4DHTTPConflictException`, or `EIAM4DUserAlreadyExistsException` from `CreateUser` |
| other 4xx | `EIAM4DHTTPClientErrorException` |
| 5xx | `EIAM4DHTTPServerErrorException` |

Before (2.1):

<!-- snippet ver=2.1 kind=body ctx=umgr,ui -->
```delphi
try
  LUserManager.GetUserByUsername('john.doe');
except
  on E: EIAM4DUserNotFoundException do
    ShowMessage('No such user');
  on E: EIAM4DInvalidConfigurationException do
    ShowMessage('Keycloak error: ' + E.Message); // 403, 409, 500...
end;
```

After (3.1):

<!-- snippet ver=3.0 kind=body ctx=umgr,ui -->
```delphi
try
  LUserManager.GetUserByUsername('john.doe');
except
  on E: EIAM4DUserNotFoundException do
    ShowMessage('No such user');
  on E: EIAM4DInsufficientPermissionsException do
    ShowMessage('Missing realm-management roles');
  on E: EIAM4DHTTPServerErrorException do
    ShowMessage('Keycloak unavailable: ' + E.Message);
end;
```

Error messages include up to 500 characters of the response body. The complete response remains available in `ResponseBody`. Query strings are excluded from URLs in error messages.

### 6.2 `UpdateUser` replaces the profile

In 2.x, empty `Email`, `FirstName` and `LastName` fields were omitted from the request, making it impossible to clear them. An empty `RequiredActions` list was also omitted. Starting with 3.0, the record replaces the entire profile: empty fields clear the corresponding values in Keycloak, and `RequiredActions` is always included. The only exception is an empty `Username`, which is still omitted.

Before (2.1), updating a partial record:

<!-- snippet ver=2.1 kind=body ctx=umgr -->
```delphi
var LUser: TIAM4DUser;
LUser.ID := '5f2c0a5e-0000-0000-0000-000000000000';
LUser.Email := 'john.doe@example.com';
LUser.Enabled := True;
LUserManager.UpdateUser(LUser); // names and required actions left as they were
```

After (3.1), retrieve the existing record, modify it and then submit the update:

<!-- snippet ver=3.0 kind=body ctx=umgr -->
```delphi
var LUser := LUserManager.GetUser('5f2c0a5e-0000-0000-0000-000000000000');
LUser.Email := 'john.doe@example.com';
LUserManager.UpdateUser(LUser); // every field of LUser is sent
```

### 6.3 Other Admin API changes

- **Names are case-sensitive.** Role, client role and group names are compared exactly as they are in Keycloak. This affects `HasRole`, `HasClientRole`, `Assign*ByName`, group path lookups and `TIAM4DRoleLookupCache`. IDs remain case-insensitive. Roles are retrieved by name using `GET roles/{name}`.
- **`GetGroups` returns the whole tree, flattened.** In 2.x, only top-level groups were returned. To retain that behaviour, filter the results to groups whose `Path` contains a single `/`.
- **Validation before the request:**
  - Paging with `FirstResult` < 0 or `MaxResults` < 1 raises `EIAM4DInvalidConfigurationException`.
  - The `TemporaryPassword` passed to `CreateUser(s)` must contain between 8 and 4096 characters; otherwise, `EIAM4DInvalidUserDataException` is raised.
  - An empty path segment, or a segment containing only `.` or `..` (for example, `UnlockUser('')`), raises `EIAM4DInvalidConfigurationException`.
- **Duplicate emails:** `GetUserByEmail` and `TryGetUserByEmail` raise `EIAM4DInvalidUserDataException` if more than one user has the same email address. In 2.x, the first match was returned. In addition, these two methods and `IsUserLocked` failed to reach Keycloak in 2.x because a local variable shadowed the URL.
- **Username lookups** now accept any non-empty username of up to 255 characters, including `@` and `+`. Both characters are also accepted by `ValidateUsername`.
- **Other methods:**
  - `IsUserLocked` returns False only for a 404 response. Other errors are propagated as exceptions.
  - `RevokeUserSession(UserID, SessionID)` raises `EIAM4DHTTPNotFoundException` if the session does not belong to the specified user.
  - `AssignClientRolesToUser` validates every role and sends a single request per client.
- **Redirects and path encoding:** the library no longer follows redirects, so a 3xx response raises `EIAM4DInvalidConfigurationException`. Spaces in path segments are now encoded as `%20` instead of `+`, fixing lookups for roles with spaces in their names.
- **HTTP clients:** each manager maintains a pool of up to four HTTP clients.

---

## 7. Async.Core

### 7.1 `RunWithTimeout` ends with `EAsyncTimeoutException`

In 2.x, a timeout completed the operation in the Cancelled state (`EAsyncCancelException`). Starting with 3.0, a timeout completes the operation in the Faulted state with `EAsyncTimeoutException` and requests cancellation of the underlying task.

Before (2.1):

<!-- snippet ver=2.1 kind=body ctx=async,ui -->
```delphi
try
  TAsyncCore.RunWithTimeout<string>(
    function(const AOperation: IAsyncOperation): string
    begin
      Result := 'done';
    end, 5000).WaitForResult;
except
  on E: EAsyncCancelException do
    ShowMessage('Timed out or cancelled');
end;
```

After (3.1):

<!-- snippet ver=3.0 kind=body ctx=async,ui -->
```delphi
try
  TAsyncCore.RunWithTimeout<string>(
    function(const AOperation: IAsyncOperation): string
    begin
      Result := 'done';
    end, 5000).WaitForResult;
except
  on E: EAsyncTimeoutException do
    ShowMessage('Timed out');
  on E: EAsyncCancelException do
    ShowMessage('Cancelled');
end;
```

### 7.2 `dmQueue` is always queued

`dmQueue` now uses `TThread.ForceQueue`. When called from the main thread, the callback runs on the next iteration of the message loop rather than synchronously within the call. `TAsyncTaskCompletionSource` uses `dmQueue` by default.

**What to do:** if you are developing a console application or a service without a message loop, call `CheckSynchronize` or use the new `dmInline` dispatch mode. With `dmInline`, callbacks run directly on the thread that completes the operation:

<!-- snippet ver=3.0 kind=body ctx=client,ui uses=IAMClient4D.User -->
```delphi
LClient.LoadUserAsync
  .DispatchMode(TAsyncCallbackDispatchMode.dmInline) // no main thread needed
  .OnSuccess(
    procedure(const AUser: IIAM4DUser)
    begin
      if Assigned(AUser) then // nil without an id_token
        ShowMessage(AUser.Username.ValueOrDefault);
    end)
  .Run;
```

### 7.3 Other Async.Core changes

- **Callback exceptions:** an exception raised inside `OnSuccess`, `OnFinally` or `OnCancelled` no longer changes the operation's state. In 2.x, an exception in `OnSuccess` changed Completed to Faulted and invoked `OnError`. It is now passed to `TAsyncCore.OnUnhandledError`, if assigned, or to `ApplicationHandleException` on the main thread. If neither handler is available, the exception is discarded.
- **The exception in `OnError`** is the original exception object, with all its fields intact. Do not free it or retain a reference to it.
- **Combinators** (`ContinueWith`, `WhenAll`, `WhenAny`, `RunWithTimeout`) no longer depend on the main thread. Calling `Cancel` on the resulting operation completes it immediately.
- **`Delay` and `RunWithRetry`** use a shared timer rather than blocking a thread pool worker while waiting. Calling `Cancel` during the wait completes the operation immediately.
- **`RunWithRetry` arguments:** passing `AMaxRetries` < 0 immediately raises `EArgumentOutOfRangeException`. The new optional `AShouldRetry` parameter lets you specify which errors should be retried.
- **`OnCancelled`** now supports multiple handlers.

---

## 8. Data: dates, scope, logout

### 8.1 DMVC: dates in ISO 8601 UTC

In 2.x, `LoggedUser.CustomData['exp']`, `['iat']` and `['auth_time']` were formatted using `DateTimeToStr` and the server's locale. They are now represented as ISO 8601 timestamps in UTC. `LoggedSince` is also in UTC.

Before (2.1):

<!-- snippet ver=2.1 kind=body ctx=dmvc_ctx -->
```delphi
var LExpiry := StrToDateTime(Context.LoggedUser.CustomData['exp']); // server locale
```

After (3.1):

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx uses=System.DateUtils -->
```delphi
var LExpiry := ISO8601ToDate(Context.LoggedUser.CustomData['exp'], True); // UTC
```

The library uses `TDateTime.NowUTC` for all its clock readings. In 2.x, the calculation was one hour off during the repeated hour at the end of daylight saving time.

### 8.2 Granted scopes

The scopes returned in the token response are now retained and can be accessed through `TIAM4DTokens.Scope`, `GetGrantedScopes` and `HasGrantedScope`. The token serializer includes a `scope` field in its JSON representation. Existing 2.x JSON can still be loaded, with an empty `Scope` value.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
if not LClient.HasGrantedScope('offline_access') then
  ShowMessage('Keycloak did not grant offline_access');
```

### 8.3 Logout with a back-channel POST

- **The request:** when a refresh token is available, `Logout` sends a POST request to the `end_session_endpoint` with `client_id`, the client secret and `refresh_token`. In 2.x, it sent a server-side GET request with `id_token_hint`, and only supported this in the Authorization Code flow. A 200 or 204 response indicates that the session has been closed, while `invalid_grant` indicates that it was already closed. The GET request with `id_token_hint` is now used only when there is no refresh token.
- **Tokens and scopes:** `Logout` always clears the tokens, even if the request fails, and propagates the error. In 2.x, the configured scopes were also cleared, so the next login requested only `openid`. The configured scopes are now restored.
- **Browser logout:** `GenerateLogoutURL` is now public, allowing your application to end the browser's SSO session as well.

### 8.4 Discovery cache

Discovery documents are cached for one hour per process, with separate entries for each realm URL and SSL mode. Server-side changes take effect after the cache expires or when you explicitly call `TIAM4DDiscoveryCache.Clear`.

---

## 9. DMVCFramework

### 9.1 From the middleware to the filter bundle

`TIAM4DJWTMiddleware` continues to work, but is deprecated. Use the filter bundle instead, which also protects Minimal API routes.

Before (2.1):

<!-- snippet ver=2.1 kind=body ctx=dmvc_engine -->
```delphi
FEngine.AddMiddleware(TIAM4DJWTMiddleware.Create(
  'https://keycloak.example.com/realms/demo', // Issuer
  'demo_api'));                               // Audience
```

After (3.1):

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine -->
```delphi
// Before the controllers and before the Swagger filter
FEngine.Use(IAM4DJWTBundle(
  'https://keycloak.example.com/realms/demo', // Issuer
  'demo_api'));                               // Audience
```

### 9.2 Configuration errors at startup

- An empty `Issuer` or `TokenHeaderName` raises `EIAM4DInvalidConfigurationException` when the authenticator is created.
- The same exception is raised if `Audience` is empty while `AudienceValidationEnabled` is enabled. In 2.x, the server would start successfully but return HTTP 401 for every token.
- A `TIAM4DJWTMiddlewareConfig` initialised field by field, without calling `Create`, now receives the same defaults as `Create` through a managed record `Initialize` operator. In 2.x, the fields were zero-initialised, leaving audience validation disabled, clock skew at 0 and the header name empty.
- The default HTTP timeouts are now 10000 ms for connections and 15000 ms for responses (previously 30000/60000 ms in 2.x).
- `JWKS_URL`, `RolesClaimName` and `SubjectClaimName` are now respected. These settings were ignored in 2.x.

### 9.3 Requests that are no longer let through

- **OPTIONS** requests are now authenticated in the same way as other HTTP methods. Handle CORS preflight requests before the IAMClient4D filter.
- **Swagger paths:** GET requests with paths containing `swagger`, `openapi` or `api-docs` and ending in `.json` are no longer exempt from authentication. If a controller serves its own document, mark it with `[IAM4DPublic]`.
- **Invalid tokens with `AllowAnonymous`:** a request containing an invalid token now returns HTTP 401 with `invalid_token`. Only requests without a token are treated as anonymous.
- **ID tokens:** the payload's `typ` claim must be `Bearer` (as configured by `ExpectedTokenType`). Previously, a Keycloak ID token with a matching `aud` could pass validation. A token without `typ` is still accepted.

### 9.4 Roles, scopes and claims

- **Client roles:** `LoggedUser.Roles` contains only the client roles associated with `Audience` and `ExpectedAzp`. In 2.x, it included roles from every client listed in `resource_access`.
- **Case-sensitive comparisons:** role de-duplication, `HasRole`, `HasScope`, `HasGroup` and the DTOs' `amr` values are now case-sensitive.
- **`RequireAnyRole` / `RequireAllRoles`** now check `LoggedUser.Roles`. In 2.x, they read the `roles` claim, which Keycloak does not emit, causing these calls to always return HTTP 403.
- **`GetCustomClaim`** looks up a top-level key. For example, `'address.country'` is treated as a claim name rather than a JSON path. To access a nested value, read it from `Context.JWT` instead.
- **403 responses** now contain only the message "Insufficient permissions" and include a `WWW-Authenticate` header with `insufficient_scope`. The required roles are recorded in the log (`LogW`).
- **An unavailable identity provider** now results in HTTP 503 with `temporarily_unavailable` and `Retry-After`, rather than the HTTP 401 returned in 2.x.
- **The 401 message** for a rejected token is now "Invalid or expired JWT token".

Before (2.1), a nested claim could be accessed using a JSON path:

<!-- snippet ver=2.1 kind=body ctx=dmvc_ctx -->
```delphi
var LCountry := Context.GetCustomClaim('address.country', '');
```

After (3.1):

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx -->
```delphi
// 'address' is the claim name; the nested value is read from the JSON object
var LCountry := '';
var LAddress := Context.GetCustomClaim('address', '');
if LAddress <> '' then
begin
  var LJSON := TJSONObject.ParseJSONValue(LAddress);
  try
    if LJSON is TJSONObject then
      LCountry := TJSONObject(LJSON).GetValue<string>('country', '');
  finally
    LJSON.Free;
  end;
end;
```

### 9.5 `at+jwt` tokens

The `typ` header of an access token can now be either `JWT` or `at+jwt` (RFC 9068, Keycloak client option "Use 'at+jwt' as access token header type"). If you want to retain the 2.x behaviour and accept only `JWT`, configure the filter as follows:

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine -->
```delphi
var LConfig := TIAM4DJWTMiddlewareConfig.Create(
  'https://keycloak.example.com/realms/demo', 'demo_api', '');
LConfig.AllowedHeaderTypes := ['JWT']; // 2.x behaviour
FEngine.Use(IAM4DJWTBundle(LConfig));
```

### 9.6 Context keys

The library no longer populates `CONTEXT_KEY_STD_JSON` and `CONTEXT_KEY_KC_JSON`. Use `Context.JWT` and `Context.Keycloak` instead. `JWT_Auth_Status` is now always set and can contain `invalid_token` or `unavailable` in addition to `authenticated` and `not_authenticated`.

---

## 10. What you gain

- **Stricter security:** full ID token validation, RFC 9207 `iss` validation, support for ES256/384/512 with TMS and TaurusTLS, enforced public key pinning, restrictions on plain HTTP, disabled redirects and safer JWKS rotation.
- **New login options:** TaurusTLS/OpenSSL support; Android, iOS and macOS support with app redirects and `ASWebAuthenticationSession`; `127.0.0.1` loopback redirects (RFC 8252); per-request authorization options, Keycloak application-initiated actions, token revocation and logout URL generation.
- **Admin API:** identity provider management (Entra ID, Google, Facebook, SPID and CIE), federated identity management, typed exceptions and HTTP connection pooling.
- **DMVCFramework 3.5:** support for filter bundles, Minimal API and OpenAPI 3, claims transformation and HTTP 503 responses when the identity provider is unavailable.
- **Async.Core:** operations that do not depend on the main thread, a `dmInline` dispatch mode, non-blocking timer-based waits and preservation of exception details.
- **3.1:** a unified representation of the authenticated user (`IIAM4DUser`, accessible through `GetUser` on the client and `Context.IAMUser` in DMVC), `TIAM4DUserInfoClient` for access tokens received from another process, support for access tokens without personal data (DMVC and `TIAM4DUserInfoClient` read the missing user information from UserInfo), `RevokeUserConsent`, customisable callback page text, response size limits and the option to give the library a thread pool of your own, for use in a DLL (`TAsyncCore.ThreadPool`).

See the [README](../README.md) for more details.

---

## 11. From 3.0 to 3.1

This chapter covers the changes introduced in 3.1 that may affect existing 3.0 applications. For a complete list, see the [CHANGELOG](../CHANGELOG.md#310---2026-12-12).

### 11.1 Requirements and search path

- DMVCFramework 3.5.0, the final release (`3.5.0-silicon`), or later is required. Version 3.0 also accepted 3.5.0-silicon-rc10.
- TMS Cryptography Pack 1.5.1 or later is required when using `IAM4D_TMS`.
- TaurusTLS 1.1.0.61 or later is required when using `IAM4D_TAURUSTLS`. It is no longer a submodule of the repository: use your own copy and add its `Source` folder to the search path.
- The DMVC units have moved from `src\DMVCMiddleware` to `src\DMVC`. Their unit names remain unchanged.
- `src\Lib\DelphiCSPRNG` has been removed. Random bytes are now obtained directly from the operating system.

**What to do:** update your project search paths by replacing `src\DMVCMiddleware` with `src\DMVC` and removing `src\Lib\DelphiCSPRNG\src`.

### 11.2 The login loads the user

The login process now loads the authenticated user's information before storing the tokens. By default (`ulmAlwaysUserInfo`), the library makes one request to the UserInfo endpoint and merges the response into the ID token claims, with UserInfo values taking precedence. With `ulmAuto`, UserInfo is called only if the ID token is missing a required property (username, given name and family name by default) or a required claim. With `ulmTokenOnly`, no UserInfo request is made.

If the UserInfo request fails, the login fails as well. The new tokens are not stored, the Keycloak session opened by the login is ended, and any previous session is preserved.

UserInfo errors are mapped to specific exception types during login and when calling `LoadUser` or `GetUserInfo`:

- 401: `EIAM4DSessionEndedException`, which inherits from `EIAM4DRefreshTokenExpiredException`. Existing handlers for the latter will also catch it. `LoadUser` and `GetUserInfo` first retry once with a refreshed access token, then clear the stored session if the retry fails with 401.
- Other 4xx responses: `EIAM4DHTTPClientErrorException`.
- 5xx and 429 responses: `EIAM4DHTTPServerErrorException`, with the `RetryAfterSeconds` property.

Before (3.0), user information was read directly from the ID token:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      ShowMessage('Logged in as ' + LClient.GetIDTokenClaims.PreferredUsername);
    end)
  .Run;
```

After (3.1), use the user object populated during login:

<!-- snippet ver=3.0 kind=body ctx=client,ui uses=IAMClient4D.User -->
```delphi
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      var LUser := LClient.GetUser; // no network: loaded by the login
      if Assigned(LUser) then
        ShowMessage('Logged in as ' + LUser.Username.ValueOrDefault(LUser.Sub));
    end)
  .Run;
```

To retain the 3.0 login behaviour without making a UserInfo request:

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.User -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('https://keycloak.example.com', 'demo', 'demo_public')
  .WithUserLoadMode(ulmTokenOnly) // the user from the id_token alone
  .Build;
```

**What to do:** retrieve user information with `GetUser` and use `LoadUser` when you need to reload it from UserInfo. If you want to avoid unnecessary UserInfo requests during login, use `ulmAuto`. If login must not depend on UserInfo at all, use `ulmTokenOnly`.

### 11.3 DMVC: `LoggedUser.UserName` is always the username

In 3.0, `LoggedUser.UserName` contained `preferred_username`, falling back to the email address and then to the subject. In 3.1, it always contains the username claim configured in `User.ClaimMap` (`preferred_username` by default).

If the access token does not contain this claim, the library retrieves user information from UserInfo after authorization for a protected action, even in `ulmTokenOnly` mode, and populates `UserName` from the result. If UserInfo does not contain a username either, the action returns HTTP 403 with `insufficient_scope` and logs a warning identifying the missing claim.

Before (3.0), `UserName` could contain an email address or a subject identifier:

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx -->
```delphi
var LKey := Context.LoggedUser.UserName; // username, e-mail or subject
```

After (3.1), access each value through its corresponding property:

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx uses=IAMClient4D.User -->
```delphi
var LUser := Context.IAMUser;
var LEmail := LUser.Email.ValueOrDefault; // '' when absent
var LSubject := LUser.Sub;
```

**What to do:**

- If your code previously obtained the email address or subject from `UserName`, use `Context.IAMUser.Email` and `Context.IAMUser.Sub` instead (or `LoggedUser.CustomData['email']` and `['sub']`).
- For machine-to-machine tokens without a username (for example, from identity providers that do not include `preferred_username`), map the username to an available claim, populate `LoggedUser.UserName` in a claims transformer, or enable `Config.User.UsernameFallbackToSubject`. With this fallback, `UserName` is prefixed with `sub:` followed by the subject, or `client:` followed by `azp` if the subject is unavailable.
- An empty list of required roles no longer grants access to a protected action. `Context.RequireAllRoles([])` now returns HTTP 403, just like `RequireAnyRole([])`, and `HasAllRoles([])` returns `False`.

### 11.4 Login flow

- `Logout`, `RevokeTokens` and session cleanup following a rejected refresh or UserInfo request no longer cancel an ongoing login. Its callback can still complete the flow. To cancel the login explicitly, call `CancelAuthorizationFlow`.
- `CompleteAuthorizationFlow` and `CompleteAuthorizationFlowAsync` are intended exclusively for external callback mode (`cbmExternal`). They raise `EIAM4DException` when used with a local callback server or app redirect, where the callback itself completes the login initiated by `StartAuthorizationFlowAsync`.
- In external callback mode, call `InitializeAuthorizationFlow` before every login that uses `GenerateAuthURL`. Once a flow has completed, failed or been cancelled, `GenerateAuthURL` raises `EIAM4DException` with the message "not initialized". In 3.0, it returned a URL containing the state of the previous flow, which could no longer be completed by a callback.
- The local callback server displays its page before exchanging the authorization code. The default title is therefore now "Return to the application" rather than "Authorization Successful". Use `WithCallbackPages` to customise the page text.

Before (3.0), displaying the login link again after a failed login:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
ShowMessage(LClient.GenerateAuthURL);
```

After (3.1):

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient.InitializeAuthorizationFlow; // before every login, also after a failed one
ShowMessage(LClient.GenerateAuthURL);
```

### 11.5 Interfaces: implementers only

As with 3.0 ([3.1](#31-new-methods-implementers-only)), existing callers continue to compile without changes. However, if you have your own implementations of the following interfaces, you will need to update them:

| Interface | Change |
|---|---|
| `IIAM4DClient` | new `GetUser`, `LoadUser`, `LoadUserAsync`, property `User` |
| `IIAM4DClientConfigBuilder` | new `WithUserLoadMode`, `WithUserClaim`, `WithUserClaimMap`, `WithUserRequiredProperties`, `WithUserRequiredClaims`, `WithUserOptions`, `WithSSLValidator`, `WithConnectionTimeout`, `WithResponseTimeout`, `WithCallbackPages` |
| `IIAM4DUserManager`, `IIAM4DUserManagerAsync` | new `RevokeUserConsent`, `RevokeUserConsentAsync` |
| `IIAM4DHttpCallbackServer` | new `SetPageTexts` (`PageTexts` is writable) |
| `IIAM4DCallbackHandler` | `SetOnAuthorizationComplete` and `SetOnAuthorizationError` have been removed, along with the protected `NotifyAuthorizationComplete` and `NotifyAuthorizationError` methods of `TIAM4DCallbackHandlerBase` |
| `IIAM4DTokenStorage` | If `SaveTokens` raises an exception, the previously stored tokens must remain unchanged. The client relies on this guarantee to preserve the previous session |
| `IIAM4DSSLCertificateValidator` | Custom validators must apply `SetValidationMode` and return the active mode from `GetValidationMode`. Sharing one `TIAM4DSSLCertificateValidator` between configurations with different validation modes is no longer allowed |

### 11.6 Stricter checks

These changes do not require code modifications if your application and server are already configured correctly:

- **Plain HTTP:** constructing an Admin API client with a plain HTTP base URL pointing to a non-loopback host raises `EIAM4DInvalidConfigurationException`. For test environments, pass `AAllowInsecureHTTP`, or create the manager from a `TIAM4DKeycloakClient` configured with `WithAllowInsecureHTTP` when targeting the host of its `BaseURL` or issuer. A realm on a loopback address that publishes plain HTTP endpoints on another host also requires `WithAllowInsecureHTTP`.
- **JWT and JWKS:** duplicate member names in a JWT header or payload are rejected. RSA keys must declare `kty` as `RSA`, and every key parameter must use canonical base64url encoding. If a token's signing key is unusable, the library now raises `EIAM4DJWKSKeyNotFoundException` rather than `EIAM4DJWTSignatureInvalidException`.
- **Claims:** claim values are now interpreted consistently throughout the library. `null` is treated as absent, `1` is no longer interpreted as true, and NumericDate claims (`exp`, `iat`, `auth_time`, etc.) must be JSON numbers. DMVC's `GetCustomClaim` returns objects and arrays as compact JSON.
- **`prompt`:** `WithPrompt` and `WithAuthRequestOptions` accept only the space-separated values `none`, `login`, `consent`, `select_account` and `create`. The value `none` must be used on its own. Invalid values raise `EArgumentException`.
- **Response size:** responses exceeding 1 MiB (token, UserInfo, revocation and end session endpoints, discovery and JWKS) or 16 MiB (Admin API) are rejected. Depending on the component, the library raises `EIAM4DResponseTooLargeException`, `EIAM4DJWKSUnavailableException` (JWKS provider) or `EIAM4DDiscoveryFailedException` (Keycloak client discovery).
- **Logout:** if neither a refresh token nor an ID token is available, `Logout` raises `EIAM4DException`.
- **Validation messages:** `TIAM4DUserHelper.IsValid` now returns the messages produced by `TIAM4DUserManagementValidator` (for example, `Username cannot be empty`).

### 11.7 LockBox3 storage provider

The LockBox3 provider now uses standard AES-256-CBC with a new encrypted frame format. Frames generated by earlier versions are no longer supported. The AES token storage holds its frames only in memory, so signing in again after the update is sufficient. If your application has saved encrypted frames elsewhere, you will need to encrypt them again.

### 11.8 Deprecated in 3.1

| Deprecated | Use instead |
|---|---|
| `GetUserInfo` / `GetUserInfoAsync`, `TIAM4DUserInfo`, the personal information fields of `TIAM4DIDTokenClaims` (`PreferredUsername`, `Email`, `Name`) and of `Context.JWT` | `GetUser` / `LoadUser`, `Context.IAMUser`. Deprecation is currently documented only: a compiler directive will be added in a later minor release, with removal planned for a major release |
| `TIAM4DClientConfig.Create`, `CreateForAuthorizationCode`, `CreateForClientCredentials`, `CreateForPassword` (W1000, scheduled for removal in 4.0.0) | Use the builder: `TIAM4DClientConfigBuilder.New.ForAuthorizationCode`, `ForClientCredentials` or `ForPassword`, followed by `Config` to obtain the record |
| Builder `WithTimeouts` (W1000, scheduled for removal in 4.0.0) | `WithConnectionTimeout` and `WithResponseTimeout` |
| `cpCustom`, `scpCustom` (the factories raise `EArgumentException`; scheduled for removal in 4.0.0) | Pass the provider instance directly: use `TIAM4DJWTValidatorFactory.CreateValidator` with an `IIAM4DCryptoProvider`, or `TIAM4DAESMemoryTokenStorageRawKey32.Create` with an `IIAM4DStorageCryptoProvider` |
| `TIAM4DJWTMiddleware` (deprecated since 3.0.0, scheduled for removal in 4.0.0) | `IAM4DJWTBundle` |

The symbols deprecated in 3.0.0 are also scheduled for removal in 4.0.0. These include the exception classes that are no longer raised and the DMVC constants `CONTEXT_KEY_STD_JSON`, `CONTEXT_KEY_KC_JSON`, `CACHE_KEY` and `KC_CACHE_KEY`.

---

## 12. Checklist

If you are upgrading from 2.x, review all the items below. Items 11 to 16 apply to every migration to 3.1, including upgrades from 3.0.

1. Verify the minimum supported versions: DMVCFramework 3.5.0, Delphi 12 and Keycloak 25. For Keycloak 26.8.2 or later, add `kc-admin-api` to the Admin API client.
2. Use final `https` URLs that do not redirect, and verify that the configured issuer matches the discovery document's `issuer`. Use `WithAllowInsecureHTTP` only in test environments.
3. Keep the client and Keycloak clocks synchronised (ID token validation allows five minutes of clock skew), and make sure the client can reach the JWKS endpoint.
4. In external callback mode, pass `iss` to `CompleteAuthorizationFlow`.
5. Handle login cancellation in `OnFinally`, not `OnError`.
6. Review your `except` blocks for `EIAM4DRefreshTokenExpiredException`, `EIAM4DNetwork*`, the typed Admin API exceptions and changes to exception inheritance.
7. Pass a complete record to `UpdateUser` (read, modify, update), use the exact case of role and group names, and account for the fact that `GetGroups` now returns the entire group tree.
8. Replace `TIAM4DTokenValidator` and remove references to deprecated exceptions and context keys.
9. In Async.Core, handle `EAsyncTimeoutException`. In applications without a message loop, use `dmInline` or call `CheckSynchronize`.
10. For DMVC, configure `IAM4DJWTBundle` with an `Audience`, handle CORS preflight before the filter, mark public documents with `[IAM4DPublic]` and parse timestamps in `CustomData` as ISO 8601 UTC.
11. Replace `src\DMVCMiddleware` with `src\DMVC` in the search path and remove `src\Lib\DelphiCSPRNG\src`. Use the final DMVCFramework 3.5.0 release or later and, where applicable, TMS 1.5.1 or later or TaurusTLS 1.1.0.61 or later.
12. Ensure that the UserInfo endpoint is reachable, or configure `WithUserLoadMode(ulmAuto)` / `ulmTokenOnly` as appropriate. Retrieve user information with `GetUser` and handle `EIAM4DSessionEndedException`.
13. For DMVC, retrieve the email address and subject from `Context.IAMUser`, not `LoggedUser.UserName`. Provide a username for machine-to-machine tokens using a claim map, claims transformer or `UsernameFallbackToSubject`, and avoid empty role lists.
14. In external callback mode, call `InitializeAuthorizationFlow` before every `GenerateAuthURL`. Use `CompleteAuthorizationFlow` only in this mode, and call `CancelAuthorizationFlow` to cancel an ongoing login.
15. Update any custom implementations of the interfaces listed in section 11.5.
16. Replace deprecated calls and values: `GetUserInfo`, `TIAM4DClientConfig.Create*`, `WithTimeouts` and `cpCustom` / `scpCustom`.
