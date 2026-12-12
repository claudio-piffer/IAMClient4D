# Client core reference

**English** | [Italiano](Core.it.md)

This reference covers the OAuth 2.0 and OpenID Connect client in IAMClient4D 3.1, from `IIAM4DClient` and its Keycloak implementation to client configuration, the configuration builder, login flows and callback handling. It also describes `TIAM4DAuthorizedHTTPClient`, the underlying HTTP layer, common application utilities, and the exception hierarchy and error codes.

For JWT validation, JWKS and TLS, see [Security.md](Security.md). Token storage is covered in [Storage.md](Storage.md), the Keycloak Admin API in [AdminAPI.md](AdminAPI.md), identity providers in [IdentityBrokering.md](IdentityBrokering.md), and promises and dispatch modes in [AsyncCore.md](AsyncCore.md). If you are upgrading from 2.x, see [MIGRATION_3.1.md](../MIGRATION_3.1.md).

The examples throughout this document use the sample Keycloak environment described in [Docker/README.md](../../Docker/README.md), with `http://localhost:18180/auth` as the base URL and `iamclient4d` as the realm.

## Contents

1. [Units](#1-units)
2. [Creating a client](#2-creating-a-client)
3. [TIAM4DClientConfig](#3-tiam4dclientconfig)
4. [Login flows](#4-login-flows)
5. [Authorization request options](#5-authorization-request-options)
6. [IIAM4DClient](#6-iiam4dclient)
7. [Tokens, claims and user info](#7-tokens-claims-and-user-info)
8. [Ending a session](#8-ending-a-session)
9. [Callback handling](#9-callback-handling)
10. [TIAM4DAuthorizedHTTPClient](#10-tiam4dauthorizedhttpclient)
11. [HTTP layer and discovery](#11-http-layer-and-discovery)
12. [Common utilities](#12-common-utilities)
13. [Exceptions and error codes](#13-exceptions-and-error-codes)

## 1. Units

| Unit | Content |
|------|---------|
| `IAMClient4D.Core` | `IIAM4DClient`, `TIAM4DClientConfig`, `TIAM4DAuthRequestOptions`, `TIAM4DTokens`, `TIAM4DIDTokenClaims`, `TIAM4DUserInfo`, `TIAM4DWellKnownEndpoints`, `TIAM4DHTTPClientFactory`, `TIAM4DHTTPClientConfig`, the enumerations and the `IAM4D_PROMPT_*`, `IAM4D_MAX_AGE_*`, `IAM4D_KC_ACTION_*` constants |
| `IAMClient4D.User` | `IIAM4DUser`, `TIAM4DUserOptions`, `TIAM4DUserClaimMap`, `TIAM4DClaimRef`, `TIAM4DOptional<T>`, `TIAM4DUserAddress`, `TIAM4DUserFactory`, `TIAM4DUserInfoResponse`, `TIAM4DUserLoadMode`, `TIAM4DUserSource`, `TIAM4DUserProperty` |
| `IAMClient4D.UserInfo` | `TIAM4DUserInfoClient` (`IIAM4DUserInfoClient`): retrieves the user associated with an access token received from a client. See section [7.8](#78-user-of-an-access-token-received-from-a-client) |
| `IAMClient4D.Config.Builder` | `TIAM4DClientConfigBuilder` (`IIAM4DClientConfigBuilder`) |
| `IAMClient4D.Keycloak` | `TIAM4DKeycloakClient`, the implementation of `IIAM4DClient` |
| `IAMClient4D.Keycloak.Setup`, `.IDToken`, `.HTTP`, `.Session`, `.AuthURL` | internal to `TIAM4DKeycloakClient`; not public API |
| `IAMClient4D.AuthorizedHTTP` | `TIAM4DAuthorizedHTTPClient` |
| `IAMClient4D.Callback.Handler`, `.Local`, `.External`, `.AppRedirect` | callback handlers; `TIAM4DAppRedirect` (entry point of the mobile redirect) |
| `IAMClient4D.Server.Callback.Core`, `.IndyHttpServer` | the local HTTP callback server (Indy) |
| `IAMClient4D.Common.OAuth2URLParser` | `TIAM4DOAuth2URLParser`, `TIAM4DOAuth2CallbackResult` |
| `IAMClient4D.Common.PlatformUtils` | `TIAM4DPlatformUtils` (`OpenURL`, `OpenURLHandler`) |
| `IAMClient4D.Common.Constants` | protocol and Keycloak constants, `IAM4D_VERSION*`, `IAM4D_ACR_*`, `IAM4D_AMR_*` |
| `IAMClient4D.Discovery.Cache` | `TIAM4DDiscoveryCache` |
| `IAMClient4D.Common.UnitGate` | `TIAM4DUnitGate`: controls access to a unit's global objects and closes during unit finalization (used by library units with global state) |
| `IAMClient4D.Exceptions` | `EIAM4DException`, its descendants, `TIAM4DErrorCode` |
| `src/FMX/IAMClient4D.FMX.AppRedirect` | `TIAM4DAppRedirectListener` (FMX, Android and iOS) |

## 2. Creating a client

### TIAM4DClientConfigBuilder

Defined in `IAMClient4D.Config.Builder`, `TIAM4DClientConfigBuilder.New` returns an `IIAM4DClientConfigBuilder`. Start by selecting a grant type with `ForAuthorizationCode`, `ForClientCredentials` or `ForPassword`, then chain the relevant `With*` methods and finish with `Build` or `BuildAsync`.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
  .WithScopes(['openid', 'profile', 'email'])
  .BuildAsync
  .OnSuccess(
    procedure(const AClient: IIAM4DClient)
    begin
      LClient := AClient;
      ShowMessage('Discovery done: ' + LClient.Issuer);
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      ShowMessage('Configuration failed: ' + AException.Message);
    end)
  .Run;
```

The builder supports the following grant types:

| Method | Grant | Notes |
|--------|-------|-------|
| `ForAuthorizationCode(BaseURL, Realm, ClientID, ClientSecret = '')` | Authorization Code with PKCE | Empty secret: public client (recommended for desktop and mobile apps) |
| `ForClientCredentials(BaseURL, Realm, ClientID, ClientSecret)` | Client Credentials | Empty secret: `EArgumentException` |
| `ForPassword(BaseURL, Realm, ClientID, ClientSecret = '')` | Resource Owner Password Credentials | The Keycloak client needs "Direct access grants" |

`BaseURL` is the Keycloak URL without the `/realms/...` suffix. The client retrieves the discovery document from `BaseURL/realms/Realm/.well-known/openid-configuration`. If `BaseURL`, `Realm` or `ClientID` is empty, the builder raises `EArgumentException`. Calling a `For*` method again starts a new configuration and resets the callback mode to the local server, while retaining the storage and pinned keys.

The following options are available. Methods marked *AC* apply only to Authorization Code clients and raise `EInvalidOpException` when used with Client Credentials or password clients. All methods except the storage options, `WithPinnedPublicKeys` and `WithSSLValidator` require a preceding `For*` call; otherwise they raise `EArgumentException`.

| Method | Default | Effect |
|--------|---------|--------|
| `WithScopes(Scopes)` | none | Scopes requested at login (in the authorization URL for Authorization Code, in the token request for the other grants). Authorization Code and password grants automatically include `openid`; Client Credentials sends `scope` only when explicitly configured |
| `WithExternalCallback(URL)` *AC* | | Selects callback mode `cbmExternal` for web applications, using `URL` as the redirect URI. An empty URL raises `EArgumentException`; a non-HTTP(S) URL raises `EIAM4DCallbackHandlerException` at `Build` |
| `WithAppRedirect(URI)` *AC* | | Selects callback mode `cbmAppRedirect` for mobile applications, using a private-use URI scheme such as `com.example.app:/oauth2callback`. An invalid URI (section [9.3](#93-app-redirect-mobile)) raises `EArgumentException` |
| `WithStrictSSL` | yes | Certificates validated by the platform |
| `WithAllowSelfSignedSSL` | | Self-signed certificates accepted (tests): see [Security.md](Security.md) |
| `WithPinnedPublicKeys(Hashes)` | none | Public key pinning on every request of the client, JWKS included, in both SSL modes. `Build` raises `ENotSupportedException` on Linux. Hash format: [Security.md](Security.md) |
| `WithSSLValidator(Validator)` | client-owned validator | Supplies the certificate validator (`IIAM4DSSLCertificateValidator`) for all client requests. For example, an `OnCertificateValidation` handler can observe the discovery request made by `Build`, or the validator can be shared with other components using the same SSL mode. The client sets its validation mode and adds the keys configured through `WithPinnedPublicKeys`. Discovery documents and keys are always fetched through the supplied validator rather than retrieved from caches shared with other clients. In `svmStrict` without pins, `THTTPClient` relies on platform validation alone and does not invoke the validator (except on Android). A nil validator raises `EArgumentNilException`; a validator held by another component in a different mode raises `EIAM4DInvalidConfigurationException` at `Build` |
| `WithConnectionTimeout(Ms)` | 30000 | Name resolution and connection, section [11.2](#112-timeouts). 0 or less: `EArgumentOutOfRangeException` |
| `WithResponseTimeout(Ms)` | 60000 | The whole request, section [11.2](#112-timeouts). 0 or less: `EArgumentOutOfRangeException` |
| `WithTimeouts(ConnectionMs, ResponseMs)` | | Deprecated because its two `Integer` arguments can be accidentally swapped. Scheduled for removal in 4.0.0; use the two methods above instead. Both values are validated before either is assigned |
| `WithTokenExpiryBuffer(Seconds)` | 120 | Treats access and refresh tokens as expired this many seconds before their actual expiry, capped at half the token lifetime. A token whose lifetime is less than twice the buffer is therefore usable for the first half of its lifetime. Negative values raise `EArgumentOutOfRangeException`. Applies to the AES storage created by the builder, not to custom storage |
| `WithAcrValues(Values)` *AC* | none | `acr_values` of every login |
| `WithIdentityProvider(Alias)` *AC* | none | `kc_idp_hint` of every login: Keycloak redirects straight to that identity provider ([IdentityBrokering.md](IdentityBrokering.md)) |
| `WithPrompt(Prompt)` *AC* | none | Sets `prompt` for every login, for example `IAM4D_PROMPT_LOGIN`. Accepts the space-separated values `none`, `login`, `consent`, `select_account` and `create`. The value `none` must appear on its own; `create` may be combined with the others (see `IAM4D_PROMPT_CREATE`). Other values raise `EArgumentException` |
| `WithMaxAge(Seconds)` *AC* | not sent | `max_age` of every login; 0 forces a new authentication. The `auth_time` of the id_token is checked against it. Negative: `EArgumentOutOfRangeException` |
| `WithKeycloakAction(Action)` *AC* | none | `kc_action` of every login, e.g. `IAM4D_KC_ACTION_UPDATE_PASSWORD`; outcome in `KeycloakActionStatus` |
| `WithCallbackPort(Port)` *AC* | 0 | Port of the local callback server; 0: free port chosen by the system. Outside 0..65535: `EArgumentOutOfRangeException` |
| `WithAppActivation(Value)` *AC* | `aaNone` | Controls application activation when the browser reaches the local callback server: `aaFlash` flashes the taskbar button, while `aaForeground` brings the window to the foreground. Windows only |
| `WithLoopbackRedirectHost(Value)` *AC* | `lrhLocalhost` | Selects the host in the local redirect URI: `http://localhost:port/...` or, with `lrhLoopbackIP`, `http://127.0.0.1:port/...` (RFC 8252 8.3). The redirect URIs registered in Keycloak must use the corresponding host |
| `WithCallbackPages(Pages)` *AC* | default texts | Customises the titles and messages of the local callback server's accepted-callback and error pages (`TIAM4DCallbackPages`, unit `IAMClient4D.Server.Callback.Core`). See section [9.2](#92-local-callback-server-desktop) |
| `WithAllowInsecureHTTP(Value = True)` | False | Accepts `http://` to a host other than the loopback for `BaseURL` and the external redirect URL. Test environments only |
| `WithUserLoadMode(Mode)` | `ulmAlwaysUserInfo` | Controls how user information is retrieved during login. See section [7.4](#74-the-user-iiam4duser) |
| `WithUserClaim(Property, Claim)` | OpenID Connect names | Maps a standard user property to a claim, for example `WithUserClaim(upUsername, 'upn')`; `''` disables the property |
| `WithUserClaimMap(Map)` | `TIAM4DUserClaimMap.Default` | The whole claim map |
| `WithUserRequiredProperties(Properties)` | `[upUsername, upGivenName, upFamilyName]` | Specifies the properties whose claims must be present in the ID token for `ulmAuto` to use it without a UserInfo request. With `[]`, at least one personal claim is required |
| `WithUserRequiredClaims(Claims)` | none | Specifies additional claims that must be present in the ID token for `ulmAuto` to use it, for example `['fiscal_code']` in an application integrated with SPID |
| `WithUserOptions(Options)` | `TIAM4DUserOptions.Default` | Load mode, claim map, required properties and claims together |
| `WithIAMClient4DAESStorage` | yes | AES-256 in-memory token storage, random 32-byte key |
| `WithIAMClient4DAESStorage(Key32, AAD = nil)` | | Uses the same storage with the supplied key (a key other than 32 bytes raises `EArgumentException`). Empty AAD defaults to `IAMClient4D/v1`. See [Storage.md](Storage.md) |
| `WithCustomStorage(Storage)` | | Uses a custom implementation of `IIAM4DTokenStorage` (nil raises `EArgumentNilException`) |

Once the configuration is ready, use one of the following methods:

| Method | Effect |
|--------|--------|
| `Build: IIAM4DClient` | Creates the client and performs discovery on the calling thread. If called on the main thread, the UI waits until discovery finishes |
| `BuildAsync: IAsyncPromise<IIAM4DClient>` | Performs the same work in a background task; `OnSuccess` receives the configured client |
| `Config: TIAM4DClientConfig` | Returns the configuration assembled so far, for use with `TIAM4DKeycloakClient.Configure` or `TIAM4DHTTPClientFactory.CreateHTTPClient`. Does not perform the validation that `Build` does, and does not include the callback mode, storage, pinned keys or validator |

Both build methods validate the builder configuration before creating the client. A missing `For*` call raises `EArgumentException`, while an external or app redirect mode without its URL raises `EInvalidOpException`.

The subsequent client configuration can raise the following exceptions:

- `EIAM4DInvalidConfigurationException` if plain HTTP is used outside the loopback interface without `WithAllowInsecureHTTP`, if the discovery document for an `https://` realm advertises an `http://` endpoint, or if the discovery document for any realm advertises a non-loopback HTTP endpoint without `WithAllowInsecureHTTP`.
- `EIAM4DNetworkTimeoutException`, `EIAM4DNetworkUnreachableException` or `EIAM4DSSLCertificateException` if a network or TLS error occurs during discovery.
- `EIAM4DDiscoveryFailedException` (`ecDiscoveryFailed`, message `OIDC discovery failed for <URL>: ...`) if the discovery response has a status other than 200/201 or does not contain JSON.

Both `Build` and `BuildAsync` wait until discovery finishes, subject to the timeouts applied to the request itself.

The builder is not thread-safe; use a separate instance per thread. Its destructor wipes the storage key and AAD.

### Without the builder

`TIAM4DKeycloakClient` (unit `IAMClient4D.Keycloak`):

| Member | Effect |
|--------|--------|
| `Create(CallbackMode = cbmLocalServer, Storage = nil, SSLValidator = nil)` | If storage is nil, creates AES storage with a random key and a 120 s expiry buffer. If the validator is nil, creates a client-owned validator; otherwise the supplied validator behaves as described under `WithSSLValidator`. The client holds the validation mode selected by its first configuration and releases it if a configuration fails |
| `ConfigureAsync(Config)` | Interface method: configuration and discovery in a task |
| `Configure(Config)` | The same on the calling thread |
| `SSLValidator` | Exposes the client's certificate validator for events and diagnostics, including a validator supplied to `Create` ([Security.md](Security.md)). Changes to its pins, including changes made by another component sharing it, take effect on the next client request. If the client owns a validator that initially had no pins, ID token keys continue to come from the shared provider until the next configuration. Use the client's `AddPinnedPublicKeys` and `ClearPinnedPublicKeys` methods to change the pins and recreate the ID token validator. The client holds the configured SSL mode throughout its lifetime: another component cannot acquire the validator in a different mode, and the client cannot switch modes while another component holds it. Both cases raise `EIAM4DInvalidConfigurationException`, as does calling `SetValidationMode` with a different mode; reconfigure the client instead. The mode is not held before the first configuration or after a failed configuration, so a component that acquires it in a different mode in the meantime causes the next configuration to fail |
| `CreateHTTPClientOf(out Generation)` | Like `CreateHTTPClient`, but also returns the configuration generation under the same lock. HTTP client pools should reuse a client only while `HTTPClientGeneration` remains unchanged |
| `HTTPClientGeneration` | Identifies the current generation of HTTP clients. It changes whenever the client is reconfigured or the pins of `SSLValidator` change, including changes made by another component sharing it |
| `ReusesHTTPClients` | False when `SSLValidator` is a custom implementation with pins. Since changes to those pins cannot be detected, HTTP clients created by `CreateHTTPClientOf` must not be reused |
| `AllowsInsecureHTTPTo(URL)` | True when the current configuration enables `AllowInsecureHTTP` and the URL matches the host of its plain HTTP `BaseURL` or issuer (host comparison is case-insensitive; the port is ignored). False before the first configuration. After failed discovery, only the host of `BaseURL` is considered. Admin API clients created from this client use the result as the insecure HTTP opt-in for their base URL |

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.Keycloak,IAMClient4D.Config.Builder -->
```delphi
LClient := TIAM4DKeycloakClient.Create(cbmLocalServer, nil);
LClient.ConfigureAsync(
  TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
    .WithScopes(['openid', 'profile'])
    .Config)
  .Run
  .WaitForCompletion(INFINITE, True);
```

Both `ConfigureAsync` and `Configure` first validate the use of plain HTTP, as described above, and check whether another component sharing `SSLValidator` holds a different `SSLValidationMode`. If either check fails, the current configuration remains unchanged. Otherwise, the client replaces its configuration, clears the stored tokens, stops the callback server, cancels any pending login, performs discovery and creates the ID token validator.

## 3. TIAM4DClientConfig

`TIAM4DClientConfig`, defined in `IAMClient4D.Core`, is an immutable record. The builder populates it, and the builder's `Config` method returns the record for use with `ConfigureAsync`.

The factory methods below are deprecated and will be removed in 4.0.0. Their positional parameters can easily be passed in the wrong order without a compiler error: the two timeout parameters are adjacent `Integer` values, as is the token expiry buffer for Client Credentials and password grants. Use the corresponding builder method instead: `TIAM4DClientConfigBuilder.New.ForAuthorizationCode`, `ForClientCredentials` or `ForPassword`, followed by the appropriate `With*` methods and finally `Config`.

| Factory (deprecated) | Grant |
|---------|-------|
| `Create(BaseURL, Realm, ClientID, GrantType = gtAuthorizationCode, Scopes = nil, ClientSecret = '', SSLValidationMode = svmStrict, ConnectionTimeout = 30000, ResponseTimeout = 60000, ExternalCallbackURL = '', TokenExpiryBufferSeconds = 120, AcrValues = nil, IdpHint = '')` | any |
| `CreateForAuthorizationCode(BaseURL, Realm, ClientID, Scopes, SSLValidationMode, ConnectionTimeout, ResponseTimeout, ExternalCallbackURL, TokenExpiryBufferSeconds, AcrValues, IdpHint)` | `gtAuthorizationCode`, no secret |
| `CreateForClientCredentials(BaseURL, Realm, ClientID, ClientSecret, Scopes, SSLValidationMode, ConnectionTimeout, ResponseTimeout, TokenExpiryBufferSeconds)` | `gtClientCredentials` |
| `CreateForPassword(BaseURL, Realm, ClientID, ClientSecret = '', Scopes, SSLValidationMode, ConnectionTimeout, ResponseTimeout, TokenExpiryBufferSeconds)` | `gtPassword` |

The remaining parameters use the same defaults as `Create`. An empty `BaseURL`, `Realm` or `ClientID`, an empty secret for Client Credentials, or a negative expiry buffer causes `Create` to raise `EArgumentException`. Unlike the builder, it does not validate the timeouts.

The following methods return a copy of the record with the requested value changed: `WithAuthRequestOptions(Prompt, MaxAge)` (raises `EArgumentException` if `MaxAge` is below `IAM4D_MAX_AGE_NONE` or `Prompt` is rejected by `TIAM4DAuthRequestOptions.WithPrompt`), `WithKeycloakAction(Action)`, `WithCallbackPort(Port)` (raises `EArgumentOutOfRangeException` outside 0..65535), `WithAppActivation(Value)`, `WithLoopbackRedirectHost(Value)`, `WithAllowInsecureHTTP(Value)`, `WithUserOptions(Options)` and `WithCallbackPages(Pages)`.

| Property | Default | Meaning |
|----------|---------|---------|
| `BaseURL`, `Realm`, `ClientID`, `ClientSecret` | | Keycloak URL, realm, client |
| `GrantType` | | `gtAuthorizationCode`, `gtClientCredentials`, `gtPassword` (`gtUnknown` is refused by the builder) |
| `Scopes` | nil | Requested scopes |
| `SSLValidationMode` | `svmStrict` | `svmStrict` or `svmAllowSelfSigned` |
| `ConnectionTimeout`, `ResponseTimeout` | 30000, 60000 | Milliseconds, section [11.2](#112-timeouts) |
| `ExternalCallbackURL` | '' | Redirect URI of `cbmExternal` and `cbmAppRedirect` |
| `TokenExpiryBufferSeconds` | 120 (`IAM4D_TOKEN_EXPIRATION_BUFFER_SECONDS`) | Used by the storage the builder creates, at most half the lifetime of each token |
| `AcrValues` | nil | `acr_values` |
| `IdpHint` | '' | `kc_idp_hint` |
| `Prompt` | '' | `prompt`; empty: not sent |
| `MaxAge` | `IAM4D_MAX_AGE_NONE` (-1) | `max_age`; -1: not sent |
| `KeycloakAction` | '' | `kc_action` |
| `CallbackPort` | 0 | Port of the local callback server |
| `AppActivation` | `aaNone` | Section [9.2](#92-local-callback-server-desktop) |
| `LoopbackRedirectHost` | `lrhLocalhost` | Section [9.2](#92-local-callback-server-desktop) |
| `AllowInsecureHTTP` | False | Plain HTTP outside the loopback accepted |
| `UserOptions` | `TIAM4DUserOptions.Default` | How the login loads the user: section [7.4](#74-the-user-iiam4duser) |
| `CallbackPages` | empty (default texts) | Pages of the local callback server (`TIAM4DCallbackPages`): section [9.2](#92-local-callback-server-desktop) |

The class function `IsInsecureHTTPURL(URL)` returns True for an HTTP URL whose host is not a loopback address (`localhost`, `127.0.0.0/8`, `[::1]`). It also returns True for HTTP URLs that do not use the literal `http://` prefix, such as `http:\\host`, which the RTL sends over plain HTTP. Without `AllowInsecureHTTP`, the client rejects such a `BaseURL` or `ExternalCallbackURL` during configuration, and `GenerateLogoutURL` rejects such a post-logout redirect URI.

`IsWellFormedHTTPURL(URL)` returns True for URLs using `http://` or `https://` with a host. An invalid `BaseURL` is rejected during configuration even when `AllowInsecureHTTP` is enabled.

`TIAM4DHTTPClientConfig` holds the timeouts and SSL validation mode for an HTTP client. Use `Default` (30000, 60000, `svmStrict`), `Create(ConnectionTimeout, ResponseTimeout, SSLValidationMode)` or `FromClientConfig(Config)` to construct it.

## 4. Login flows

| Flow | Builder | Start | Complete |
|------|---------|-------|----------|
| Authorization Code, desktop | `ForAuthorizationCode` | `StartAuthorizationFlowAsync` | automatic (local callback server) |
| Authorization Code, mobile | `ForAuthorizationCode` + `WithAppRedirect` | `StartAuthorizationFlowAsync` | automatic, after `TIAM4DAppRedirect.HandleURL` |
| Authorization Code, web app | `ForAuthorizationCode` + `WithExternalCallback` | `InitializeAuthorizationFlow` + `GenerateAuthURL` | `CompleteAuthorizationFlow(Async)` |
| Client Credentials | `ForClientCredentials` | `AuthenticateClient(Async)` | |
| Password grant | `ForPassword` | `AuthenticatePassword(Async)` | |

Every Authorization Code login uses PKCE (`S256`) and generates both `state` and `nonce` from 128 random bits provided by the library's CSPRNG. It also includes the `openid` scope. Any ID token returned by the token endpoint is validated before the tokens are stored, as described in section [7.6](#76-id_token-validation).

### 4.1 Desktop: local callback server

`StartAuthorizationFlowAsync` starts the local callback server, opens the authorization URL through `TIAM4DPlatformUtils.OpenURL` and returns a promise that completes when the browser redirects back to the application. On success, `OnSuccess` receives the access token.

<!-- snippet ver=3.0 kind=decl ctx=client,ui -->
```delphi
var
  FLogin: IAsyncOperation<string>;

procedure SignIn;
begin
  FLogin := LClient.StartAuthorizationFlowAsync
    .OnSuccess(
      procedure(const AAccessToken: string)
      begin
        ShowMessage('Logged in as ' + LClient.GetIDTokenClaims.PreferredUsername);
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
        FLogin := nil;
      end)
    .Run;
end;

procedure CancelSignIn;
begin
  // The user closed the browser: the flow would wait for ever
  if Assigned(FLogin) then
    FLogin.Cancel;
end;
```

- The login flow begins as soon as `StartAuthorizationFlowAsync` is called, before `Run`. Errors that occur at this stage are raised directly by the method: `EIAM4DException` if the client is not an Authorization Code client, uses external callback mode or cannot open the browser; `EIAM4DCallbackHandlerException` if the callback server cannot start (for example, because the port is in use).
- The promise waits for the browser to reach the callback server. Calling `Cancel` on the operation returned by `Run`, or calling `CancelAuthorizationFlow`, cancels the login. `OnFinally` runs, but `OnError` does not.
- Cancelling during the code exchange discards the tokens. Once they have been stored, however, the login completes normally.
- Calling `StartAuthorizationFlowAsync` again cancels the previous pending login. Reconfiguring or destroying the client also cancels it. The destructor waits for any code exchange still in progress.
- `OnError` receives `EIAM4DOAuth2CallbackException` if Keycloak returns an error response with the matching `state` (for example, `error=access_denied` or `login_required` with `prompt=none`), with `error` and `error_description` in `Context`. An incorrect `iss` causes `EIAM4DCallbackHandlerException`, an invalid ID token causes `EIAM4DSecurityValidationException`, and an error at the token endpoint causes `EIAM4DException`.
- Keep objects used by callbacks, such as forms, alive while the operation is pending. Cancel the operation and allow `OnFinally` to run before destroying them.

By default, the library imposes no time limit on login: the flow waits until the browser returns. To impose a deadline, link a timeout token to the operation ([AsyncCore.md](AsyncCore.md#timeouts-and-delays)). When the token expires, the login is cancelled just as if `Cancel` had been called.

<!-- snippet ver=3.0 kind=decl ctx=client,ui -->
```delphi
var
  FLogin: IAsyncOperation<string>;

procedure SignInWithin(ATimeoutMs: Cardinal);
begin
  // dmInline: the token cancels the login from a pool thread, without waiting for the main thread
  var LTimeout := TAsyncCore.CreateCancellationTokenWithTimeout(ATimeoutMs, TAsyncCallbackDispatchMode.dmInline);
  FLogin := LClient.StartAuthorizationFlowAsync
    .OnSuccess(
      procedure(const AAccessToken: string)
      begin
        ShowMessage('Logged in as ' + LClient.GetIDTokenClaims.PreferredUsername);
      end)
    .OnFinally(
      procedure
      begin
        // Completed: the time ran out; Cancelled or Pending: the login ended otherwise
        if LTimeout.State = TAsyncOperationState.Completed then
          ShowMessage('Login timed out');
        // Disposes the timer of a login that ended first
        LTimeout.Cancel;
        FLogin := nil;
      end)
    .Run;
  TAsyncCore.LinkCancellationToken(FLogin, LTimeout);
end;
```

- The timeout covers the entire login, including the code exchange. If it expires during the exchange, the tokens are discarded as with any other cancellation. Allow the user several minutes rather than a few seconds to authenticate.
- The same mechanism works with app redirects on mobile devices. There is no local server to stop; instead, the pending login context is cleared.

Overloads: `StartAuthorizationFlowAsync(IdpHint = '')`, `StartAuthorizationFlowAsync(IdpHint, LoginHint)`, `StartAuthorizationFlowAsync(Options)` (section [5](#5-authorization-request-options)). Callback server: section [9.2](#92-local-callback-server-desktop).

### 4.2 Mobile: app redirect

With `WithAppRedirect(URI)`, the authorization server redirects the browser to a private-use URI scheme (RFC 8252 7.1), which the operating system forwards to the application. No local callback server is started. `StartAuthorizationFlowAsync`, `Cancel` and `CancelAuthorizationFlow` behave just as they do on desktop platforms.

The application must forward every URL received through its scheme to `TIAM4DAppRedirect.HandleURL`. For FMX applications on Android and iOS, `TIAM4DAppRedirectListener` (`src/FMX/IAMClient4D.FMX.AppRedirect.pas`) handles this automatically. It also opens the login page in a Custom Tab on Android, or in Safari or an `ASWebAuthenticationSession` on iOS. See section [9.3](#93-app-redirect-mobile) for details.

### 4.3 Web app: external callback

With `WithExternalCallback(URL)`, the web server receives the redirect directly. Keep a separate client for each user session, as each client holds only one pending login at a time.

<!-- snippet ver=3.0 kind=decl ctx=client uses=IAMClient4D.Common.OAuth2URLParser -->
```delphi
procedure CreateWebClient;
begin
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-unigui')
    .WithExternalCallback('http://localhost:8077/?oauthcallback=keycloak')
    .Build;
end;

// Login request: redirect the browser to the returned URL
function BeginLogin: string;
begin
  LClient.InitializeAuthorizationFlow;
  Result := LClient.GenerateAuthURL;
end;

// Callback request: ACallbackURL is the full URL that reached the web server
procedure HandleCallback(const ACallbackURL: string);
var
  LResult: TIAM4DOAuth2CallbackResult;
begin
  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback(ACallbackURL);
  if LResult.IsError then
    raise TIAM4DOAuth2URLParser.CreateErrorException(LResult);
  LClient.CompleteAuthorizationFlow(LResult.Code, LResult.State, LResult.Iss);
end;
```

| Method | Effect |
|--------|--------|
| `InitializeAuthorizationFlow` | Generates a new `state`, `nonce` and PKCE verifier, replacing any pending login for this client. Available only in external callback mode (`EIAM4DException` otherwise) |
| `InitializeAuthorizationFlow(Options)` | Initialises the flow with options specific to this login. A subsequent call to `GenerateAuthURL` without arguments uses those options |
| `GenerateAuthURL(LoginHint = '', IdpHint = '')` | Builds the authorization URL from the options supplied to `InitializeAuthorizationFlow` and these hints. Raises `EIAM4DException` if called before `InitializeAuthorizationFlow` or after the login has completed, failed or been cancelled (the state, nonce and PKCE verifier have been wiped) |
| `GenerateAuthURL(Options)` | Builds the authorization URL with the supplied options; its `max_age` replaces the value used to initialise the flow |
| `CompleteAuthorizationFlow(Code, State, Iss = '')` | Checks `state` and `iss`, exchanges the code with the PKCE verifier, validates the id_token, stores the tokens; returns the access token. External mode only (`EIAM4DException` otherwise) |
| `CompleteAuthorizationFlowAsync(Code, State, Iss = '')` | Performs the same work in a background task |

- The pending login is consumed atomically using its `state`, so receiving the same callback twice exchanges the code only once. The second call finds no pending login and raises `EIAM4DException`.
- An empty `state`, a value that is not 32 hexadecimal characters long, or a value that does not match the pending login raises `EIAM4DStateMismatchException`. The original login remains pending.
- `Iss` (RFC 9207): pass the `iss` parameter received in the callback. A mismatched issuer raises `EIAM4DCallbackHandlerException` to protect against mix-up attacks. An empty issuer is not checked in external callback mode.
- Error responses (`error`, `error_description`) and `kc_action_status` are delivered to the web server. Parse them with `TIAM4DOAuth2URLParser` (section [9.5](#95-tiam4doauth2urlparser)). `KeycloakActionStatus` remains empty in this mode.
- Bind each pending login to the browser that initiated it (for example, using an HttpOnly cookie containing the `state`, which is checked on callback), and ensure that pending logins expire. See `samples/uniGUI/KeycloakWebApp` and the web client in `samples/DMVC/ScientificCalculator`.

### 4.4 Client Credentials

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForClientCredentials('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-service',
    'iam4d-test-only-secret')
  .Build;
LClient.AuthenticateClient;
ShowMessage(LClient.GetAccessToken);
```

`AuthenticateClient` requests and stores an access token, sending the scope parameter only if configured. When the token expires, `GetAccessToken` requests a new one because this grant has no refresh token. If the request fails, the stored tokens are cleared and the error is raised. `IsAuthenticated` returns True while the access token remains valid. Calling `GetUserInfo` raises `EIAM4DException`. If the `openid` scope is requested and an ID token is issued, that token is validated.

### 4.5 Password grant

The Resource Owner Password Credentials grant (RFC 6749 4.3) is deprecated by RFC 9700. The application handles the user's password directly, and the login cannot use brokered identity providers, MFA or required actions. This flow is intended only for trusted first-party clients and legacy login forms. Enable "Direct access grants" on the Keycloak client. None of the clients in the sample realm has this option enabled; `my-trusted-app` in the following example is a placeholder.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForPassword('http://localhost:18180/auth', 'iamclient4d', 'my-trusted-app')
  .Build;
try
  LClient.AuthenticatePassword('demo', 'demo');
except
  on E: EIAM4DInvalidCredentialsException do
    ShowMessage('Wrong username or password');
  on E: EIAM4DAccountNotFullySetUpException do
    ShowMessage('A required action is pending, e.g. a temporary password');
  on E: EIAM4DAccountDisabledException do
    ShowMessage('Account disabled');
end;
```

| Exception | When |
|-----------|------|
| `EIAM4DInvalidCredentialsException` | Incorrect username or password, or an empty username. Also raised for accounts locked by brute force detection: Keycloak 26 returns "Invalid user credentials" even if the password is correct |
| `EIAM4DAccountNotFullySetUpException` | Right credentials, a required action pending (e.g. `UPDATE_PASSWORD`) |
| `EIAM4DAccountDisabledException` | Account disabled (Keycloak tells it only for the right password) |
| `EIAM4DException` | Not a password client; another error of the token endpoint (e.g. direct access grants disabled) |

The `openid` scope is always requested. Session management works as it does with Authorization Code: `GetAccessToken` refreshes the token, `GetUserInfo` retrieves the user's information, and `Logout` ends the Keycloak session. A new login on a client with an existing session first ends that session on Keycloak, ignoring any errors from that operation. The request form containing the password is wiped after use.

## 5. Authorization request options

The values sent with every Authorization Code login come from the client configuration, through the builder methods `WithPrompt`, `WithMaxAge`, `WithAcrValues`, `WithIdentityProvider` and `WithKeycloakAction`. `TIAM4DAuthRequestOptions`, defined in `IAMClient4D.Core`, allows these settings to be adjusted for an individual login. For example, an application can request a stronger or more recent authentication before a sensitive operation without creating a separate client.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
// Fresh authentication at the level "gold" (ACR to LoA mapping of the realm) before a payment
LClient.StartAuthorizationFlowAsync(
  TIAM4DAuthRequestOptions.Create
    .WithAcrValues(['gold'])
    .WithMaxAge(0)
    .WithLoginHint('demo'))
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      // The application decides whether the level reached is enough
      if LClient.GetIDTokenClaims.Acr <> 'gold' then
        ShowMessage('Stronger authentication required');
    end)
  .Run;
```

`TIAM4DAuthRequestOptions.Create` preserves all the configured defaults. A local variable declared without calling `Create` behaves the same way, thanks to the record's `Initialize` operator. Each `With*` method returns a copy of the options; invalid values raise `EArgumentException`.

| Method | Parameter | Effect |
|--------|-----------|--------|
| `WithLoginHint(Value)` | `login_hint` | Username or e-mail prefilled on the login page; empty: not sent |
| `WithIdpHint(Value)` | `kc_idp_hint` | Overrides `Config.IdpHint`. An empty value retains the configured hint; `IAM4D_IDP_HINT_NONE` omits it, allowing Keycloak to display its own login page |
| `WithAcrValues(Values)` | `acr_values` | Replaces the configured values, in order of preference. Empty values, spaces or control characters raise `EArgumentException` |
| `WithPrompt(Value)` | `prompt` | Accepts the space-separated values `none`, `login`, `consent`, `select_account` and `create`. The value `none` must appear on its own; `create` may be combined with the others. An empty value retains the configured prompt. Other values raise `EArgumentException` |
| `WithMaxAge(Seconds)` | `max_age` | 0: authenticate again; `IAM4D_MAX_AGE_NONE` sends none; `IAM4D_MAX_AGE_CONFIGURED` (default) keeps the configured one. Below -2: `EArgumentException` |
| `WithUILocales(Locales)` | `ui_locales` | BCP 47 tags in order of preference. Same checks as `WithAcrValues` |
| `WithParameter(Name, Value)` | any | Adds an extra parameter, for example one consumed by a Keycloak authenticator. Names may contain letters, digits, `_`, `-` and `.`. Setting the same case-sensitive name again replaces its value. Reserved names raise `EArgumentException` |
| `IsReservedParameter(Name)` | | True for the names set by the client or by a dedicated option, compared case-insensitively: `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `login_hint`, `kc_idp_hint`, `acr_values`, `prompt`, `max_age`, `ui_locales`, `kc_action`, `response_mode`, `request`, `request_uri`, `client_secret` |

The `kc_action` parameter can only be set in the client configuration; there is no per-login option for it.

Pass these options to `StartAuthorizationFlowAsync(Options)`, `InitializeAuthorizationFlow(Options)` or `GenerateAuthURL(Options)`. The overloads `StartAuthorizationFlowAsync(IdpHint, LoginHint)` and `GenerateAuthURL(LoginHint, IdpHint)` provide a convenient shorthand for setting just the two hints.

The client validates `max_age` rather than simply sending it to the authorization server. If `max_age` was requested, an ID token without `auth_time`, or whose `auth_time` precedes the start of the flow by more than `max_age` seconds, is rejected with `EIAM4DSecurityValidationException` (`ErrorCode = ecTokenInvalid`, `Context` keys `max_age` and `auth_time`), and the tokens are discarded. The permitted clock skew is `IAM4D_AUTH_TIME_CLOCK_SKEW_SECONDS` (300 s). The client does not validate `acr`; the application can inspect `GetIDTokenClaims.Acr` to determine whether the authentication level is sufficient.

Constants (unit `IAMClient4D.Core`):

| Constant | Value | Use |
|----------|-------|-----|
| `IAM4D_PROMPT_NONE` | `none` | No page; without an active session the login fails with `error=login_required` |
| `IAM4D_PROMPT_LOGIN` | `login` | Requests credentials even when an active SSO session exists |
| `IAM4D_PROMPT_CONSENT` | `consent` | Requests consent again |
| `IAM4D_PROMPT_SELECT_ACCOUNT` | `select_account` | Account selection |
| `IAM4D_PROMPT_CREATE` | `create` | Opens the registration page if supported by the server (Initiating User Registration via OpenID Connect 1.0). Can also be combined with `login`, `consent` and `select_account`: section 4 of the specification recommends, but does not require, sending it alone. The server determines the meaning of the combination |
| `IAM4D_MAX_AGE_NONE` | -1 | No `max_age` |
| `IAM4D_MAX_AGE_CONFIGURED` | -2 | Options: the configured `max_age` |
| `IAM4D_IDP_HINT_NONE` | `/none` | No `kc_idp_hint` for this login, even with `Config.IdpHint` |
| `IAM4D_KC_ACTION_UPDATE_PASSWORD` | `UPDATE_PASSWORD` | `kc_action`: Keycloak asks for a new password after the login |
| `IAM4D_KC_ACTION_STATUS_SUCCESS`, `_CANCELLED`, `_ERROR` | `success`, `cancelled`, `error` | Values of `KeycloakActionStatus` |
| `IAM4D_AUTH_TIME_CLOCK_SKEW_SECONDS` | 300 | Clock tolerance of the id_token checks |
| `IAM4D_TOKEN_EXPIRATION_BUFFER_SECONDS` | 120 | Default token expiry buffer |

`IAM4D_ACR_PASSKEY`, `IAM4D_ACR_2FA`, `IAM4D_ACR_1FA` (`urn:keycloak:acr:...`) and the `IAM4D_AMR_*` values of RFC 8176 are in `IAMClient4D.Common.Constants`.

When using `kc_action`, Keycloak returns an authorization code even if the user cancels the requested action. The login therefore succeeds, and `KeycloakActionStatus` indicates the outcome of the action itself. `KeycloakActionStatus` is populated for flows completed through the local callback server or app redirect and remains empty when no `kc_action` was requested or while a flow is in progress. Because it comes from an unsigned redirect parameter, treat the value as the user's reported outcome and verify any security-sensitive decision on the server through the Admin API.

## 6. IIAM4DClient

`IIAM4DClient` is defined in `IAMClient4D.Core` and implemented by `TIAM4DKeycloakClient`. Asynchronous methods return a promise that starts when `Run` is called, with callbacks dispatched to the main thread by default ([AsyncCore.md](AsyncCore.md)). Each task retains a reference to the client until it finishes. Calling `Cancel` stops only login flows (`StartAuthorizationFlowAsync`); other tasks do not check for cancellation and run to completion, subject to `ResponseTimeout`. Exceptions are delivered to `OnError`, while `WaitForResult` re-raises a copy that preserves `ErrorCode` and `Context`.

| Async | Sync | Grant | Effect |
|-------|------|-------|--------|
| `ConfigureAsync(Config)` | (`TIAM4DKeycloakClient.Configure`) | any | Section [2, Without the builder](#without-the-builder) |
| `StartAuthorizationFlowAsync(...)` | | AC | Section [4.1](#41-desktop-local-callback-server) |
| | `InitializeAuthorizationFlow(...)`, `GenerateAuthURL(...)` | AC | Section [4.3](#43-web-app-external-callback) |
| `CompleteAuthorizationFlowAsync(Code, State, Iss)` | `CompleteAuthorizationFlow` | AC | Section [4.3](#43-web-app-external-callback) |
| `AuthenticateClientAsync` | `AuthenticateClient` | CC | Section [4.4](#44-client-credentials) |
| `AuthenticatePasswordAsync(User, Password)` | `AuthenticatePassword` | password | Section [4.5](#45-password-grant) |
| `GetAccessTokenAsync` | `GetAccessToken` | any | Valid access token, renewed when needed: section [7.1](#71-access-token) |
| | `InvalidateAccessToken(Token)` | any | Section [7.1](#71-access-token) |
| | `GetUser` | AC, password | The user loaded by the login, no network: section [7.4](#74-the-user-iiam4duser) |
| `LoadUserAsync` | `LoadUser` | AC, password | Reloads the user: section [7.4](#74-the-user-iiam4duser) |
| `GetUserInfoAsync` | `GetUserInfo` | AC, password | Legacy: section [7.5](#75-userinfo) |
| `LogoutAsync` | `Logout` | any | Section [8](#8-ending-a-session) |
| `RevokeTokensAsync` | `RevokeTokens` | any | Section [8](#8-ending-a-session) |
| | `GenerateLogoutURL(PostLogoutRedirectURI, State)` | AC | Section [8](#8-ending-a-session) |
| | `CancelAuthorizationFlow` | AC | Stops the callback server; the pending login ends as cancelled |

AC: Authorization Code; CC: Client Credentials.

| Member | Meaning |
|--------|---------|
| `IsAuthenticated` | AC and password: tokens stored and refresh token valid (with the expiry buffer, at most half its lifetime); CC: access token valid |
| `Issuer`, `JWKSUri` | From the discovery document |
| `RedirectURI` | Redirect URI of the callback handler; '' for other grants. With port 0, known once the callback server started |
| `KeycloakActionStatus` | Section [5](#5-authorization-request-options) |
| `User` | Property that reads `GetUser`: section [7.4](#74-the-user-iiam4duser) |
| `GetIDTokenClaims` | Section [7.3](#73-id-token-claims) |
| `GetGrantedScopes`, `HasGrantedScope(Scope)` | Section [7.2](#72-granted-scopes) |
| `CreateHTTPClient` | A new `THTTPClient` (the caller frees it) with the SSL mode, pinned keys and timeouts of the client; redirects not followed |
| `AddPinnedPublicKeys(Hashes)`, `ClearPinnedPublicKeys` | Pinning: [Security.md](Security.md). `ENotSupportedException` on Linux |

**Thread safety (`TIAM4DKeycloakClient`).** Calls from multiple threads can run in parallel, with each request borrowing an HTTP client from a pool that retains up to 4 idle clients.

Only one refresh can run at a time. Concurrent `GetAccessToken` calls wait for that refresh and receive the resulting token. Both `Logout` and `RevokeTokens` wait for an ongoing refresh, and no refresh can store tokens after either method has ended the session. A refresh that overlaps a login or a new configuration discards its tokens.

Tokens are sent only to endpoints belonging to the configuration under which they were stored. If a refresh, `Logout`, `RevokeTokens` or UserInfo call has read an earlier configuration before a new configuration and its login are stored, the call raises `EIAM4DException` without sending or clearing the new tokens. Retry the call in that case. `Logout` and `RevokeTokens` clear only the session they ended: a login stored after they read the session is retained. They do not cancel a login in progress; the callback server continues listening and its callback can still complete the login. Use `CancelAuthorizationFlow` to cancel it explicitly.

Each client supports one pending login at a time. Concurrent login starts are serialised, with each new login replacing and cancelling the previous one. Reconfiguration clears the login context (state, nonce and PKCE verifier) after any ongoing login start has finished. `InitializeAuthorizationFlow` and `GenerateAuthURL` also access that context in the same serialised sequence. The browser is opened afterwards, outside this sequence. Consequently, `Configure` and `CancelAuthorizationFlow` do not wait for the browser to open, even when an `OpenURLHandler` is waiting for the main thread.

Configuration changes (`Configure`, `ConfigureAsync`) and pin changes (`AddPinnedPublicKeys`, `ClearPinnedPublicKeys`) are also serialised. A pin change waits for any ongoing configuration to finish, including discovery. Reconfiguration replaces the configuration, discovered endpoints, scopes and callback server together. Each request uses the configuration and endpoints it started with, preventing credentials from one configuration from being sent to an endpoint belonging to another. While configuration is in progress, and after a failed configuration, the client is considered unconfigured: token requests and `GenerateAuthURL` raise `EIAM4DException`.

An ID token validation retains the validator it started with, including its issuer, audience and key provider. Any pins added in the meantime take effect on the next validation. If a request is overtaken by a new configuration, it raises `EIAM4DException` rather than validating its ID token with the new configuration's validator. A login therefore does not store its tokens, including a Client Credentials login, and a login started during reconfiguration stops its callback server. Subsequent requests associated with the superseded operation, including the request to end a session whose tokens were not stored, use an HTTP client belonging to its original configuration.

Each HTTP client validates certificates using the SSL mode for which it was created, even if a subsequent configuration changes the mode of the shared validator.

The following table shows which client locks are held while application code is invoked. All these locks are re-entrant.

| Code | Locks of the client held | Rules |
|------|--------------------------|-------|
| Token storage (`IIAM4DTokenStorage`, `WithCustomStorage`) | always the token lock; also the configuration lock (`ClearTokens` in `Configure`), the lock of a login completing (the save of a `StartAuthorizationFlowAsync` login, on a worker thread) or the refresh lock (refresh, `Logout`, `RevokeTokens`) | [Storage.md](Storage.md#how-the-client-uses-the-storage) |
| `OnCertificateValidation` of the validator of the client (`SSLValidator`) | the configuration lock (discovery in `Configure`) or the refresh lock (refresh, `Logout`, `RevokeTokens`); none for the other requests. On macOS and iOS it runs on a thread of `NSURLSession` while the thread of the request waits | [Security.md](Security.md#iiam4dsslcertificatevalidator) |
| `OpenURLHandler` | none | section [12.1](#121-tiam4dplatformutils) |
| Callbacks of the promises (`OnSuccess`, `OnError`, `OnFinally`) | none: they run in a task, dispatched as the promise says | [AsyncCore.md](AsyncCore.md) |

Application code invoked while a lock is held must not wait for the main thread (through `TThread.Synchronize` or a queued call whose completion it waits for), or for another thread that might call the client. If the other thread is waiting to acquire the same lock, a deadlock occurs. Calling `Configure` from such code is also unsafe because it reverses the lock acquisition order.

In general, avoid calling the client from these callbacks. A call on the same thread does not block, but it re-enters an operation already in progress. On macOS and iOS, the certificate event runs on a separate thread, so such a call deadlocks. The library does not detect these situations. Instead, dispatch the work asynchronously to another thread without waiting for it, for example with `TThread.Queue`.

## 7. Tokens, claims and user info

### 7.1 Access token

`GetAccessToken` returns the stored access token as long as it remains valid, taking the expiry buffer into account. When renewal is required, the behaviour depends on the grant type:

| Grant | Renewal | Failure |
|-------|---------|---------|
| AC, password | Refresh token grant | `EIAM4DRefreshTokenExpiredException`: refresh token expired, or Keycloak refused it (`invalid_grant`: session ended, token revoked; `Context['error_description']` holds the reason), also when not logged in. Tokens cleared: a new login is needed |
| | | Network error, timeout, 5xx: `EIAM4DNetworkTimeoutException`, `EIAM4DNetworkUnreachableException`, `EIAM4DException`. Tokens kept: a later call can refresh them |
| | | Refreshed id_token not valid: `EIAM4DSecurityValidationException`, tokens cleared |
| CC | New Client Credentials request | The error raised, tokens cleared |

If the refresh response omits the refresh token, ID token or scope, the corresponding previous value is retained. If the signing keys are unavailable, the new tokens are stored alongside the previous ID token. If another login replaces the session during the refresh, the client returns the new session's access token or raises `EIAM4DException` to indicate that the call should be retried.

`InvalidateAccessToken(Token)` marks `Token` as expired, but only if it is still the stored access token. The next `GetAccessToken` call then renews it. This is useful when an API returns 401 for a token that has not yet expired locally, for example because of revocation, key rotation or a difference between the clocks.

If another token has already been stored, whether through renewal or a new login, it is left unchanged. This means concurrent 401 responses trigger only one renewal. The session and refresh token are retained. `TIAM4DAuthorizedHTTPClient` calls this method before retrying a request.

### 7.2 Granted scopes

`GetGrantedScopes` returns the `scope` supplied in the token response (RFC 6749 5.1), falling back to the requested scopes if the server omitted it. If the client is not authenticated, it returns an empty result. `HasGrantedScope(Scope)` uses a case-sensitive comparison (RFC 6749 3.3). Because the server may grant fewer scopes than requested, check that the necessary scopes were granted before calling an API that requires them.

### 7.3 ID token claims

`GetIDTokenClaims: TIAM4DIDTokenClaims` reads the ID token stored after login or the most recent refresh. The token was validated at that point and is not validated again. The returned record is empty (`IsEmpty`) if no ID token is available, for example when the client is not authenticated or uses Client Credentials without `openid`.

| Field | Claim |
|-------|-------|
| `Subject`, `Issuer`, `AuthorizedParty`, `SessionID` | `sub`, `iss`, `azp`, `sid` |
| `Audience`, `Amr` | `aud`, `amr` (string arrays) |
| `Acr` | `acr` |
| `AuthTime`, `IssuedAt`, `ExpiresAt` | `auth_time`, `iat`, `exp` (Unix seconds, 0 when absent) |
| `PreferredUsername`, `Email`, `Name` | `preferred_username`, `email`, `name` |

The record provides `HasClaim(Name)` (True if the claim is present and not `null`), `GetClaim(Name)` (the string value, or JSON text for other types; '' when absent or `null`) and `JSON` (the payload). Claim names are treated as literal keys, never as JSON paths.

`TIAM4DIDTokenClaims.FromIDToken(Token)` decodes an ID token without verifying it. A value that is not a JWS compact serialization with a JSON object as its payload raises `EIAM4DException`.

### 7.4 The user (IIAM4DUser)

During login, the client loads the user information once, before storing the tokens. `GetUser` returns the resulting object without making a network request and can be called from any thread. Applications should read the user's personal data only from this object, regardless of its original source.

<!-- snippet ver=3.0 kind=body ctx=client,form uses=IAMClient4D.User -->
```delphi
var
  LUser: IIAM4DUser;
begin
  LUser := LClient.GetUser; // nil: not logged in
  if Assigned(LUser) then
  begin
    Caption := LUser.Username.ValueOrDefault(LUser.Sub);
    if LUser.Email.HasValue then
      EmailLabel.Caption := LUser.Email.Value;
    // A custom claim mapped in Keycloak: a dynamic attribute
    FiscalCodeLabel.Caption := LUser.Attributes['fiscal_code']; // '' when absent
  end;
end;
```

The source of the user information is controlled by `TIAM4DUserLoadMode`, configured through the builder's `WithUserLoadMode` method:

| Mode | Source |
|------|--------|
| `ulmAlwaysUserInfo` (default) | Calls the UserInfo endpoint once with the access token obtained during login and merges the response into the ID token claims (see below) |
| `ulmAuto` | Uses only the ID token if it contains the claims for all required properties (`WithUserRequiredProperties`, default `[upUsername, upGivenName, upFamilyName]`) and all additional claims specified through `WithUserRequiredClaims`. Required properties are resolved through the claim map: `WithUserClaim(upUsername, 'upn')`, for example, makes `upn` the required claim. Properties disabled in the map are skipped. Otherwise, behaves like `ulmAlwaysUserInfo`. With `[]` and no additional required claims, the ID token must contain at least one personal claim (`email_verified`, `phone_number_verified` and `updated_at` do not count) |
| `ulmTokenOnly` | Uses only the ID token, without a network request. Claims not present in the token remain absent |

The default behaviour follows OpenID Connect Core 5.4: claims requested through the `profile`, `email`, `address` and `phone` scopes are returned by the UserInfo endpoint, while the identity provider decides whether to include them in the ID token as well. The token itself cannot indicate which additional claims are available only from UserInfo. With the default mode, a custom claim mapped exclusively to UserInfo, such as `fiscal_code`, is retrieved without having to declare it in advance. Use `ulmAuto` to avoid the extra request when the ID token is known to contain all the required information.

The UserInfo response is merged into the ID token claims by `TIAM4DUserFactory.MergeClaims`, using the following rules:

- The `sub` of the UserInfo response must match the subject of the ID token.
- Protocol claims (`iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `acr`, `amr`, `azp`, `sid`, `realm_access`, `resource_access`, ...) retain the values from the signed and validated ID token.
- Personal and custom claims from UserInfo replace their corresponding ID token claims in full, including objects and arrays. If a UserInfo value is `null` or a blank string, the ID token value is retained instead.
- Claims present only in the ID token are preserved.

The resulting user object's `Source` is `usUserInfo`.

The client reads claims only from the ID token, which is validated and intended for the client itself; the access token is treated as opaque. The `Sub`, `Issuer`, `AuthTime` and `Roles` properties always come from the ID token.

`IIAM4DUser` is immutable and resides only in memory. It is never persisted in token storage.

| Member | Meaning |
|--------|---------|
| `Sub`, `Issuer`, `Key` | Identify the account. `Key` is `Issuer + #0 + Sub`. Use this key to associate application data with an account, rather than `Username` or another attribute |
| `Username`, `FullName`, `GivenName`, `FamilyName`, `MiddleName`, `Nickname`, `Profile`, `Picture`, `Website`, `Email`, `Gender`, `Birthdate`, `Zoneinfo`, `Locale`, `PhoneNumber` | `TIAM4DOptional<string>`: the standard claims of OpenID Connect Core 5.1 (`preferred_username`, `name`, ...) |
| `EmailVerified`, `PhoneNumberVerified` | `TIAM4DOptional<Boolean>` (`true`/`false` as strings accepted) |
| `Address` | `TIAM4DOptional<TIAM4DUserAddress>`: `Formatted`, `StreetAddress`, `Locality`, `Region`, `PostalCode`, `Country` |
| `UpdatedAt`, `AuthTime` | `TIAM4DOptional<Int64>`, Unix seconds |
| `Roles`, `HasRole(Role)` | The roles of the map (default `realm_access.roles`), case-sensitive |
| `AttributeNames`, `Attributes[Name]`, `HasAttribute`, `GetAttribute`, `TryGetAttribute` | Expose custom claims: all other top-level claims in the source, excluding standard and protocol claims (`iss`, `aud`, `exp`, `sid`, `scope`, `realm_access`, ...) and claims used by the map. String values are returned unchanged; other values are represented as JSON text. `Attributes[Name]` returns '' when the attribute is absent |
| `HasClaim`, `GetClaim`, `TryGetClaim`, `ClaimsJSON` | Any claim of the source, nested ones included |
| `Source` | `usIDToken`, or `usUserInfo` (UserInfo merged over the id_token) |

`TIAM4DOptional<T>` represents a value that may be absent. Its class functions are `Some(Value)` and `None`; an unassigned variable is absent by default. Use `HasValue` to check for a value, `Value` to retrieve it (`EIAM4DException` if absent), `ValueOrDefault` to return `Default(T)` when absent, `ValueOrDefault(Default)` to specify a fallback, or `TryGetValue(out Value)` to check and retrieve the value in one call. A claim missing from the source is represented as absent, not as an empty string.

The claim map (`TIAM4DUserClaimMap`, configured through the builder's `WithUserClaim` and `WithUserClaimMap` methods) defines which claim supplies each standard property, as well as which claims contain roles. The default names follow OpenID Connect. The same map applies to both the ID token and UserInfo, without falling back to other claim names: if the mapped claim is missing, its property remains absent. A string identifies a single top-level claim, even when it contains dots (for example `https://app.example.com/tenant`). To access a nested claim, specify its path as a sequence of segments:

<!-- snippet ver=3.0 kind=body ctx=client,builder -->
```delphi
LBuilder
  .WithUserClaim(upUsername, 'upn')
  .WithUserClaimMap(TIAM4DUserClaimMap.Default
    .WithRoles([TIAM4DClaimRef.Path(['realm_access', 'roles']),
                TIAM4DClaimRef.Path(['resource_access', 'my-app', 'roles'])]));
```

The following records are defined in `IAMClient4D.User`. Their `With*` methods return a copy, and a variable declared without assignment is initialised with the default values.

| Record | Members |
|--------|---------|
| `TIAM4DClaimRef` | `Name(Name)` and the implicit conversion from `string` identify a single top-level claim (`''` means no claim). `Path(Segments)` identifies a claim in nested objects, starting with the outermost segment (an empty segment raises `EArgumentException`). Also provides `IsEmpty`, `Find(Claims)` (finds the value in a `TJSONObject`, or returns nil if absent or `null`), `Segments` and `ToString` (joins the segments with `.` for display only). Claim names are case-sensitive |
| `TIAM4DUserClaimMap` | `Default`; `StandardClaim(Property)` (class function): the OpenID Connect name of a property; `WithClaim(Property, Claim)` (an empty reference disables the property), `WithUsername(Claim)`, `WithRoles(Claims)` (claims with an array of strings or one string, merged in order; `[]`: none); `Claims[Property]` (default property), `Roles` |
| `TIAM4DUserOptions` | `Default`; `WithLoadMode(Mode)`, `WithClaimMap(Map)`, `WithClaim(Property, Claim)`, `WithRequiredProperties(Properties)`, `WithRequiredClaims(Claims)`; properties `LoadMode`, `ClaimMap`, `RequiredProperties`, `RequiredClaims`. `UseToken(Claims)`: True when the user is built from the token claims alone (`ulmTokenOnly`, or `ulmAuto` with the required data) |

Custom attributes do not require any additional mapping in IAMClient4D. A claim mapped in Keycloak to either the ID token or UserInfo is available through `Attributes`.

The Italian fiscal code is one example. SPID and CIE populate the user attribute `fiscalNumber`, which a client protocol mapper can expose as `fiscal_code` (see the sample realm in [Docker/README.md](../../Docker/README.md)). The attribute is optional: if the user has no fiscal code, the corresponding attribute is simply absent.

With the default `ulmAlwaysUserInfo` mode, the claim is retrieved from the ID token or UserInfo without any additional configuration. In `ulmAuto` mode, an application that requires the fiscal code should declare it using `WithUserRequiredClaims(['fiscal_code'])`. If it is missing from the token, the client calls UserInfo. If it is also missing from UserInfo, the attribute remains absent and the application decides how to proceed. Some Keycloak SPID mappers retain the `TINIT-` prefix; remove it in the mapper if necessary, since the library preserves the value exactly as received.

The user object's lifecycle is tied to the session as follows:

| Event | User |
|-------|------|
| Login (local callback, app redirect, external callback, password grant, re-authentication with `prompt=login` or `max_age`) | Reloaded and always replaced. The user object is ready when the login completes |
| Refresh of the tokens | Retained without a UserInfo request (the `sub` is checked to ensure it has not changed) |
| `LoadUser`, `LoadUserAsync` | Reloads and returns the user, for example after a profile change. Calls UserInfo even in `ulmAuto` mode; in `ulmTokenOnly` mode, reads the stored ID token instead |
| `Logout`, `RevokeTokens`, refresh refused, new configuration | `GetUser` returns nil |
| Client Credentials, a token response without id_token | nil |

A True result from `IsAuthenticated` does not necessarily mean a user object is available. If an identity provider returns no ID token, `GetUser` and `LoadUser` return nil because there is no validated identity to which the user's personal data can be bound. Keycloak always returns an ID token in these flows, since `openid` is always requested.

A session does not survive an application restart: the client clears its token storage when it is created and configured ([Storage.md](Storage.md#how-the-client-uses-the-storage)). After a restart, neither the previous session nor its user object is available.

If the UserInfo request fails during login, the login itself fails. Its tokens are not stored, the client makes a best-effort attempt to end the Keycloak session it opened, and any previous session is retained. The same session cleanup applies if the login is cancelled while user information is being loaded or if its ID token fails validation.

The following exceptions apply to UserInfo requests made during login or through `LoadUser` and `GetUserInfo`. Error messages include the HTTP status and the `error` value from `WWW-Authenticate`, but never the response body.

| Answer | Exception |
|--------|-----------|
| 401 | `EIAM4DSessionEndedException` (`ecSessionEnded`), a subclass of `EIAM4DRefreshTokenExpiredException`, so existing handlers that request a new login also catch it. If a session is stored, the client renews the access token and retries once; a second 401 clears the session |
| Other 4xx (e.g. 403 `insufficient_scope`) | `EIAM4DHTTPClientErrorException` |
| 5xx or 429 | `EIAM4DHTTPServerErrorException` (`RetryAfterSeconds`). A 429 or transient 5xx (500, 502, 503, 504 and unknown 5xx, but not 501, 505-508, 510 or 511) triggers one additional attempt through `GetWithRetry` (section [11.1](#111-tiam4dhttpclientfactory)), allowing the login to recover from temporary failures. The retry follows a backoff of about 100 ms or the `Retry-After` delay in seconds if longer. The error is raised immediately if `Retry-After` is an HTTP date or exceeds 30 s, or if the delay would exceed the remaining `ResponseTimeout` |
| A redirect (not followed: the message names its `Location`), any status other than 200, a signed or encrypted response (`application/jwt`, not supported) | `EIAM4DException` |
| A `sub` other than the one of the id_token | `EIAM4DSecurityValidationException` (`ecTokenInvalid`) |
| Network | `EIAM4DNetworkTimeoutException`, `EIAM4DNetworkUnreachableException` (after a second attempt; a timeout is not tried again), `EIAM4DSSLCertificateException` |

By default, Keycloak includes realm roles only in the access token. To make them available through `Roles` in the client, enable "Add to ID token" on the `realm roles` mapper in the `roles` client scope. The user object is held in plain text in process memory, whereas the tokens are encrypted by the AES storage.

### 7.5 UserInfo

This is the legacy API. Use `GetUser` (section [7.4](#74-the-user-iiam4duser)) to access the user's personal data in new code. `GetUserInfo` and `TIAM4DUserInfo` remain available for existing applications.

`GetUserInfo` calls the UserInfo endpoint with the access token, renewing it first if necessary. It raises `EIAM4DException` when used with Client Credentials. Error handling is the same as for `LoadUser` (section [7.4](#74-the-user-iiam4duser)), including validation of the UserInfo `sub` against the ID token.

`TIAM4DUserInfo` exposes the following fields: `Sub`, `PreferredUsername`, `Name`, `GivenName`, `FamilyName`, `Email`, `EmailVerified`, `PhoneNumber`, `PhoneNumberVerified`, `Picture`, `UpdatedAt` and `RawJSON`.

`GetCustomClaims` returns a new `TDictionary<string, string>` containing the remaining claims; the caller must free it. Objects and arrays are returned as compact JSON, `null` claims are omitted, and the first value is retained when a name occurs more than once. `GetCustomClaim(Name)` applies the same rules to a single claim identified by its exact name, including names such as `https://app.example.com/tenant`. The name is never interpreted as a JSON path.

### 7.6 id_token validation

Every ID token returned by the token endpoint is validated before any tokens are stored. The client checks the signature using the keys from the `jwks_uri` advertised in the discovery document, then verifies the following claims:

- `iss` must match the issuer from discovery.
- `aud` must contain the client ID. The `azp` claim is required when multiple audiences are present and must match the client ID whenever present.
- `exp` and `iat` must be valid; `iat` must not be in the future or older than 300 s plus the response timeout in seconds, counted as at least 60.
- `typ` must be `ID`.

A clock skew of 300 s is allowed. If `at_hash` is present, it must match the hash of the access token returned in the same response (OpenID Connect Core 3.1.3.8: SHA-2 of the size corresponding to `alg`, left half of the hash, base64url-encoded). A missing `at_hash` is accepted, as permitted by the specification for the code flow.

During the code exchange, the client also checks `nonce` and, when `max_age` was requested, `auth_time`. During refresh it verifies that `sub` and `aud` match those established at login, as well as `nonce` when present.

A failed check raises `EIAM4DSecurityValidationException` with the corresponding error code (`ecJWTSignatureInvalid`, `ecJWKSKeyNotFound`, `ecJWTIssuerMismatch`, `ecJWTAudienceMismatch`, `ecJWTExpired`, `ecJWTNotYetValid`, `ecNonceValidationFailed`, `ecAccessTokenHashMismatch`; `ecTokenInvalid` for other checks). If the signing keys cannot be retrieved, the client raises `EIAM4DJWKSUnavailableException` (`ecDiscoveryFailed`). For further details on the validator and JWKS, see [Security.md](Security.md).

### 7.7 TIAM4DTokens

This record represents the tokens held in storage. Its fields are `AccessToken`, `RefreshToken`, `IDToken`, `ExpiresIn`, `RefreshExpiresIn` (seconds, as returned by the token endpoint), `AccessTokenExpiry`, `RefreshTokenExpiry` (both in UTC) and `Scope`.

If `refresh_expires_in` is zero or absent, as is the case with Keycloak offline tokens, `RefreshTokenExpiry` is set to `IAM4D_NO_TOKEN_EXPIRY` (9999-01-01). In this case there is no local expiry, and the refresh token remains usable until the server rejects it. If no refresh token is returned, its expiry is set to `AccessTokenExpiry` instead.

`FromJSONObject` and `ToJSONObject` provide serialization. The record is not thread-safe. See [Storage.md](Storage.md) for token storage details.

### 7.8 User of an access token received from a client

A server may receive an access token belonging to a session it does not manage, for example when a desktop or mobile client calls a bearer-protected API. To retrieve the identity associated with that token, use `TIAM4DUserInfoClient` (unit `IAMClient4D.UserInfo`, interface `IIAM4DUserInfoClient`).

No local session, refresh token, client secret or DMVC integration is needed. A JWT validator validates the access token offline, and the user's personal data is retrieved by calling the UserInfo endpoint with that token as a bearer token. This is particularly useful when the access token deliberately contains no personal data (for example, when Keycloak protocol mappers have "Add to access token" disabled) and only the ID token and UserInfo expose the username, names or custom claims such as the fiscal code.

```delphi
uses
  IAMClient4D.Core, IAMClient4D.User, IAMClient4D.Security.Core, IAMClient4D.Security.JWT,
  IAMClient4D.UserInfo;

var
  LHTTP: TIAM4DHTTPClientConfig;
  LJWT: TIAM4DJWTValidator;
  LValidator: IIAM4DJWTValidator;
  LUserInfo: IIAM4DUserInfoClient;   // one per issuer, shared by the threads
  LUser: IIAM4DUser;
begin
  LHTTP := TIAM4DHTTPClientConfig.Create(10000, 15000);
  LJWT := TIAM4DJWTValidator.Create(AIssuer, '', LHTTP);
  LValidator := LJWT;                // the interface owns it
  // Keycloak access tokens: aud "account", the client in azp, typ Bearer
  LJWT.SetAudienceValidationEnabled(False);
  LJWT.SetExpectedAzp('desktop-app');
  LJWT.SetExpectedTokenType('Bearer');
  LUserInfo := TIAM4DUserInfoClient.Create(LValidator, LHTTP);
  ...
  // Username from preferred_username (default); another claim: .WithClaim(upUsername, 'name')
  LUser := LUserInfo.GetUser(AAccessToken, TIAM4DUserOptions.Default);
  // LUser.Username, LUser.GivenName, LUser.Attributes['identity_provider'], LUser.Roles
end;
```

| Method | What it does |
|--------|--------------|
| `GetUser(AccessToken, Options)` | Validates the access token first. In `ulmTokenOnly` mode, or in `ulmAuto` when the required data is present, uses the token claims alone (`Source` is `usAccessToken`, with no network request). Otherwise, calls UserInfo once and merges the response into the token claims (`usUserInfo`, `TIAM4DUserFactory.MergeClaims`). Identity, `auth_time`, roles and other protocol claims retain their values from the token. Claims present only in the token, for example claims mapped exclusively to the access token, are preserved |
| `FetchClaims(AccessToken, ExpectedSubject)` | Returns the raw UserInfo response as a new `TJSONObject`, which the caller must free. Checks the returned `sub`, but does not validate the token itself |

The constructor takes a JWT validator (required; its `ExpectedIssuer` identifies the issuer), a `TIAM4DHTTPClientConfig`, an optional `IIAM4DSSLCertificateValidator` for certificate pinning, and an optional UserInfo endpoint.

If a certificate validator is supplied, it is shared with the caller. Its mode is set to the `SSLValidationMode` of the HTTP configuration and held for the lifetime of the client. A component attempting to use the same validator in a different mode raises `EIAM4DInvalidConfigurationException` (see `IIAM4DSSLCertificateValidator` in [Security.md](Security.md)).

A second constructor accepts the issuer instead of a validator, allowing callers that already validate access tokens themselves to use the client. In this case only `FetchClaims` is available; calling `GetUser` raises `EIAM4DInvalidConfigurationException`. The DMVC user provider uses this constructor.

If no endpoint is supplied, the client retrieves the issuer's discovery document on the first call. The document's `issuer` must match the expected issuer, and it must include `userinfo_endpoint`. For an `https` issuer, the discovered endpoint must also use `https`. Invalid discovery configuration raises `EIAM4DInvalidConfigurationException`, which cannot be resolved by retrying the request.

An explicitly supplied endpoint must use HTTPS or loopback HTTP (for example, a local proxy), unless the issuer itself uses plain HTTP outside the loopback interface. An empty issuer is treated as an `https` issuer. The same restriction applies to an endpoint discovered from a loopback issuer. Otherwise, `EIAM4DInvalidConfigurationException` is raised to prevent the access token from being sent in clear text. The final constructor parameter, `AAllowInsecureHTTP` (default `False`), permits such an endpoint for development or test environments.

Discovery does not wait for a `Retry-After` delay, because all concurrent calls waiting for discovery would be blocked. A 429 or 5xx response with a `Retry-After` of at least one second, or an HTTP date, fails immediately. If the header is absent or its value is 0, the request is retried once after approximately 100 ms (backoff with 20% jitter). After a failed discovery, no further discovery request is made for 10 seconds. During that interval, calls raise `EIAM4DHTTPServerErrorException` with status 503 (`RetryAfterSeconds` contains the remaining time), or the same `EIAM4DInvalidConfigurationException` if the failure was a configuration error. Redirects are not followed.

Instances are thread-safe. Each request borrows an HTTP client from a pool that retains up to 8 idle clients, allowing connections to Keycloak to be reused. A client is not returned to the pool if its request fails at the network level. Create and retain one instance per issuer.

The class does not cache user information. Every `GetUser` call that requires UserInfo makes a request, which also indicates whether the Keycloak session associated with the token is still active. An application that validates many tokens belonging to the same user may cache the user object for a short period. Key the cache by `sid` or by the token itself rather than by `sub` to preserve the session-specific check.

When using this class, keep the following points in mind:

- UserInfo accepts access tokens issued to any client in the realm and returns claims according to that client's protocol mappers. Use `SetExpectedAzp` on the validator to check the client, and `SetExpectedTokenType('Bearer')` to reject ID tokens. `GetUser` validates the token before making any network request.
- A 401 response indicates that the token is no longer usable, not necessarily that the user has logged out. Keycloak also rejects expired or revoked tokens. It does not apply clock skew to this check (verified against a real server: 200 ten seconds before `exp`, 401 `invalid_token` five seconds after expiry). Consequently, a validator configured with a 60 s clock skew may accept a token for up to one minute after UserInfo has begun rejecting it. To distinguish an expired token from an ended session, compare `exp` with the current time and ask the caller for a fresh token.
- Keycloak returns 403 `insufficient_scope` if the token lacks the `openid` scope. A client with `openid` among its default scopes always receives it: in a password grant test, the token included it even when the request specified only `profile`.
- Error messages include the HTTP status and the `error` value from `WWW-Authenticate`, but never the token, claims or response body. The user object contains personal data (username, names, email and custom attributes), so do not write it to logs.

Errors:

| Case | Exception |
|------|-----------|
| Empty token or subject, no validator | `EArgumentException` |
| Neither an issuer nor an endpoint supplied to the constructor; `GetUser` called on a client created without a validator; discovery document with a different issuer, a missing `userinfo_endpoint`, an endpoint that is not an `http://` or `https://` URL, a non-HTTPS endpoint for an `https` issuer, or a plain HTTP endpoint outside the loopback interface without `AAllowInsecureHTTP` | `EIAM4DInvalidConfigurationException` |
| Token rejected by the validator (signature, issuer, times, `azp`, `typ`), missing `sub`, or a UserInfo `sub` that does not match the token | `EIAM4DSecurityValidationException` or a subclass (`ecTokenInvalid` for the last two cases). No request is sent if the token is rejected |
| UserInfo 401 | `EIAM4DSessionEndedException` (`ecSessionEnded`, `Context['error']`); nothing else changes in the process |
| UserInfo 403 and other 4xx but 429 | `EIAM4DHTTPClientErrorException` (`StatusCode`, `Context['error']`) |
| UserInfo 5xx or 429 | `EIAM4DHTTPServerErrorException` (`StatusCode`, `RetryAfterSeconds`) |
| Redirect, any status other than 200, a signed or encrypted response (`application/jwt`, not supported), or a discovery response with a status other than 200 | `EIAM4DException` |
| Network | `EIAM4DNetworkTimeoutException`, `EIAM4DNetworkUnreachableException`, `EIAM4DSSLCertificateException` |

The DMVC middleware uses its own user provider to load the user associated with a request (including caching and `Context.IAMUser`). That provider calls the UserInfo endpoint through this class. See [DMVC.md](DMVC.md).

## 8. Ending a session

| | `Logout` | `RevokeTokens` | `GenerateLogoutURL` |
|--|----------|----------------|---------------------|
| Ends | The entire Keycloak user session | The session held by this client (RFC 7009). With Keycloak, also ends the user session when no other client uses it | The session associated with the browser cookie |
| Request | Back-channel POST of the refresh token to the end session endpoint. Without a refresh token (AC), posts a form containing `client_id` and `id_token_hint` (RP-Initiated Logout), keeping the ID token out of URLs logged by servers and proxies. If there is no ID token either, raises `EIAM4DException` without sending a request, since Keycloak would only ask the user to confirm | Posts the refresh token, then the access token, to the revocation endpoint | No direct request; the browser is redirected to the endpoint |
| Tokens | Cleared and configured scopes restored, even if the request fails | Cleared once revocation has been attempted, even if it fails | Retained |
| For | Desktop, mobile, password grant | Any client; also ends an offline session (`offline_access`) | Web apps |

**`Logout`.** Whenever a refresh token is stored, the client sends it without checking its local expiry (`TokenExpiryBufferSeconds` is intended for refresh operations). A session that has already ended, or a refresh token rejected by Keycloak because it has expired or been revoked, is not treated as an error. For Client Credentials, the client clears the tokens without making a network request. If Keycloak is unreachable or returns an error, the method raises `EIAM4DException` (or a network exception), but clears the tokens regardless. Logout does not cancel a login in progress: its callback server continues listening. Use `CancelAuthorizationFlow` to cancel the login.

**`RevokeTokens`.** If the discovery document does not advertise a `revocation_endpoint`, the method raises `EIAM4DException` without sending a request or clearing the tokens. `Logout` can still be used to end the session. A token unknown to the server is not considered an error (RFC 7009 2.2), nor is `unsupported_token_type`. The access token is revoked even if refresh token revocation fails; the first error is then raised. UserInfo and introspection reject a revoked access token, but an API that validates JWTs locally continues to accept it until expiry.

**`GenerateLogoutURL(PostLogoutRedirectURI = '', State = '')`.** Implements OpenID Connect RP-Initiated Logout by building the end session URL with `client_id` and, if tokens are still stored, `id_token_hint`. Generate the URL before calling `Logout` or `RevokeTokens`, otherwise Keycloak asks the user to confirm. Keycloak subsequently redirects the browser to `PostLogoutRedirectURI`, which must be registered as a valid post-logout redirect URI for the client, passing `State` along with it. If no end session endpoint is available, the method raises `EIAM4DException`. A non-HTTP(S) redirect URI, or a plain HTTP URI outside the loopback interface without `AllowInsecureHTTP`, raises `EIAM4DInvalidConfigurationException`.

## 9. Callback handling

### 9.1 Modes

The callback mode is represented by `TIAM4DCallbackMode` (unit `IAMClient4D.Core`) and is selected through the configuration builder:

| Mode | Builder | Redirect URI | Handler |
|------|---------|--------------|---------|
| `cbmLocalServer` | default | `http://localhost:<port>/oauth2callback` (`lrhLocalhost`) or `http://127.0.0.1:<port>/oauth2callback` (`lrhLoopbackIP`) | `TIAM4DLocalCallbackHandler` |
| `cbmAppRedirect` | `WithAppRedirect(URI)` | the given private-use URI | `TIAM4DAppRedirectCallbackHandler` |
| `cbmExternal` | `WithExternalCallback(URL)` | the given URL | `TIAM4DExternalCallbackHandler` |

The client creates and manages the callback handler internally; application code does not need to call it directly. The default callback path is `IAM4D_OAUTH2_CALLBACK_DEFAULT_PATH` (`/oauth2callback`). Register the redirect URI in the Keycloak client. For example, the sample client `iam4d-sample-app` accepts `http://localhost/oauth2callback` and `http://127.0.0.1/oauth2callback` on any port (RFC 8252).

`TIAM4DLocalCallbackHandler` and `TIAM4DAppRedirectCallbackHandler` inherit from `TIAM4DRedirectCallbackHandlerBase`, which processes the redirect URL. If the callback (whether it contains a code or an error) does not match the flow's `state`, or cannot be parsed, it is ignored and the login remains pending.

For a callback with a matching `state`, the handler first validates `iss` (RFC 9207). A mismatched issuer, or a missing issuer when discovery advertises `authorization_response_iss_parameter_supported`, causes `EIAM4DCallbackHandlerException`. After that check, an error response completes the login with `EIAM4DOAuth2CallbackException`, while a code is passed to the token exchange.

`SetOnCodeReceived` accepts a `TProc<string, string, string>` containing the code, state and `kc_action_status`. For custom callback handlers, see [MIGRATION_3.1.md](../MIGRATION_3.1.md).

### 9.2 Local callback server (desktop)

Unit `IAMClient4D.Callback.Handler.Local`, Indy server of `IAMClient4D.Server.Callback.IndyHttpServer`.

- The server listens on `127.0.0.1`, using `CallbackPort` or a free port when set to 0. It runs from the beginning of the flow until completion, failure or cancellation, and stops on `Logout`, `RevokeTokens`, reconfiguration or client destruction.
- A `Host` header other than `localhost`, `127.0.0.1` or `[::1]` is rejected with HTTP 400 to protect against DNS rebinding.
- A callback with an incorrect or missing `state` receives an error page (400), but the login remains pending, since any web page can access the loopback URL. A repeated callback with the same `state`, for example after a page reload, is ignored. The code is exchanged only once.
- Request values displayed on the callback pages are HTML-escaped.
- Every response includes `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'` and `X-Frame-Options: DENY`, together with `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and `X-Content-Type-Options: nosniff`. The pages cannot execute scripts, load external resources or be embedded in frames. HTML supplied through `TIAM4DCallbackPageTexts` is subject to the same policy and can use only inline styles.
- Each connection read has a timeout of 15 s. Connections that send no data, such as browser preconnections, are closed. If a request stops sending headers, the server responds using those already received.
- The page displayed after an accepted callback is sent before the code exchange. By default, its title and message are "Return to the application" and "Go back to the application to continue." The application, rather than the page, reports the actual outcome of the login. Use `WithCallbackPages(TIAM4DCallbackPages.Create(SuccessTitle, SuccessMessage, ErrorTitle, ErrorMessage))` to customise the title (both the page title and heading) and message of the accepted-callback and error pages. The error page displays the error beneath its message. All supplied values are plain text and are HTML-escaped; empty values retain the defaults.
- The `PageTexts` property of a callback server (`IIAM4DHttpCallbackServer`, including custom implementations) exposes the text for each page as a `TIAM4DCallbackPageTexts`. Its accessors, `GetPageTexts` and `SetPageTexts`, are thread-safe; the next page uses the updated text. The record's fields contain HTML that is inserted into the pages unchanged. `CreateDefault` returns the default English texts, and `WithPages(Pages)` returns a copy with the non-empty values from a `TIAM4DCallbackPages` escaped and applied. The class function `EscapeHTML(Text)` escapes `&`, `<`, `>`, `"` and `'` for use in HTML content and attribute values.
- On Windows, `AppActivation` (`TIAM4DAppActivation`) controls what happens after a callback for the current flow: `aaNone` leaves it to the user to return to the application, `aaFlash` flashes the taskbar button without taking focus, and `aaForeground` brings the window to the foreground (falling back to flashing the button if Windows refuses). The selected window is the first visible, unowned, non-tool top-level window of the process.
- `LoopbackRedirectHost` (`TIAM4DLoopbackRedirectHost`) changes only the host in the redirect URI. The server listens on `127.0.0.1` in either case. Using `lrhLoopbackIP` avoids name resolution and problems with browsers that try `::1` first (RFC 8252 8.3).

### 9.3 App redirect (mobile)

Unit `IAMClient4D.Callback.Handler.AppRedirect` (no FMX dependency).

`TIAM4DAppRedirectCallbackHandler.IsValidRedirectURI(URI, out Error)` checks whether the URI is valid for an app redirect. The URI must use a lowercase reverse-domain-name scheme with at least one dot, no empty labels, a leading letter and only the characters `a-z 0-9 + - .`. The scheme must be followed by `:/` or `://` and a path, with no query string or fragment. The `http` and `https` schemes are rejected. Keycloak accepts `com.example.app:/oauth2callback` as written.

`TIAM4DAppRedirect` (thread-safe):

| Method | Effect |
|--------|--------|
| `HandleURL(URL): Boolean` | Returns True if the URL matches a pending login's redirect URI (with case-insensitive scheme comparison) and its `state`. The callback is processed once, in the background. Returns False without affecting the pending login for a different URI, forged `state`, malformed URL or when no login is pending. Clients using the same redirect URI are distinguished by their `state` |
| `IsWaiting: Boolean` | True while a login waits for the redirect |

<!-- snippet ver=3.0 kind=decl uses=IAMClient4D.Callback.Handler.AppRedirect -->
```delphi
// Called by the code that receives the URLs of the app scheme (intent, OpenURL event)
procedure OnAppURL(const AURL: string);
begin
  if not TIAM4DAppRedirect.HandleURL(AURL) then
    Writeln('Not the redirect of a pending login: ignored');
end;
```

The pending login context is not persisted. If the operating system terminates the application while the browser is open, the redirect will find no pending login when the application restarts. Another application may register the same URI scheme, but without the PKCE verifier it cannot exchange the authorization code (RFC 8252 8.1).

`TIAM4DAppRedirectListener`, defined in `IAMClient4D.FMX.AppRedirect` under `src/FMX`, must be configured on the main thread:

| Method | Effect |
|--------|--------|
| `Install(OnURL = nil, UseCustomTabs = True, IOSLoginBrowser = ilbSafari)` | Forwards URLs delivered by the operating system to `HandleURL` (`OnURL` receives each URL and whether it was handled). On Android, uses an intent filter for the scheme and opens the login page in a Custom Tab (`browser-1.8.0.dex.jar`), falling back to the browser. On iOS, uses `TApplicationEvent.OpenURL` and opens the page in Safari or, with `ilbAuthenticationSession`, an `ASWebAuthenticationSession`. Replaces `TIAM4DPlatformUtils.OpenURLHandler`. Has no effect on other platforms |
| `Uninstall` | Stops listening and restores the previous URL handler, provided the listener's handler is still installed. A handler assigned after `Install` is left unchanged. On iOS, also cancels the authentication session of an ongoing login |
| `OpenInCustomTab(URL): Boolean` | Android: opens a URL in a Custom Tab; False on other platforms |

On Android, configure the main activity with `android:launchMode="singleTask"` and an intent filter with `VIEW`/`DEFAULT`/`BROWSABLE` for the URI scheme. On iOS, register the scheme under `CFBundleURLTypes`. For a complete application, see `samples/FMX/IdentityBrokering`.

When called from a background thread, the listener's URL handler for Custom Tabs and `ilbAuthenticationSession` waits for the main thread. Once the unit has been finalized, the handler no longer waits or opens anything itself: `OpenURL` returns False (on iOS, the handler that was previously installed is still called).

Before the unit is finalized, however, this wait can continue even after `Application.Run` has returned and the main thread has stopped processing the queue. Finalization code that runs before this unit's finalization, such as an application unit or a unit that frees the pool assigned to `TAsyncCore.ThreadPool`, must therefore not wait for a thread that might be blocked inside `OpenURL`, for example a login initiated from a background thread.

### 9.4 External callback (web apps)

The external callback handler is defined in `IAMClient4D.Callback.Handler.External`. No local server is started; the redirect URL must be an `http(s)` URL belonging to the web server, otherwise `EIAM4DCallbackHandlerException` is raised. The handler retains the context of one pending login, which the client consumes using the `state` received in the callback. See section [4.3](#43-web-app-external-callback) for the flow and validation rules.

### 9.5 TIAM4DOAuth2URLParser

Defined in `IAMClient4D.Common.OAuth2URLParser`, this class exposes thread-safe class methods.

| Method | Effect |
|--------|--------|
| `ParseOAuth2Callback(URL): TIAM4DOAuth2CallbackResult` | Extracts `Code`, `State`, `Error`, `ErrorDescription`, `KeycloakActionStatus` (`kc_action_status`) and `Iss` from a callback URL, including a private-use URI without an authority component (`com.example.app:/path?...`). An invalid URL raises `EIAM4DOAuth2CallbackException`; the message names the class of the underlying parsing error but never includes the URL, which contains the code |
| `ExtractCodeAndState(URL, out Code, out State)` | Error response, or missing code or state: `EIAM4DOAuth2CallbackException` |
| `CreateErrorException(Result)` | `EIAM4DOAuth2CallbackException` for an error response, `Context` keys `error` and `error_description` (when present) |
| `ParseQueryString(Query): TStringList` | Decoded name-value pairs; the caller frees the list |
| `HasOAuth2Error(Params)`, `GetOAuth2ErrorMessage(Params)` | On the list of `ParseQueryString` |

`TIAM4DOAuth2CallbackResult.IsSuccess` returns True when a code is present and there is no error. `IsError` returns True when an error is present.

## 10. TIAM4DAuthorizedHTTPClient

Defined in `IAMClient4D.AuthorizedHTTP`, this class wraps an HTTP client and automatically sends the access token from an `IIAM4DClient` as a bearer token.

<!-- snippet ver=3.0 kind=body ctx=client,ui uses=IAMClient4D.AuthorizedHTTP -->
```delphi
var LAPI := TIAM4DAuthorizedHTTPClient.Create(LClient);
try
  var LResponse := LAPI.Get('http://localhost:8090/api/elementary/power?base=2&exponent=10');
  ShowMessage(Format('%d %s', [LResponse.StatusCode, LResponse.ContentAsString]));
finally
  LAPI.Free;
end;
```

| Member | Effect |
|--------|--------|
| `Create(Client, HTTPClient = nil, OwnsHTTPClient = True)` | Creates a new `THTTPClient` with the RTL timeouts if `HTTPClient` is nil. A supplied HTTP client is freed when this object is destroyed if `OwnsHTTPClient` is True. A nil `Client` raises `EArgumentNilException` |
| `Execute(Method, URL, Body = nil, Headers = nil)` | Request with `Authorization: Bearer <token>` |
| `Get`, `Delete(URL, Headers)` | |
| `Post`, `Put`, `Patch(URL, Body: TStream, Headers)` | |
| `Post`, `Put`, `Patch(URL, Content, ContentType, Headers)` | `Content` sent as UTF-8 with that `Content-Type` |
| `RetryOnUnauthorized` | True by default. Retries a 401 response once after calling `InvalidateAccessToken` and obtaining a renewed token. If the retry also returns 401, that response is returned to the caller |
| `AllowInsecureHTTP` | Default False: the bearer is not sent over `http://` outside the loopback (`EIAM4DInvalidConfigurationException`) |
| `HTTPClient` | The `THTTPClient` used: configure TLS, proxy and timeouts there |
| `MaxResponseBytes` | Defaults to 0 (unlimited): requests use `THTTPClient.Execute` directly and propagate its exceptions. A positive value limits the response body regardless of HTTP status; a larger body raises `EIAM4DResponseTooLargeException` (`Endpoint`, `MaxBytes`), including for a 401 response, which is not retried. With a limit configured, requests use `TIAM4DHTTPClientFactory.Execute`, applying `HTTPClient.ResponseTimeout` to each request as a whole and translating network failures into `EIAM4DNetworkTimeoutException`, `EIAM4DSSLCertificateException` or `EIAM4DNetworkUnreachableException` (section [11.1](#111-tiam4dhttpclientfactory)) |
| `Client` | The `IIAM4DClient` |

- Each request obtains its token through `GetAccessToken` and propagates any errors it raises. `EIAM4DRefreshTokenExpiredException` indicates that a new login is required.
- A non-HTTP(S) URL or an `Authorization` header supplied through `Headers` raises `EArgumentException`.
- Redirects are never followed (`HandleRedirects` is set to False before each request). A 3xx response is returned to the caller, so the token is not forwarded to the redirect target.
- The underlying `THTTPClient` is separate from the one used by `IIAM4DClient`. Keycloak's pinned keys therefore do not apply to the API being called.
- When a request is retried, its body stream is read again from its original position. The stream must therefore be seekable.
- The class is not thread-safe. Use one instance per thread; multiple instances can share the same `IIAM4DClient`.

## 11. HTTP layer and discovery

### 11.1 TIAM4DHTTPClientFactory

Defined in `IAMClient4D.Core`, this factory handles every HTTP request of the client.

| Method | Effect |
|--------|--------|
| `CreateHTTPClient` (overloads: none, `TIAM4DHTTPClientConfig`, `TIAM4DClientConfig`, `TIAM4DClientConfig` + `TIAM4DHTTPClientSSLHelper`) | Creates a `THTTPClient` with the configured timeouts, `SendTimeout = ResponseTimeout`, redirects disabled and certificate validation according to the SSL mode. The caller must free it |
| `Execute(Client, Method, URL, Source = nil, Headers = nil, MaxResponseBytes = 0)` | Executes one request with `Client.ResponseTimeout` as the overall deadline on Windows and Linux (section [11.2](#112-timeouts)). A positive `MaxResponseBytes` limits the response body regardless of HTTP status |
| `GetWithRetry(Client, URL, Headers, MaxRetries = 3, MaxResponseBytes = 0, MaxRetryAfterSeconds = IAM4D_POST_RETRY_AFTER_MAX_SECONDS)` | Performs a GET with exponential backoff and jitter (100 ms, 200 ms, ...), or waits according to `Retry-After` using the same rules as `PostFormUrlEncodedWithRetry`, up to `MaxRetryAfterSeconds`. Set it to 0 to disable retries that require a `Retry-After` wait, as the JWKS provider does |
| `PostFormUrlEncodedWithRetry(Client, URL, Form, Headers, MaxRetries = 3)` | Sends a form POST, retrying only after 429 or 503, according to `Retry-After` or the backoff if the header is absent. Network errors, timeouts and other HTTP statuses are not retried. Uses the same body and `Content-Type` as `THTTPClient.Post(URL, Form)`, encoding the body once and wiping it after the final attempt. `Form` is left unchanged |
| `EncodeFormBody(Form)` | Encodes the `name=value` lines of `Form` as an `application/x-www-form-urlencoded` body, producing the same bytes as `THTTPClient.Post(URL, Form)`. Does not leave copies of the values in freed memory. Wipe the returned bytes with `SecureZero` if they contain a secret |
| `TryParseRetryAfter(Value, out Seconds)` | Parses the delay-seconds form of `Retry-After`, accepting only decimal digits (surrounding spaces are ignored). Returns False for HTTP dates, signed values or values such as `0x1E` |

`Execute` translates network failures into library exceptions rather than exposing raw `ENetException` instances. It raises `EIAM4DNetworkTimeoutException` when the deadline is exceeded, `EIAM4DSSLCertificateException` when a certificate is rejected, and `EIAM4DNetworkUnreachableException` for other network errors, including connection refusal, failed name resolution and connection resets.

When `MaxResponseBytes` is set, a response body exceeding the limit raises `EIAM4DResponseTooLargeException` and the download stops. For a 2xx response whose `Content-Length` exceeds the limit, the download stops before the body is read. On macOS, iOS and Android, responses with a status of 300 or higher are read to the end and their bytes discarded.

`GetWithRetry` retries network errors, 429 responses and transient 5xx responses (500, 502, 503, 504 and unknown 5xx, but not 501, 505-508, 510 or 511). It does not retry other 4xx responses, timeouts, certificate failures or oversized response bodies. After the final attempt, a 429/5xx response is returned to the caller, while a network error is raised as an exception. `PostFormUrlEncodedWithRetry` never resends a POST after a network error; it raises the error instead. These methods are thread-safe.

For a retryable response, both `GetWithRetry` and `PostFormUrlEncodedWithRetry` use the delay specified by `Retry-After` in seconds, but never wait less than the calculated backoff. The response is returned immediately without retrying if any of the following conditions applies:

- `Retry-After` is not expressed as decimal seconds, for example if it contains an HTTP date.
- The value exceeds `IAM4D_POST_RETRY_AFTER_MAX_SECONDS` (30 s), or `MaxRetryAfterSeconds` for `GetWithRetry`.
- The delay would exceed the remaining `ResponseTimeout`, when a positive timeout is configured, measured from the start of the call.

Discovery documents and JWKS responses are limited by `IAM4D_METADATA_MAX_RESPONSE_BYTES` (1 MiB). Responses from the token, UserInfo, revocation and end session endpoints use `IAM4D_PROTOCOL_MAX_RESPONSE_BYTES` (1 MiB). For the Keycloak Admin API (user and identity provider managers), the default limit is `IAM4D_ADMIN_MAX_RESPONSE_BYTES` (16 MiB), because roles, role mappings, groups and mapper types are not paginated. This limit can be adjusted through a manager's `MaxResponseBytes` property ([AdminAPI.md](AdminAPI.md)). `TIAM4DAuthorizedHTTPClient` does not impose a size limit unless its own `MaxResponseBytes` property is set.

To make your own requests using the client's HTTP settings and the same overall deadline:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
var LHTTP := LClient.CreateHTTPClient;
try
  var LResponse := TIAM4DHTTPClientFactory.Execute(LHTTP, 'GET',
    'http://localhost:18180/auth/realms/iamclient4d/.well-known/openid-configuration');
  ShowMessage(LResponse.StatusCode.ToString);
finally
  LHTTP.Free;
end;
```

### 11.2 Timeouts

`ConnectionTimeout` and `ResponseTimeout` are measured in milliseconds, with defaults of 30000 and 60000 respectively. Configured through the builder methods `WithConnectionTimeout` and `WithResponseTimeout`, they apply to all client requests: discovery, token, UserInfo, logout, revocation and JWKS.

- `ConnectionTimeout` limits the time spent resolving the host name and establishing the connection.
- On Windows and Linux, `ResponseTimeout` limits the entire request, including connection, sending, waiting for the response and reading it. It also serves as the send timeout. Exceeding it raises `EIAM4DNetworkTimeoutException` (`ErrorCode = ecNetworkTimeout`, `Endpoint` without the query string, `TimeoutMs`); the JWKS provider reports the failure as `EIAM4DJWKSUnavailableException`.
- A `ResponseTimeout` of 0 or less disables the overall deadline.
- On Windows, `THTTPClient` (WinHTTP) applies timeouts to individual network operations. A response arriving in small increments could otherwise continue indefinitely, so `Execute` uses a system timer queue timer to cancel the request when its deadline expires. On Linux, libcurl applies `ResponseTimeout` to the entire transfer.
- On macOS, iOS and Android, there is no overall request deadline. `THTTPClient` applies `ResponseTimeout` to the interval without data on macOS and iOS, or to individual reads on Android. A response that continues delivering data in small increments is therefore not interrupted.

### 11.3 Discovery

The client retrieves `BaseURL/realms/Realm/.well-known/openid-configuration` and reads the following fields into `TIAM4DWellKnownEndpoints`: `AuthorizationEndpoint`, `TokenEndpoint`, `UserInfoEndpoint`, `EndSessionEndpoint`, `RevocationEndpoint` (empty if not advertised), `JWKSUri`, `Issuer` and `AuthorizationResponseIssParameterSupported` (RFC 9207). If an `https://` realm advertises an `http://` endpoint, the client rejects it with `EIAM4DInvalidConfigurationException`.

`TIAM4DDiscoveryCache` (unit `IAMClient4D.Discovery.Cache`) is a thread-safe, process-wide cache of successful discovery results, keyed by realm URL and SSL validation mode. This allows a host that creates a separate client for every login to avoid repeatedly fetching the same discovery document.

| Member | Effect |
|--------|--------|
| `Enabled` | True by default. Setting it to False clears the cache and requires each client to fetch the discovery document |
| `TimeToLiveSeconds` | Lifetime of a cache entry. Defaults to 3600 (`DEFAULT_TIME_TO_LIVE_SECONDS`); must be greater than 0 |
| `Clear` | Removes all cached entries, for example after moving a realm |
| `Count` | Number of cached entries, including expired entries |

Failed discovery results are not cached. A client configured with pinned keys always fetches its own discovery document. A client using strict certificate validation never reuses a document retrieved by a client that accepts self-signed certificates.

## 12. Common utilities

### 12.1 TIAM4DPlatformUtils

Unit `IAMClient4D.Common.PlatformUtils`.

| Member | Effect |
|--------|--------|
| `OpenURL(URL): Boolean` | Opens an HTTP or HTTPS URL through the platform's default handler (Windows `ShellExecute`, macOS `open`, Linux `xdg-open`, iOS `openURL:options:completionHandler:`, Android `ACTION_VIEW`), or through `OpenURLHandler` if assigned. Returns False without raising an exception if the scheme is unsupported, the URL is empty or invalid, or the handler fails |
| `OpenURLHandler` | `TIAM4DOpenURLHandler = reference to function(const AURL: string): Boolean`. When assigned, `OpenURL` uses this handler in place of the system handler. Assigning nil (the default) restores the system handler |
| `ReplaceOpenURLHandler(Expected, New): Boolean` | Atomically assigns `New` only if `OpenURLHandler` still contains the same reference as `Expected`. Returns False otherwise, or after the unit has been finalized. Allows a component to restore the handler it previously replaced |
| `TryGetURIScheme(URL, out Scheme): Boolean` | Lowercase scheme if present and valid (letter, then letters, digits, `+ - .`) |
| `ActivateApplication(Mode)` | Section [9.2](#92-local-callback-server-desktop) (`AppActivation`); never raises |
| `MonotonicMilliseconds: Int64` | Returns milliseconds from a monotonic clock that includes time spent in system sleep. Intended for measuring intervals such as cache TTLs and retry delays, independently of the system clock. Uses `GetTickCount64` on Windows, `CLOCK_BOOTTIME` on Linux and Android, and `mach_continuous_time` on macOS and iOS. Thread-safe |

`OpenURLHandler` is process-wide; assign it before the first login. `OpenURL` checks the URI scheme before invoking the handler, so only `http` and `https` URLs reach it. The handler runs on the thread that calls `OpenURL`. If it raises an exception, `OpenURL` returns False. Reading and assigning the handler is thread-safe.

`StartAuthorizationFlowAsync` invokes the handler without holding any client locks, so the handler can wait for the main thread (as needed by FMX on Android and iOS) and call the client. Typical uses include tests that do not open a browser, embedded browsers and displaying the authorization URL on a headless machine. If `OpenURL` returns False, `StartAuthorizationFlowAsync` raises `EIAM4DException`.

<!-- snippet ver=3.0 kind=body uses=IAMClient4D.Common.PlatformUtils -->
```delphi
// Headless machine: show the URL instead of opening a browser
TIAM4DPlatformUtils.OpenURLHandler :=
  function(const AURL: string): Boolean
  begin
    Writeln('Open this URL in a browser: ', AURL);
    Result := True;
  end;
```

### 12.2 Constants

`IAMClient4D.Common.Constants` defines the protocol names used by the library (`IAM4D_OAUTH2_PARAM_*`, `IAM4D_OIDC_METADATA_*`, ...). The following constants are also useful in application code:

| Constant | Value |
|----------|-------|
| `IAM4D_VERSION`, `IAM4D_VERSION_MAJOR`, `_MINOR`, `_PATCH` | `3.1.0`, 3, 1, 0 |
| `IAM4D_ACR_PASSKEY`, `IAM4D_ACR_2FA`, `IAM4D_ACR_1FA` | `urn:keycloak:acr:passkey`, `urn:keycloak:acr:2fa`, `urn:keycloak:acr:1fa` |
| `IAM4D_AMR_PASSWORD`, `_OTP`, `_HARDWARE_KEY`, `_MFA`, ... | RFC 8176 values (`pwd`, `otp`, `hwk`, `mfa`, ...) for `TIAM4DIDTokenClaims.Amr` |
| `IAM4D_OAUTH2_SCOPE_OPENID` | `openid` |
| `IAM4D_OAUTH2_CALLBACK_DEFAULT_PATH` | `/oauth2callback` |
| `IAM4D_OAUTH2_ERROR`, `IAM4D_OAUTH2_ERROR_DESCRIPTION` | `error`, `error_description` (also `Context` keys) |
| `IAM4D_KEYCLOAK_PARAM_IDP_HINT`, `IAM4D_KEYCLOAK_PARAM_KC_ACTION`, `IAM4D_KEYCLOAK_PARAM_KC_ACTION_STATUS` | `kc_idp_hint`, `kc_action`, `kc_action_status` |

The login constants (`IAM4D_PROMPT_*`, `IAM4D_MAX_AGE_*`, `IAM4D_IDP_HINT_NONE`, `IAM4D_KC_ACTION_*`) are in `IAMClient4D.Core`: section [5](#5-authorization-request-options).

### 12.3 Other common units

The following public units are used internally by the library but are rarely needed directly by applications.

| Unit | Content |
|------|---------|
| `IAMClient4D.Common.CryptoUtils` | `TIAM4DCryptoUtils.GenerateSecureRandomBytes(Count)` (CSPRNG, e.g. a storage key), `HMAC_SHA256` |
| `IAMClient4D.Common.SecureMemory` | `SecureEquals`, `SecureStringEquals` (constant time), `SecureZero`, `SecureZeroString`, `SecureZeroStrings` |
| `IAMClient4D.Common.PKCEGenerator` | `TIAM4DPKCEGenerator` (RFC 7636 verifier and `S256` challenge) |
| `IAMClient4D.Common.JSONUtils` | `TIAM4DJSONUtils` (`SafeParse*` raise `EIAM4DJSONParseException`, `TryParse*`) |
| `IAMClient4D.Common.CryptoHashUtils` | `TIAM4DPublicKeyHashUtils` (public key hashes for pinning: [Security.md](Security.md)) |
| `IAMClient4D.Common.TokenSerializer` | `TIAM4DTokenSerializer` (`TIAM4DTokens` to JSON and bytes: [Storage.md](Storage.md)) |
| `IAMClient4D.Common.Security` | `TIAM4DSSLValidationMode`, certificate validator: [Security.md](Security.md) |

## 13. Exceptions and error codes

Unit `IAMClient4D.Exceptions` unless stated otherwise.

### 13.1 EIAM4DException

`EIAM4DException` is the base class for the library's exceptions. One exception is `EIAM4DCryptoNotSupportedException`, defined in `IAMClient4D.Security.Crypto.Interfaces`, which inherits directly from `Exception`.

| Member | Meaning |
|--------|---------|
| `ErrorCode: TIAM4DErrorCode` | Machine-readable error code. Use this rather than `Message` when branching on an error |
| `Context: TDictionary<string, string>` | Additional non-sensitive details, such as `status_code`, `endpoint` and `error_description`. Created on demand; never contains tokens or passwords |
| `WithContext(Key, Value)` | Adds a context entry and returns the exception |
| `Clone` | Creates an independent copy, preserving the exception class, message, error code, context and fields. Registered with Async.Core so that `OnError` and `WaitForResult` receive all exception fields |
| `Create(Message, ErrorCode = ecUnknown)`, `CreateFmt(...)` | Constructors |

### 13.2 Classes

| Class | Parent | ErrorCode | Raised by, data |
|-------|--------|-----------|-----------------|
| `EIAM4DException` | `Exception` | `ecUnknown` | Generic errors of the client: wrong grant or callback mode, a call out of order, an error answer of the token, logout or revocation endpoint (`<operation> failed: <status> - <body>`; a 3xx names the `Location` not followed), a missing endpoint |
| `EIAM4DSecurityValidationException` | `EIAM4DException` | JWT validator: `ecJWTExpired`, `ecJWTNotYetValid`, `ecJWTAudienceMismatch` or `ecUnknown`; client: the code of the validator for the id_token (`ecTokenInvalid` when there is none), `ecNonceValidationFailed`, `ecAccessTokenHashMismatch`, `ecTokenInvalid` | id_token, `nonce`, `at_hash`, `auth_time`, UserInfo `sub`; JWT validation ([Security.md](Security.md)) |
| `EIAM4DStateMismatchException` | `EIAM4DSecurityValidationException` | `ecStateMismatch` | `CompleteAuthorizationFlow`: `state` missing, malformed or wrong |
| `EIAM4DJWTSignatureInvalidException` | `EIAM4DSecurityValidationException` | `ecJWTSignatureInvalid` | JWT validator; `Context` `key_id`, `algorithm` |
| `EIAM4DJWTIssuerMismatchException` | `EIAM4DSecurityValidationException` | `ecJWTIssuerMismatch` | JWT validator; `Context` `expected_issuer`, `actual_issuer` |
| `EIAM4DJWKSKeyNotFoundException` | `EIAM4DSecurityValidationException` | `ecJWKSKeyNotFound` | JWKS provider: no key for the `kid` |
| `EIAM4DJWKSUnavailableException` (unit `IAMClient4D.Security.JWT.JWKS`) | `EIAM4DSecurityValidationException` | `ecDiscoveryFailed` | Keys of the issuer not obtainable; `RetryAfterSeconds` |
| `EIAM4DRefreshTokenExpiredException` | `EIAM4DException` | `ecRefreshTokenExpired` | `GetAccessToken`: section [7.1](#71-access-token); `Context['error_description']` |
| `EIAM4DSessionEndedException` | `EIAM4DRefreshTokenExpiredException` | `ecSessionEnded` | UserInfo 401 (login, `LoadUser`, `GetUserInfo`: section [7.4](#74-the-user-iiam4duser); `TIAM4DUserInfoClient`: section [7.8](#78-user-of-an-access-token-received-from-a-client)); `Context['error']`. The ancestor serves the handlers of a client application; a server, where no refresh token is involved, catches this class |
| `EIAM4DInvalidCredentialsException` | `EIAM4DException` | `ecInvalidCredentials` | `AuthenticatePassword` |
| `EIAM4DAccountNotFullySetUpException` | `EIAM4DException` | `ecAccountNotFullySetUp` | `AuthenticatePassword` |
| `EIAM4DAccountDisabledException` | `EIAM4DException` | `ecAccountDisabled` | `AuthenticatePassword` |
| `EIAM4DNetworkTimeoutException` | `EIAM4DException` | `ecNetworkTimeout` | Any request: `Endpoint`, `TimeoutMs`; `Context` `endpoint`, `timeout_ms` |
| `EIAM4DNetworkUnreachableException` | `EIAM4DException` | `ecNetworkUnreachable` | Any request: connection refused, name not resolved, reset; `Context` `host` |
| `EIAM4DSSLCertificateException` | `EIAM4DException` | `ecSSLCertificateError` | Certificate refused: `CertificateIssue` |
| `EIAM4DResponseTooLargeException` | `EIAM4DException` | `ecResponseTooLarge` | `TIAM4DHTTPClientFactory.Execute` with a size limit: `Endpoint`, `MaxBytes`. A discovery of the client too large: `EIAM4DDiscoveryFailedException`; of the JWKS provider: `EIAM4DJWKSUnavailableException`. A token, UserInfo, revocation or end session response too large (`IAM4D_PROTOCOL_MAX_RESPONSE_BYTES`), an Admin API response (`MaxResponseBytes` of the manager, default `IAM4D_ADMIN_MAX_RESPONSE_BYTES`) or a `TIAM4DAuthorizedHTTPClient` response over its `MaxResponseBytes`: this exception |
| `EIAM4DInvalidConfigurationException` | `EIAM4DException` | `ecInvalidConfiguration` | Plain HTTP refused (configuration, discovery endpoints, post-logout URI, `TIAM4DAuthorizedHTTPClient`); invalid settings elsewhere in the library |
| `EIAM4DCallbackHandlerException` | `EIAM4DException` | `ecUnknown` | Callback handlers: server not started, invalid redirect URI, wrong `iss` |
| `EIAM4DOAuth2CallbackException` | `EIAM4DException` | `ecUnknown` | Error response of the authorization server (`Context` `error`, `error_description`); unparsable callback URL |
| `EIAM4DServerCallbackException` | `EIAM4DException` | `ecUnknown` | Local callback server |
| `EIAM4DHTTPClientErrorException` | `EIAM4DException` | `ecHTTPClientError` | Admin API 4xx: `StatusCode`, `ResponseBody` ([AdminAPI.md](AdminAPI.md)); UserInfo 4xx other than 401 (`ResponseBody` empty) |
| `EIAM4DInsufficientPermissionsException` | `EIAM4DHTTPClientErrorException` | `ecInsufficientPermissions` | Admin API 403 |
| `EIAM4DHTTPNotFoundException` | `EIAM4DHTTPClientErrorException` | `ecHTTPClientError` | Admin API 404 |
| `EIAM4DUserNotFoundException` | `EIAM4DHTTPNotFoundException` | `ecUserNotFound` | Admin API: `UserIdentifier` |
| `EIAM4DRoleNotFoundException` | `EIAM4DHTTPNotFoundException` | `ecRoleNotFound` | Admin API |
| `EIAM4DGroupNotFoundException` | `EIAM4DHTTPNotFoundException` | `ecGroupNotFound` | Admin API |
| `EIAM4DHTTPConflictException` | `EIAM4DHTTPClientErrorException` | `ecHTTPClientError` | Admin API 409 |
| `EIAM4DUserAlreadyExistsException` | `EIAM4DHTTPConflictException` | `ecUserAlreadyExists` | `CreateUser`: `ConflictingField`, `Value` |
| `EIAM4DHTTPServerErrorException` | `EIAM4DException` | `ecHTTPServerError` | Admin API 5xx: `StatusCode`, `ResponseBody`, `RetryAfterSeconds`; UserInfo 5xx (`ResponseBody` empty) |
| `EIAM4DInvalidUserDataException` | `EIAM4DException` | `ecInvalidUserData` | Admin API: user data validation |
| `EIAM4DStorageException` | `EIAM4DException` | `ecUnknown` | AES token storage: invalid arguments ([Storage.md](Storage.md)) |
| `EIAM4DStorageCryptoException` (unit `IAMClient4D.Storage.Crypto.Interfaces`) | `EIAM4DException` | `ecUnknown` | Storage crypto provider: `ProviderName` |
| `EIAM4DStorageEncryptionException` | `EIAM4DStorageCryptoException` | `ecStorageEncryptionFailed` | Token encryption |
| `EIAM4DStorageDecryptionException` | `EIAM4DStorageCryptoException` | `ecStorageDecryptionFailed` | Decryption or authentication of the stored tokens |
| `EIAM4DOpenSSLException` (unit `IAMClient4D.Crypto.TaurusTLS.Common`) | `EIAM4DException` | `ecCryptoProviderUnavailable` | OpenSSL missing or older than 3.0 (TaurusTLS provider) |
| `EIAM4DJSONParseException` | `EIAM4DException` | `ecUnknown` | Invalid JSON in a response |
| `EIAM4DCryptoUtilsException` | `EIAM4DException` | `ecUnknown` | Random generator, PKCE |
| `EAES256RawException` | `EIAM4DException` | `ecUnknown` | AES-256-CBC + HMAC (LockBox3) |
| `EIAM4DDiscoveryFailedException` | `EIAM4DException` | `ecDiscoveryFailed` | `Build`, `ConfigureAsync`: the discovery document cannot be read (HTTP error or redirect, invalid JSON); the message names the URL |

Deprecated exceptions are never raised. They generate warning W1000 when referenced and will be removed in 4.0.0: `EIAM4DAccessTokenExpiredException` (`ecAccessTokenExpired`), `EIAM4DInvalidAuthCodeException` (`ecInvalidAuthorizationCode`; a rejected code exchange raises `EIAM4DException`), `EIAM4DPKCEValidationException` (`ecPKCEValidationFailed`), `EIAM4DAuthorizationTimeoutException` (`ecAuthorizationTimeout`), `EIAM4DEndpointsNotConfiguredException` (`ecEndpointsNotConfigured`), `EIAM4DUnknownRequiredActionException` (`ecInvalidUserData`), `EIAM4DTokenInvalidException` (`ecTokenInvalid`) and `EIAM4DAuthorizationCancelledException` (`ecAuthorizationCancelled`; a cancelled login ends as cancelled, without raising an exception).

Order the `except` handlers from the most specific exception class to the most general. A handler for `EIAM4DHTTPClientErrorException` also catches 403, 404 and 409 errors, while a handler for `EIAM4DSecurityValidationException` also catches `EIAM4DStateMismatchException` and `EIAM4DJWKSUnavailableException`.

The RTL exceptions raised for invalid arguments (`EArgumentException`, `EArgumentOutOfRangeException`, `EArgumentNilException`, `EInvalidOpException` and `ENotSupportedException`) do not inherit from `EIAM4DException`. For Async.Core exceptions, such as `EAsyncTimeoutException`, see [AsyncCore.md](AsyncCore.md).

### 13.3 Error codes

The following table lists `TIAM4DErrorCode` values by range. "Not assigned" means that no exception class in the library currently raises an exception with that code.

| Range | Code | Value | Class |
|-------|------|-------|-------|
| | `ecUnknown` | 0 | generic |
| Authentication 1000-1999 | `ecAccessTokenExpired` | 1001 | deprecated class |
| | `ecRefreshTokenExpired` | 1002 | `EIAM4DRefreshTokenExpiredException` |
| | `ecTokenInvalid` | 1003 | `EIAM4DSecurityValidationException` (client) |
| | `ecSessionEnded` | 1004 | `EIAM4DSessionEndedException` |
| | `ecInvalidCredentials` | 1010 | `EIAM4DInvalidCredentialsException` |
| | `ecAccountNotFullySetUp` | 1011 | `EIAM4DAccountNotFullySetUpException` |
| | `ecAccountDisabled` | 1012 | `EIAM4DAccountDisabledException` |
| | `ecInvalidAuthorizationCode` | 1020 | deprecated class |
| | `ecPKCEValidationFailed` | 1021 | deprecated class |
| | `ecStateMismatch` | 1022 | `EIAM4DStateMismatchException` |
| | `ecAuthorizationCancelled` | 1030 | deprecated class |
| | `ecAuthorizationTimeout` | 1031 | deprecated class |
| | `ecInsufficientPermissions` | 1040 | `EIAM4DInsufficientPermissionsException` |
| Network 2000-2999 | `ecNetworkTimeout` | 2001 | `EIAM4DNetworkTimeoutException` |
| | `ecNetworkUnreachable` | 2002 | `EIAM4DNetworkUnreachableException` (refused connections too) |
| | `ecConnectionRefused` | 2003 | not assigned |
| | `ecSSLCertificateError` | 2010 | `EIAM4DSSLCertificateException` |
| | `ecResponseTooLarge` | 2020 | `EIAM4DResponseTooLargeException` |
| | `ecHTTPClientError` | 2100 | `EIAM4DHTTPClientErrorException`, `EIAM4DHTTPNotFoundException`, `EIAM4DHTTPConflictException` |
| | `ecHTTPServerError` | 2200 | `EIAM4DHTTPServerErrorException` |
| User management 3000-3999 | `ecUserNotFound` | 3001 | `EIAM4DUserNotFoundException` |
| | `ecUserAlreadyExists` | 3002 | `EIAM4DUserAlreadyExistsException` |
| | `ecInvalidUserData` | 3010 | `EIAM4DInvalidUserDataException` |
| | `ecRoleNotFound` | 3020 | `EIAM4DRoleNotFoundException` |
| | `ecGroupNotFound` | 3030 | `EIAM4DGroupNotFoundException` |
| Configuration 4000-4999 | `ecInvalidConfiguration` | 4001 | `EIAM4DInvalidConfigurationException` |
| | `ecEndpointsNotConfigured` | 4002 | deprecated class |
| | `ecDiscoveryFailed` | 4003 | `EIAM4DDiscoveryFailedException`, `EIAM4DJWKSUnavailableException` |
| | `ecCryptoProviderUnavailable` | 4004 | `EIAM4DOpenSSLException` |
| Storage 5000-5999 | `ecStorageNotInitialized` | 5001 | not assigned |
| | `ecStorageEncryptionFailed` | 5002 | `EIAM4DStorageEncryptionException` |
| | `ecStorageDecryptionFailed` | 5003 | `EIAM4DStorageDecryptionException` |
| Security 6000-6999 | `ecJWTSignatureInvalid` | 6001 | `EIAM4DJWTSignatureInvalidException` |
| | `ecJWTIssuerMismatch` | 6002 | `EIAM4DJWTIssuerMismatchException` |
| | `ecJWTAudienceMismatch` | 6003 | `EIAM4DSecurityValidationException` (JWT validator, id_token) |
| | `ecJWTExpired` | 6004 | `EIAM4DSecurityValidationException` (JWT validator, id_token) |
| | `ecJWTNotYetValid` | 6005 | `EIAM4DSecurityValidationException` (JWT validator, id_token) |
| | `ecJWKSKeyNotFound` | 6010 | `EIAM4DJWKSKeyNotFoundException` |
| | `ecNonceValidationFailed` | 6020 | `EIAM4DSecurityValidationException` (`nonce` of the id_token) |
| | `ecAccessTokenHashMismatch` | 6021 | `EIAM4DSecurityValidationException` (`at_hash` of the id_token) |

### 13.4 Handling

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
try
  ShowMessage(LClient.GetUserInfo.PreferredUsername);
except
  on E: EIAM4DRefreshTokenExpiredException do
    ShowMessage('Session over, log in again'); // tokens cleared
  on E: EIAM4DException do
    case E.ErrorCode of
      ecNetworkTimeout, ecNetworkUnreachable:
        ShowMessage('Keycloak unreachable, retry later'); // tokens kept
      ecSSLCertificateError:
        ShowMessage('Certificate refused: ' + E.Message);
    else
      ShowMessage(Format('[%d] %s', [Ord(E.ErrorCode), E.Message]));
    end;
end;
```

- Retry network errors a limited number of times, increasing the delay between attempts. Let `GetAccessToken` renew expired access tokens; only `EIAM4DRefreshTokenExpiredException` indicates that a new login is needed.
- Log `ErrorCode`, `Message` and `Context`, along with `StatusCode` and `ResponseBody` for HTTP errors. Never log the tokens themselves.
- In asynchronous code, perform cleanup in `OnFinally`: it runs even when a login is cancelled, whereas `OnError` does not.
