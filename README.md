<div align="center">

![IAMClient4D Logo](images/IAMClient4D_logo.png)

### OAuth 2.0 and OpenID Connect client for Delphi, built for Keycloak

Add authentication to desktop and mobile applications, server-side web applications, and services. Protect REST APIs with JWT validation and DMVCFramework, and manage users, roles, and identity providers through the Keycloak Admin REST API.

[Quick start](#quick-start-in-5-minutes) • [Scenarios](#scenarios) • [Reference](docs/reference/) • [Migration to 3.1](docs/MIGRATION_3.1.md) • [Changelog](CHANGELOG.md)

**English** | [Italiano](README.it.md)

</div>

---

## Contents

- [What it is](#what-it-is)
- [Requirements and platforms](#requirements-and-platforms)
- [Quick start in 5 minutes](#quick-start-in-5-minutes)
- [Scenarios](#scenarios)
  - [Desktop app](#desktop-app)
  - [Mobile app (Android, iOS)](#mobile-app-android-ios)
  - [Server-side web app](#server-side-web-app)
  - [REST API with DMVCFramework](#rest-api-with-dmvcframework)
  - [Calling a protected API](#calling-a-protected-api)
  - [Service to service](#service-to-service)
  - [Keycloak Admin API](#keycloak-admin-api)
  - [Identity brokering](#identity-brokering)
- [Security](#security)
- [Errors](#errors)
- [Migration](#migration)
- [Reference](#reference)
- [License, contributing, roadmap](#license-contributing-roadmap)

---

## What it is

IAMClient4D is a Delphi library that helps you integrate OAuth 2.0 and OpenID Connect into your applications, with Keycloak as the reference identity provider. It covers both client-side authentication and server-side authorization, as well as Keycloak administration.

- **Client side:** Sign users in with the Authorization Code flow and PKCE through the system browser. The library supports a local callback server on desktop, a private-use URI scheme on mobile, and an external callback for web servers. Client Credentials and the password grant are also supported, along with token refresh, revocation, and logout. User information from the ID token and UserInfo endpoint is available through a single object, and ID token claims can also be accessed directly. Tokens are stored encrypted in memory.
- **Server side:** Validate JWT signatures against the JWKS and check token claims, including support for `at+jwt` access tokens. The DMVCFramework 3.5 filter bundle protects both controller actions and Minimal API routes and provides helpers for checking roles, scopes, and groups.
- **Administration:** Manage users, credentials, realm and client roles, groups, sessions, and identity providers through the Keycloak Admin REST API. Dedicated builders simplify the configuration of Entra ID, Google, Facebook, GitHub, SAML, SPID, CIE, and other providers.
- **Async.Core:** A standalone promise library that powers every `...Async` method in IAMClient4D, with `OnSuccess`, `OnError`, `OnFinally`, and `Run`.

Most network operations exposed by `IIAM4DClient` and the Admin API managers are available in both synchronous and asynchronous versions. The interactive login and `ConfigureAsync` are asynchronous; the concrete `TIAM4DKeycloakClient` class also provides a synchronous `Configure` method. `TIAM4DAuthorizedHTTPClient` and `TIAM4DUserInfoClient` are synchronous. Errors are reported through typed exceptions that include an error code.

## Requirements and platforms

| Component | Requirements |
|---|---|
| Delphi | 12 or later. Tested with Delphi 13; `IAMClient4D.Config.inc` prevents compilation with older versions. |
| Keycloak | 25 or later. Tested with 25.0, 26.7, and 26.8. Starting with 26.8.2, the Admin API requires the `kc-admin-api` client scope (see [KeycloakSetup.md](docs/reference/KeycloakSetup.md#admin-rest-api-client)). |
| DMVCFramework | 3.5.0 or later, required only for the DMVC integration and not included. |
| Crypto provider | LockBox3 (bundled and used by default), TaurusTLS with OpenSSL 3.x/4.x (`IAM4D_TAURUSTLS`, tested with TaurusTLS 1.1), or TMS Cryptography Pack 1.5.1 or later (`IAM4D_TMS`, commercial). ES256/384/512 require TaurusTLS or TMS. |
| TLS | Protocol versions and cipher suites are determined by the platform (WinHTTP on Windows, libcurl on Linux, `NSURLSession` on macOS and iOS, and `HttpsURLConnection` on Android). The library does not enforce a minimum TLS version. To require TLS 1.2 or later, configure the operating system as described in [Security.md](docs/reference/Security.md#tls-versions-and-cipher-suites). |

| Platform | Status |
|---|---|
| Windows 32-bit and 64-bit | Tested with the test suites and VCL and FMX samples |
| Linux 64-bit | Tested with the test suites and DMVC servers |
| Android 64-bit | Tested on a physical device (FMX IdentityBrokering sample) |
| Android 32-bit | Compilation verified |
| iOS | Tested on a physical device |
| macOS (ARM 64) | Compilation verified only |

### Installation

Clone the repository with its submodule using `git clone --recurse-submodules <repository URL>`. The submodule contains TaurusTLS (`src\Lib\TaurusTLS`), which is only required if you use the OpenSSL provider.

IAMClient4D does not require a Delphi package. Simply add the appropriate directories below to your project's search path. All paths are relative to the repository root, and the sample `.dproj` files use the same configuration.

| Use | Search path |
|---|---|
| Every project | `src`; `src\Lib\LockBox3\ciphers`; `src\Lib\LockBox3\cryptography`; `src\Lib\LockBox3\hashes`; `src\Lib\LockBox3\library surface`; `src\Lib\LockBox3\RSA`; `src\Lib\LockBox3\utilities` |
| DMVCFramework servers | also `src\DMVC`; `<DMVC>\sources`; `<DMVC>\lib\loggerpro`; `<DMVC>\lib\swagdoc\Source`; `<DMVC>\lib\dmustache` (`<DMVC>` = your DMVCFramework clone) |
| Android and iOS apps | also `src\FMX` |
| OpenSSL provider (`IAM4D_TAURUSTLS`) | also the `Source` folder of TaurusTLS ([Security.md](docs/reference/Security.md)) |
| TMS provider (`IAM4D_TMS`) | also the TMS Cryptography Pack sources |

The sample and test `.dproj` files locate third-party dependencies using three MSBuild properties: `DMVCDir` (the DMVCFramework root directory), `TaurusTLSSource` (the TaurusTLS `Source` directory), and `TMSDir` (the TMS Cryptography Pack sources).

By default, these point to `src\Lib\delphimvcframework` (clone DMVCFramework here), `src\Lib\TaurusTLS\Source` (the submodule), and `src\Lib\TMS` (copy the TMS sources here). The DMVCFramework and TMS directories are ignored by Git. To use a different location, pass the corresponding property to MSBuild (for example, `/p:DMVCDir=...`) or define an environment variable with the same name. In the Delphi IDE, go to Tools > Options > Environment Variables.

[LockBox3](https://github.com/TurboPack/LockBox3) is bundled under its original MPL 2.0 license (see `src\Lib\LockBox3`). It includes a patch, so please use the copy provided in this repository. [TaurusTLS](https://github.com/TaurusTLS-Developers/TaurusTLS) is available as an optional submodule at `src\Lib\TaurusTLS`. [DelphiMVCFramework](https://github.com/danieleteti/delphimvcframework) (Apache 2.0) and the commercial TMS Cryptography Pack are not included.

## Quick start in 5 minutes

1. **Start Keycloak** using the sample Docker Compose environment. On Windows, you can use Docker Desktop or Docker running inside WSL:

   ```bat
   Docker\start.cmd
   ```

   Keycloak is available at `http://localhost:18180/auth`. The `iamclient4d` realm comes preconfigured with the clients and users needed by all the samples. You can sign in as `demo` / `demo` (`realm-admin`), `student` / `Student#2026`, or `scientist` / `Scientist#2026`. See [Docker/README.md](Docker/README.md) for port settings, the available profiles (`brokering` for SPID and CIE, `tls` for HTTPS), and troubleshooting tips.

2. **Run the VCL sample** by opening `samples/VCL/KeycloakClient/KeycloakClient.dproj` in Delphi and building it for Win32 or Win64. The connection settings are already configured for the sample environment. Click *Login* to open your browser and sign in as `demo` / `demo`. The application displays the ID token claims, granted scopes, and access token. You can also try *Access token* (`GetAccessTokenAsync`, which refreshes the token when necessary), *User info*, *Revoke*, and *Logout*, as well as the Admin API and the Client Credentials flow. To try Client Credentials with `iam4d-sample-service`, enter `iam4d-test-only-secret` as the client secret.

3. **Add the same login to your own code.** The following example connects to the same realm:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
  .BuildAsync
  .OnSuccess(
    procedure(const AClient: IIAM4DClient)
    begin
      LClient := AClient; // keep the client: releasing it cancels the login
      LClient.StartAuthorizationFlowAsync
        .OnSuccess(
          procedure(const AAccessToken: string)
          begin
            var LUser := LClient.GetUser; // nil once the session is gone (e.g. a logout meanwhile)
            if Assigned(LUser) then
              ShowMessage('Signed in as ' + LUser.Username.ValueOrDefault(LUser.Sub));
          end)
        .OnError(
          procedure(const E: Exception)
          begin
            ShowMessage(E.ClassName + ': ' + E.Message);
          end)
        .Run;
    end)
  .Run;
```

`BuildAsync` retrieves the realm's discovery document (`/.well-known/openid-configuration`) on a background thread. The login then opens the system browser and starts a local callback server listening at `http://localhost:<random port>/oauth2callback`. By default, plain HTTP is only accepted for loopback addresses. Use HTTPS when connecting to a remote Keycloak instance. To set up your own Keycloak environment, see [KeycloakSetup.md](docs/reference/KeycloakSetup.md).

The repository also includes the following sample applications, covering different ways to integrate IAMClient4D:

| Sample | What it shows |
|---|---|
| [`samples/VCL/KeycloakClient`](samples/VCL/KeycloakClient) | Desktop authentication, session management, Admin API, and Client Credentials |
| [`samples/VCL/IdentityBrokering`](samples/VCL/IdentityBrokering/README.md) | Authentication through SPID, CIE, and other providers, with provider configuration through the Admin API |
| [`samples/FMX/IdentityBrokering`](samples/FMX/IdentityBrokering/README.md) | The same identity brokering scenarios on Android and iOS, using a private-use URI scheme for the callback |
| [`samples/DMVC/ScientificCalculator`](samples/DMVC/ScientificCalculator/README.md) | A REST API using both controllers and Minimal API routes, with roles taken from the token, and a server-side web client with login and logout |
| [`samples/uniGUI/KeycloakWebApp`](samples/uniGUI/KeycloakWebApp) | A uniGUI web application using the external callback mode |

---

## Scenarios

The following examples use the sample Keycloak environment wherever possible. To adapt them to your own application, replace the URL, realm, and client settings with your own. For the complete API documentation, see [docs/reference](docs/reference/).

### Desktop app

Desktop applications use the Authorization Code flow with PKCE, opening the system browser and receiving the authorization response through a local callback server (RFC 8252). Configure a public client in Keycloak and register `http://localhost/oauth2callback` as its redirect URI. Keycloak ignores the port when matching a loopback redirect URI.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
  .WithScopes(['openid', 'profile', 'email'])
  .Build;

// Run returns the operation: Cancel ends a login left open in the browser
var LLogin := LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      ShowMessage('Scopes: ' + string.Join(' ', LClient.GetGrantedScopes));
    end)
  .OnError(
    procedure(const E: Exception)
    begin
      ShowMessage(E.Message);
    end)
  .Run;
```

- **Cancellation:** Call `Cancel` on the operation returned by `Run`, or use `CancelAuthorizationFlow`, to cancel an ongoing login. `OnFinally` is called, but `OnError` is not.
- **Timeouts:** There is no login timeout by default. To set one, use `TAsyncCore.CreateCancellationTokenWithTimeout` together with `LinkCancellationToken`. The operation is cancelled when the specified time elapses. See [Core.md, 4.1](docs/reference/Core.md#41-desktop-local-callback-server).
- **Session management:** `GetAccessToken` returns a valid access token and automatically refreshes it when it is about to expire. Use `GetIDTokenClaims` and `GetGrantedScopes` to inspect the session. `RevokeTokens` (RFC 7009) ends the session for the current client, while `Logout` ends the entire Keycloak session. If the refresh token is rejected, the library raises `EIAM4DRefreshTokenExpiredException` to indicate that the user needs to sign in again.
- **User information:** `GetUser` returns the `IIAM4DUser` object loaded during login, without making another network request. It exposes `Sub`, `Issuer`, roles, standard claims (`Username`, `Email`, `GivenName`, `Locale`, `PhoneNumber`, etc.) as optional properties, and any custom claims mapped in Keycloak (such as `fiscal_code`) through `Attributes`.

  By default, the library makes one UserInfo request during login and merges the response over the ID token claims (UserInfo values take precedence). With `ulmAuto`, the ID token alone is used if it already contains the required information. This behaviour can be configured through `WithUserLoadMode`, `WithUserClaim`, `WithUserRequiredProperties`, and `WithUserRequiredClaims`. The user object is retained across token refreshes and cleared on logout. Use `LoadUserAsync` to reload it. `GetUserInfo` remains available for existing code. See [Core.md, 7.4](docs/reference/Core.md#74-the-user-iiam4duser).
- **Per-login options:** Use `TIAM4DAuthRequestOptions` when a particular login requires stronger authentication or a more recent authentication session, without having to create a new client:

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient.StartAuthorizationFlowAsync(TIAM4DAuthRequestOptions.Create
    .WithPrompt(IAM4D_PROMPT_LOGIN) // ask for the credentials again
    .WithMaxAge(0)                  // auth_time checked against the request
    .WithLoginHint('scientist'))
  .Run;
```

  `WithPrompt`, `WithMaxAge`, and `WithAcrValues` are also available on the builder, where they apply to every login performed by the client. `WithKeycloakAction`, which can be used to open the change-password page, for example, is only available on the builder. Use `GetKeycloakActionStatus` to retrieve the outcome.
- **Working with forms:** Keep the client in a field, avoid blocking the main thread while waiting for an operation, and do not destroy a form while one of its operations is still pending. The VCL samples track pending operations using `samples/VCL/Common/Samples.PendingOperations.pas`.
- **Custom browser handling:** `TIAM4DPlatformUtils.OpenURLHandler` lets you replace the default system-browser handler, for example when using an embedded browser or running tests.

For more information, see [Core.md](docs/reference/Core.md).

### Mobile app (Android, iOS)

On mobile devices, the authorization server redirects the browser to a private-use URI scheme (RFC 8252, Section 7.1), which the operating system routes back to the application. Register the exact redirect URI in Keycloak (`it.iam4d.identitybrokering:/oauth2callback` in the sample realm).

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('https://keycloak.example.com', 'iamclient4d', 'iam4d-sample-app')
  .WithAppRedirect('it.iam4d.identitybrokering:/oauth2callback')
  .Build;
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      // signed in: the app was reopened by the redirect
    end)
  .Run;
```

Call `TIAM4DAppRedirectListener.Install` once at application startup (unit `IAMClient4D.FMX.AppRedirect` in `src\FMX`). The listener forwards incoming URLs from the operating system to `TIAM4DAppRedirect.HandleURL`. It also opens the login page in a Custom Tab on Android, and in Safari or an `ASWebAuthenticationSession` (`ilbAuthenticationSession`) on iOS.

- **Android:** Set `android:launchMode="singleTask"` on the main activity and add a `VIEW` / `DEFAULT` / `BROWSABLE` intent filter with `<data android:scheme="..."/>` in `AndroidManifest.template.xml`.
- **iOS:** Register the scheme under `CFBundleURLTypes` in `info.plist.TemplateiOS.xml`.
- If the operating system terminates the application during login, the pending operation is lost and the user must sign in again. PKCE prevents another application that registers the same URI scheme from exchanging the authorization code.

For additional details and a complete working example, see [Core.md](docs/reference/Core.md) and [`samples/FMX/IdentityBrokering`](samples/FMX/IdentityBrokering/README.md).

### Server-side web app

For server-side web applications, the web server handles the authorization callback directly using `WithExternalCallback`. Keep a separate client instance for each pending login and each session. A confidential client uses its client secret in addition to PKCE.

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
// Login request: redirect the browser to the URL, keep LClient under its state
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'calculator-web',
    'calculator-web-test-only-secret')
  .WithExternalCallback('http://localhost:8092/auth/callback')
  .Build;
LClient.InitializeAuthorizationFlow;
var LAuthorizationURL := LClient.GenerateAuthURL;

// Callback: code, state and iss of the query string. State, iss (RFC 9207), code exchange
// and id_token are checked; a state can be completed once
var LAccessToken := LClient.CompleteAuthorizationFlow('<code>', '<state>', '<iss>');

// Sign out: the browser goes to the logout URL, which returns to the post logout redirect URI
var LLogoutURL := LClient.GenerateLogoutURL('http://localhost:8092/');
LClient.Logout;
```

The [`samples/DMVC/ScientificCalculator`](samples/DMVC/ScientificCalculator/README.md) example includes a complete server-side web client built with htmx, with session cookies, CSRF protection, and handling of expired logins.

### REST API with DMVCFramework

`IAM4DJWTBundle` validates incoming bearer tokens, checking the signature against the issuer's JWKS as well as `iss`, `aud`, `exp`, and the token type. It populates `Context.LoggedUser` and protects both controller actions and Minimal API routes. It also registers the bearer authentication scheme in Swagger. Register the bundle before the controllers and before `SwaggerHTTPFilter`:

<!-- snippet ver=3.0 kind=decl ctx=dmvc_engine -->
```delphi
procedure ConfigureEngine(const AEngine: TMVCEngine);
begin
  AEngine.Use(IAM4DJWTBundle(
    'http://localhost:18180/auth/realms/iamclient4d', // issuer
    'api-server'));                                   // expected audience
end;
```

Once the bundle is registered, you can access the authenticated user and check roles directly from a controller action:

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx -->
```delphi
Context.RequireAnyRole(['calculator-user']); // 403 "Insufficient permissions" otherwise
var LUser := Context.IAMUser; // Sub, Issuer, standard claims, Attributes, Roles
var LAdvanced := Context.Keycloak.GetClientAccess('api-server').HasRole('calculator-advanced');
```

- Use `[IAM4DPublic]` on a controller or action to allow anonymous requests. For Minimal APIs, `IAM4DJWTEndpointFilter` protects a route group.
- Access tokens do not need to carry personal data: the missing user information is read from UserInfo with the incoming bearer token (see the next two points). Outside DMVC, `TIAM4DUserInfoClient` does the same.
- By default, `Context.IAMUser` is populated from the access token. Setting `Config.User.LoadMode := ulmAuto` makes a UserInfo request with the incoming bearer token when required user information is missing. With `ulmAlwaysUserInfo`, the user information is always loaded through UserInfo. The response is merged over the token claims (UserInfo values take precedence) and cached by issuer, subject, client, and scopes.
- `LoggedUser.UserName` always represents the username (`preferred_username` by default), rather than the email address or the bare subject. If the token does not contain a username, UserInfo is consulted regardless of the load mode. If the username is missing there as well, protected actions return HTTP 403. For machine-to-machine tokens without a username, map a different claim or enable `Config.User.UsernameFallbackToSubject` (`UserName` then becomes `sub:` followed by the subject, or `client:` followed by the `azp`). See [DMVC.md](docs/reference/DMVC.md#authorizerequest).
- Roles, scopes, groups, and claim names are case-sensitive. Client roles are taken from the client identified by `Audience` (and `ExpectedAzp`).
- RFC 9068 `at+jwt` access tokens are supported. If the identity provider is unreachable, the API returns HTTP 503 with a `Retry-After` header.
- Use `TIAM4DJWTMiddlewareConfig` to customize settings such as the JWKS URL, pinned keys, clock skew, and claim names. `TIAM4DJWTMiddleware` is deprecated because it does not protect Minimal API routes.

For the full DMVCFramework integration guide, see [DMVC.md](docs/reference/DMVC.md).

If you are not using DMVCFramework, you can use `TIAM4DJWTValidator` to validate tokens independently (see [Security.md](docs/reference/Security.md)). `TIAM4DUserInfoClient` can also validate an access token received from a client and retrieve the associated user by calling UserInfo with that token. See [Core.md, 7.8](docs/reference/Core.md#78-user-of-an-access-token-received-from-a-client).

### Calling a protected API

`TIAM4DAuthorizedHTTPClient` simplifies calls to protected APIs by automatically sending the client's access token as a bearer token. It refreshes the token when it expires and retries the request once if the server responds with HTTP 401. For security, it only sends tokens over HTTPS (except for loopback addresses) and never follows redirects.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.AuthorizedHTTP -->
```delphi
var LApi := TIAM4DAuthorizedHTTPClient.Create(LClient);
try
  var LResponse := LApi.Get('http://localhost:8090/api/elementary/power?base=2&exponent=10');
  Writeln(LResponse.StatusCode, ' ', LResponse.ContentAsString);
finally
  LApi.Free;
end;
```

Use a separate instance for each thread. TLS, proxy settings, and timeouts can be configured through its `HTTPClient` property. See [Core.md](docs/reference/Core.md) for more information.

### Service to service

For service-to-service communication, use the Client Credentials flow. The service authenticates using its own client secret, without involving a user.

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForClientCredentials('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-service',
    'iam4d-test-only-secret')
  .Build;
var LAccessToken := LClient.AuthenticateClient; // GetAccessToken then asks for a new token when it expires
```

The password grant (`ForPassword`, `AuthenticatePassword`) is available for trusted or legacy clients. It requires *Direct access grants* to be enabled on a dedicated client and does not support brokered identity providers, MFA, or required actions. The grant is deprecated by RFC 9700. Authentication failures are reported through typed exceptions, including `EIAM4DInvalidCredentialsException`, `EIAM4DAccountNotFullySetUpException`, and `EIAM4DAccountDisabledException`.

### Keycloak Admin API

`TIAM4DKeycloakUserManager` provides access to the Keycloak Admin REST API using a client's access token. You can authenticate as a user with the appropriate `realm-management` roles (the sample user `demo` has `realm-admin`) or use a service account.

<!-- snippet ver=3.0 kind=body ctx=client,umgr -->
```delphi
LUserManager := TIAM4DKeycloakUserManager.Create(LClient); // base URL and realm of the client

var LUser := TIAM4DUser.Create('john.doe', 'john.doe@example.com', 'John', 'Doe');
var LUserID := LUserManager.CreateUser(LUser);
LUserManager.AssignClientRoleByClientID(LUserID, 'api-server', 'calculator-user');
LUserManager.SendVerifyEmail(LUserID); // needs SMTP in the realm (the sample realm has none)
```

The manager supports users, credentials, required actions, realm and client roles, groups, sessions, federated identities, and batch operations. Every method has an asynchronous counterpart in `IIAM4DUserManagerAsync`. HTTP errors are reported through typed exceptions such as `EIAM4DUserNotFoundException`, `EIAM4DUserAlreadyExistsException`, and `EIAM4DInsufficientPermissionsException`.

Starting with Keycloak 26.8.2, the client requires the `kc-admin-api` scope to access the Admin API. See [AdminAPI.md](docs/reference/AdminAPI.md) for details.

### Identity brokering

With identity brokering, Keycloak delegates authentication to an external identity provider (Entra ID, Google, SPID, CIE, and others) and then issues its own tokens. Your application can continue to use Keycloak without changing its authentication logic. To bypass the Keycloak login page and go directly to a specific provider, pass its alias as `kc_idp_hint`:

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient.StartAuthorizationFlowAsync('spid-test') // SPID provider of the sample realm (profile brokering)
  .Run;
```

You can also configure identity providers programmatically through `IIAM4DIdentityProviderManager`. The dedicated builders simplify the configuration while preserving secure defaults, including PKCE, signature validation, and issuer checks:

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Builders,IAMClient4D.IdentityProvider.Keycloak -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(TIAM4DEntraIdPBuilder.New('entra')
  .WithTenant('<tenant ID>')
  .WithClient('<application ID>', '<client secret>')
  .Build);
```

Builders are available for Entra ID, Microsoft accounts, Google, Facebook, LinkedIn, GitHub, GitLab, generic OpenID Connect, OAuth 2.0 and SAML 2.0 providers, as well as SPID and CIE. The library also supports identity provider mappers, metadata import, and SAML SP metadata. For more information, see [IdentityBrokering.md](docs/reference/IdentityBrokering.md).

---

## Security

IAMClient4D performs the following security checks by default:

- **Login:** The library uses PKCE with S256 and generates `state` and `nonce` using a cryptographically secure random number generator (CSPRNG). It validates the `iss` parameter in the authorization response (RFC 9207) and ensures that an authorization code is exchanged only once. The local callback server also validates the `Host` header.
- **ID token validation:** The library verifies the signature against the JWKS and checks `iss`, `aud`, `azp`, `typ`, `exp` and `iat` (with a tolerance of 300 seconds), `nonce`, `auth_time` against `max_age`, and `at_hash` against the access token when present. These checks are performed at login, during refresh, and in the Client Credentials flow, as applicable. When retrieving UserInfo (during login, through `LoadUser` or `GetUserInfo`, or in DMVC), the subject must match the `sub` of the token.
- **JWT validation:** Only exact algorithm names from an allow-list are accepted (`none` and HMAC algorithms are not supported). RSA keys must be at least 2048 bits long. Tokens containing `crit`, duplicate JSON member names in the header or payload, non-canonical base64url, or non-numeric time claims are rejected. Optional `jti` replay detection is available through `SetJtiValidation`. The entire JWKS is refreshed, and an unknown `kid` triggers a refresh at most once every 30 seconds by default.
- **Transport security:** By default, plain HTTP is rejected outside loopback addresses. Redirects are never followed, and certificates are validated by the system. Pinned public keys are checked in both validation modes on every request, JWKS included; in strict mode the certificate must also pass system validation. Response bodies are limited to 1 MiB for protocol endpoints, discovery, and JWKS, and to 16 MiB for the Admin API.
- **Tokens and secrets:** Tokens are stored in memory using AES-256 encryption (CBC with HMAC for LockBox3, or GCM for TaurusTLS and TMS). Request bodies containing secrets or passwords are wiped after sending, and error messages do not include query strings.

When configuring your application and identity provider, follow these practices:

1. Use HTTPS with valid certificates. Enable `WithAllowSelfSignedSSL` and `WithAllowInsecureHTTP` only in test environments.
2. Use public clients with PKCE for desktop and mobile applications. Disable *Direct access grants* on clients that do not need them.
3. Grant only the scopes and roles your application needs, and use a separate client for the Admin API.
4. Keep client secrets out of source code and rotate them regularly.
5. Never include tokens, passwords, or secrets in logs.

For further details, see [Security.md](docs/reference/Security.md) and [Storage.md](docs/reference/Storage.md).

## Errors

All library errors are represented by `EIAM4DException` and include an `ErrorCode` (`TIAM4DErrorCode`). Specific exception subclasses let your application distinguish between failures that require different responses. For example, an expired session should prompt the user to sign in again, while a network timeout can be reported separately:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
try
  var LAccessToken := LClient.GetAccessToken;
except
  on E: EIAM4DRefreshTokenExpiredException do
    ShowMessage('Session expired: sign in again');
  on E: EIAM4DNetworkTimeoutException do
    ShowMessage('Keycloak did not answer in time');
  on E: EIAM4DException do
    ShowMessage(Format('Error %d: %s', [Ord(E.ErrorCode), E.Message]));
end;
```

| Exception | When it is raised |
|---|---|
| `EIAM4DRefreshTokenExpiredException` | The refresh token was rejected. Stored tokens are cleared and the user must sign in again. |
| `EIAM4DSessionEndedException` (a subclass of `EIAM4DRefreshTokenExpiredException`) | UserInfo returned HTTP 401 because the session ended at the identity provider. |
| `EIAM4DOAuth2CallbackException` | The authorization server returned an error (`access_denied`, `login_required`, etc.). |
| `EIAM4DSecurityValidationException` and subclasses | A token or the callback `state` failed validation. |
| `EIAM4DCallbackHandlerException` | The `iss` in the authorization response does not match the client's issuer, or is missing when the discovery document declares `authorization_response_iss_parameter_supported` (RFC 9207). |
| `EIAM4DNetworkTimeoutException`, `EIAM4DNetworkUnreachableException`, `EIAM4DSSLCertificateException` | A network or TLS error occurred. |
| `EIAM4DHTTPClientErrorException`, `EIAM4DHTTPServerErrorException` and subclasses | The Admin API returned an error (403, 404, 409, other 4xx or 5xx responses), or UserInfo returned a 4xx or 5xx response. |
| `EIAM4DInvalidConfigurationException` | The configuration was rejected, for example because it uses `http://` for a remote host without an opt-in, or because an `https` realm advertises an `http` endpoint in its discovery document. |
| `EIAM4DDiscoveryFailedException` | The realm's discovery document could not be retrieved or read, for example due to an incorrect URL or realm, or an unexpected proxy page. |

Cancelling a login is not treated as an error: `OnFinally` is called, but `OnError` is not. In the asynchronous API, `OnError` receives the original exception object, with all its fields preserved. See [Core.md](docs/reference/Core.md) for the complete exception hierarchy and error codes.

## Migration

**Upgrading from 2.x:** Version 3.0 introduced several behavioural changes, primarily to enforce stricter security checks. Plain HTTP to remote hosts is rejected unless explicitly allowed, redirects are no longer followed, ID tokens are fully validated, network and Admin API failures use typed exceptions, and DMVC role checks are case-sensitive. `TIAM4DJWTMiddleware` was also deprecated. The [migration guide](docs/MIGRATION_3.1.md) explains each change with before-and-after code examples. The [CHANGELOG](CHANGELOG.md) contains the complete list.

**Upgrading from 3.0 to 3.1:** The DMVC integration now requires DMVCFramework 3.5.0, and the TMS provider requires TMS Cryptography Pack 1.5.1. The DMVC units have moved to `src\DMVC`, and `src\Lib\DelphiCSPRNG\src` must be removed from the project search path. Login now calls UserInfo by default; use `WithUserLoadMode(ulmTokenOnly)` if you want to rely on the token alone. In DMVC, `LoggedUser.UserName` now represents the username, and interfaces such as `IIAM4DClient` and `IIAM4DClientConfigBuilder` have new methods.

Chapter 11 of the [migration guide](docs/MIGRATION_3.1.md#11-from-30-to-31) explains how to adapt your code, with examples of the old and new APIs. The *Breaking* section of the [CHANGELOG](CHANGELOG.md#310---unreleased) lists all incompatible changes.

## Reference

| Document | Contents |
|---|---|
| [Core.md](docs/reference/Core.md) | builder, flows, callback modes, session, logout and revocation, discovery cache, HTTP clients, exceptions |
| [Security.md](docs/reference/Security.md) | JWT validator, JWKS, SSL modes and pinning, crypto providers |
| [Storage.md](docs/reference/Storage.md) | encrypted token storage, custom storage |
| [AdminAPI.md](docs/reference/AdminAPI.md) | users, roles, groups, sessions through the Admin REST API |
| [IdentityBrokering.md](docs/reference/IdentityBrokering.md) | `kc_idp_hint`, provider management and builders, SPID and CIE |
| [DMVC.md](docs/reference/DMVC.md) | filter bundle, Minimal API, helpers, configuration |
| [AsyncCore.md](docs/reference/AsyncCore.md) | promises, dispatch modes, combinators, retries |
| [KeycloakSetup.md](docs/reference/KeycloakSetup.md) | realm, clients for each scenario, users and roles |

For instructions on running the console test suites on Win32, Win64, and Linux64, including a suite that runs against a real Keycloak instance, see [tests/README.md](tests/README.md).

---

## License, contributing, roadmap

**License:** IAMClient4D is released under the Apache License 2.0. See [LICENSE](LICENSE) for details. Copyright (c) 2018-2026 Claudio Piffer. Bundled libraries retain their own licenses.

**Contributing:** Issues and pull requests are welcome. When reporting an issue, please include the Delphi, Keycloak, and platform versions, a minimal reproducible example, and any relevant logs with tokens and secrets removed. If you submit a pull request, follow the existing coding style, document the public API with `///` comments, and add tests to the appropriate suite in `tests/`.

**Contributors:** Claudio Piffer (author), with [Claude Code](https://claude.com/claude-code) by Anthropic as an AI pair programmer assisting with code and security reviews, tests, samples, and documentation.

**Roadmap:** Planned areas of development include:

- Persistent session storage.
- Avoiding decryption under an exclusive lock in `GetAccessToken`.
- Support for Device Authorization Grant, `private_key_jwt`, token introspection, multiple issuers, Token Exchange, and DPoP.
- An asynchronous version of `TIAM4DAuthorizedHTTPClient`.

**Acknowledgments:** Thanks to the projects and libraries that help make IAMClient4D possible: [Keycloak](https://www.keycloak.org/), [DMVCFramework](https://github.com/danieleteti/delphimvcframework) by Daniele Teti, [LockBox3](https://github.com/TurboPack/LockBox3), [TaurusTLS](https://github.com/TaurusTLS-Developers/TaurusTLS), [italia/spid-keycloak-provider](https://github.com/italia/spid-keycloak-provider), and [keycloak-cieid-provider](https://github.com/lscorcia/keycloak-cieid-provider).

**Support:** If you encounter a problem or have a question, you can use [GitHub Issues](https://github.com/claudio-piffer/IAMClient4D/issues), [GitHub Discussions](https://github.com/claudio-piffer/IAMClient4D/discussions), or [contact the author](mailto:claudio.piffer@gmail.com).

> This documentation was prepared with the assistance of AI (Claude Code) and checked against the source code. Every Delphi code block compiles with Delphi 13. If you find an error, please open an issue.
