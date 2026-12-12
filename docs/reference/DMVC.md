# DMVCFramework integration

**English** | [Italiano](DMVC.it.md)

IAMClient4D provides JWT-based protection for DelphiMVCFramework REST APIs through a filter bundle. The bundle validates the bearer token in each request, populates `Context.LoggedUser` and the typed claims, returns HTTP 401 or 503 responses when appropriate, and adds the bearer authentication scheme to Swagger/OpenAPI documents.

The integration units are located in `src/DMVC` under the `IAMClient4D.DMVC.*` namespace. Token validation is handled by `TIAM4DJWTValidator`, including signature verification, the `iss`, `aud` and `exp` claims, and JWKS retrieval (see [Security.md](Security.md)). For information on obtaining tokens from a client application, see [Core.md](Core.md).

**Requirements**: DMVCFramework 3.5.0 or later is required for filter bundles and `TMVCUser`. DMVCFramework is not bundled with the library; the samples and tests locate it through the `DMVCDir` MSBuild property (see the [README](../../README.md)). The integration works with the DMVC 3.5 hosts: Indy Direct, WebBroker and HTTP.sys. If you are upgrading from 2.x, see [MIGRATION_3.1.md, section 9](../MIGRATION_3.1.md#9-dmvcframework).

**Example**: [`samples/DMVC/ScientificCalculator`](../../samples/DMVC/ScientificCalculator/README.md) demonstrates the same API served twice, by a controller server and by a Minimal API server. It includes client roles, Swagger UI and a web client, and uses the Keycloak environment described in [Docker/README.md](../../Docker/README.md) (issuer `http://localhost:18180/auth/realms/iamclient4d`, audience `api-server`).

## Contents

- [Units](#units)
- [Registering the filters](#registering-the-filters)
- [Filter functions](#filter-functions)
- [TIAM4DJWTMiddlewareConfig](#tiam4djwtmiddlewareconfig)
- [Authenticator](#authenticator)
- [What a request goes through](#what-a-request-goes-through)
- [Public endpoints](#public-endpoints)
- [Roles and scopes](#roles-and-scopes)
- [Controller helpers](#controller-helpers)
- [The user: Context.IAMUser](#the-user-contextiamuser)
- [Claim DTOs](#claim-dtos)
- [Claims transformation](#claims-transformation)
- [Swagger / OpenAPI](#swagger--openapi)
- [Context keys and utilities](#context-keys-and-utilities)
- [Logging](#logging)
- [Deprecated middleware](#deprecated-middleware)
- [Web applications](#web-applications)
- [Tests](#tests)

## Units

| Unit | Content |
|------|---------|
| `IAMClient4D.DMVC.Filters` | `IAM4DJWTBundle`, `IAM4DJWTEndpointFilter`, `IAM4DSwaggerSecurityHTTPFilter` |
| `IAMClient4D.DMVC.Authenticator` | `TIAM4DJWTMiddlewareConfig`, `IIAM4DJWTAuthenticator`, `TIAM4DJWTAuthenticator` |
| `IAMClient4D.DMVC.Attributes` | `[IAM4DPublic]` |
| `IAMClient4D.DMVC.User` | `TIAM4DUserProviderConfig`, `IIAM4DUserProvider`: controls how `Context.IAMUser` is loaded and exposes `Invalidate` for its UserInfo cache. The provider implementation is in `IAMClient4D.DMVC.User.Internal` and is not part of the public API |
| `IAMClient4D.DMVC.Helpers` | `TIAM4DJWTHelper`, class helper for `TWebContext`: `JWT`, `Keycloak`, `Require*`, custom claims |
| `IAMClient4D.DMVC.DTO` | `TIAM4DJWTClaims`, `TIAM4DKeycloakClaims`, `TIAM4DKeycloakRealmAccess`, `TIAM4DKeycloakClientAccess` |
| `IAMClient4D.DMVC.ClaimsTransformation` | `IIAM4DClaimsTransformer`, `TIAM4DRolesClaimsTransformer` |
| `IAMClient4D.DMVC.Common` | Context keys, `BearerChallenge`, `SanitizeLogText`, `CaseInsensitiveComparer` |
| `IAMClient4D.DMVC.Middleware` | `TIAM4DJWTMiddleware`, deprecated |
| `IAMClient4D.DMVC.Internal` | Shared by the filters and the middleware; not public API |

## Registering the filters

### Engine-wide

Registering `FEngine.Use(IAM4DJWTBundle(...))` protects every controller action and Minimal API route. The order in which the engine filters are registered matters: the first filter registered is the outermost one.

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine uses=MVCFramework.Filters.OpenAPI,MVCFramework.OpenAPI3 -->
```delphi
var LInfo := Default(TMVCOpenAPIInfo);
LInfo.Title := 'Calculator API';
LInfo.Version := '1.0';

// 1. CORS first: it answers the preflight before any token is asked. A browser reads the
//    challenge (401/403) and Retry-After (503) only through the exposed headers
FEngine.Use(CORSHTTPFilter('http://localhost:8092', False, 'WWW-Authenticate,Retry-After'));

// 2. Token check
FEngine.Use(IAM4DJWTBundle(
  'http://localhost:18180/auth/realms/iamclient4d', // Issuer: OIDC discovery and JWKS
  'api-server'));                                   // Audience: the client ID of this API

// 3. The document after the bundle: the bearer scheme is added on the way out
FEngine.Use(OpenAPIHTTPFilter(FEngine, LInfo, '/openapi.json'));
```

- Requests handled before routing, such as CORS preflight requests, Swagger/OpenAPI documents served by `SwaggerHTTPFilter`/`OpenAPIHTTPFilter`, and static files, never reach the token validation step. The endpoint filter runs after routing.
- OPTIONS requests that reach an action are authenticated in the same way as other HTTP methods. The CORS filter must therefore handle preflight requests.
- Mark a controller or an individual action with `[IAM4DPublic]` to make it public. Overloaded actions (those with the same method name) are public only if every overload has the attribute. Minimal API routes covered by the engine-wide bundle always require a token, unless `AllowAnonymous` is enabled.

### On Minimal API route groups

If some Minimal API routes need to remain public, register the endpoint filter only on the protected route groups. Sharing an authenticator across groups allows them to use the same validator and JWKS cache.

When a bundle is registered on a route group, its HTTP filter is added to the engine after the filters registered during engine configuration. It therefore cannot see the Swagger/OpenAPI document. To include the bearer scheme in the document, register `IAM4DSwaggerSecurityHTTPFilter()` explicitly on the engine.

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine uses=MVCFramework.MinimalAPI,IAMClient4D.DMVC.Helpers -->
```delphi
var LAuthenticator: IIAM4DJWTAuthenticator := TIAM4DJWTAuthenticator.Create(
  TIAM4DJWTMiddlewareConfig.Create('http://localhost:18180/auth/realms/iamclient4d', 'api-server', ''));

FEngine.Use(IAM4DSwaggerSecurityHTTPFilter()); // bearer scheme in the document

// Protected group: token (401), then role (403, DMVC filter on LoggedUser.Roles)
FEngine.Prefix('/api/math')
  .Use(IAM4DJWTEndpointFilter(LAuthenticator))
  .Use(RequireRoleEndpointFilter('calculator-user'))
  .MapGet<TWebContext>('/whoami',
    function(AContext: TWebContext): IMVCResponse
    begin
      Result := Ok(AContext.JWT.PreferredUsername);
    end);

// Public group: no filter
FEngine.Prefix('/api/public')
  .MapGet('/ping',
    function: IMVCResponse
    begin
      Result := Ok('pong');
    end);
```

`TMVCRouteGroup` is a record, and `Use` returns a new group. Either chain the calls or retain the returned group. A bundle may only be registered once: registering the same bundle on both the engine and a group, or registering it twice, raises `EMVCConfigException` (DMVC). When several bundles or endpoint filters share an authenticator, token validation takes place only once per request.

## Filter functions

Unit `IAMClient4D.DMVC.Filters`.

| Function | Returns | Notes |
|----------|---------|-------|
| `IAM4DJWTBundle(AConfig)` | `IMVCFilterBundle` | Creates a `TIAM4DJWTAuthenticator` from the configuration |
| `IAM4DJWTBundle(AIssuer, AAudience, ASSLValidationMode = svmStrict, AExpectedAzp = '')` | `IMVCFilterBundle` | Configuration from `TIAM4DJWTMiddlewareConfig.Create(AIssuer, AAudience, '')` plus the two settings |
| `IAM4DJWTBundle(AAuthenticator)` | `IMVCFilterBundle` | Uses an existing authenticator, either a shared instance or a custom implementation. `nil` raises `EIAM4DInvalidConfigurationException` |
| `IAM4DJWTEndpointFilter(...)` | `TMVCEndpointFilter` | Provides the same three overloads as the bundle, with token validation but without Swagger integration |
| `IAM4DSwaggerSecurityHTTPFilter` | `TMVCHTTPFilter` | Adds the bearer scheme to Swagger 2.0 / OpenAPI 3 documents. Also included in the bundle |

The bundle consists of an HTTP filter (`IAM4DSwaggerSecurityHTTPFilter`) and an endpoint filter (`IAM4DJWTEndpointFilter`). The endpoint filter performs the following steps:

1. Calls `AuthenticateRequest` for every request, including requests to public actions. This allows a public action to identify the user when a valid token is supplied.
2. Allows controller actions marked with `[IAM4DPublic]` to proceed.
3. Otherwise, calls `AuthorizeRequest`. If access is denied, the 401 or 503 response has already been written, and the filter returns `nil` without executing the action.
4. If `LoggedUser.UserName` is still empty because the token contains no username, retrieves it from UserInfo (see [AuthorizeRequest](#authorizerequest)). If loading the user fails, the filter returns a 401, 403, 500 or 503 response, following the same rules as `Context.IAMUser`, and the action is not executed.

These responses use `application/json`, even if the action declares a different content type through `[MVCProduces]`.

## TIAM4DJWTMiddlewareConfig

Defined in `IAMClient4D.DMVC.Authenticator`, with an alias in `IAMClient4D.DMVC.Middleware`. This record has an `Initialize` operator, so every variable of this type starts with the defaults listed below, even when a local variable is populated field by field without calling `Create`.

`class function Create(const AIssuer, AAudience, AJWKS_URL: string): TIAM4DJWTMiddlewareConfig` initialises the record with its defaults and sets the three supplied fields.

| Field | Default | Meaning |
|-------|---------|---------|
| `Issuer` | `''`, required | Expected `iss`. Discovery and signing keys are retrieved for this issuer only |
| `Audience` | `''` | Expected `aud` (the API's client ID). Also used as the `realm` in authentication challenges and identifies the client whose roles are added to `LoggedUser.Roles` |
| `AudienceValidationEnabled` | `True` | Setting this to `False` accepts tokens issued to any client in the realm (a warning is logged at startup) |
| `JWKS_URL` | `''` | When empty, uses OIDC discovery from `Issuer`. When specified, uses the issuer's JWKS endpoint directly, without discovery |
| `JWKSCacheDurationMinutes` | 60 | JWKS cache TTL; values of 0 or less retain the provider's default |
| `ClockSkewSeconds` | 60 | Clock skew tolerance applied when the validator checks timestamps |
| `TokenHeaderName` | `'Authorization'` | Header containing the token; an empty name raises an exception |
| `TokenPrefix` | `'Bearer '` | Scheme prefix, compared case-insensitively (RFC 7235). A header using another scheme (e.g. `Basic`) is treated as having no token |
| `SubjectClaimName` | `'sub'` | Claim stored in `LoggedUser.CustomData['sub']`. Strings, numbers and booleans are represented as text. Falls back to `sub` if the claim is missing, `null`, blank, an object or an array. Used for `LoggedUser.UserName` only when `User.UsernameFallbackToSubject` is enabled (`sub:` followed by the subject). Must be a top-level key, not a JSON path |
| `RolesClaimName` | `'roles'` | Top-level claim (an array of strings or a single string) whose roles are added to `LoggedUser.Roles`; `''` disables it |
| `AllowAnonymous` | `False` | Allows requests without a token to proceed anonymously. Tokens that fail validation are still rejected |
| `SSLValidationMode` | `svmStrict` | TLS validation for discovery, JWKS and UserInfo requests (only UserInfo when using a custom JWT validator). Use `svmAllowSelfSigned` only in test environments (a warning is logged) |
| `PinnedPublicKeys` | `nil` | SHA-256 pins for the identity provider's certificate public key (in the format accepted by `IIAM4DClient.AddPinnedPublicKeys`), applied to discovery, JWKS and UserInfo requests. Cannot be combined with `SSLValidator`. On Linux, raises `ENotSupportedException` |
| `SSLValidator` | `nil` | Certificate validator for discovery, JWKS and UserInfo requests. With a custom JWT validator, it applies only to UserInfo; if neither an issuer nor `User.UserInfoEndpoint` is supplied, it is not used and its mode is not set. Its mode is set to `SSLValidationMode` and retained for the lifetime of the components using it (the authenticator's JWKS provider and its `UserProvider`'s UserInfo client). Reusing the same validator in a configuration with a different mode raises `EIAM4DInvalidConfigurationException`. Use one validator per configuration, shared across its web modules. The validator is called only in `svmAllowSelfSigned`, when pins are configured, or on Android |
| `ExpectedAzp` | `''` | Required `azp` (not checked when empty). Roles for this client are also added to `LoggedUser.Roles` |
| `RequireAzpWhenMultipleAud` | `True` | Requires `azp` when `aud` contains multiple values |
| `HTTPConnectTimeoutMs` | 10000 | Discovery and JWKS retrieval run in the request thread |
| `HTTPReceiveTimeoutMs` | 15000 | |
| `ExpectedTokenType` | `'Bearer'` | Expected payload `typ` (Keycloak uses `Bearer` for access tokens and `ID` for id_tokens). Tokens without `typ` are accepted; `''` disables the check |
| `AllowedHeaderTypes` | `['JWT', 'at+jwt']` | Accepted header `typ` values. `at+jwt` is defined by RFC 9068 (Keycloak client option: "Use 'at+jwt' as access token header type"). Use `['at+jwt']` to accept only that type or `['JWT']` to retain the 2.x behaviour |
| `RejectedTokenWarningIntervalSec` | 10 | Logs at most one warning per interval for rejected tokens; additional rejections are logged at debug level. Set to 0 to log every rejection as a warning |
| `ClaimsTransformer` | `nil` | See [Claims transformation](#claims-transformation) |
| `User` | token only | `TIAM4DUserProviderConfig`: controls how `Context.IAMUser` is loaded. See [The user](#the-user-contextiamuser) |

When using a custom validator (`TIAM4DJWTAuthenticator.Create(AValidator, AConfig)`), configure the validator directly: `JWKS_URL`, `JWKSCacheDurationMinutes`, `PinnedPublicKeys`, `ExpectedTokenType` and `AllowedHeaderTypes` are ignored. A warning is logged if `JWKS_URL` or pins are supplied. In this case, the HTTP timeouts, `SSLValidationMode` and `SSLValidator` apply only to the UserInfo endpoint used by `Context.IAMUser`.

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine -->
```delphi
var LConfig := TIAM4DJWTMiddlewareConfig.Create(
  'http://localhost:18180/auth/realms/iamclient4d', 'api-server', '');
LConfig.ClockSkewSeconds := 30;
LConfig.AllowedHeaderTypes := ['at+jwt']; // RFC 9068 access tokens only
LConfig.ExpectedAzp := 'calculator-web';  // only tokens issued to this client
FEngine.Use(IAM4DJWTBundle(LConfig));
```

### Startup errors

`EIAM4DInvalidConfigurationException` (unit `IAMClient4D.Exceptions`) is raised when the authenticator is created, either directly or through a bundle or filter function, in the following cases:

- `Issuer` is empty or consists only of `/` (built-in validator only);
- `Issuer` or `User.UserInfoEndpoint` is not a valid `http://` or `https://` URL with a host;
- `TokenHeaderName` is empty;
- `Audience` is empty while `AudienceValidationEnabled` is `True` (built-in validator only);
- both `PinnedPublicKeys` and `SSLValidator` are set, or a pin has an invalid format;
- the validator rejects `AllowedHeaderTypes`;
- `User.UserInfoEndpoint` uses plain HTTP to a non-loopback host without `User.AllowInsecureHTTP`, unless `Issuer` itself uses plain HTTP to a non-loopback host (an HTTPS issuer, a loopback issuer or an empty issuer with a custom validator does not count): the access token would be transmitted in clear text;
- `User.LoadMode` is not `ulmTokenOnly`, and neither `Issuer` nor `User.UserInfoEndpoint` is set (with a custom validator). The UserInfo endpoint cannot be determined;
- `User.CacheTTLSeconds` is negative or `User.MaxCacheEntries` is less than 1.

## Authenticator

Defined in `IAMClient4D.DMVC.Authenticator`. The authenticator is the common authentication component used by the bundle, the endpoint filter and the deprecated middleware. Create an instance explicitly if it needs to be shared across filters.

| Member | Description |
|--------|-------------|
| `TIAM4DJWTAuthenticator.Create(AConfig)` | Built-in `TIAM4DJWTValidator` with a dedicated `TIAM4DJWKSProvider` |
| `TIAM4DJWTAuthenticator.Create(AValidator, AConfig)` | Uses a custom `IIAM4DJWTValidator`. Applies `ClockSkewSeconds` and, if the validator supports `IIAM4DJWTValidatorConfigurable`, the audience and `azp` settings from `AConfig`. An existing `azp` setting is retained when `ExpectedAzp` is empty. `Audience` may be empty. A `nil` validator raises an exception |
| `AuthenticateRequest(AContext)` | Validates the bearer token, if present, and publishes the result (see below). Does not prevent the request from proceeding. Runs once per request and authenticator |
| `AuthorizeRequest(AContext): Boolean` | Applies the authentication policy: returns `True` to proceed, or writes a 401/503 response and returns `False` |
| `SetExpectedAzp(AValue)` | `''` clears the `azp` check |
| `SetRequireAzpWhenMultipleAud(AValue)` | |
| `SetAudienceValidationEnabled(AValue)` | Setting `True` when `Audience` is empty raises an exception (built-in validator only) |
| `SetClaimsTransformer(AValue)` | `nil` = none |
| `Config` | Copy of the current configuration |
| `UserProvider` | The `IIAM4DUserProvider` used by `Context.IAMUser` (available only on the `TIAM4DJWTAuthenticator` class): `Invalidate`, `Clear`, `CacheCount` |

Server threads call the authenticator concurrently. Its setters are not thread-safe, so configure it before the server starts handling requests.

## What a request goes through

### AuthenticateRequest

1. Sets `Context.Data['JWT_Auth_Status']` to `not_authenticated` and `Context.Data['JWT_Realm']` to `Audience`, then clears the claims and user information populated by any previous authenticator.
2. Reads the header specified by `TokenHeaderName`. If it does not contain `TokenPrefix`, the request is treated as having no token and authentication stops.
3. Sets the status to `invalid_token` and validates the token. If validation succeeds, it populates the context, invokes the claims transformer and sets the status to `authenticated`.
4. If validation fails, the status remains `invalid_token` (a rejected token, a validator returning no claims, or an unexpected error). It changes to `unavailable` if the identity provider cannot be reached during discovery or JWKS retrieval (`EIAM4DJWKSUnavailableException`), or if the claims transformer raises an exception. Any claims or `LoggedUser` data populated during authentication are cleared.

When authentication succeeds, the following data is populated:

| Target | Content |
|--------|---------|
| `LoggedUser.UserName` | The username, obtained from the claim configured in `User.ClaimMap` (`preferred_username` by default), never the email address or the bare subject. If the token lacks this claim, the username remains empty at this stage (unless `User.UsernameFallbackToSubject` is enabled: `sub:` followed by the subject, or `client:` followed by `azp`). On a protected route, a missing username is retrieved from UserInfo after authorization (see below) |
| `LoggedUser.Realm` | `azp` when present; otherwise `Audience` |
| `LoggedUser.LoggedSince` | `iat` (UTC) when present; otherwise the current UTC time |
| `LoggedUser.Roles` | Roles from the `RolesClaimName` claim, `realm_access.roles`, and the `resource_access` entries for `Audience` and `ExpectedAzp` only. Duplicates are removed using case-sensitive comparisons |
| `LoggedUser.CustomData` | `sub` (the subject from `SubjectClaimName`), `email` and `email_verified` (`True`/`False`), `given_name`, `family_name`, `name`, `iss`, `sid`, `acr`; `exp`, `iat` and `auth_time` in ISO 8601 UTC (`2026-01-01T00:00:00.000Z`); `scopes` and `groups` as comma-separated values. Only claims that are present are included |
| `Context.Data` | `JWT_Claims_JSON` (claims) and `JWT_Token` (raw token). Access these through `Context.JWT` and `Context.Keycloak` |

`LoggedUser` is cleared before the token data is applied. This prevents user information already loaded from a session from being mixed with the information from the token.

### AuthorizeRequest

| Status | `AllowAnonymous` | Answer |
|--------|------------------|--------|
| `authenticated` | any | Proceeds |
| `not_authenticated` | `True` | Proceeds anonymously |
| `not_authenticated` | `False` | 401, `WWW-Authenticate: Bearer realm="<Audience>"`, message `Missing or invalid Authorization header` |
| `invalid_token` | any | 401, `WWW-Authenticate: Bearer realm="<Audience>", error="invalid_token", error_description="Invalid or expired JWT token"` |
| `unavailable` | any | 503 `temporarily_unavailable`, with `Retry-After` if supplied by the JWKS provider. This indicates the number of seconds until its next attempt, capped at `IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS` (30). If the refresh interval exceeds 30 s, the client may retry before the next attempt and receive another 503 with the remaining delay. The client may retry using the same token |

The response body has the form `{"error": "unauthorized" | "temporarily_unavailable", "message": "...", "status": 401 | 503}`. The `realm` parameter is omitted when `Audience` is empty. Challenges follow RFC 6750: the `error` parameter is included only when a token was supplied.

For protected actions, an additional step takes place after authorization. If `LoggedUser.UserName` is empty because the access token does not contain a username (for example, in a Keycloak realm configured to keep personal data out of access tokens), the request's user information is retrieved from UserInfo regardless of `LoadMode`, and subsequent requests can use the [cache](#the-user-contextiamuser). The retrieved username is assigned to `LoggedUser.UserName`.

A failed load produces the same responses as `Context.IAMUser`, including 401 when the session has ended and 503 with `Retry-After` when appropriate. If UserInfo also lacks the username, for example because a client mapper is missing, the response is 403 `insufficient_scope`, and a warning identifies the missing claim.

A protected action therefore always has a username. Two configurations can cause every request to be rejected: a claim map that disables the username (`WithUsername('')`), and tokens for which no username is available in either source, such as machine-to-machine tokens from an identity provider that does not set `preferred_username`. For the latter case, there are three alternatives:

- Map the username to a claim already present in the token (`User.ClaimMap := TIAM4DUserClaimMap.Default.WithUsername('client_id')`, or use `'azp'` or `'sub'`).
- Enable `User.UsernameFallbackToSubject`. A token without a username then receives `sub:` followed by the subject, or `client:` followed by the `azp` if the subject is unavailable. No UserInfo request is made specifically to retrieve the username. In `ulmTokenOnly` mode, `Context.IAMUser` is built from the token and its `Username` remains absent; in `ulmAuto` and `ulmAlwaysUserInfo`, it may still retrieve data from UserInfo.
- Set `LoggedUser.UserName` in a [claims transformer](#claims-transformation). The supplied name is retained, and UserInfo is not called to retrieve it.

Public actions and anonymous requests do not perform this username lookup. In these cases, `LoggedUser.UserName` remains empty for a token without a username. Apart from the username check described above, 403 responses originate only from the [role and scope checks](#roles-and-scopes).

## Public endpoints

The `IAM4DPublicAttribute` attribute (unit `IAMClient4D.DMVC.Attributes`) makes all actions public when applied to a controller class, or just one action when applied to a method.

<!-- snippet ver=3.0 kind=decl ctx=dmvc_ctx uses=IAMClient4D.DMVC.Attributes -->
```delphi
type
  [MVCPath('/api')]
  TInfoController = class(TMVCController)
  public
    [MVCPath('/info')]
    [MVCHTTPMethod([httpGET])]
    [IAM4DPublic]
    function Info: IMVCResponse;
  end;

function TInfoController.Info: IMVCResponse;
begin
  // A valid token is still read; an invalid one is ignored here
  if Context.IsAuthenticated then
    Result := OKResponse('Hello ' + Context.JWT.PreferredUsername)
  else
    Result := OKResponse('Hello');
end;
```

- A public action runs whether the token is missing, invalid or valid. `Context.IsAuthenticated` is `True` only when authentication succeeds. If the claims transformer fails, the user remains anonymous and `CustomData` is empty.
- The attribute is read using RTTI and the qualified class name, with the result cached per action. The controller must therefore be declared in the interface section of its unit. Otherwise, its actions remain protected and a warning is logged.
- Minimal API routes do not support this attribute. Keep public routes in groups on which the filter is not registered.
- Controllers that serve their own Swagger/OpenAPI document must be marked with `[IAM4DPublic]`, as document paths are not automatically exempt from authentication.

## Roles and scopes

IAMClient4D does not provide role or scope attributes. DMVC's `[MVCRequiresAuthentication]` and `[MVCRequiresRole]` attributes are processed by DMVC's role-based authentication handler, not by the IAMClient4D filter, and have no effect when used with `IAM4DJWTBundle`. Use the following methods and filters to enforce authorization policies:

| Check | Where | Reads | Answer |
|-------|-------|-------|--------|
| `Context.RequireAnyRole`, `RequireAllRoles` | Action, `OnBeforeAction`, endpoint filter | `LoggedUser.Roles` | 403 `insufficient_scope` |
| `Context.RequireScope` | same | `scope` claim (`scp` when absent) | 403 `insufficient_scope` with `scope="..."` |
| `Context.RequireRealmRole`, `RequireAnyRealmRole` | same | `realm_access.roles` of the token | 403 `insufficient_scope` |
| `Context.RequireGroup` | same | `groups` claim of the token | 403 `insufficient_scope` |
| `RequireRoleEndpointFilter` (DMVC, `MVCFramework.Filters`) | Minimal API group, after the IAMClient4D filter | `LoggedUser.Roles` (any of) | 401 if `LoggedUser.IsValid` is false, 403 `Insufficient privileges`, no challenge |

All comparisons are case-sensitive, in line with Keycloak's role naming rules. `LoggedUser.Roles` contains a single list of role names, so a realm role and a client role with the same name are represented by one entry. To distinguish them, use `Context.Keycloak.RealmAccess.HasRole` or `Context.Keycloak.GetClientAccess('<client>').HasRole`. Both `RequireRealmRole` and `RequireGroup` read the signed token, so their results are unaffected by claims transformation.

To apply the same authorization policy to an entire controller:

<!-- snippet ver=3.0 kind=decl ctx=dmvc_ctx -->
```delphi
type
  [MVCPath('/api/advanced')]
  TAdvancedController = class(TMVCController)
  protected
    procedure OnBeforeAction(AContext: TWebContext; const AActionName: string;
      var AHandled: Boolean); override;
  end;

procedure TAdvancedController.OnBeforeAction(AContext: TWebContext; const AActionName: string;
  var AHandled: Boolean);
begin
  inherited;
  AContext.RequireAnyRole(['calculator-advanced']); // 401, 503 or 403 as EMVCException
end;
```

The following example implements the same check as a route group filter, returning IAMClient4D's 403 response (with a challenge and a generic message) rather than DMVC's response:

<!-- snippet ver=3.0 kind=decl ctx=dmvc_ctx -->
```delphi
function RequireIAM4DRole(const ARole: string): TMVCEndpointFilter;
begin
  Result :=
    function(const AContext: TWebContext; const ANext: TMVCEndpointFilterNext): IMVCResponse
    begin
      AContext.RequireAnyRole([ARole]);
      Result := ANext();
    end;
end;
```

## Controller helpers

`TIAM4DJWTHelper` is a class helper for `TWebContext`, defined in `IAMClient4D.DMVC.Helpers`. Each request has its own `TWebContext`, so no locking is required.

| Method | Description |
|--------|-------------|
| `JWT: TIAM4DJWTClaims` | Standard claims; `RawToken` contains the bearer token. The claims are parsed on every call, so retain the result in a local variable if needed more than once |
| `Keycloak: TIAM4DKeycloakClaims` | `realm_access`, `resource_access`, `groups`, `allowed-origins`. The claims are parsed on every call |
| `IsAuthenticated: Boolean` | Indicates whether a valid token was supplied and successfully validated for this request |
| `IsPublicEndpoint: Boolean` | `not IsAuthenticated` |
| `GetCustomClaim(AName[, ADefault])` | Returns the claim as text: strings unchanged, numbers and booleans as their JSON representation, and objects and arrays as compact JSON. Returns `''` or `ADefault` if the claim is missing or `null` |
| `TryGetCustomClaim(AName, out AValue)` | Works like `GetCustomClaim`, returning False when the claim is missing or `null` |
| `GetCustomClaimAsInteger(AName, ADefault = 0)`, `GetCustomClaimAsBoolean(AName, ADefault = False)` | Integer: a number with an integer value or a string of decimal digits, within the range of `Integer`. Boolean: `true`/`false` or the strings "true"/"false" (case-insensitive). Returns the supplied default in all other cases |
| `GetCustomClaimAsDateTime(AName)` | Converts Unix seconds to a UTC `TDateTime`. Accepts a JSON number (fractional part truncated) or an integer as interpreted by `TIAM4DUserFactory.ReadInteger` (`Int64`, a number or a string of decimal digits; negative values represent dates before 1970). Returns 0 when missing or invalid |
| `RequireAuthentication` | Returns 401 with an authentication challenge (`invalid_token` when a token was supplied), or 503 with `Retry-After` when the identity provider is unavailable |
| `RequireAnyRole(ARoles)`, `RequireAllRoles(ARoles)` | Checks `LoggedUser.Roles`; an empty `ARoles` results in a 403 response |
| `RequireScope(AScope)` | Includes `scope="AScope"` in the authentication challenge |
| `RequireRealmRole(ARole)`, `RequireAnyRealmRole(ARoles)` | Checks `realm_access.roles` in the token. Claims transformation does not affect these checks, even in `rmReplace` mode (use `RequireAnyRole` to check transformed roles) |
| `RequireGroup(AGroup)` | Checks the exact group name as emitted by the `groups` mapper (e.g. `/admins` when full paths are enabled), using the token's claims |
| `IAMUser: IIAM4DUser` | Returns the user associated with the request, or `nil` when not authenticated. See [The user](#the-user-contextiamuser) |
| `IAMUserProvider` | Returns the `IIAM4DUserProvider` associated with the request's authenticator (`nil` when using a custom `IIAM4DJWTAuthenticator`) |

- A claim name identifies a top-level key in the payload, not a JSON path. For example, `'https://app.example.com/tenant'` (Auth0, Okta) is treated as a literal key.
- The `Require*` methods raise `EMVCException`, leaving DMVC to render the response body. Each method starts by calling `RequireAuthentication`.
- A 403 response includes `WWW-Authenticate: Bearer realm="...", error="insufficient_scope", error_description="Insufficient permissions"` and the message `Insufficient permissions`. The specific permission required is logged as a warning but is never disclosed to the client.

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx -->
```delphi
Context.RequireScope('openid');
var LClaims := Context.JWT; // parsed once
var LTenant := Context.GetCustomClaim('https://app.example.com/tenant', 'default');
if not Context.Keycloak.GetClientAccess('api-server').HasRole('calculator-advanced') then
  raise EMVCException.Create(HTTP_STATUS.Forbidden, 'Insufficient permissions');
Writeln(LClaims.PreferredUsername, ' ', LTenant, ' ', LClaims.WasMfaUsed);
```

## The user: Context.IAMUser

`Context.IAMUser` exposes user information through the same `IIAM4DUser` interface used by the client library (see [Core.md, 7.4](Core.md#74-the-user-iiam4duser)). It provides `Sub`, `Issuer`, `Key`, standard user claims as properties, custom claims through `Attributes`, and `Roles`.

On the API side, `Sub` is obtained from the claim specified by `SubjectClaimName`, `Issuer` from the token's `iss`, and `Roles` from `LoggedUser.Roles` after claims transformation. The role claims in the claim map are not used.

User information is loaded on demand, once per request, when an action accesses the property. Subsequent reads create a new object from the claims already loaded, without additional network requests. If an action needs the user object more than once, store it in a local variable.

The `TIAM4DJWTMiddlewareConfig.User` field (`TIAM4DUserProviderConfig`, unit `IAMClient4D.DMVC.User`) controls how user information is loaded:

| Field | Default | Meaning |
|-------|---------|---------|
| `LoadMode` | `ulmTokenOnly` | `ulmTokenOnly`: uses the access token without a network request (`Source` is `usAccessToken`), unless the username specified by `ClaimMap` is missing, in which case it uses UserInfo as in `ulmAuto`. `ulmAuto`: uses the access token when it contains the claims for `RequiredProperties` and every claim in `RequiredClaims` (following the same rules as the client); otherwise uses UserInfo. `ulmAlwaysUserInfo`: always uses UserInfo. UserInfo claims are merged over the access token claims as in the client (`Source` is `usUserInfo`), retaining the token's identity, `auth_time` and roles |
| `ClaimMap` | OpenID Connect names | `TIAM4DUserClaimMap`, as in the client |
| `RequiredProperties` | `[upUsername, upGivenName, upFamilyName]` | Properties whose claims must be present in the access token for `ulmAuto` to use it; `[]` requires at least one personal claim |
| `RequiredClaims` | none | Claims that must be present in the access token for `ulmAuto` to use it |
| `CacheTTLSeconds` | 300 | UserInfo responses are cached by issuer, user `Sub`, client (`azp`) and token scopes; 0 disables caching. Concurrent requests for the same entry share a single UserInfo call, with the other requests waiting for its result. If the identity provider fails (5xx, 429, network, timeout, certificate or configuration error), waiting requests with identical HTTP timeouts, `SSLValidationMode` and `SSLValidator` fail with the same error rather than issuing another call. Other failures, such as 401, 403 or another 4xx response, may be specific to the token used for the call, so each waiting request issues its own call |
| `MaxCacheEntries` | 10000 | When the cache is full, expired entries are removed first, followed by one eighth of the oldest entries |
| `UserInfoEndpoint` | `''` | When `''`, uses the `userinfo_endpoint` from the discovery document for `Issuer`. The document's `issuer` is checked, and an HTTPS issuer requires an HTTPS endpoint. Failed discovery is retried after 10 s. A document from another issuer or without a usable `userinfo_endpoint` is a configuration error (500 `server_error`). An explicitly supplied endpoint, or an endpoint discovered for a non-HTTPS `Issuer`, must use HTTPS or loopback HTTP, unless `Issuer` itself uses plain HTTP to a non-loopback host. An empty issuer (with a custom validator) is treated as HTTPS. Otherwise, unless `AllowInsecureHTTP` is enabled, a supplied endpoint causes a startup error and a discovered one a 500 response |
| `AllowInsecureHTTP` | `False` | For development and testing only. Allows a `UserInfoEndpoint` using plain HTTP to a non-loopback host when `Issuer` uses HTTPS, is on the loopback, or is empty (custom validator). With a loopback issuer, this also applies to a discovered endpoint (e.g. the internal address of a Keycloak container). Access tokens are then transmitted in clear text, and a warning is logged at startup |
| `UsernameFallbackToSubject` | `False` | When `True` and the token has no username, sets `LoggedUser.UserName` to `sub:` followed by its subject (`SubjectClaimName`, falling back to `sub`), or `client:` followed by its `azp` if the subject is missing (`IAM4D_USERNAME_FALLBACK_SUBJECT_PREFIX`, `IAM4D_USERNAME_FALLBACK_CLIENT_PREFIX`). This takes place before claims transformation, and no UserInfo request is made to obtain the username. In `ulmTokenOnly` mode, `Context.IAMUser` is built from the token, with `Username` absent. Intended for client credentials tokens from identity providers that do not supply `preferred_username`. The prefix prevents a client or subject named `admin` from being mistaken for the user `admin`: Keycloak 26.8's default user profile disallows `:` in usernames, but other identity providers or a realm without that restriction may allow it. The fallback also applies to a person's token without a username (`UserName` becomes `sub:` followed by `sub`, while `Context.IAMUser.Username` may still be retrieved from UserInfo) |

UserInfo requests use the bearer token from the incoming request, so the API does not need its own client secret. The requests are made through `TIAM4DUserInfoClient` (see [Core.md, 7.8](Core.md#78-user-of-an-access-token-received-from-a-client)), with the configured timeouts and TLS settings, and reuse HTTP connections. The `sub` returned by UserInfo must match the subject in the token.

There are three common configurations:

1. **The API only needs to identify the caller.** Use `ulmTokenOnly` (the default). No network request is needed when the token contains the username. Associate application data with `Key`.
2. **The API needs personal data that the realm keeps out of the access token.** Use `ulmAuto` or `ulmAlwaysUserInfo` with caching enabled.
3. **The API maintains its own user registry.** Use `ulmTokenOnly`, identify users in the registry by `Issuer` + `Sub`, and load roles from the database through the [claims transformer](#claims-transformation).

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine uses=IAMClient4D.User -->
```delphi
var LConfig := TIAM4DJWTMiddlewareConfig.Create(
  'http://localhost:18180/auth/realms/iamclient4d', 'api-server', '');
LConfig.User.LoadMode := ulmAuto;      // UserInfo when the token lacks username, given or family name
LConfig.User.CacheTTLSeconds := 120;
FEngine.Use(IAM4DJWTBundle(LConfig));
```

<!-- snippet ver=3.0 kind=decl ctx=dmvc_ctx -->
```delphi
type
  [MVCPath('/api')]
  TProfileController = class(TMVCController)
  public
    [MVCPath('/profile')]
    [MVCHTTPMethod([httpGET])]
    function Profile: IMVCResponse;
  end;

function TProfileController.Profile: IMVCResponse;
begin
  var LUser := Context.IAMUser;
  Result := OKResponse(Format('%s <%s> %s', [LUser.FullName.ValueOrDefault,
    LUser.Email.ValueOrDefault, LUser.Attributes['fiscal_code']]));
end;
```

If loading user information fails, the library raises `EMVCException`. The exception never contains personal data or the response body returned by the identity provider:

| UserInfo | Answer |
|----------|--------|
| 401 (session ended, token revoked) | 401, `WWW-Authenticate` `error="invalid_token"`, `error_description="The session has ended"` |
| `sub` of another subject, a token without `sub` (UserInfo not called) | 401 `invalid_token` |
| 403 (e.g. the token has no `openid` scope) | 403 `insufficient_scope` |
| 200 without the username, the token without it too (a mapper of the client is missing) | 403 `insufficient_scope` on protected actions (`LoggedUser.UserName`); `Context.IAMUser` returns the user with `Username` absent |
| 429 (rate limiting) | 503 `temporarily_unavailable`, including its `Retry-After` value (capped at `IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS`, 30) |
| Another 4xx (e.g. a wrong endpoint), 5xx, redirect, signed or encrypted response (`application/jwt`, not supported: the log names the cause), network, discovery | 503 `temporarily_unavailable`, with `Retry-After` when available (capped at 30) |
| A discovery document of another issuer, without `userinfo_endpoint`, with one that is not an `http(s)` URL, an `http` one for an `https` `Issuer`, or plain HTTP to another host for an `Issuer` on the loopback without `AllowInsecureHTTP` | 500 `server_error`, without `Retry-After`: retrying cannot resolve a configuration error |

UserInfo returns claims according to the protocol mappers configured for the client that obtained the token and the scopes it was granted. The cache therefore maintains a separate entry for each client (`azp`) and set of scopes (`scope`, or `scp` when absent; ordering and duplicates are ignored). This prevents tokens issued to a different client, or granted fewer scopes, from receiving data retrieved with broader permissions.

Cached user information can remain available for up to `CacheTTLSeconds` after logout. To invalidate it, use the following methods:

- `Context.IAMUserProvider.Invalidate(Issuer, Sub)` removes all entries for the subject within that issuer, across all clients and scopes, for example after a profile update. Use `Issuer` and `Sub` from `Context.IAMUser`, so the subject matches `SubjectClaimName`.
- `Invalidate(Sub)` removes the subject's entries across all issuers.
- `Clear` removes all cached entries.

Authenticators with identical `Issuer`, `UserInfoEndpoint`, `CacheTTLSeconds` and `MaxCacheEntries` settings share the same cache. With WebBroker, which creates a web module and authenticator for each concurrent request, an `Invalidate` call therefore affects every module.

When a custom `IIAM4DJWTAuthenticator` is used, `Context.IAMUser` is built from the access token using the default claim map.

Access tokens are validated offline using the identity provider's signing keys. The session itself is not checked with the identity provider, so a valid token remains accepted until its expiry, even after logout or session revocation. Token introspection (RFC 7662), which requires a confidential client for the API, is not supported. Keep access token lifetimes short.

## Claim DTOs

Defined in `IAMClient4D.DMVC.DTO`. These types are records and do not need to be freed. Timestamps are represented as UTC `TDateTime` values (0 when the claim is missing). String fields accept JSON strings, numbers and booleans, converting the latter two to text. A `null` value, blank string, object or array leaves the field empty. Arrays of names retain only string elements.

**`TIAM4DJWTClaims`**

| Field | Claim |
|-------|-------|
| `Subject`, `Issuer`, `JwtId`, `AuthorizedParty`, `Acr`, `TokenType`, `SessionId` | `sub`, `iss`, `jti`, `azp`, `acr`, `typ`, `sid` |
| `Audience: TArray<string>` | `aud`, string or array |
| `ExpirationTime`, `IssuedAtTime`, `NotBeforeTime`, `AuthTime` | `exp`, `iat`, `nbf`, `auth_time` |
| `Email`, `EmailVerified`, `PreferredUsername`, `GivenName`, `FamilyName`, `Name` | OIDC standard claims |
| `Roles: TArray<string>` | `roles` claim only (not `RolesClaimName`, not Keycloak roles) |
| `Scopes: TArray<string>` | `scope` (space-separated string or array), else `scp` (Entra ID) |
| `Amr: TArray<string>` | `amr` (RFC 8176) |
| `RawToken` | The bearer token (set by `Context.JWT`) |

| Method | Description |
|--------|-------------|
| `IsExpired`, `IsNotYetValid` | Checks against the current UTC time without clock skew tolerance; returns `False` if `exp`/`nbf` is absent |
| `HasRole`, `HasAnyRole`, `HasAllRoles` | Checks `Roles`; returns `False` for an empty list |
| `HasScope` | Checks `Scopes` |
| `HasAuthMethod(AMethod)`, `WasMfaUsed`, `WasPasskeyUsed` | Checks `Amr`; a passkey corresponds to `user`, `hwk` or `swk` |
| `ToJSON: TJSONObject` | The caller must free the returned object. Timestamps are represented in ISO 8601 UTC |
| `Empty`, `ParseFromPayload(APayload)` | Class functions |

**`TIAM4DKeycloakClaims`**: `RealmAccess: TIAM4DKeycloakRealmAccess` (`Roles`, `HasRole`, `HasAnyRole`), `ResourceAccess: TArray<TIAM4DKeycloakClientAccess>` (`ClientID`, `Roles`, `HasRole`, `HasAnyRole`; clients without roles are skipped), `Groups`, `AllowedOrigins`.

| Method | Description |
|--------|-------------|
| `GetClientAccess(AClientID)` | Returns the roles of the specified client, or an empty record if absent |
| `HasGroup(AGroup)` | Checks for an exact match |
| `GetAllRoles` | Returns realm roles and roles from all clients (unlike `LoggedUser.Roles`) |
| `GetAllRoles(AClientID)` | Returns realm roles and roles from the specified client |
| `ToJSON`, `Empty`, `ParseFromPayload` | As above |

All `Has*` comparisons are case-sensitive.

## Claims transformation

Defined in `IAMClient4D.DMVC.ClaimsTransformation`. The identity provider handles authentication, while the application can implement its own authorization rules. A claims transformer enriches `LoggedUser` after successful token validation, for example by loading roles from the application's database.

**`IIAM4DClaimsTransformer.Transform(AContext, AClaims, AUser)`**

- Called once per request, only when the token is valid and after `LoggedUser` has been populated. `AClaims` is read-only and is freed after the call.
- The token itself is not modified. `Context.JWT`, `Context.Keycloak` and `RequireRealmRole`/`RequireGroup` continue to use the claims signed by the identity provider. `RequireAnyRole`/`RequireAllRoles` and DMVC's `RequireRoleEndpointFilter` use `LoggedUser.Roles` instead.
- The transformer may be called concurrently, so its implementation must be thread-safe.
- An exception causes the request to be rejected with 503 `temporarily_unavailable` and is logged as an error, even when `AllowAnonymous` is enabled.

**`TIAM4DRolesClaimsTransformer`** populates `LoggedUser.Roles` with the roles returned by a loader.

`Create(ALoader, AMode = rmReplace, ACacheTTLSeconds = 60, AMaxCacheEntries = 10000)`

| Parameter | Description |
|-----------|-------------|
| `ALoader: TIAM4DRolesLoader` | `function(const ASubject: string; const AClaims: TJSONObject): TArray<string>`. `ASubject` is `LoggedUser.CustomData['sub']`. Return an empty array for an unknown user. The loader is required |
| `AMode` | `rmReplace`: use only the loaded roles. `rmMerge`: combine token roles with loaded roles |
| `ACacheTTLSeconds` | Cache entries are keyed by issuer and subject; 0 invokes the loader on every request |
| `AMaxCacheEntries` | When the cache is full, expired entries are removed first, followed by one eighth of the oldest entries |

Invalid arguments raise `EIAM4DInvalidConfigurationException`. If the subject is missing, the loader is not called; in `rmReplace` mode, the user receives no roles. Loaded role names are trimmed, blank entries are removed and duplicates are discarded.

The loader runs outside the cache lock, so concurrent cache misses may invoke it more than once for the same subject. Remember that a subject is unique only within its issuer. When working with multiple identity providers, retrieve the issuer from the `iss` claim in `AClaims`.

| Member | Description |
|--------|-------------|
| `Invalidate(ASubject)` | Invalidates the subject across all issuers |
| `Invalidate(AIssuer, ASubject)` | Invalidates the subject for the specified issuer only |
| `Clear` | Removes all cached entries |
| `CacheCount` | Number of cached entries, including expired entries that have not yet been purged |
| `Mode` | |

If a load is already in progress when `Invalidate` or `Clear` is called, the roles it returns are applied to that request but are not stored in the cache.

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine uses=IAMClient4D.DMVC.ClaimsTransformation -->
```delphi
var LConfig := TIAM4DJWTMiddlewareConfig.Create(
  'http://localhost:18180/auth/realms/iamclient4d', 'api-server', '');
LConfig.ClaimsTransformer := TIAM4DRolesClaimsTransformer.Create(
  function(const ASubject: string; const AClaims: TJSONObject): TArray<string>
  begin
    // e.g. SELECT role FROM user_roles WHERE subject = :subject
    Result := ['reports-reader'];
  end,
  TIAM4DRolesMode.rmMerge, 120);
FEngine.Use(IAM4DJWTBundle(LConfig));
```

## Swagger / OpenAPI

`IAM4DSwaggerSecurityHTTPFilter`, which is included in the bundle, runs after the inner filters. For a GET request whose file name (the last path segment) contains `swagger`, `openapi` or `api-docs` and ends with `.json`, it adds the following entries to the JSON document:

- OpenAPI 3: `components.securitySchemes.bearer` (`type: http`, `scheme: bearer`, `bearerFormat: JWT`);
- Swagger 2.0: `securityDefinitions.bearer` (API key in the `Authorization` header, value `Bearer <token>`);
- In both formats, a global `security` requirement for `bearer`. Existing entries are preserved.

The document must be generated by a filter registered after the IAMClient4D filter (`OpenAPIHTTPFilter`, `SwaggerHTTPFilter`) and returned either as text or as a `TMemoryStream`. Non-2xx responses (for example, a missing route or an error from an inner filter) and compressed responses are left unchanged. Documents that are neither Swagger 2.0 nor OpenAPI 3 are also left unchanged, with a warning written to the log.

Do not register `CompressionHTTPFilter` between the IAMClient4D filter and the document filter. Register it first, as the outermost filter, or after the document filter.

## Context keys and utilities

Unit `IAMClient4D.DMVC.Common`.

| Constant | Value | Content of `Context.Data` |
|----------|-------|---------------------------|
| `CONTEXT_KEY_AUTH_STATUS` | `JWT_Auth_Status` | `AUTH_STATUS_AUTHENTICATED` (`authenticated`), `AUTH_STATUS_NOT_AUTHENTICATED` (`not_authenticated`, no token), `AUTH_STATUS_INVALID_TOKEN` (`invalid_token`), `AUTH_STATUS_UNAVAILABLE` (`unavailable`) |
| `CONTEXT_KEY_JWT_CLAIMS` | `JWT_Claims_JSON` | Validated claims as JSON |
| `CONTEXT_KEY_JWT_TOKEN` | `JWT_Token` | Raw token |
| `CONTEXT_KEY_REALM` | `JWT_Realm` | Realm of the challenges (`Audience`) |
| `CONTEXT_KEY_RETRY_AFTER` | `JWT_Retry_After` | Number of seconds to include in `Retry-After` for a 503 response |
| `IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS` | `30` | Maximum `Retry-After` value for a 503 response from the DMVC integration (bundle, filters, middleware). Longer delays from UserInfo or the JWKS provider are capped at 30 |
| `CONTEXT_KEY_USER_PROFILE`, `CONTEXT_KEY_USER_SOURCE` | `__IAM4D_USER_*__` | The request's `Context.IAMUser`, once loaded |
| `CONTEXT_KEY_STD_JSON`, `CONTEXT_KEY_KC_JSON`, `CACHE_KEY`, `KC_CACHE_KEY` | | Deprecated and no longer populated; to be removed in 4.0.0 |

| Routine | Description |
|---------|-------------|
| `BearerChallenge(ARealm, AError, ADescription, AScope = '')` | Constructs the `WWW-Authenticate` value for the Bearer scheme, omitting empty parameters and restricting values to characters permitted by RFC 6750 |
| `SanitizeLogText(AText, AMaxLength = 512)` | Escapes control characters (`\r`, `\n`, `\t`, `\xHH`, `\uHHHH`) and limits the output length, appending the original length |
| `CaseInsensitiveComparer` | Shared `IEqualityComparer<string>`. No longer used internally since 3.0, but retained for application code |

## Logging

Logging is handled through the DMVC logger (LoggerPro).

| Event | Level |
|-------|-------|
| Authenticator created (issuer, audience, JWKS URL, number of pins) | info |
| Audience check off, `svmAllowSelfSigned` | warning at startup |
| `AllowAnonymous` on | info at startup |
| `User.LoadMode` other than `ulmTokenOnly`: "Context.IAMUser may call the UserInfo endpoint (cache N s)" | info at startup |
| `User.AllowInsecureHTTP` with a `User.UserInfoEndpoint` in plain HTTP to a host other than the loopback | warning at startup |
| Rejected token | Warning at most once per `RejectedTokenWarningIntervalSec` (with the count of additional rejections); debug otherwise. The reason is sanitised because `iss`, `alg` and `kid` come from the client |
| Identity provider unavailable, claims transformer failure, unexpected validation error, UserInfo unavailable (another 4xx included) | error |
| UserInfo refused (session ended, another subject, 403) | debug |
| Username neither in the access token nor in UserInfo | warning, with the name of the claim only |
| 403 of the `Require*` helpers (user, method, path, what was required) | Warning. The user is identified by `LoggedUser.UserName` (the username claim specified in `User.ClaimMap`). If the realm maps a personal identifier to this claim (e.g. the fiscal code), it will appear in the log |
| `[IAM4DPublic]` not readable (controller in the implementation section) | Warning, once per action |

## Deprecated middleware

`TIAM4DJWTMiddleware` (unit `IAMClient4D.DMVC.Middleware`) is a classic DMVC middleware. Like other classic middleware in DMVC 3.5, it is deprecated (compiler warning W1000) and will be removed in IAMClient4D 4.0.0.

It uses the same authenticator: `OnBeforeRouting` performs authentication, `OnBeforeControllerAction` applies `[IAM4DPublic]` and `AuthorizeRequest`, and `OnAfterRouting` adds the Swagger authentication scheme. It protects controller actions only, because Minimal API routes never reach the middleware.

Available constructors: `Create(AConfig)`, `Create(AIssuer, AAudience, AJWKS_URL, AExpectedAzp = '')`, `Create(AIssuer, AAudience, ASSLValidationMode = svmStrict, AExpectedAzp = '')`, `Create(AValidator, AConfig)`.

The setters `SetExpectedAzp`, `SetRequireAzpWhenMultipleAud`, `SetAudienceValidationEnabled` and `SetClaimsTransformer` must be called before the server starts. The `Authenticator` property exposes the authenticator so that it can be passed to `IAM4DJWTEndpointFilter`.

To migrate to the filter bundle, replace `FEngine.AddMiddleware(TIAM4DJWTMiddleware.Create(...))` with `FEngine.Use(IAM4DJWTBundle(...))`. See [MIGRATION_3.1.md, 9.1](../MIGRATION_3.1.md#91-from-the-middleware-to-the-filter-bundle) for details.

## Web applications

The DMVC integration is designed to protect APIs. A server-side web application that signs users in through Authorization Code with PKCE uses `IIAM4DClient` from the core library, with one client instance per user session (see [Core.md](Core.md)). The `WebClient` in the ScientificCalculator sample demonstrates this approach, using the confidential client `calculator-web` and calling the API with the user's access token.

## Tests

[`tests/DMVC/RuntimeTest`](../../tests/DMVC/RuntimeTest/README.md) starts a real DMVC server with a fake validator, so no identity provider is required. The tests exercise the bundle, endpoint filter, middleware, `[IAM4DPublic]`, controller helpers, authentication challenges, logging, 503 responses, claims transformation, `Context.IAMUser` with a fake UserInfo endpoint (including caching and discovery), and Swagger security injection over HTTP. The suite covers Indy Direct and WebBroker on Win32, Win64 and Linux64:

```bat
tests\DMVC\RuntimeTest\run_tests.bat
tests\DMVC\RuntimeTest\run_tests.bat Linux64
```
