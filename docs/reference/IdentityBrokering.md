# Identity brokering

**English** | [Italiano](IdentityBrokering.it.md)

This guide covers identity brokering in IAMClient4D 3.1. With identity brokering, Keycloak delegates authentication to an external identity provider (Microsoft Entra ID, Google, Facebook, Microsoft accounts, LinkedIn, GitHub, GitLab, SPID, CIE ID, or any OpenID Connect, OAuth 2.0 or SAML 2.0 provider), while the application continues to receive Keycloak tokens.

IAMClient4D lets you initiate a login directly with a specific provider (`kc_idp_hint`) and manage identity providers and their mappers through the Keycloak Admin REST API. It also provides builders that apply secure defaults. For more information about login flows, see [Core.md](Core.md); for token validation, see [Security.md](Security.md); and for managing users and their federated identities, see [AdminAPI.md](AdminAPI.md).

## Contents

- [Units](#units)
- [Direct login (kc_idp_hint)](#direct-login-kc_idp_hint)
- [Identity provider manager](#identity-provider-manager)
- [Records](#records)
- [Copies, secrets and aliases](#copies-secrets-and-aliases)
- [Errors](#errors)
- [Builders](#builders)
- [OpenID Connect](#openid-connect)
- [Microsoft Entra ID](#microsoft-entra-id)
- [OAuth 2.0](#oauth-20)
- [Social providers](#social-providers)
- [SAML 2.0](#saml-20)
- [SPID and CIE ID](#spid-and-cie-id)
- [Provider types without a builder](#provider-types-without-a-builder)
- [Tests and samples](#tests-and-samples)

## Units

| Unit | Content |
|------|---------|
| `IAMClient4D.IdentityProvider.Core` | Records, `IIAM4DIdentityProviderManager`, `IIAM4DIdentityProviderManagerAsync`, `IAM4D_IDP_PROVIDER_OIDC` / `_SAML` / `_OAUTH2`, `IAM4D_IDP_SECRET_MASK` |
| `IAMClient4D.IdentityProvider.Keycloak` | `TIAM4DKeycloakIdentityProviderManager` (sync), JSON mapping |
| `IAMClient4D.IdentityProvider.Keycloak.Async` | `TIAM4DKeycloakIdentityProviderManagerAsync` |
| `IAMClient4D.IdentityProvider.Builders` | Builders, aliases (`IAM4D_IDP_ALIAS_*`), provider types (`IAM4D_IDP_PROVIDER_*`), mapper types (`IAM4D_IDP_MAPPER_*`), NameID formats (`IAM4D_SAML_NAMEID_*`), `IAM4D_SPID_REGISTRY_URL` |
| `IAMClient4D.Core`, `IAMClient4D.Config.Builder` | `IAM4D_IDP_HINT_NONE`, `StartAuthorizationFlowAsync(AIdpHint)`, `GenerateAuthURL(..., AIdpHint)`, `TIAM4DAuthRequestOptions.WithIdpHint`, `WithIdentityProvider` |

## Direct login (kc_idp_hint)

The hint specifies the **alias** of an identity provider configured in the realm. Keycloak uses it to skip its own login page and redirect the user directly to that provider.

| Where | Effect |
|-------|--------|
| `TIAM4DClientConfigBuilder.WithIdentityProvider(AAlias)` | Applies to every login initiated by the client (`Config.IdpHint`). Other `With*` methods preserve this setting. Available only for Authorization Code; Client Credentials and other grants raise `EInvalidOpException` |
| `StartAuthorizationFlowAsync(AIdpHint = '')`, `StartAuthorizationFlowAsync(AIdpHint, ALoginHint)` | Applies to a single login |
| `GenerateAuthURL(ALoginHint = '', AIdpHint = '')` | Generates the authorization URL for an external callback (after `InitializeAuthorizationFlow`) |
| `TIAM4DAuthRequestOptions.WithIdpHint` | Specifies the provider alongside the other options for a single login |

An explicit argument takes precedence over the configured hint. If the argument is empty, the client uses `Config.IdpHint`; if both are empty, Keycloak displays its own login page. To display that page even when a provider is configured, pass `IAM4D_IDP_HINT_NONE` (`'/none'`, defined in `IAMClient4D.Core` and never a valid provider alias). This prevents the client from sending a hint.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
// Every login of this client goes to Entra ID
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
  .WithIdentityProvider('entra')
  .Build;

// One login: the application shows its own buttons and passes the alias
LClient.StartAuthorizationFlowAsync('cie')
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      ShowMessage('Logged in');
    end)
  .Run;

// Keycloak login page for this login, despite WithIdentityProvider
LClient.StartAuthorizationFlowAsync(IAM4D_IDP_HINT_NONE).Run;
```

- `kc_idp_hint` is a hint, not an access restriction. Removing it from the URL brings back the Keycloak login page. To hide a provider from that page, use `HideOnLogin`. To enforce a specific provider on the server side, override the Keycloak client's browser flow with the *Identity Provider Redirector* authenticator.
- For SPID, configure a separate provider for each SPID identity provider (Poste, Aruba, InfoCert, etc.), each with its own alias (for example, `spid-poste`). The application displays the available providers and passes the alias selected by the user. Entra ID and CIE each use a single provider.

## Identity provider manager

The manager is available in the `IAMClient4D.IdentityProvider.Keycloak` and `.Keycloak.Async` units. `TIAM4DKeycloakIdentityProviderManager` inherits from `TIAM4DKeycloakAdminBase` and shares the user manager's constructors, token handling, HTTP client pool, redirect policy, timeouts, response size limit and URL encoding (see [AdminAPI.md, Construction](AdminAPI.md#construction)).

`TIAM4DKeycloakIdentityProviderManagerAsync` provides the following constructors: `Create(ASyncManager)`, `Create(AClient, ABaseURL = '', ARealm = '', AAllowInsecureHTTP = False)` and `Create(AAccessToken, ABaseURL, ARealm, AAllowInsecureHTTP = False)`. Each asynchronous method executes its synchronous counterpart in a task, with callbacks dispatched to the main thread by default (see [AsyncCore.md](AsyncCore.md)). The wrapper can safely be released while its operations are still running.

**Token.** The access token must carry the `realm-management` roles `view-identity-providers` for read operations and `manage-identity-providers` for write operations, or the `realm-admin` role. Keycloak 26.8.2 and later also require the audience provided by the `kc-admin-api` client scope (see [AdminAPI.md, Admin token](AdminAPI.md#admin-token) and [KeycloakSetup.md](KeycloakSetup.md#admin-rest-api-client)). Without it, every request returns HTTP 401. In the [sample environment](../../Docker/README.md), an access token that `iam4d-sample-app` obtains for the user `demo` has both the required permissions and audience.

All paths in the following table are relative to `{BaseURL}/admin/realms/{realm}/identity-provider`. Every method has a corresponding `...Async` method.

| Method | Request | Notes |
|--------|---------|-------|
| `GetIdentityProviders` | `GET instances?first=&max=100`, page by page | Retrieves all providers (Keycloak 24+ returns 100 per request). Stops when a page contains fewer than 100 entries or the server ignores pagination. Retrieves the token again before requesting each page |
| `GetIdentityProviders(ASearch, AFirst, AMax)` | `GET instances?search=&first=&max=` | Retrieves a single page. `ASearch` matches the alias: prefix by default (`name*`), substring (`*name*`), exact match (`"name"`), or all aliases when empty. An `AFirst` value below 0 or an `AMax` value below 1 raises an exception before the request |
| `GetIdentityProvider(AAlias)`, `TryGetIdentityProvider` | `GET instances/{alias}` | If the provider is not found: `EIAM4DHTTPNotFoundException` / `Found` is False |
| `CreateIdentityProvider(AIdP)` | `POST instances` | Does not send `InternalID` |
| `UpdateIdentityProvider(AIdP)` | `PUT instances/{alias}` | |
| `SaveIdentityProvider(AIdP)` | `GET`, then `PUT` or `POST` | Creates or updates a provider based on its alias |
| `DeleteIdentityProvider(AAlias)` | `DELETE instances/{alias}` | Raises `EIAM4DHTTPNotFoundException` if the provider does not exist |
| `IsProviderInstalled(AProviderID)` | `GET providers/{id}` | Returns True if the provider type is available in Keycloak (for example, `IAM4D_IDP_PROVIDER_SPID` when the SPID extension is installed). HTTP 400 and 404 return False |
| `ImportConfig(AProviderID, AFromURL): TIAM4DConfigMap` | `POST import-config` | Keycloak downloads the OIDC discovery document or SAML metadata and returns the configuration derived from it. The URL must be reachable from Keycloak. Empty arguments raise an exception |
| `ExportServiceProviderMetadata(AAlias): string` | `GET instances/{alias}/export` | Returns Keycloak's SAML service provider descriptor for a single SAML provider. For SPID and CIE, see [SPID and CIE ID](#spid-and-cie-id) instead |
| `GetMappers(AAlias)` | `GET instances/{alias}/mappers` | |
| `GetMapper(AAlias, AMapperID)` | `GET instances/{alias}/mappers/{id}` | Raises `EIAM4DHTTPNotFoundException` if the mapper belongs to a different provider |
| `GetMapperTypes(AAlias)` | `GET instances/{alias}/mapper-types` | Returns the mapper types supported by the provider, including their properties, sorted by ID |
| `CreateMapper(AMapper): string` | `POST instances/{alias}/mappers` | Returns the new mapper ID without sending the original `ID`. The alias, name and mapper type are required |
| `UpdateMapper(AMapper)` | `PUT .../mappers/{id}` | `ID` required |
| `DeleteMapper(AAlias, AMapperID)` | `DELETE .../mappers/{id}` | |

The manager raises `EIAM4DInvalidConfigurationException` if an alias is empty or contains `/`, `\`, `?`, `#`, `%`, `&` or a space. Creating or updating a provider also requires a `ProviderID`.

**Keycloak versions.** The manager has been tested with Keycloak 26.8, 26.7 and 25.0. It sends `HideOnLogin` as the `hideOnLogin` field used by Keycloak 26 and as the `hideOnLoginPage` configuration key used by earlier versions. If Keycloak returns HTTP 400 with *Unrecognized field "hideOnLogin"*, the manager retries the request without that field. When reading a provider, it gives precedence to the field, falling back to the configuration key, which it then removes from `Config`.

## Records

The records are defined in `IAMClient4D.IdentityProvider.Core`. Keycloak uses a common representation for all identity providers (`IdentityProviderRepresentation`); only the `ProviderID` and configuration vary by provider type. `TIAM4DIdentityProvider` mirrors that representation, allowing the library to read and update providers originally configured through the admin console.

### TIAM4DIdentityProvider

| Property | Keycloak field | Notes |
|----------|----------------|-------|
| `Alias` | `alias` | Identifies the provider and forms part of its broker URLs (`{realm URL}/broker/{alias}/endpoint`) |
| `DisplayName` | `displayName` | Button text on the login page |
| `ProviderID` | `providerId` | `oidc`, `saml`, `oauth2`, `google`, `spid-saml`, ... |
| `InternalID` | `internalId` | Effectively read-only: never sent when creating a provider |
| `Enabled` | `enabled` | Set to True by `Create` |
| `TrustEmail` | `trustEmail` | Treats email addresses supplied by the provider as verified. See the individual builders for guidance on when this is safe |
| `StoreToken`, `AddReadTokenRoleOnCreate` | `storeToken`, `addReadTokenRoleOnCreate` | Retention of the provider's tokens |
| `LinkOnly` | `linkOnly` | Allows linking existing accounts only, not login |
| `HideOnLogin` | `hideOnLogin` / `hideOnLoginPage` | Hides the provider from the login page while allowing access through `kc_idp_hint` |
| `FirstBrokerLoginFlowAlias`, `PostBrokerLoginFlowAlias` | same names | Authentication flows |
| `Config` | `config` | `TIAM4DConfigMap` |
| `SyncMode` | config `syncMode` | `ismDefault` (removes the key and uses Keycloak's default), `ismImport`, `ismLegacy`, `ismForce`, `ismInherit` |

`TIAM4DIdentityProvider.Create(AAlias, AProviderID)` trims both arguments and sets `Enabled`. The `TIAM4DIdentityProviderTryResult` record contains `Found` and `IdentityProvider`.

### TIAM4DConfigMap

An ordered collection of string key-value pairs, with case-sensitive keys and entries stored in insertion order. It has value semantics: assigning a map, or a record containing a map, creates an independent copy.

| Member | Notes |
|--------|-------|
| `Values[AKey]` | Reads the value (an empty string if the key is missing) or writes it (adding or replacing the entry). An empty key raises `EArgumentException` |
| `Contains`, `TryGetValue`, `Remove`, `Clear`, `Count`, `Entries` | |
| `GetBool(AKey, ADefault = False)`, `SetBool` | Stores `'true'` or `'false'` and reads the value case-insensitively |
| `Merge(ASource)` | Adds or replaces entries using the keys and values from `ASource` |

When Keycloak returns configuration values as JSON numbers or booleans, the map preserves their JSON text representation.

### Mappers

`TIAM4DIdentityProviderMapper` contains `ID` (not sent on creation), `Name`, `IdentityProviderAlias`, `MapperType` (for example, `hardcoded-role-idp-mapper`, `IAM4D_IDP_MAPPER_*`) and `Config`. Use `Create(AIdentityProviderAlias, AName, AMapperType)` to initialise a mapper.

`TIAM4DIdentityProviderMapperType`, returned by `GetMapperTypes`, describes the available mapper types through `ID`, `Name`, `Category`, `HelpText` and `Properties`. Each property is a `TIAM4DConfigProperty` record with `Name`, `DisplayLabel`, `HelpText`, `PropertyType`, `DefaultValue`, `Options`, `Secret`, `Required` and `ReadOnly`.

## Copies, secrets and aliases

- **Copies.** When creating a provider or mapper, the manager omits `InternalID` and the mapper `ID`, respectively. This allows a provider or mapper retrieved from Keycloak to be recreated under a different alias or in another realm.
- **Secret mask.** Keycloak returns the client secret as `**********` (`IAM4D_IDP_SECRET_MASK`). On update, leaving this mask in `clientSecret` preserves the stored secret. However, Keycloak 26.8.1+ returns HTTP 400 if the update also changes the client ID, token URL, client authentication or other destination settings. In that case, supply the actual secret. If the mask appears in any other configuration key, or in any key when creating a provider, the manager raises `EIAM4DInvalidConfigurationException` before sending the request, since Keycloak would otherwise store the mask itself as the secret. When copying a provider, supply the actual secret before creating it.
- **Alias.** An existing alias cannot be renamed: Keycloak 26 returns HTTP 400. Instead, create a provider with the new alias and delete the old one. Mappers and existing user links (federated identities) are not transferred automatically.

## Errors

| Case | Exception |
|------|-----------|
| Invalid argument, builder validation (`Build`), secret mask, 3xx response | `EIAM4DInvalidConfigurationException` |
| 403 (missing `manage-identity-providers` / `view-identity-providers`) | `EIAM4DInsufficientPermissionsException` |
| 404, missing alias or mapper | `EIAM4DHTTPNotFoundException` |
| 409 (alias already exists) | `EIAM4DHTTPConflictException` |
| other 4xx (400: configuration rejected by Keycloak; 401: missing `kc-admin-api` audience) | `EIAM4DHTTPClientErrorException` (`StatusCode`, `ResponseBody`) |
| 5xx | `EIAM4DHTTPServerErrorException` |
| Response body exceeds the manager's `MaxResponseBytes` (default `IAM4D_ADMIN_MAX_RESPONSE_BYTES`, 16 MiB), regardless of status | `EIAM4DResponseTooLargeException` |

The identity provider manager uses the same HTTP status-to-exception mapping as the user manager: see [AdminAPI.md, Errors](AdminAPI.md#errors).

## Builders

The builders are defined in `IAMClient4D.IdentityProvider.Builders`. Each builder exposes an interface (`TIAM4DxxxIdPBuilder.New` returns `IIAM4DxxxIdPBuilder`). Its `Build` method returns a `TIAM4DIdentityProvider` record that can be passed to `CreateIdentityProvider`, `UpdateIdentityProvider` or `SaveIdentityProvider`.

`Build` validates the configuration and raises `EIAM4DInvalidConfigurationException` if it is invalid. The builder applies its security settings last, so they cannot be disabled through `WithConfig`. Where a security check can be disabled, the builder provides an explicit method for doing so.

| Builder | `New` | Provider type |
|---------|-------|---------------|
| `TIAM4DOidcIdPBuilder` | `New(AAlias)` | `oidc` |
| `TIAM4DEntraIdPBuilder` | `New(AAlias = 'entra')` | `oidc` |
| `TIAM4DOAuth2IdPBuilder` | `New(AAlias)` | `oauth2` |
| `TIAM4DGoogleIdPBuilder` | `New(AAlias = 'google')` | `google` |
| `TIAM4DFacebookIdPBuilder` | `New(AAlias = 'facebook')` | `facebook` |
| `TIAM4DMicrosoftIdPBuilder` | `New(AAlias = 'microsoft')` | `microsoft` |
| `TIAM4DLinkedInIdPBuilder` | `New(AAlias = 'linkedin')` | `linkedin-openid-connect` |
| `TIAM4DGitHubIdPBuilder` | `New(AAlias = 'github')` | `github` |
| `TIAM4DGitLabIdPBuilder` | `New(AAlias = 'gitlab')` | `gitlab` |
| `TIAM4DSamlIdPBuilder` | `New(AAlias)` | `saml` |
| `TIAM4DSpidIdPBuilder` | `New(AAlias)` | `spid-saml` (extension) |
| `TIAM4DCieIdPBuilder` | `New(AAlias = 'cie')` | `cieid-saml` (extension) |

Builder aliases must match `^[A-Za-z0-9._-]+$`. When registering Keycloak with the external provider, use `{Keycloak}/realms/{realm}/broker/{alias}/endpoint` as the redirect URI (OIDC or OAuth 2.0) or the assertion consumer service URL (SAML).

**Common methods** (available on each builder where applicable):

| Method | Effect | Not on |
|--------|--------|--------|
| `WithClient(AClientID, AClientSecret)` | Sets `clientId` (trimmed) and `clientSecret`. `Build` requires a client ID and a secret, except that no secret is required with `private_key_jwt` | SAML, SPID, CIE |
| `WithDisplayName` | `DisplayName` | |
| `WithScopes(AScopes)` | Replaces the default scopes with a space-separated `defaultScope` value | SAML, SPID, CIE |
| `WithPrompt(APrompt)` | config `prompt` | Facebook, LinkedIn, GitHub, GitLab, SAML, SPID, CIE |
| `WithSyncMode` | `SyncMode` | |
| `WithTrustEmail(AValue = True)` | Sets `TrustEmail`, subject to the validation rules of the individual builder | GitHub |
| `WithHideOnLogin(AValue = True)` | `HideOnLogin` | |
| `WithFirstBrokerLoginFlow(AFlowAlias)` | `FirstBrokerLoginFlowAlias` | |
| `WithConfig(AKey, AValue)` | Sets any other configuration key | |

Whenever a builder enables PKCE, it sets `pkceEnabled` and uses `S256` as the `pkceMethod`.

## OpenID Connect

Use `TIAM4DOidcIdPBuilder` for providers such as Okta, Auth0, ADFS, Ping, another Keycloak instance or a self-managed GitLab installation.

| Method | Effect |
|--------|--------|
| `WithImportedConfig(AConfig)` | Imports provider endpoints from `ImportConfig(IAM4D_IDP_PROVIDER_OIDC, discovery URL)`, replacing `authorizationUrl`, `tokenUrl`, `userInfoUrl`, `jwksUrl`, `logoutUrl`, `issuer`, `tokenIntrospectionUrl` and `metadataDescriptorUrl` as a group. Keys missing from the imported document are removed |
| `WithEndpoints(AAuthorizationURL, ATokenURL, AUserInfoURL = '', ALogoutURL = '')` | Sets endpoints manually; an empty value removes the corresponding key. When used with `WithImportedConfig`, the last call takes precedence |
| `WithJwksURL`, `WithIssuer` | Set `jwksUrl` and `issuer`, respectively (multiple issuers may be separated by commas) |
| `WithClientAuthMethod(AMethod, ASigningAlgorithm = '')` | `ocaClientSecretPost` (default), `ocaClientSecretBasic`, `ocaPrivateKeyJwt` (no secret required; Keycloak signs with a realm key, so register `{realm URL}/protocol/openid-connect/certs` with the provider), `ocaClientSecretJwt` |
| `DisableIssuerCheck`, `DisableSignatureValidation`, `DisablePkce` | Explicitly disable the corresponding security checks or PKCE |

By default, the builder requests the `openid profile email` scopes, uses `client_secret_post`, checks the issuer, validates signatures against the JWKS (`useJwksUrl`) and enables PKCE with S256.

`Build` raises an exception in any of the following cases:

- the alias, client, authorization URL or token URL is missing;
- the issuer is missing while issuer validation is enabled, or the JWKS URL is missing while signature validation is enabled;
- a signing algorithm is specified without a JWT authentication method, or the algorithm belongs to an incompatible family (`private_key_jwt`: `RS256`..`RS512`, `PS256`..`PS512`, `ES256`..`ES512`, `EdDSA`; `client_secret_jwt`: `HS256`, `HS384`, `HS512`);
- `TrustEmail` is enabled while issuer validation or signature validation is disabled. A token issued by a different issuer, or a forged token, could otherwise claim the email address of an existing user (nOAuth).

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DOidcIdPBuilder.New('okta')
    .WithImportedConfig(LManager.ImportConfig(IAM4D_IDP_PROVIDER_OIDC,
      'https://example.okta.com/.well-known/openid-configuration'))
    .WithClient('okta-client-id', 'okta-client-secret')
    .WithClientAuthMethod(ocaClientSecretBasic)
    .WithDisplayName('Okta')
    .Build);
```

## Microsoft Entra ID

`TIAM4DEntraIdPBuilder` configures OpenID Connect against `login.microsoftonline.com`. Register an application in Entra ID, providing the redirect URI and creating a client secret.

- `WithTenant(ATenant)` is required. It accepts a directory ID (GUID), `organizations`, `common`, `consumers` or a domain name containing letters, digits, `.` and `-`.
- The builder configures the authorization, token and logout endpoints under `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/`, the JWKS endpoint `.../discovery/v2.0/keys` and the UserInfo endpoint `https://graph.microsoft.com/oidc/userinfo`. It also enables PKCE S256, selects `client_secret_post` and sets the display name to `Microsoft`.
- The issuer `https://login.microsoftonline.com/{tenant}/v2.0` is checked only when a directory ID is specified, since multi-tenant tokens identify the user's own tenant.
- `WithTrustEmail` requires a directory ID; otherwise, `Build` raises an exception. Without a fixed directory ID, tokens from any tenant are accepted, and Microsoft does not verify the `email` claim (nOAuth).

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DEntraIdPBuilder.New
    .WithTenant('6f1c3a52-0b7e-4d2a-9c8f-2e5d7b4a1c90')  // directory ID, or 'organizations'
    .WithClient('entra-application-id', 'entra-client-secret')
    .WithSyncMode(ismImport)
    .Build);
```

## OAuth 2.0

`TIAM4DOAuth2IdPBuilder` is intended for providers that support OAuth 2.0 but not OpenID Connect, such as Strava, Discord, Dropbox or an internal API. Keycloak uses the access token to retrieve the user's profile from the UserInfo endpoint; there is no token signature or issuer to validate. If the provider supports OpenID Connect, prefer `TIAM4DOidcIdPBuilder`.

| Method | Effect |
|--------|--------|
| `WithImportedConfig(AConfig)` | Imports `authorizationUrl`, `tokenUrl`, `userInfoUrl` and `tokenIntrospectionUrl` from `ImportConfig(IAM4D_IDP_PROVIDER_OAUTH2, metadata URL)` |
| `WithEndpoints(AAuthorizationURL, ATokenURL, AUserInfoURL)` | All three URLs are required by `Build`. When used with `WithImportedConfig`, the last call takes precedence |
| `WithUserProfileClaims(AUserID, AUserName, AEmail)` | Sets `userIDClaim`, `userNameClaim` and `emailClaim` to the corresponding JSON fields in the UserInfo response (dot notation for nested fields). Empty values retain Keycloak's defaults (`sub`, `preferred_username`, `email`) |
| `WithNameClaims(AFullName, AGivenName, AFamilyName)` | `fullNameClaim`, `givenNameClaim`, `familyNameClaim` (defaults `name`, `given_name`, `family_name`) |
| `WithClientAuthMethod`, `DisablePkce` | As for OpenID Connect |

By default, the builder requests no scopes, enables PKCE S256 and uses `client_secret_post`. The user ID must be stable and unique, as Keycloak uses it to link accounts. Enable `WithTrustEmail` only for providers that verify email addresses: Keycloak has no `email_verified` claim in this flow.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DOAuth2IdPBuilder.New('strava')
    .WithEndpoints('https://www.strava.com/oauth/authorize', 'https://www.strava.com/oauth/token',
      'https://www.strava.com/api/v3/athlete')
    .WithClient('strava-client-id', 'strava-client-secret')
    .WithScopes(['read'])
    .WithUserProfileClaims('id', 'username', '')
    .WithNameClaims('', 'firstname', 'lastname')
    .WithDisplayName('Strava')
    .Build);
```

## Social providers

For these built-in providers, Keycloak already knows the endpoints. The builders configure the client, scopes, PKCE where supported, and security checks that Keycloak does not enable by default.

| Builder | Defaults | Specific methods | Trust email |
|---------|----------|------------------|-------------|
| `TIAM4DGoogleIdPBuilder` | scopes `openid profile email`, PKCE | `WithHostedDomains(ADomains)` sets `hostedDomain` to restrict login to Google Workspace accounts in the specified domains (converted to lowercase). Use `['*']` on its own to accept any Workspace account but exclude personal accounts. Invalid domains raise an exception | Google sets `email_verified` |
| `TIAM4DFacebookIdPBuilder` | scopes `email public_profile`, no PKCE | `WithFetchedFields(AFields)` sets `fetchedFields` to request additional Graph API fields beyond `id`, `name`, `email`, `first_name` and `last_name`. Each may require a corresponding permission in the scopes | Disabled by default. Enabling it allows a Facebook account to take over a local account with the same email address |
| `TIAM4DMicrosoftIdPBuilder` | tenant `consumers`, scope `User.Read`, PKCE | `WithTenant` accepts `consumers` (personal accounts, also the default when empty), `common`, `organizations` or a directory ID. Uses OAuth 2.0 with the Microsoft Graph profile and no id_token; for work accounts, prefer `TIAM4DEntraIdPBuilder` | Available only with a directory ID; otherwise `Build` raises an exception (nOAuth) |
| `TIAM4DLinkedInIdPBuilder` | scopes `openid profile email`, no PKCE | | Keycloak reads `email_verified` from the id_token |
| `TIAM4DGitHubIdPBuilder` | scope `user:email`, PKCE | `WithEnterprise(ABaseURL, AApiURL)` configures GitHub Enterprise Server. Provide both URLs or neither; both must use `https` | Not supported because Keycloak does not check whether the email address is verified. Setting `TrustEmail` manually causes `Build` to raise an exception |
| `TIAM4DGitLabIdPBuilder` | scopes `openid read_user email` (`openid` is required), PKCE; validates the id_token signature and issuer (`https://gitlab.com`) | Supports gitlab.com only (Keycloak 26 hard-codes its URLs). For a self-managed GitLab instance, use `TIAM4DOidcIdPBuilder` with its discovery document | Requires the `email` scope |

Facebook accounts registered with a phone number have no email address, so Keycloak asks the user to provide one on first login. For GitHub Apps, add `WithConfig('githubJsonFormat', 'true')`.

`AttributeMapper(AIdentityProviderAlias, AJsonField, AUserAttribute)` is available for Google, Facebook, Microsoft, LinkedIn and GitHub. It returns a mapper of type `<provider>-user-attribute-mapper`, which imports a profile field into a user attribute with sync mode `INHERIT`. Declare the target attribute in the realm's user profile. Keycloak does not provide an attribute importer for GitLab.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DGoogleIdPBuilder.New
    .WithClient('google-client-id', 'google-client-secret')
    .WithHostedDomains(['example.com'])
    .WithTrustEmail
    .Build);
LManager.CreateMapper(TIAM4DGoogleIdPBuilder.AttributeMapper('google', 'picture', 'picture'));

LManager.SaveIdentityProvider(
  TIAM4DGitHubIdPBuilder.New
    .WithClient('github-client-id', 'github-client-secret')
    // .WithEnterprise('https://github.example.com', 'https://github.example.com/api/v3')
    .Build);
```

**iOS apps.** App Store guideline 4.8 (Login Services) requires apps that use a third-party or social login for the primary account to offer an equivalent privacy-preserving login service, such as Sign in with Apple. Exceptions include government electronic identities (SPID, CIE ID) and enterprise-only accounts. Keycloak requires an extension to support Sign in with Apple, and IAMClient4D does not provide a dedicated builder for it (see [Provider types without a builder](#provider-types-without-a-builder)).

## SAML 2.0

Use `TIAM4DSamlIdPBuilder` to configure ADFS, Shibboleth, Google Workspace (SAML) or other SAML identity providers.

| Method | Effect |
|--------|--------|
| `WithImportedConfig(AConfig)` | Imports the identity provider settings from `ImportConfig(IAM4D_IDP_PROVIDER_SAML, metadata URL)`: `idpEntityId`, `singleSignOnServiceUrl`, `singleLogoutServiceUrl`, `signingCertificate`, `encryptionPublicKey`, bindings and NameID format. The builder retains its own signature settings |
| `WithIdentityProviderEndpoints(AEntityID, ASingleSignOnURL, ASigningCertificate, ASingleLogoutURL = '')` | Configures provider settings manually using POST bindings. When used with `WithImportedConfig`, the last call replaces the provider data from the earlier call |
| `WithMetadataURL(AURL)` | Keycloak reads and refreshes the signing keys from the metadata (`useMetadataDescriptorUrl`) |
| `WithServiceProviderEntityID(AEntityID)` | `entityId` (default: the realm URL) |
| `WithNameIDFormat(AFormat)` | `IAM4D_SAML_NAMEID_PERSISTENT`, `_TRANSIENT`, `_EMAIL`, `_UNSPECIFIED`; overrides the imported format |
| `WithPrincipal(AType, AAttribute = '')` | `sptSubject` (NameID), `sptAttribute`, `sptFriendlyAttribute` with the attribute name |
| `DisableRequestSigning` | Disables signing of AuthnRequests |
| `AllowUnsignedAssertions` | Allows unsigned assertions while continuing to validate the response signature |
| `DisableSignatureValidation` | Disables signature validation entirely (test environments only) |

The builder defaults to signed AuthnRequests and assertions, signature validation, POST bindings, `RSA_SHA256`, persistent NameID (unless imported or explicitly set) and the subject NameID as the principal.

`Build` raises an exception if the entity ID or single sign-on URL is missing; if signature validation is enabled but no signing certificate is available and `WithMetadataURL` is not used; if a non-subject principal has no attribute; if the principal is a transient NameID; or if `TrustEmail` is enabled without signature validation.

`AttributeMapper(AIdentityProviderAlias, AAttributeName, AUserAttribute)` returns a `saml-user-attribute-idp-mapper` that maps a named SAML attribute to a user attribute.

Use `ExportServiceProviderMetadata(AAlias)` to obtain the service provider descriptor to register with the identity provider.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DSamlIdPBuilder.New('adfs')
    .WithImportedConfig(LManager.ImportConfig(IAM4D_IDP_PROVIDER_SAML,
      'https://adfs.example.com/FederationMetadata/2007-06/FederationMetadata.xml'))
    .WithNameIDFormat(IAM4D_SAML_NAMEID_EMAIL)
    .WithDisplayName('Corporate account')
    .Build);
LManager.CreateMapper(TIAM4DSamlIdPBuilder.AttributeMapper('adfs',
  'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname', 'firstName'));
var LMetadata := LManager.ExportServiceProviderMetadata('adfs');
```

## SPID and CIE ID

`TIAM4DSpidIdPBuilder` requires the Keycloak extension `italia/spid-keycloak-provider` (provider type `spid-saml`), while `TIAM4DCieIdPBuilder` requires `lscorcia/keycloak-cieid-provider` (provider type `cieid-saml`). The extension version must match the Keycloak version. Use `IsProviderInstalled` to check whether the required extension is installed.

**Common profile** (AgID rules). Both builders apply the following settings in `New` and preserve them when importing metadata:

- signed AuthnRequests and assertions, signature validation and signed SP metadata. `Build` re-enables these settings even if they have been changed through `WithConfig`;
- `forceAuthn`, POST bindings, `RSA_SHA256`, transient NameID and `fiscalNumber` as the principal attribute;
- authentication level SpidL2 (`WithLevel(slL1 | slL2 | slL3)`, comparison `minimum`) and attribute consuming service index 1;
- `TrustEmail` enabled and sync mode `FORCE` by default. Use `WithTrustEmail(False)` or `WithSyncMode` to change these settings.

| Method | Effect |
|--------|--------|
| `WithImportedConfig(AConfig)` | Imports identity provider settings from the metadata |
| `WithServiceProviderEntityID`, `WithLevel` | |
| `WithAttributeConsumingService(AIndex, AName)` | Sets the index (0 or greater) and service name; both are required by `Build` |
| `WithOrganization(AName, ADisplayName, AURL, ALocale = 'it')` | Sets the organisation details in the SP metadata |

`Build` also requires the identity provider's signing certificate, either imported or supplied manually, unless Keycloak is configured to read the metadata through `WithMetadataURL` (SPID only).

The identity provider sends only the attributes requested in the SP metadata. Keycloak derives this list from the configured mappers. Use `AttributeMapper(AIdentityProviderAlias, AAttribute, AUserAttribute)` to add a mapper for `fiscalNumber` (the principal) and one for each additional attribute you need (`email`, `name`, `familyName`, etc.).

**SP metadata.** `ExportServiceProviderMetadata` does not include the contact details required by AgID. Instead, register the metadata published by the extensions: `TIAM4DSpidIdPBuilder.ServiceProviderMetadataURL(AKeycloakURL, ARealm)` (`{Keycloak}/realms/{realm}/spid-sp-metadata`, covering all SPID providers in the realm) and `TIAM4DCieIdPBuilder.ServiceProviderMetadataURL` (`.../cieid-sp-metadata`).

### SPID

Configure one Keycloak provider for each SPID identity provider. Their metadata URLs are available in the AgID registry (`IAM4D_SPID_REGISTRY_URL`).

| Method | Effect |
|--------|--------|
| `WithMetadataURL`, `WithIdentityProviderEndpoints` | As for SAML |
| `WithPublicServiceProvider(AIpaCode, AEmail, APhone = '')` | For public administrations; requires an IPA code |
| `WithPrivateServiceProvider(AVatNumber, AFiscalCode, ACompany, AEmail, APhone = '')` | Requires a VAT number (including the country code, for example `IT12345678901`) or a fiscal code |
| `WithBillingContact(ACompany, AEmail, APhone, ARegisteredName, AAddress, AStreetNumber, APostalCode, ACity, AProvince, ACountry = 'IT')` | Available only for private service providers; otherwise `Build` raises an exception |

The extension reads organisation and contact details from the first enabled SPID provider in alias order. Configure those details on every SPID provider.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DSpidIdPBuilder.New('spid-poste')
    .WithDisplayName('Poste ID')
    .WithImportedConfig(LManager.ImportConfig(IAM4D_IDP_PROVIDER_SPID,
      'https://registry.spid.gov.it/entities-idp/https%3A%2F%2Fposteid.poste.it'))
    .WithLevel(slL2)
    .WithAttributeConsumingService(1, 'Servizi online')
    .WithOrganization('Comune di Esempio', 'Comune di Esempio', 'https://www.comune.esempio.it')
    .WithPublicServiceProvider('c_x000', 'protocollo@comune.esempio.it')
    .WithHideOnLogin
    .Build);
LManager.CreateMapper(TIAM4DSpidIdPBuilder.AttributeMapper('spid-poste', 'fiscalNumber', 'fiscalNumber'));
var LMetadataURL := TIAM4DSpidIdPBuilder.ServiceProviderMetadataURL('http://localhost:18180/auth', 'iamclient4d');
```

### CIE ID

| Method | Effect |
|--------|--------|
| `WithEnvironment(ceProduction \| cePreProduction)` | Selects the endpoints for the identity server (production by default). Can be called before or after `WithImportedConfig` |
| `MetadataURL(AEnvironment = ceProduction)` (class) | Returns the identity server's metadata URL for use with `ImportConfig` |
| `WithPublicServiceProvider(ACompany, AIpaCode, AIpaCategory, AEmail, APhone = '')` | Public administration |
| `WithPrivateServiceProvider(ACompany, AVatNumber, AFiscalCode, AEmail, APhone = '')` | Private service provider |
| `WithTechnicalContact(ACompany, AVatNumber, AFiscalCode, AEmail, APhone = '')` | Technical contact |

The default display name is `CIE ID`. `Build` rejects imported metadata that belongs to a different identity server from the one selected with `WithEnvironment`. If `WithEnvironment` is not called, the imported metadata determines the environment.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DCieIdPBuilder.New
    .WithEnvironment(cePreProduction)
    .WithImportedConfig(LManager.ImportConfig(IAM4D_IDP_PROVIDER_CIE,
      TIAM4DCieIdPBuilder.MetadataURL(cePreProduction)))
    .WithAttributeConsumingService(1, 'Servizi online')
    .WithPublicServiceProvider('Comune di Esempio', 'c_x000', 'L6', 'protocollo@comune.esempio.it')
    .WithOrganization('Comune di Esempio', 'Comune di Esempio', 'https://www.comune.esempio.it')
    .Build);
```

## Provider types without a builder

For provider types without a dedicated builder, such as the built-in `bitbucket` and `paypal` providers or an extension for Sign in with Apple, configure the provider manually using the same configuration keys as in the Keycloak admin console.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
var LIdP := TIAM4DIdentityProvider.Create('bitbucket', 'bitbucket');
LIdP.Config.Values['clientId'] := 'bitbucket-client-id';
LIdP.Config.Values['clientSecret'] := 'bitbucket-client-secret';
LManager.CreateIdentityProvider(LIdP);
```

To retrieve providers asynchronously from a form, use the async manager:

<!-- snippet ver=3.0 kind=body ctx=client,ui uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak.Async -->
```delphi
var LAsync: IIAM4DIdentityProviderManagerAsync := TIAM4DKeycloakIdentityProviderManagerAsync.Create(LClient);
LAsync.GetIdentityProvidersAsync
  .OnSuccess(
    procedure(const AProviders: TArray<TIAM4DIdentityProvider>)
    begin
      for var LIdP in AProviders do
        ShowMessage(LIdP.Alias + ' (' + LIdP.ProviderID + ')');
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      ShowMessage(AException.Message);
    end)
  .Run;
```

## Tests and samples

- `tests/IdentityProvider` covers the builders, JSON mapping and, against a real Keycloak instance, management operations and login redirects for every provider type (see its README). `tests/IdentityProvider/docker` starts a disposable Keycloak instance with the SPID and CIE extensions and the AgID test identity provider (`up.cmd` / `down.cmd`).
- `Docker/identity-providers/*.ps1` contains scripts for adding providers to the [sample environment](../../Docker/README.md).
- `samples/VCL/KeycloakClient` includes an identity provider field for login and demonstrates how to list, save (Entra ID) and delete providers.
- `samples/VCL/IdentityBrokering` provides login buttons for Entra ID, Google, Facebook, Microsoft accounts, SPID and CIE, together with an administration tab for every builder except the generic SAML builder (`TIAM4DSamlIdPBuilder`). `samples/FMX/IdentityBrokering` provides the same functionality for Android and iOS.
