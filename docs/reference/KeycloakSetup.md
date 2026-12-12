# Keycloak setup

**English** | [Italiano](KeycloakSetup.it.md)

This guide explains how to set up your own Keycloak instance for use with IAMClient4D. It covers realm configuration, client settings for different application scenarios, and the creation of users and roles.

If you would like to try the library before configuring your own instance, start with the sample environment in [`Docker/`](../../Docker/README.md). Its `iamclient4d` realm already contains the clients and users described in this guide, with two exceptions:

- A client for the password grant (`ForPassword`): none of the sample clients have *Direct access grants* enabled.
- A service account for the [Admin REST API](#admin-rest-api-client): `iam4d-sample-service` has no `realm-management` roles. The sample instead calls the Admin API as the user `demo`, authenticated through `iam4d-sample-app`.

You can configure both as described in the relevant sections below. The exported realm configuration (`Docker/config/keycloak/realm/realm.json`) is also available as a working reference.

The configuration has been tested with Keycloak 25.0, 26.7 and 26.8. The instructions use the labels displayed in the Keycloak 26 admin console.

## Contents

- [Administrator](#administrator)
- [Realm](#realm)
- [Clients](#clients)
- [API audience and roles](#api-audience-and-roles)
- [Users and roles](#users-and-roles)
- [Check the configuration](#check-the-configuration)

## Administrator

On first startup, Keycloak 26 creates a temporary administrator using `KC_BOOTSTRAP_ADMIN_USERNAME` and `KC_BOOTSTRAP_ADMIN_PASSWORD`. The admin console displays a warning until a permanent administrator account has been created.

1. In the `master` realm, go to *Users* > *Add user*. Enter the username and email address, enable *Email verified* and click *Create*.
2. Go to *Credentials* > *Set password* and set a password with *Temporary* disabled.
3. Go to *Role mapping* > *Assign role* > *Realm roles* and assign the `admin` role.
4. Sign out and sign back in with the new administrator account. Once you have done so, delete or disable the temporary administrator.

## Realm

Select *Create realm* and enter a name, for example `myrealm`. The issuer URL for this realm is `<base URL>/realms/myrealm`. If Keycloak is configured with a relative path, include it in the base URL. For example, the sample environment uses `/auth`, giving a base URL of `http://localhost:18180/auth`.

When configuring the IAMClient4D builder, pass the base URL and the realm name separately, rather than passing the full issuer URL.

When accessing Keycloak over the network, use HTTPS. By default, the library rejects `http://` URLs that point to non-loopback hosts. You can explicitly allow insecure HTTP with `WithAllowInsecureHTTP`, but this option is intended for test environments only. The library also rejects any `http` endpoint advertised in the discovery document of an `https` realm.

## Clients

Go to *Clients* > *Create client* and select *OpenID Connect* as the client type. Create a separate client for each type of application, using the settings below:

| Application | Client authentication | Authentication flow | Redirect URIs | Builder |
|---|---|---|---|---|
| Desktop app (local callback server) | off (public) | Standard flow | `http://localhost/oauth2callback`, `http://127.0.0.1/oauth2callback` | `ForAuthorizationCode` |
| Mobile app (private-use scheme) | off (public) | Standard flow | `com.example.app:/oauth2callback` | `ForAuthorizationCode` + `WithAppRedirect` |
| Web app (server-side) | on (confidential) | Standard flow | `https://app.example.com/auth/callback` | `ForAuthorizationCode` with a client secret + `WithExternalCallback` |
| Service-to-service | on (confidential) | Service accounts roles | none | `ForClientCredentials` |
| Username and password | off or on | Direct access grants | none | `ForPassword` |

For each client using the Standard flow, go to *Advanced* > *Advanced settings* and set *Proof Key for Code Exchange Code Challenge Method* to `S256`. IAMClient4D always uses PKCE with S256. Enforcing this requirement in Keycloak ensures that clients which do not use it are rejected.

Additional configuration notes:

- **Loopback redirect URIs.** The local callback server listens on the `/oauth2callback` path, using a port selected by the operating system. Keycloak ignores the port when matching loopback redirect URIs (RFC 8252, section 7.3), so register the URI without a port. Use `WithLoopbackRedirectHost(lrhLoopbackIP)` to select `127.0.0.1` instead of `localhost`. If the server requires the port to match as well, use `WithCallbackPort` to configure a fixed port.
- **Post logout redirect URIs.** If a web application redirects the browser to the URL returned by `GenerateLogoutURL(APostLogoutRedirectURI)`, register the post-logout redirect URI under *Valid post logout redirect URIs*. The `+` value reuses the configured redirect URIs.
- **Direct access grants.** Enable these only on a dedicated client. The password grant cannot authenticate through a brokered identity provider, complete multi-factor authentication (MFA) or handle required actions.
- **`at+jwt` access tokens.** Enable *Advanced* > *Use "at+jwt" as access token header type* (attribute `access.token.header.type.rfc9068`) to have Keycloak issue RFC 9068 access tokens. The DMVC filters accept this token type by default. When using `TIAM4DJWTValidator` directly, configure it with `SetAllowedHeaderTypes(['JWT', 'at+jwt'])` (see [Security.md](Security.md)).
- **Offline tokens.** Request the `offline_access` scope using `WithScopes`. The user must also have the `offline_access` realm role, which is a default role in newly created realms. Both `RevokeTokens` and `Logout` end the offline session.

### Admin REST API client

Applications that manage users, roles or identity providers (see [AdminAPI.md](AdminAPI.md) and [IdentityBrokering.md](IdentityBrokering.md)) authenticate their Admin REST API requests using an access token obtained in one of two ways:

- **Service account:** enable *Service accounts roles* on the client and assign the necessary `realm-management` client roles to the service account. Use `view-users` / `query-users` for read operations, `manage-users` for user management, `manage-identity-providers` for identity provider management, or `realm-admin` for full administrative access.
- **Authenticated user:** assign the same administrative roles to the user account, then sign in through a client.

With Keycloak 26.8.2 or later, the access token must also contain the audience provided by the `kc-admin-api` client scope. By default, this scope is assigned only to `admin-cli` and `security-admin-console`.

To add it to your client, go to *Clients*, select the client, then open *Client scopes* > *Add client scope*. Select `kc-admin-api` and add it as a *Default* scope. Without this audience, every Admin API request returns HTTP 401.

## API audience and roles

When a REST API uses the DMVC filters (see [DMVC.md](DMVC.md)) or `TIAM4DJWTValidator` to validate access tokens, the token audience is checked. Represent the API as a separate Keycloak client, for example `api-server`, with no authentication flows enabled. Define the roles required by the API on that client, such as `calculator-user` and `calculator-advanced`.

Each client that calls the API must include the API's client ID in the audience of its access tokens. To configure this, go to *Clients*, select the calling client, then open *Client scopes* > the dedicated scope > *Configure a new mapper* > *Audience*. Set *Included Client Audience* to `api-server` and enable *Add to access token*.

The resulting access token includes `api-server` in the `aud` claim and the user's client roles for `api-server` in `resource_access`.

## Users and roles

To create a user, go to *Users* > *Add user*, then open *Credentials* > *Set password*. For a test user, leave *Temporary* disabled. If this option is enabled, Keycloak asks the user to change the password at the first login. When using the password grant, this is reported as `EIAM4DAccountNotFullySetUpException`.

To assign the API's client roles to the user, go to *Role mapping* > *Assign role* > *Client roles*.

The sample realm includes three users: `demo` with `realm-admin`, `student` with `calculator-user`, and `scientist` with both `calculator-user` and `calculator-advanced`. Their passwords are documented in [`Docker/README.md`](../../Docker/README.md).

## Check the configuration

To check that the realm and client are configured correctly, try the following desktop login example using the public client described in the first row of the client configuration table:

<!-- snippet ver=3.0 kind=body ctx=client,ui uses=IAMClient4D.User -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('https://keycloak.example.com', 'myrealm', 'my-desktop-app')
  .Build;
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      var LUser := LClient.GetUser; // loaded by the login, no network call
      if Assigned(LUser) then
        ShowMessage('Signed in as ' + LUser.Username.ValueOrDefault(LUser.Sub));
    end)
  .OnError(
    procedure(const E: Exception)
    begin
      ShowMessage(E.ClassName + ': ' + E.Message);
    end)
  .Run;
```

The browser opens the Keycloak login page. Once the user has signed in, IAMClient4D validates the callback and the ID token, and the promise completes. If you encounter an error, refer to [Core.md](Core.md) for details about the exceptions or consult the troubleshooting section in [`Docker/README.md`](../../Docker/README.md).
