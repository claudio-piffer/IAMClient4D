{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Keycloak.pas
  Project    : IAMClient4D
  Author     : Claudio Piffer
  Copyright  : Copyright (c) 2018-2026 Claudio Piffer
  License    : Apache License, Version 2.0, January 2004
  Source URL : https://github.com/claudio-piffer/IAMClient4D

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
  ---------------------------------------------------------------------------
}

unit IAMClient4D.Keycloak;

interface

uses
  System.SysUtils,
  System.Classes,
  System.JSON,
  System.Threading,
  System.SyncObjs,
  System.Net.HttpClient,
  System.DateUtils,
  Async.Core,
  IAMClient4D.Core,
  IAMClient4D.Storage.Core,
  IAMClient4D.Callback.Handler,
  IAMClient4D.Common.Security,
  IAMClient4D.Common.JSONUtils,
  IAMClient4D.Security.Core,
  IAMClient4D.Exceptions,
  IAMClient4D.User,
  IAMClient4D.Keycloak.Setup,
  IAMClient4D.Keycloak.IDToken,
  IAMClient4D.Keycloak.HTTP,
  IAMClient4D.Keycloak.Session,
  IAMClient4D.Keycloak.AuthURL;

type
  /// <summary>
  /// Counts the flow callbacks running on other threads: the client waits for them before being freed.
  /// </summary>
  IIAM4DPendingWork = interface
    ['{80903533-5936-4AF6-AF6E-1B3950DDED16}']
    /// <summary>
    /// Registers a running callback; False once the owner is being freed (the callback must not run).
    /// </summary>
    function TryEnter: Boolean;
    procedure Leave;
    /// <summary>
    /// Refuses new callbacks and waits for the running ones.
    /// </summary>
    procedure CloseAndWait;
  end;

  /// <summary>
  /// Keycloak OAuth2/OIDC client implementation.
  /// </summary>
  /// <remarks>
  /// Implements IIAM4DClient for Keycloak identity provider.
  /// Supports Authorization Code (with PKCE), Client Credentials and Password flows.
  ///
  /// Authorization Code flow:
  /// 1. Call ConfigureAsync() to discover endpoints
  /// 2. Desktop apps: Call StartAuthorizationFlowAsync() - opens browser automatically
  /// 3. Web apps: Call InitializeAuthorizationFlow(), GenerateAuthURL(), then CompleteAuthorizationFlowAsync()
  ///
  /// Client Credentials flow:
  /// 1. Call ConfigureAsync()
  /// 2. Call AuthenticateClientAsync()
  /// 3. Use GetAccessTokenAsync() for API calls
  ///
  /// Thread-safety: Internal synchronization for token refresh and auth completion.
  /// Code of the application the client calls: the token storage and OnCertificateValidation run
  /// under locks of the client and must neither wait for a thread that may call the client nor call
  /// it (IIAM4DTokenStorage, TIAM4DCertificateValidationEvent); OpenURLHandler runs without them.
  /// Destruction: freed while a login is being completed, the client waits for its requests in
  /// progress, each bounded by the HTTP timeouts of the configuration (WithConnectionTimeout,
  /// WithResponseTimeout).
  /// Token storage: Configurable via constructor (defaults to AES-encrypted memory storage).
  /// SSL validation: strict or self-signed mode, public key pinning in both modes.
  /// Token refresh: Automatic refresh on access token expiry.
  /// PKCE: Automatically applied to Authorization Code flow (SHA-256).
  /// id_token: every id_token received from the token endpoint is validated before the tokens are
  /// stored (signature with the keys of the jwks_uri of the discovery document, iss, aud, azp, exp, iat;
  /// nonce and auth_time in the Authorization Code flow; iss, sub, aud, nonce and azp of the login after a refresh).
  /// Callback modes: Local server (desktop) or external (web apps like uniGUI).
  /// </remarks>
  TIAM4DKeycloakClient = class(TInterfacedObject, IIAM4DClient)
  private type
    // What a configuration gives the requests (TIAM4DKeycloakSetup)
    TSetup = TIAM4DKeycloakSetup;
    // UserInfo answer for the user of AIDToken (BuildUser frees it). It may set AIDToken to a newer
    // id_token of the same session, the one the user is then built from
    TUserInfoFetch = reference to function(var AIDToken: string): TJSONObject;
  private
    // Written by ConfigureLocked only (under FConfigLock), read with GetSetup. FSetupLock is a leaf:
    // nothing is taken under it
    FSetup: TSetup;
    FSetupLock: TCriticalSection;
    // Generation of the last configuration; under FConfigLock
    FSetupGeneration: Int64;
    FCallbackMode: TIAM4DCallbackMode;
    FAuthCompletionSource: IAsyncTaskCompletionSource<string>;
    // Setup the current local flow started with: its callback server, context and endpoints, also
    // after a new configuration. Set and cleared with FAuthCompletionSource, under FAuthCompletionLock
    FAuthSetup: TSetup;
    FAuthCompletionLock: TCriticalSection;
    // Start of a flow (its promise, context and URL) and its cancellation, one at a time: a flow is
    // never checked against the context of another. Taken after FConfigLock (Configure clears the
    // context) and before FAuthCompletionLock. Never held while code of the user runs or the main
    // thread is waited for: the browser is opened after it is released
    FAuthStartLock: TCriticalSection;
    // Starts and stops of the callback handlers, one at a time. A leaf of the client: taken after
    // FAuthCompletionLock (a cancel inside it stops the server), only the locks of the handler and of
    // its server under it; never by a connection thread (the callback runs the client in a task)
    FCallbackServerLock: TCriticalSection;
    // Counts the local flows registered (under FAuthCompletionLock): the stop of an ended flow is
    // skipped once a newer one owns the server. Read with TInterlocked
    FFlowEpoch: Int64;
    FPendingWork: IIAM4DPendingWork;
    FRefreshLock: TCriticalSection;
    FSSLValidator: IIAM4DSSLCertificateValidator;
    // Claim on the mode of FSSLValidator, from the first configuration while the client lives; nil
    // before it, after a configuration that failed and for a validator given that is not a TIAM4DSSLCertificateValidator (its mode is
    // set, not held). Written under FConfigLock
    FSSLModeClaim: IInterface;
    // FSSLValidator was given to the constructor: every request goes through it (no shared cache)
    FSSLValidatorGiven: Boolean;
    // Pool of HTTP clients and the requests of the protocol (its lock is a leaf)
    FHTTP: TIAM4DKeycloakHTTP;

    // Context of the current login (state, nonce, PKCE, options): read and written under FAuthStartLock
    FAuthParams: TIAM4DKeycloakAuthParams;
    // Options of the current login (StartAuthorizationFlowAsync, InitializeAuthorizationFlow, GenerateAuthURL)
    FAuthOptions: TIAM4DAuthRequestOptions;
    // kc_action_status of the last local flow; under FAuthCompletionLock
    FKeycloakActionStatus: string;
    // Tokens and user of the session in the token storage, with their generations (its lock is a leaf)
    FSession: TIAM4DKeycloakSession;
    // Validator of the id_tokens and the checks on them (its lock is a leaf)
    FIDToken: TIAM4DKeycloakIDTokenVerifier;
    // One at a time: Configure, AddPinnedPublicKeys, ClearPinnedPublicKeys. Mode of FSSLValidator,
    // FSetup and the id_token validator agree when it is released. Taken
    // before any other lock of the client, never while holding one
    FConfigLock: TCriticalSection;

    function GetSetup: TSetup;
    // Pinned keys or a validator given: discovery and JWKS only through this client, never from the
    // discovery cache or a provider shared with other clients. Under FConfigLock
    function OwnRequestsOnly: Boolean;
    // The previous setup is released outside the lock (its callback handler may be freed)
    procedure PublishSetup(const ASetup: TSetup);
    /// <summary>
    /// Refreshes ACurrent. A refresh_token or id_token missing from the response keeps the one of
    /// ACurrent (RFC 6749 6, OpenID Connect Core 12.2). Once Keycloak has answered, its tokens are
    /// either stored or their session is ended on the server as EndUnstoredSession says, with the
    /// sid of ACurrent (errors ignored): with rotation the refresh token of the answer is the only
    /// one that still ends it.
    /// - A refreshed id_token of another identity (CheckRefreshedIdentity): the stored session is
    ///   cleared if still that one, ended on the server, the error raised.
    /// - A refreshed id_token refused for another reason (signature, exp, iat, nbf, unknown kid: the
    ///   clock or keys in cache), or keys unavailable: the new access and refresh tokens are stored
    ///   with the id_token of ACurrent; the error, not the one of keys unavailable, is raised after
    ///   the save.
    /// - The storage refuses the save: the session is cleared and ended, the error raised.
    /// AGeneration is the token generation ACurrent was read at: AStored is False when another
    /// write (login, clear, new configuration) came first and the refreshed tokens were dropped.
    /// </summary>
    function RefreshTokensInternal(const ASetup: TSetup; const ACurrent: TIAM4DTokens; AGeneration: Int64;
      out AStored: Boolean): TIAM4DTokens;
    /// <summary>
    /// FetchUserInfo with the access token of the session; on 401 the access token is renewed once
    /// (it may have been revoked while the session is alive). A second 401 clears the tokens.
    /// AIDToken: the id_token stored with the access token that got the answer, so the caller
    /// checks the subject against the same session also when a login stores another one meanwhile
    /// </summary>
    function FetchSessionUserInfo(const ASetup: TSetup; out AIDToken: string): TJSONObject;
    /// <summary>OpenID Connect Core 5.3.2: the sub of the UserInfo answer is the one of the id_token</summary>
    procedure CheckUserInfoSubject(const AUserInfo, AIDClaims: TJSONObject);
    /// <summary>
    /// User of the id_token AIDToken, as Config.UserOptions says: from the id_token, or from the
    /// UserInfo answer AFetchUserInfo returns merged over the claims of the id_token it leaves (its
    /// argument). AForceUserInfo: UserInfo also when ulmAuto would use the id_token (not in
    /// ulmTokenOnly). nil without an id_token
    /// </summary>
    function BuildUser(const ASetup: TSetup; const AIDToken: string; const AFetchUserInfo: TUserInfoFetch;
      AForceUserInfo: Boolean = False): IIAM4DUser;
    /// <summary>
    /// User of the tokens of a login not yet stored. When it cannot be loaded, the session those
    /// tokens opened is ended (EndUnstoredSession) and the error raised: the login fails
    /// </summary>
    function LoadUserForLogin(const ASetup: TSetup; const ATokens: TIAM4DTokens): IIAM4DUser;
    /// <summary>
    /// HTTP client and id_token validator created again with the current pinned keys
    /// </summary>
    procedure PinnedPublicKeysChanged;
    // The flow parameters, and the OAuth context of the callback handler of the current setup (of AHandler)
    procedure ClearAuthorizationContext; overload;
    procedure ClearAuthorizationContext(const AHandler: IIAM4DCallbackHandler); overload;
    // A login ended (code exchanged or refused): its parameters and context are wiped, only while
    // they still hold AState. Takes FAuthStartLock: call it holding no other lock
    procedure ClearEndedFlowContext(const AHandler: IIAM4DCallbackHandler; const AState: string); overload;
    // The same with the handler of the current setup: for the closures of a flow, which must not
    // reference its handler. A setup published meanwhile has a handler with no context yet
    procedure ClearEndedFlowContext(const AState: string); overload;
    function RequestClientCredentialsToken(const ASetup: TSetup): TIAM4DTokens;
    /// <exception cref="EIAM4DInvalidCredentialsException">Wrong username or password</exception>
    /// <exception cref="EIAM4DAccountNotFullySetUpException">A required action is pending</exception>
    /// <exception cref="EIAM4DAccountDisabledException">Account disabled</exception>
    function RequestPasswordToken(const AUserName, APassword: string): TIAM4DTokens;
    /// <summary>
    /// Raises the exception of an invalid_grant answer of the password grant, if it is one
    /// </summary>
    procedure RaisePasswordGrantError(const AResponse: IHTTPResponse);
    /// <summary>
    /// Ends the session a new login has replaced, by the refresh token StoreTokens returned (errors
    /// ignored)
    /// </summary>
    procedure EndReplacedSession(const ASetup: TSetup; const ARefreshToken: string);
    /// <summary>
    /// Ends on the server, with ARefreshToken, a session whose tokens the client does not store
    /// (errors ignored): it would stay open until its idle timeout. ASession: the tokens of that
    /// session as the client held them (for a refresh, the ones refreshed). Authorization Code: only
    /// when MayEndUnstoredSession allows it. Other grants open no browser session, never shared:
    /// always
    /// </summary>
    procedure EndUnstoredSession(const ASetup: TSetup; const ARefreshToken: string;
      const ASession: TIAM4DTokens); overload;
    /// <summary>EndUnstoredSession of the tokens of a login, with their own refresh token</summary>
    procedure EndUnstoredSession(const ASetup: TSetup; const ATokens: TIAM4DTokens); overload;
    /// <summary>
    /// A refresh whose response cannot be trusted (AError: id_token of another identity, at_hash
    /// that does not bind it to its access token): the session of AGeneration is cleared first, so
    /// no other call gets its tokens, then ended on the server with ARefreshToken, the one of the
    /// response (EndUnstoredSession; ACurrent: the tokens refreshed). The caller raises AError
    /// </summary>
    procedure DropRefreshedSession(const ASetup: TSetup; AGeneration: Int64; const ARefreshToken: string;
      const ACurrent: TIAM4DTokens; const AError: Exception);
    function StartAuthorizationFlowInternal(const AOptions: TIAM4DAuthRequestOptions): IAsyncPromise<string>;
    // Under FAuthStartLock: registers the flow, builds its context, starts its server; returns the
    // URL to open (outside the lock) and state of the flow
    function StartAuthorizationFlowLocked(const AOptions: TIAM4DAuthRequestOptions; out AAuthURL: string;
      out AHandler: IIAM4DCallbackHandler; out AFlowState: string): IAsyncTaskCompletionSource<string>;
    procedure CancelAuthorizationFlowLocked;
    function GenerateAuthURLLocked(const AOptions: TIAM4DAuthRequestOptions): string;
    procedure InitializeOAuthContext(const ASetup: TSetup);
    procedure InitializeOAuthContextInternal(const ASetup: TSetup);
    procedure InitializeExternalFlow(const AOptions: TIAM4DAuthRequestOptions);
    function CompleteAuthorizationFlowInternal(const ACode, AState, AIss: string): TIAM4DTokens;
    /// <summary>
    /// Checks the state and exchanges the code; stores nothing
    /// </summary>
    function ExchangeAuthorizationCode(const ASetup: TSetup; const ACode, AState: string;
      const AContext: TIAM4DOAuthContext): TIAM4DTokens;
    /// <summary>
    /// Token exchange of StartAuthorizationFlowAsync, run on a worker thread
    /// </summary>
    procedure CompleteLocalAuthorizationFlow(const ASource: IAsyncTaskCompletionSource<string>;
      const ACode, AState, AKeycloakActionStatus: string);
    /// <summary>
    /// Copies the setup and the OAuth context of ASource, if ASource is still the current flow
    /// </summary>
    function TryGetFlowContext(const ASource: IAsyncTaskCompletionSource<string>; out ASetup: TSetup;
      out AContext: TIAM4DOAuthContext): Boolean;
    /// <summary>
    /// Detaches ASource from the client and stops the callback server, if ASource is still the current flow.
    /// AOnEnd runs under the same lock, before detaching: a cancel cannot slip in between.
    /// Returns False if ASource was already ended (cancelled, replaced or completed).
    /// </summary>
    function EndAuthorizationFlow(const ASource: IAsyncTaskCompletionSource<string>; const AOnEnd: TProc = nil): Boolean;
    // Starts AHandler under FCallbackServerLock
    procedure StartCallbackServer(const AHandler: IIAM4DCallbackHandler);
    // Stops AHandler, if listening, under FCallbackServerLock. AFlowEpoch: FFlowEpoch of the flow that
    // ended, skipped when a newer flow registered since (it owns the server); -1: in any case
    procedure StopCallbackServer(const AHandler: IIAM4DCallbackHandler; AFlowEpoch: Int64 = -1);

    procedure ConfigureInternal(const AConfig: TIAM4DClientConfig);
    // Under FConfigLock
    procedure ConfigureLocked(const AConfig: TIAM4DClientConfig);
    /// <summary>
    /// The tokens of the session, with a valid access token (refreshed when it expired). Access
    /// token and id_token come from one read of the storage, or from one refresh: never from two sessions
    /// </summary>
    function GetSessionTokens(const ASetup: TSetup): TIAM4DTokens;
    function GetAccessTokenInternal(const ASetup: TSetup): string;
    function GetUserInfoInternal: TJSONObject;
    procedure LogoutInternal;
    function GenerateAuthURL(const ALoginHint: string = ''; const AIdpHint: string = ''): string; overload;
    function GenerateAuthURL(const AOptions: TIAM4DAuthRequestOptions): string; overload;
  protected
    /// <summary>
    /// Returns the OIDC issuer from discovered endpoints.
    /// </summary>
    function GetIssuer: string;
    /// <summary>
    /// Returns the JWKS URI from discovered endpoints.
    /// </summary>
    function GetJWKSUri: string;
    /// <summary>
    /// Returns true if authenticated (valid refresh token for Authorization Code, valid access token for Client Credentials).
    /// </summary>
    function GetIsAuthenticated: Boolean;
    /// <summary>
    /// Returns the OAuth2 redirect URI for the callback handler.
    /// </summary>
    function GetRedirectURI: string;
    /// <summary>
    /// kc_action_status of the last authorization flow completed through the local callback server.
    /// </summary>
    function GetKeycloakActionStatus: string;
    function GetIDTokenClaims: TIAM4DIDTokenClaims;
    function GetGrantedScopes: TArray<string>;
    function HasGrantedScope(const AScope: string): Boolean;
    function GetUser: IIAM4DUser;
    function LoadUser: IIAM4DUser;
    function LoadUserAsync: IAsyncPromise<IIAM4DUser>;
    /// <summary>
    /// Configures the client and discovers OIDC endpoints via well-known URL.
    /// </summary>
    /// <exception cref="EIAM4DNetworkUnreachableException">Raised on network errors during endpoint discovery</exception>
    /// <exception cref="EIAM4DDiscoveryFailedException">Raised when the discovery document cannot be read (HTTP error, invalid JSON)</exception>
    /// <exception cref="EIAM4DInvalidConfigurationException">Raised when the configuration or the discovery document is refused (plain HTTP)</exception>
    function ConfigureAsync(const AConfig: TIAM4DClientConfig): IAsyncVoidPromise;
    /// <summary>
    /// Starts Authorization Code flow for desktop apps (opens browser automatically).
    /// </summary>
    /// <remarks>
    /// AIdpHint: Keycloak identity provider alias (kc_idp_hint); empty uses Config.IdpHint;
    /// IAM4D_IDP_HINT_NONE sends no hint. The browser is opened through TIAM4DPlatformUtils.OpenURL.
    /// </remarks>
    /// <exception cref="EIAM4DOAuth2CallbackException">Raised when the authorization server answers with an error (e.g. access_denied); a cancelled login ends without error</exception>
    /// <exception cref="EIAM4DSecurityValidationException">Raised when state, iss or ID token are not valid</exception>
    function StartAuthorizationFlowAsync(const AIdpHint: string = ''): IAsyncPromise<string>; overload;
    /// <summary>
    /// Starts Authorization Code flow for desktop apps with a login_hint.
    /// </summary>
    function StartAuthorizationFlowAsync(const AIdpHint, ALoginHint: string): IAsyncPromise<string>; overload;
    function StartAuthorizationFlowAsync(const AOptions: TIAM4DAuthRequestOptions): IAsyncPromise<string>; overload;
    /// <summary>
    /// Initializes Authorization Code flow for web apps (call before GenerateAuthURL).
    /// </summary>
    procedure InitializeAuthorizationFlow; overload;
    procedure InitializeAuthorizationFlow(const AOptions: TIAM4DAuthRequestOptions); overload;
    /// <summary>
    /// Completes Authorization Code flow with received code and state (for web apps).
    /// </summary>
    /// <exception cref="EIAM4DStateMismatchException">Raised when the state is unknown or already used</exception>
    /// <exception cref="EIAM4DSecurityValidationException">Raised when iss or the ID token are not valid</exception>
    /// <exception cref="EIAM4DException">Raised when the token endpoint refuses the code, or the
    /// callback mode is not cbmExternal</exception>
    function CompleteAuthorizationFlowAsync(const ACode, AState: string; const AIss: string = ''): IAsyncPromise<string>;
    /// <summary>
    /// Authenticates using Client Credentials flow.
    /// </summary>
    /// <exception cref="EIAM4DException">Raised when the token endpoint refuses the client credentials</exception>
    function AuthenticateClientAsync: IAsyncPromise<string>;
    /// <summary>
    /// Authenticates using the Resource Owner Password Credentials flow.
    /// </summary>
    function AuthenticatePasswordAsync(const AUserName, APassword: string): IAsyncPromise<string>;
    /// <summary>
    /// Returns valid access token (auto-refreshes if expired).
    /// </summary>
    /// <exception cref="EIAM4DRefreshTokenExpiredException">Raised when there is no session or the refresh token is refused: a new login is needed</exception>
    function GetAccessTokenAsync: IAsyncPromise<string>;
    /// <summary>
    /// Retrieves OIDC user info from UserInfo endpoint.
    /// </summary>
    /// <exception cref="EIAM4DRefreshTokenExpiredException">Raised when there is no session or the refresh token is refused</exception>
    /// <exception cref="EIAM4DNetworkUnreachableException">Raised on network errors</exception>
    function GetUserInfoAsync: IAsyncPromise<TIAM4DUserInfo>;
    /// <summary>
    /// Logs out and clears stored tokens.
    /// </summary>
    /// <exception cref="EIAM4DNetworkUnreachableException">Raised on network errors during logout</exception>
    function LogoutAsync: IAsyncVoidPromise;
    function RevokeTokensAsync: IAsyncVoidPromise;

    // Synchronous Operations
    /// <summary>
    /// Gets valid access token synchronously (auto-refreshes if expired).
    /// </summary>
    function GetAccessToken: string;
    procedure InvalidateAccessToken(const AAccessToken: string);
    /// <summary>
    /// Authenticates using Client Credentials flow synchronously.
    /// </summary>
    function AuthenticateClient: string;
    /// <summary>
    /// Authenticates using the Resource Owner Password Credentials flow synchronously.
    /// </summary>
    function AuthenticatePassword(const AUserName, APassword: string): string;
    /// <summary>
    /// Completes Authorization Code flow synchronously (cbmExternal only).
    /// </summary>
    function CompleteAuthorizationFlow(const ACode, AState: string; const AIss: string = ''): string;
    /// <summary>
    /// Retrieves OIDC user info synchronously.
    /// </summary>
    function GetUserInfo: TIAM4DUserInfo;
    /// <summary>
    /// Logs out and clears tokens synchronously.
    /// </summary>
    procedure Logout;
    procedure RevokeTokens;
    function GenerateLogoutURL(const APostLogoutRedirectURI: string = ''; const AState: string = ''): string;

    /// <summary>
    /// Creates configured HTTP client with SSL validation and timeouts.
    /// </summary>
    function CreateHTTPClient: THTTPClient;
    /// <summary>
    /// Cancels pending authorization flow and stops callback handler.
    /// </summary>
    procedure CancelAuthorizationFlow;
  public
    /// <summary>
    /// Creates a Keycloak client with specified callback mode and token storage.
    /// </summary>
    /// <remarks>
    /// ASSLValidator: the SSL certificate validator of every request of the client (nil: one of its
    /// own, a TIAM4DSSLCertificateValidator). Its mode becomes the one of each configuration, the pins
    /// of AddPinnedPublicKeys go into it: shared with any other component that uses it. Given, the
    /// discovery document and the keys are always fetched through it, never from a cache shared with
    /// other clients. A TIAM4DSSLCertificateValidator is held (ClaimValidationMode) from the first
    /// configuration, in the mode of each: a configuration in another mode than a component holding it
    /// raises EIAM4DInvalidConfigurationException. Not held before, nor after a configuration that
    /// failed: clients created on one validator are configured in the same mode. Another
    /// implementation gets SetValidationMode at each configuration
    /// </remarks>
    constructor Create(
      const ACallbackMode: TIAM4DCallbackMode = cbmLocalServer;
      const AStorage: IIAM4DTokenStorage = nil;
      const ASSLValidator: IIAM4DSSLCertificateValidator = nil);
    /// <summary>
    /// Destroys the client and cancels any pending authorization flows.
    /// </summary>
    destructor Destroy; override;

    /// <summary>
    /// Adds SHA-256 public key hashes for certificate pinning: every request of the client
    /// (discovery, token, userinfo, logout, JWKS) must present one of them, in both SSL modes.
    /// Call it before the client is used.
    /// </summary>
    /// <exception cref="ENotSupportedException">On Linux</exception>
    procedure AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
    /// <summary>
    /// Removes all pinned public key hashes.
    /// </summary>
    procedure ClearPinnedPublicKeys;

    /// <summary>
    /// Returns the SSL certificate validator (events, diagnostics): the one given to the constructor
    /// (TIAM4DClientConfigBuilder.WithSSLValidator), else one of its own. Pins changed on it, also by
    /// another component sharing it, apply to the next request of the client. With one of its own
    /// that had no pins, the keys of the id_tokens still come from the provider shared with other
    /// clients until the next configuration: pin keys with AddPinnedPublicKeys and
    /// ClearPinnedPublicKeys of the client, which create its id_token validator again. Its mode is
    /// the one of the configuration, held while the client lives: a component given it in another
    /// mode raises EIAM4DInvalidConfigurationException, and so does a new configuration of the
    /// client in another mode while such a component holds it. Its SetValidationMode to another
    /// mode raises it too: the mode changes with a configuration. Not held before the first
    /// configuration, nor after one that failed: a component holding it in another mode meanwhile
    /// makes the next configuration fail.
    /// </summary>
    function GetSSLValidator: IIAM4DSSLCertificateValidator;
    property SSLValidator: IIAM4DSSLCertificateValidator read GetSSLValidator;

    /// <summary>
    /// ConfigureAsync on the calling thread: for a caller already on a background thread
    /// (TIAM4DClientConfigBuilder.Build and BuildAsync), no second task to wait for.
    /// </summary>
    procedure Configure(const AConfig: TIAM4DClientConfig);

    /// <summary>
    /// CreateHTTPClient, with the generation of the configuration it was created with (read in the
    /// same lock). A pool of these clients reuses one only while HTTPClientGeneration is the same
    /// </summary>
    function CreateHTTPClientOf(out AGeneration: Integer): THTTPClient;
    /// <summary>
    /// Generation of the HTTP clients: a new configuration bumps it, and so does any change of the
    /// pins of SSLValidator, also by another component sharing it (a connection a client keeps open
    /// was checked against the pins of its time)
    /// </summary>
    function HTTPClientGeneration: Integer;
    /// <summary>
    /// False while SSLValidator is an implementation of your own with pins: their changes cannot be
    /// seen, so no HTTP client of CreateHTTPClientOf may be reused, whatever HTTPClientGeneration
    /// </summary>
    function ReusesHTTPClients: Boolean;
    /// <summary>
    /// True when the current configuration has AllowInsecureHTTP and AURL has the host of its BaseURL
    /// or of its issuer, from one read of the configuration; False before the first one. After a
    /// configuration whose discovery failed the issuer is empty: only the host of BaseURL counts (that
    /// configuration gives no access token: nothing is sent until a Configure succeeds).
    /// A host counts only from a BaseURL or an issuer in plain http, one the client already sends its
    /// credentials to in clear text: an https BaseURL does not cover http to its host. The host is
    /// compared case-insensitive, the port is not compared. The Admin API clients created from this
    /// client take it as the opt-in for their base URL: the opt-in of the configuration covers the
    /// hosts it reaches in clear text, not another one
    /// </summary>
    function AllowsInsecureHTTPTo(const AURL: string): Boolean;
  end;

implementation

{TKeycloakClient}

uses
  IAMClient4D.Common.Constants,
  IAMClient4D.Security.JWT.JWKS,
  IAMClient4D.Common.CryptoUtils,
  IAMClient4D.Common.SecureMemory,
  IAMClient4D.Callback.Handler.External,
  IAMClient4D.Storage.AESMemoryTokenStorage,
  IAMClient4D.Common.PlatformUtils;

type
  TIAM4DPendingWork = class(TInterfacedObject, IIAM4DPendingWork)
  private
    FLock: TCriticalSection;
    FIdle: TEvent;
    FCount: Integer;
    FClosed: Boolean;
  public
    constructor Create;
    destructor Destroy; override;
    function TryEnter: Boolean;
    procedure Leave;
    procedure CloseAndWait;
  end;

{ TIAM4DPendingWork }

constructor TIAM4DPendingWork.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  // Manual reset, signaled: no callback running
  FIdle := TEvent.Create(nil, True, True, '');
end;

destructor TIAM4DPendingWork.Destroy;
begin
  FIdle.Free;
  FLock.Free;
  inherited;
end;

function TIAM4DPendingWork.TryEnter: Boolean;
begin
  FLock.Acquire;
  try
    Result := not FClosed;
    if Result then
    begin
      Inc(FCount);
      FIdle.ResetEvent;
    end;
  finally
    FLock.Release;
  end;
end;

procedure TIAM4DPendingWork.Leave;
begin
  FLock.Acquire;
  try
    Dec(FCount);
    if FCount = 0 then
      FIdle.SetEvent;
  finally
    FLock.Release;
  end;
end;

procedure TIAM4DPendingWork.CloseAndWait;
begin
  FLock.Acquire;
  try
    FClosed := True;
  finally
    FLock.Release;
  end;
  FIdle.WaitFor(INFINITE);
end;

{ TIAM4DKeycloakClient }

function TIAM4DKeycloakClient.GetSetup: TSetup;
begin
  FSetupLock.Acquire;
  try
    Result := FSetup;
  finally
    FSetupLock.Release;
  end;
end;

procedure TIAM4DKeycloakClient.PublishSetup(const ASetup: TSetup);
var
  LPrevious: TSetup;
begin
  FSetupLock.Acquire;
  try
    LPrevious := FSetup;
    FSetup := ASetup;
  finally
    FSetupLock.Release;
  end;
end;

// The *Async methods capture an interface reference, not Self: the client may be released
// while the task runs, the reference keeps it alive until the task has finished

function TIAM4DKeycloakClient.AuthenticateClientAsync: IAsyncPromise<string>;
var
  LSelf: IIAM4DClient;
begin
  LSelf := Self;
  Result := TAsyncCore.New<string>(
    function(const AOperation: IAsyncOperation): string
    begin
      Result := LSelf.AuthenticateClient;
    end);
end;

function TIAM4DKeycloakClient.AuthenticatePasswordAsync(const AUserName, APassword: string): IAsyncPromise<string>;
var
  LSelf: IIAM4DClient;
begin
  LSelf := Self;
  Result := TAsyncCore.New<string>(
    function(const AOperation: IAsyncOperation): string
    begin
      Result := LSelf.AuthenticatePassword(AUserName, APassword);
    end);
end;

function TIAM4DKeycloakClient.GetUser: IIAM4DUser;
begin
  Result := FSession.GetUser;
end;

function TIAM4DKeycloakClient.GetIDTokenClaims: TIAM4DIDTokenClaims;
var
  LTokens: TIAM4DTokens;
  LAccessTokenValid, LRefreshTokenValid: Boolean;
begin
  Result := Default(TIAM4DIDTokenClaims);
  if FSession.LoadStoredTokens(LTokens, LAccessTokenValid, LRefreshTokenValid, []) then
    Result := TIAM4DIDTokenClaims.FromIDToken(LTokens.IDToken);
end;

function TIAM4DKeycloakClient.GetGrantedScopes: TArray<string>;
var
  LTokens: TIAM4DTokens;
  LAccessTokenValid, LRefreshTokenValid: Boolean;
begin
  Result := nil;
  if not FSession.LoadStoredTokens(LTokens, LAccessTokenValid, LRefreshTokenValid, []) then
    Exit;
  if LTokens.AccessToken.IsEmpty then
    Exit;
  // The requested scopes when the server sent none: set by StoreTokens at issue time
  Result := LTokens.Scope.Split([' '], TStringSplitOptions.ExcludeEmpty);
end;

function TIAM4DKeycloakClient.HasGrantedScope(const AScope: string): Boolean;
var
  LScope: string;
begin
  for LScope in GetGrantedScopes do
    if SameStr(LScope, AScope.Trim) then
      Exit(True);
  Result := False;
end;

procedure TIAM4DKeycloakClient.InvalidateAccessToken(const AAccessToken: string);
var
  LSetup: TSetup;
  LTokens: TIAM4DTokens;
  LEndSession: Boolean;
begin
  if AAccessToken.IsEmpty then
    Exit;
  // Before the session lock (a leaf): the session is ended only at the endpoint of the
  // configuration its tokens belong to
  LSetup := GetSetup;
  LEndSession := False;
  try
    FSession.ExpireAccessToken(LSetup, AAccessToken, LTokens, LEndSession);
  except
    if LEndSession then
      EndUnstoredSession(LSetup, LTokens);
    raise;
  end;
end;

procedure TIAM4DKeycloakClient.ClearAuthorizationContext;
begin
  ClearAuthorizationContext(GetSetup.CallbackHandler);
end;

procedure TIAM4DKeycloakClient.ClearAuthorizationContext(const AHandler: IIAM4DCallbackHandler);
var
  LContext: TIAM4DOAuthContext;
begin
  FAuthParams.Clear;

  if Assigned(AHandler) then
  begin
    LContext.Clear;
    // Under the lock: a token exchange may be copying the context
    FAuthCompletionLock.Acquire;
    try
      AHandler.SetOAuthContext(LContext);
    finally
      FAuthCompletionLock.Release;
    end;
  end;
end;

procedure TIAM4DKeycloakClient.ClearEndedFlowContext(const AHandler: IIAM4DCallbackHandler; const AState: string);
begin
  if AState = '' then
    Exit;
  // Under the lock of every write of them: a login started meanwhile has another state and keeps them
  FAuthStartLock.Acquire;
  try
    if (FAuthParams.State <> '') and SecureStringEquals(FAuthParams.State, AState) then
      ClearAuthorizationContext(AHandler);
  finally
    FAuthStartLock.Release;
  end;
end;

procedure TIAM4DKeycloakClient.ClearEndedFlowContext(const AState: string);
begin
  if AState = '' then
    Exit;
  FAuthStartLock.Acquire;
  try
    if (FAuthParams.State <> '') and SecureStringEquals(FAuthParams.State, AState) then
      ClearAuthorizationContext;
  finally
    FAuthStartLock.Release;
  end;
end;

procedure TIAM4DKeycloakClient.ConfigureInternal(const AConfig: TIAM4DClientConfig);
begin
  FConfigLock.Acquire;
  try
    ConfigureLocked(AConfig);
  finally
    FConfigLock.Release;
  end;
end;

procedure TIAM4DKeycloakClient.ConfigureLocked(const AConfig: TIAM4DClientConfig);
var
  LPrevious, LSetup: TSetup;
  LOwnRequestsOnly: Boolean;
begin
  // Before anything changes: a refused configuration keeps the current one.
  // No scheme, another scheme or a misspelled one (http:\\) would escape the checks on plain HTTP
  if not TIAM4DClientConfig.IsWellFormedHTTPURL(AConfig.BaseURL) then
    raise EIAM4DInvalidConfigurationException.CreateFmt('BaseURL %s is not an http:// or https:// URL with ' +
      'a host.', [AConfig.BaseURL]);
  if not AConfig.AllowInsecureHTTP then
  begin
    if TIAM4DClientConfig.IsInsecureHTTPURL(AConfig.BaseURL) then
      raise EIAM4DInvalidConfigurationException.CreateFmt('BaseURL %s is plain HTTP to a host other than the ' +
        'loopback: code, tokens and credentials would travel in clear text. Use https://, or WithAllowInsecureHTTP ' +
        'for a test environment.', [AConfig.BaseURL]);
    if TIAM4DClientConfig.IsInsecureHTTPURL(AConfig.ExternalCallbackURL) then
      raise EIAM4DInvalidConfigurationException.CreateFmt('Redirect URL %s is plain HTTP to a host other than the ' +
        'loopback: the authorization code would travel in clear text. Use https://, or WithAllowInsecureHTTP ' +
        'for a test environment.', [AConfig.ExternalCallbackURL]);
  end;

  // Refused while a component given SSLValidator holds another mode: it would change under it.
  // Held from the first configuration, in its mode: clients created on one validator and configured
  // in the same mode do not refuse each other. Another implementation: its mode set, nil claim
  if Assigned(FSSLModeClaim) then
    (FSSLValidator as TIAM4DSSLCertificateValidator).ChangeClaimedValidationMode(FSSLModeClaim,
      AConfig.SSLValidationMode)
  else
    FSSLModeClaim := TIAM4DSSLCertificateValidator.ClaimValidationModeOf(FSSLValidator,
      AConfig.SSLValidationMode);

  // A configuration that fails leaves the client not configured: it holds no mode either
  try
    // Under FConfigLock nobody else publishes: this is the current setup
    LPrevious := GetSetup;
    // Not configured until the discovery succeeds: no endpoint of the previous configuration is
    // used with the credentials of this one, also when the discovery fails
    Inc(FSetupGeneration);
    LSetup := Default(TSetup);
    LSetup.Config := AConfig;
    LSetup.Scopes := TSetup.ScopesOf(AConfig);
    LSetup.Generation := FSetupGeneration;
    // From here a request of the previous configuration stores no tokens (StoreTokens)
    FSession.SetTokenSetupGeneration(LSetup.Generation);
    // Before the previous callback server is stopped: a login starting it meanwhile sees the change
    // afterwards and stops it (StartAuthorizationFlowInternal)
    PublishSetup(LSetup);
    // Issuer and keys of the previous configuration no longer apply
    FIDToken.SetIDTokenValidator(nil, LSetup.Generation);

    // The pooled clients keep the timeouts of the previous configuration
    FHTTP.DiscardHTTPClients(AConfig, LSetup.Generation);

    FSession.ClearTokens;
    // After a start in progress: it may be writing the context
    FAuthStartLock.Acquire;
    try
      ClearAuthorizationContext(LPrevious.CallbackHandler);
    finally
      FAuthStartLock.Release;
    end;

    StopCallbackServer(LPrevious.CallbackHandler);

    // A login waiting for the callback of the old handler can no longer complete: cancelled
    FAuthCompletionLock.Acquire;
    try
      if Assigned(FAuthCompletionSource) then
        FAuthCompletionSource.TrySetCancelled;
      FAuthCompletionSource := nil;
      FAuthSetup := Default(TSetup);
    finally
      FAuthCompletionLock.Release;
    end;
    LPrevious := Default(TSetup);

    if AConfig.GrantType = gtAuthorizationCode then
      LSetup.CallbackHandler := TIAM4DKeycloakAuthURL.CreateCallbackHandler(AConfig, FCallbackMode);

    // Read once: pins set meanwhile on a shared validator do not split discovery and keys between
    // the shared caches and this client
    LOwnRequestsOnly := OwnRequestsOnly;
    LSetup.Endpoints := FHTTP.FetchEndpoints(LSetup, LOwnRequestsOnly);

    FIDToken.CreateIDTokenValidator(LSetup, FSSLValidator, LOwnRequestsOnly);
    PublishSetup(LSetup);
  except
    FSSLModeClaim := nil;
    raise;
  end;
end;

function TIAM4DKeycloakClient.OwnRequestsOnly: Boolean;
begin
  // Read now: also pins set on the validator itself (GetSSLValidator)
  Result := FSSLValidatorGiven or FSSLValidator.HasPinnedPublicKeys;
end;

function TIAM4DKeycloakClient.CreateHTTPClient: THTTPClient;
var
  LGeneration: Integer;
begin
  Result := CreateHTTPClientOf(LGeneration);
end;

function TIAM4DKeycloakClient.CreateHTTPClientOf(out AGeneration: Integer): THTTPClient;
begin
  Result := FHTTP.CreateHTTPClientOf(AGeneration);
end;

function TIAM4DKeycloakClient.ReusesHTTPClients: Boolean;
begin
  Result := FHTTP.ReusesHTTPClients;
end;

function TIAM4DKeycloakClient.HTTPClientGeneration: Integer;
begin
  Result := FHTTP.HTTPClientGeneration;
end;

function TIAM4DKeycloakClient.AllowsInsecureHTTPTo(const AURL: string): Boolean;
begin
  // Flag, base URL and issuer of the same configuration
  Result := GetSetup.AllowsInsecureHTTPTo(AURL);
end;

const
  CONFIGURED_AGAIN_MESSAGE = 'The client was configured again while the login started: start it again.';
  SESSION_CHANGED_DURING_USER_LOAD_MESSAGE =
    'The session changed while its user was being loaded: call LoadUser again';

procedure TIAM4DKeycloakClient.Configure(const AConfig: TIAM4DClientConfig);
begin
  ConfigureInternal(AConfig);
end;

function TIAM4DKeycloakClient.ConfigureAsync(const AConfig: TIAM4DClientConfig): IAsyncVoidPromise;
var
  LSelf: IIAM4DClient;
begin
  LSelf := Self;
  Result := TAsyncCore.New(
    procedure(const AOperation: IAsyncOperation)
    begin
      (LSelf as TIAM4DKeycloakClient).ConfigureInternal(AConfig);
    end);
end;

constructor TIAM4DKeycloakClient.Create(
  const ACallbackMode: TIAM4DCallbackMode;
  const AStorage: IIAM4DTokenStorage;
  const ASSLValidator: IIAM4DSSLCertificateValidator);
var
  LStorage: IIAM4DTokenStorage;
begin
  inherited Create();

  FCallbackMode := ACallbackMode;

  // Locks first: a step below that raises (random key, storage) leaves Destroy what it needs. The
  // session, with the token lock, comes last: until then it is nil, and Destroy only frees it
  FSetupLock := TCriticalSection.Create;
  FRefreshLock := TCriticalSection.Create;
  FAuthCompletionLock := TCriticalSection.Create;
  FAuthStartLock := TCriticalSection.Create;
  FCallbackServerLock := TCriticalSection.Create;
  FIDToken := TIAM4DKeycloakIDTokenVerifier.Create;
  FConfigLock := TCriticalSection.Create;
  FPendingWork := TIAM4DPendingWork.Create;

  FSSLValidatorGiven := Assigned(ASSLValidator);
  if FSSLValidatorGiven then
    FSSLValidator := ASSLValidator
  else
    FSSLValidator := TIAM4DSSLCertificateValidator.Create;
  // Its mode is held from the first configuration (ConfigureLocked)
  FHTTP := TIAM4DKeycloakHTTP.Create(FSSLValidator);

  if AStorage = nil then
  begin
    var LKey32: TBytes := TIAM4DCryptoUtils.GenerateSecureRandomBytes(32);
    var LAAD: TBytes := TEncoding.UTF8.GetBytes('IAMClient4D/v1');
    try
      LStorage := TIAM4DAESMemoryTokenStorageRawKey32.Create(LKey32, LAAD);
    finally
      // The storage keeps its own copy of the key
      SecureZero(LKey32);
    end;
  end
  else
    LStorage := AStorage;

  FSession := TIAM4DKeycloakSession.Create(LStorage);
  FSession.ClearTokens;
end;

destructor TIAM4DKeycloakClient.Destroy;
begin
  // Also after a constructor that raised: each step uses only what was created
  // Stop the callback server first: no authorization code can arrive while the client is destroyed
  StopCallbackServer(FSetup.CallbackHandler);

  // A pending flow ends as cancelled: OnError is not raised while the owner is being destroyed
  if Assigned(FAuthCompletionLock) then
  begin
    FAuthCompletionLock.Acquire;
    try
      if Assigned(FAuthCompletionSource) then
        FAuthCompletionSource.TrySetCancelled;
      FAuthCompletionSource := nil;
      FAuthSetup := Default(TSetup);
    finally
      FAuthCompletionLock.Release;
    end;
  end;

  // A token exchange still running uses this object: wait for it (it discards its tokens). No timeout:
  // its requests end within the HTTP timeouts, and freeing the client before would leave it using freed fields
  if Assigned(FPendingWork) then
    FPendingWork.CloseAndWait;

  // The values of a login not completed are wiped, not just released
  FAuthParams.Clear;
  FSetup := Default(TSetup);

  // Its pooled clients, pool and SSL helper
  FHTTP.Free;
  // The claim before the validator
  FSSLModeClaim := nil;
  FSSLValidator := nil;
  FRefreshLock.Free;
  FAuthCompletionLock.Free;
  FAuthStartLock.Free;
  FCallbackServerLock.Free;
  FConfigLock.Free;
  FSetupLock.Free;
  // Last, after the SSL mode claim: releases the session (token storage, user) and the
  // id_token validator
  FSession.Free;
  FIDToken.Free;

  inherited;
end;

procedure TIAM4DKeycloakClient.InitializeOAuthContext(const ASetup: TSetup);
var
  LContext: TIAM4DOAuthContext;
begin
  if not Assigned(ASetup.CallbackHandler) then
    raise EIAM4DException.Create('Callback handler not initialized');

  LContext.State := FAuthParams.State;
  LContext.Nonce := FAuthParams.Nonce;
  LContext.PKCEVerifier := FAuthParams.PKCEVerifier;
  LContext.PKCEChallenge := FAuthParams.PKCEChallenge;
  LContext.RedirectURI := ASetup.CallbackHandler.RedirectURI;
  // auth_time is checked against the max_age sent in this login
  LContext.MaxAge := TIAM4DKeycloakAuthURL.EffectiveMaxAge(ASetup.Config, FAuthOptions);
  LContext.AuthRequestTime := DateTimeToUnix(TDateTime.NowUTC);
  // RFC 9207: the redirect must come from this issuer (required when the discovery says it sends iss)
  LContext.Issuer := ASetup.Endpoints.Issuer;
  LContext.IssRequired := ASetup.Endpoints.AuthorizationResponseIssParameterSupported;

  // Under the lock: a token exchange may be copying the context
  FAuthCompletionLock.Acquire;
  try
    ASetup.CallbackHandler.SetOAuthContext(LContext);
  finally
    FAuthCompletionLock.Release;
    LContext.Clear;
  end;
end;

procedure TIAM4DKeycloakClient.InitializeOAuthContextInternal(const ASetup: TSetup);
var
  LParams: TIAM4DKeycloakAuthParams;
begin
  // Generated first: a Generate that raises leaves the previous login as it was, parameters and
  // context together
  LParams := TIAM4DKeycloakAuthParams.Generate;
  // The values of the previous login are wiped, not just released
  FAuthParams.Clear;
  FAuthParams := LParams;
  // FAuthParams holds them now: no other copy to wipe
  LParams := Default(TIAM4DKeycloakAuthParams);

  InitializeOAuthContext(ASetup);
end;

function TIAM4DKeycloakClient.ExchangeAuthorizationCode(const ASetup: TSetup; const ACode, AState: string;
  const AContext: TIAM4DOAuthContext): TIAM4DTokens;
begin
  if AState.Trim.IsEmpty then
    raise EIAM4DStateMismatchException.Create(
      'State parameter is missing or empty - possible CSRF attack attempt.');

  if AContext.State.Trim.IsEmpty then
    raise EIAM4DException.Create(
      'No authorization flow is waiting for this callback: not started, already completed or cancelled.');

  if not TIAM4DKeycloakAuthURL.IsValidStateFormat(AState) then
    raise EIAM4DStateMismatchException.Create(
      'State parameter has invalid format - possible tampering detected.');

  if not SecureStringEquals(AState, AContext.State) then
    raise EIAM4DStateMismatchException.Create(
      'State mismatch in OAuth2 callback. Possible CSRF attack or session mix-up.');

  Result := FHTTP.ExchangeCodeForTokens(ASetup, ACode, AContext.PKCEVerifier);

  try
    FIDToken.ValidateIDToken(ASetup, Result.IDToken, Result.AccessToken, AContext);
  except
    EndUnstoredSession(ASetup, Result);
    raise;
  end;
end;

function TIAM4DKeycloakClient.CompleteAuthorizationFlowInternal(const ACode, AState, AIss: string): TIAM4DTokens;
var
  LSetup: TSetup;
  LContext: TIAM4DOAuthContext;
  LUser: IIAM4DUser;
begin
  LSetup := GetSetup;
  if LSetup.Config.GrantType <> gtAuthorizationCode then
    raise EIAM4DException.Create('CompleteAuthorizationFlow is only for Authorization Code grant type.');

  // The flows of the other modes are completed by their callback, which also ends them (promise,
  // callback server): completed from here they would stay pending with their context still usable
  if FCallbackMode <> cbmExternal then
    raise EIAM4DException.Create(
      'CompleteAuthorizationFlow can only be used with CallbackMode = cbmExternal. ' +
      'A login started with StartAuthorizationFlowAsync() is completed by its callback.');

  if not Assigned(LSetup.CallbackHandler) then
    raise EIAM4DException.Create('Callback handler not initialized: the client is not configured.');

  // Taken with its state, atomically: the same callback twice exchanges the code once
  LContext := (LSetup.CallbackHandler as TIAM4DExternalCallbackHandler).TakeContext(AState);
  try
    // The application passes iss when it has it: a missing one is not refused here (the redirect
    // URL is parsed by the application, which may not forward it)
    if AIss <> '' then
      LContext.CheckResponseIssuer(AIss);
    Result := ExchangeAuthorizationCode(LSetup, ACode, AState, LContext);
  finally
    // A context taken cannot be used again: the parameters of its login go too. A state that matched
    // nothing (TakeContext took nothing) leaves the waiting login alone
    ClearEndedFlowContext(LSetup.CallbackHandler, AState);
    // The context taken: the last copy of its values
    LContext.Clear;
  end;
  // The login completes with its user loaded, or fails
  LUser := LoadUserForLogin(LSetup, Result);

  try
    FSession.StoreTokens(LSetup, Result, LUser);
  except
    // Tokens not stored (e.g. a custom storage that fails): the session they opened is ended
    EndUnstoredSession(LSetup, Result);
    raise;
  end;
end;

function TIAM4DKeycloakClient.TryGetFlowContext(const ASource: IAsyncTaskCompletionSource<string>;
  out ASetup: TSetup; out AContext: TIAM4DOAuthContext): Boolean;
begin
  FAuthCompletionLock.Acquire;
  try
    Result := (FAuthCompletionSource = ASource) and Assigned(FAuthSetup.CallbackHandler);
    if Result then
    begin
      ASetup := FAuthSetup;
      AContext := FAuthSetup.CallbackHandler.GetOAuthContext;
    end;
  finally
    FAuthCompletionLock.Release;
  end;
end;

procedure TIAM4DKeycloakClient.CompleteLocalAuthorizationFlow(const ASource: IAsyncTaskCompletionSource<string>;
  const ACode, AState, AKeycloakActionStatus: string);
var
  LSetup: TSetup;
  LContext: TIAM4DOAuthContext;
  LTokens: TIAM4DTokens;
  LUser: IIAM4DUser;
  LError: Exception;
  LUnstored: Boolean;
begin
  // True while the session of a loaded login is open on the server and its tokens are not stored
  LUnstored := False;
  try
    // A copy: a new flow or a cancel may rewrite the context during the exchange. The setup the
    // flow started with: its endpoints and handler, also after a new configuration
    if not TryGetFlowContext(ASource, LSetup, LContext) then
      Exit;

    try
      LTokens := ExchangeAuthorizationCode(LSetup, ACode, AState, LContext);
    finally
      // The code is exchanged or refused: the flow ends either way (its handler takes one callback).
      // Its parameters and the context of the handler go before the promise settles, with the
      // state of the flow, not of the callback
      ClearEndedFlowContext(LSetup.CallbackHandler, LContext.State);
      // The copy taken for the exchange: the last one of its values
      LContext.Clear;
    end;
    // Outside the locks (it may call the UserInfo endpoint): the login completes with its user.
    // On failure it ends the new session itself
    LUser := LoadUserForLogin(LSetup, LTokens);
    LUnstored := True;

    // Only a flow still current stores its tokens: after a cancel they are discarded
    if EndAuthorizationFlow(ASource,
      procedure
      begin
        FSession.StoreTokens(LSetup, LTokens, LUser);
        LUnstored := False;
        FKeycloakActionStatus := AKeycloakActionStatus;
      end) then
      ASource.TrySetResult(LTokens.AccessToken)
    else
    begin
      // Cancelled or replaced meanwhile
      LUnstored := False;
      EndUnstoredSession(LSetup, LTokens);
    end;
  except
    on E: Exception do
    begin
      LError := Exception(AcquireExceptionObject);
      if LUnstored then
        EndUnstoredSession(LSetup, LTokens);
      // A flow already ended keeps its outcome (e.g. cancelled)
      if EndAuthorizationFlow(ASource) then
        ASource.TrySetException(LError)
      else
        LError.Free;
    end;
  end;
end;

function TIAM4DKeycloakClient.GenerateAuthURL(const ALoginHint: string; const AIdpHint: string): string;
var
  LOptions: TIAM4DAuthRequestOptions;
begin
  FAuthStartLock.Acquire;
  try
    // The options of InitializeAuthorizationFlow(AOptions), with these hints when given
    LOptions := FAuthOptions;
    if not ALoginHint.Trim.IsEmpty then
      LOptions := LOptions.WithLoginHint(ALoginHint);
    if not AIdpHint.Trim.IsEmpty then
      LOptions := LOptions.WithIdpHint(AIdpHint);
    Result := TIAM4DKeycloakAuthURL.BuildAuthURL(GetSetup, LOptions, FAuthParams);
  finally
    FAuthStartLock.Release;
  end;
end;

function TIAM4DKeycloakClient.GenerateAuthURL(const AOptions: TIAM4DAuthRequestOptions): string;
begin
  FAuthStartLock.Acquire;
  try
    Result := GenerateAuthURLLocked(AOptions);
  finally
    FAuthStartLock.Release;
  end;
end;

function TIAM4DKeycloakClient.GenerateAuthURLLocked(const AOptions: TIAM4DAuthRequestOptions): string;
var
  LSetup: TSetup;
  LContext: TIAM4DOAuthContext;
begin
  LSetup := GetSetup;
  Result := TIAM4DKeycloakAuthURL.BuildAuthURL(LSetup, AOptions, FAuthParams);

  if TIAM4DKeycloakAuthURL.EffectiveMaxAge(LSetup.Config, AOptions) = TIAM4DKeycloakAuthURL.EffectiveMaxAge(LSetup.Config, FAuthOptions) then
  begin
    FAuthOptions := AOptions;
    Exit;
  end;
  FAuthOptions := AOptions;
  // Only the external mode opens the URL built here: a login of the local server or of the app
  // redirect keeps the max_age of the URL it opened (a weaker one here would relax its check)
  if (not Assigned(LSetup.CallbackHandler)) or (FCallbackMode <> cbmExternal) then
    Exit;

  // Another max_age: the context of this flow must check auth_time against it. Written only while
  // it still holds the state of the URL, compared in the lock of the handler: a context consumed
  // meanwhile by its callback (TakeContext) is not brought back. Under FAuthStartLock no other
  // write keeps that state
  LContext := LSetup.CallbackHandler.OAuthContext;
  try
    if LContext.IsValid and (LContext.State = FAuthParams.State) then
    begin
      LContext.MaxAge := TIAM4DKeycloakAuthURL.EffectiveMaxAge(LSetup.Config, AOptions);
      (LSetup.CallbackHandler as TIAM4DCallbackHandlerBase).ReplaceOAuthContext(FAuthParams.State, LContext);
    end;
  finally
    LContext.Clear;
  end;
end;

function TIAM4DKeycloakClient.EndAuthorizationFlow(const ASource: IAsyncTaskCompletionSource<string>;
  const AOnEnd: TProc): Boolean;
var
  LHandler: IIAM4DCallbackHandler;
  LEpoch: Int64;
begin
  FAuthCompletionLock.Acquire;
  try
    // A flow already replaced or cancelled no longer owns the callback server
    Result := FAuthCompletionSource = ASource;
    if not Result then
      Exit;
    // Raising here leaves the flow current: the caller ends it with the error
    if Assigned(AOnEnd) then
      AOnEnd();
    FAuthCompletionSource := nil;
    // The callback server of the flow, not of a configuration published meanwhile
    LHandler := FAuthSetup.CallbackHandler;
    FAuthSetup := Default(TSetup);
    // The epoch of this flow: it is the current one
    LEpoch := TInterlocked.Read(FFlowEpoch);
  finally
    FAuthCompletionLock.Release;
  end;

  // Outside the lock, often on the thread of the code exchange: a flow started from now on owns the
  // server, and this stop is skipped
  StopCallbackServer(LHandler, LEpoch);
end;

procedure TIAM4DKeycloakClient.StartCallbackServer(const AHandler: IIAM4DCallbackHandler);
begin
  FCallbackServerLock.Acquire;
  try
    AHandler.Start;
  finally
    FCallbackServerLock.Release;
  end;
end;

procedure TIAM4DKeycloakClient.StopCallbackServer(const AHandler: IIAM4DCallbackHandler; AFlowEpoch: Int64);
begin
  if not Assigned(AHandler) then
    Exit;
  FCallbackServerLock.Acquire;
  try
    // A flow registered since the one that ended: it may have found the server still listening and
    // kept it. Registered after this check, its start waits for the stop and starts the server again
    if (AFlowEpoch >= 0) and (TInterlocked.Read(FFlowEpoch) <> AFlowEpoch) then
      Exit;
    if AHandler.IsListening then
      AHandler.Stop;
  finally
    FCallbackServerLock.Release;
  end;
end;

function TIAM4DKeycloakClient.StartAuthorizationFlowAsync(const AIdpHint: string): IAsyncPromise<string>;
begin
  Result := StartAuthorizationFlowInternal(TIAM4DAuthRequestOptions.Create.WithIdpHint(AIdpHint));
end;

function TIAM4DKeycloakClient.StartAuthorizationFlowAsync(const AIdpHint, ALoginHint: string): IAsyncPromise<string>;
begin
  Result := StartAuthorizationFlowInternal(
    TIAM4DAuthRequestOptions.Create.WithIdpHint(AIdpHint).WithLoginHint(ALoginHint));
end;

function TIAM4DKeycloakClient.StartAuthorizationFlowAsync(const AOptions: TIAM4DAuthRequestOptions): IAsyncPromise<string>;
begin
  Result := StartAuthorizationFlowInternal(AOptions);
end;

function TIAM4DKeycloakClient.StartAuthorizationFlowInternal(const AOptions: TIAM4DAuthRequestOptions): IAsyncPromise<string>;
var
  LSource: IAsyncTaskCompletionSource<string>;
  LAuthURL: string;
  LHandler: IIAM4DCallbackHandler;
  LPendingWork: IIAM4DPendingWork;
  LFlowState: string;
begin
  // Two starts at the same time would write each other's state, nonce and PKCE verifier
  FAuthStartLock.Acquire;
  try
    LSource := StartAuthorizationFlowLocked(AOptions, LAuthURL, LHandler, LFlowState);
  finally
    FAuthStartLock.Release;
  end;

  // Outside the lock: an OpenURLHandler may wait for the main thread (FMX on Android and iOS),
  // which may be waiting for the lock in Configure or CancelAuthorizationFlow
  try
    if not TIAM4DPlatformUtils.OpenURL(LAuthURL) then
      raise EIAM4DException.CreateFmt('Failed to open browser for authorization URL: %s', [LAuthURL]);
  except
    on E: Exception do
    begin
      // Its context only while it is still the current flow: a start or a configuration meanwhile
      // owns the context now
      FAuthStartLock.Acquire;
      try
        if EndAuthorizationFlow(LSource) then
          ClearAuthorizationContext(LHandler);
      finally
        FAuthStartLock.Release;
      end;
      raise;
    end;
  end;

  // The closures run on other threads and may outlive the client: they use Self only inside TryEnter/Leave
  LPendingWork := FPendingWork;
  // The user may never come back from the browser: Cancel on the returned operation ends the flow
  LSource.Operation.OnCancelled(
    procedure
    begin
      if not LPendingWork.TryEnter then
        Exit;
      try
        // Too late once the tokens are stored: the flow completes normally
        if EndAuthorizationFlow(LSource) then
          try
            // Before the promise settles: its handlers see the login ended
            ClearEndedFlowContext(LFlowState);
          finally
            LSource.TrySetCancelled;
          end;
      finally
        LPendingWork.Leave;
      end;
    end);

  // No thread waits for the browser, and cancelling raises no exception
  Result := TAsyncCore.FromOperation<string>(LSource.Operation);
end;

function TIAM4DKeycloakClient.StartAuthorizationFlowLocked(const AOptions: TIAM4DAuthRequestOptions;
  out AAuthURL: string; out AHandler: IIAM4DCallbackHandler; out AFlowState: string): IAsyncTaskCompletionSource<string>;
var
  LSetup: TSetup;
  LSource: IAsyncTaskCompletionSource<string>;
  LAuthURL: string;
  LAuthScheme: string;
  LRedirectHandler: TIAM4DRedirectCallbackHandlerBase;
  LPendingWork: IIAM4DPendingWork;
  LFlowState: string;
begin
  // Set with the context, before the server starts: read by OnError
  LFlowState := '';
  LSetup := GetSetup;
  if LSetup.Config.GrantType <> gtAuthorizationCode then
    raise EIAM4DException.Create('StartAuthorizationFlowAsync is only for Authorization Code grant type.');

  if not (FCallbackMode in [cbmLocalServer, cbmAppRedirect]) then
    raise EIAM4DException.Create(
      'StartAuthorizationFlowAsync can only be used with CallbackMode = cbmLocalServer or cbmAppRedirect. ' +
      'For external callbacks (web apps), use InitializeAuthorizationFlow() + GenerateAuthURL() + CompleteAuthorizationFlowAsync().');

  // Not configured (or the last configuration failed)
  if not Assigned(LSetup.CallbackHandler) then
    raise EIAM4DException.Create('Callback handler not initialized: the client is not configured.');

  // The closures below complete this source, not the field: a later flow cannot be completed by them.
  // dmInline: its cancellation handler must not depend on the main thread.
  LSource := TAsyncTaskCompletionSource<string>.Create(TAsyncCallbackDispatchMode.dmInline);

  FAuthCompletionLock.Acquire;
  try
    // Started before a configuration: it must not replace a flow of the new one
    if GetSetup.Generation <> LSetup.Generation then
      raise EIAM4DException.Create(CONFIGURED_AGAIN_MESSAGE);
    // A previous flow still waiting would never complete: cancel it before its context is replaced
    if Assigned(FAuthCompletionSource) then
      FAuthCompletionSource.TrySetCancelled;
    FAuthCompletionSource := LSource;
    FAuthSetup := LSetup;
    FKeycloakActionStatus := '';
    // After the cancel above, which stops the server with the epoch of the previous flow: from here
    // the stop of a flow ended before this one is skipped
    TInterlocked.Increment(FFlowEpoch);
  finally
    FAuthCompletionLock.Release;
  end;

  // The handler keeps these closures: they must not reference it, or neither would ever be freed
  LRedirectHandler := LSetup.CallbackHandler as TIAM4DRedirectCallbackHandlerBase;
  // The closures run on other threads and may outlive the client: they use Self only inside TryEnter/Leave
  LPendingWork := FPendingWork;

  LRedirectHandler.SetOnCodeReceived(
    procedure(ACode, AState, AKeycloakActionStatus: string)
    begin
      if not LPendingWork.TryEnter then
        Exit;
      try
        TAsyncCore.RunTask(
          procedure
          begin
            try
              CompleteLocalAuthorizationFlow(LSource, ACode, AState, AKeycloakActionStatus);
            finally
              LPendingWork.Leave;
            end;
          end);
      except
        LPendingWork.Leave;
        raise;
      end;
    end);

  LRedirectHandler.SetOnError(
    procedure(AException: Exception)
    var
      LCopy: Exception;
    begin
      if not LPendingWork.TryEnter then
        Exit;
      try
        if not EndAuthorizationFlow(LSource) then
          Exit;

        // AException is freed by the handler: the source gets its own copy
        if AException is EIAM4DException then
          LCopy := EIAM4DException(AException).Clone
        else
          LCopy := EIAM4DCallbackHandlerException.Create(AException.Message);
        try
          // Before the promise settles: its handlers see the login ended. Run in a task of the
          // handler (DispatchCallback), holding no lock of the client
          ClearEndedFlowContext(LFlowState);
        finally
          LSource.TrySetException(LCopy);
        end;
      finally
        LPendingWork.Leave;
      end;
    end);

  try
    // Before the context: its max_age comes from the options
    FAuthOptions := AOptions;
    InitializeOAuthContextInternal(LSetup);
    // A buffer of its own: the closures keep it, and a shared one would keep the clears of the
    // other holders from wiping theirs. The state is no secret once in the URL
    LFlowState := FAuthParams.State;
    UniqueString(LFlowState);
    // After a stop of the server in progress (a flow ended on another thread)
    StartCallbackServer(LSetup.CallbackHandler);
    // A configuration published since LSetup was read may have stopped this server before it
    // started: stopped here, nothing else would
    if GetSetup.Generation <> LSetup.Generation then
    begin
      StopCallbackServer(LSetup.CallbackHandler);
      raise EIAM4DException.Create(CONFIGURED_AGAIN_MESSAGE);
    end;

    LAuthURL := TIAM4DKeycloakAuthURL.BuildAuthURL(LSetup, AOptions, FAuthParams);
    if (not TIAM4DPlatformUtils.TryGetURIScheme(LAuthURL, LAuthScheme)) or
       (not (SameText(LAuthScheme, 'http') or SameText(LAuthScheme, 'https'))) then
      raise EIAM4DException.CreateFmt('Authorization URL must use HTTP(S): %s', [LAuthURL]);
  except
    on E: Exception do
    begin
      EndAuthorizationFlow(LSource);
      // The context of this flow, not of a configuration published meanwhile
      ClearAuthorizationContext(LSetup.CallbackHandler);
      raise;
    end;
  end;

  AAuthURL := LAuthURL;
  AHandler := LSetup.CallbackHandler;
  AFlowState := LFlowState;
  Result := LSource;
end;

procedure TIAM4DKeycloakClient.InitializeExternalFlow(const AOptions: TIAM4DAuthRequestOptions);
var
  LSetup: TSetup;
begin
  // The setup read under the lock: a configuration clears the context after publishing its setup,
  // so a context built for a previous setup is cleared
  FAuthStartLock.Acquire;
  try
    LSetup := GetSetup;
    if LSetup.Config.GrantType <> gtAuthorizationCode then
      raise EIAM4DException.Create('InitializeAuthorizationFlow is only for Authorization Code grant type.');

    if FCallbackMode <> cbmExternal then
      raise EIAM4DException.Create(
        'InitializeAuthorizationFlow can only be used with CallbackMode = cbmExternal. ' +
        'For local server mode (desktop apps), use StartAuthorizationFlowAsync() instead.');

    // Before the context: its max_age comes from the options
    FAuthOptions := AOptions;
    InitializeOAuthContextInternal(LSetup);
  finally
    FAuthStartLock.Release;
  end;
end;

procedure TIAM4DKeycloakClient.InitializeAuthorizationFlow;
begin
  InitializeExternalFlow(TIAM4DAuthRequestOptions.Create);
end;

procedure TIAM4DKeycloakClient.InitializeAuthorizationFlow(const AOptions: TIAM4DAuthRequestOptions);
begin
  InitializeExternalFlow(AOptions);
end;

function TIAM4DKeycloakClient.CompleteAuthorizationFlowAsync(const ACode, AState, AIss: string): IAsyncPromise<string>;
var
  LSelf: IIAM4DClient;
begin
  LSelf := Self;
  Result := TAsyncCore.New<string>(
    function(const AOperation: IAsyncOperation): string
    begin
      Result := LSelf.CompleteAuthorizationFlow(ACode, AState, AIss);
    end);
end;

function TIAM4DKeycloakClient.GenerateLogoutURL(const APostLogoutRedirectURI, AState: string): string;
var
  LSetup: TSetup;
  LTokens: TIAM4DTokens;
  LGeneration: Int64;
  LAccessTokenValid, LRefreshTokenValid: Boolean;
begin
  LSetup := GetSetup;
  // Arguments and configuration first: their errors are not hidden by one of the storage
  TIAM4DKeycloakAuthURL.CheckLogoutURLArgs(LSetup, APostLogoutRedirectURI);
  FSession.TryLoadTokensOf(LSetup, LTokens, LGeneration, LAccessTokenValid, LRefreshTokenValid, []);
  Result := TIAM4DKeycloakAuthURL.BuildLogoutURL(LSetup, LTokens.IDToken, APostLogoutRedirectURI, AState);
end;

function TIAM4DKeycloakClient.GetAccessTokenInternal(const ASetup: TSetup): string;
begin
  Result := GetSessionTokens(ASetup).AccessToken;
end;

function TIAM4DKeycloakClient.GetSessionTokens(const ASetup: TSetup): TIAM4DTokens;
var
  LTokens: TIAM4DTokens;
  LGeneration, LLoadedGeneration: Int64;
  LStored, LAccessTokenValid, LRefreshTokenValid: Boolean;

  // A storage that cannot be read raises, the session already ended (LoadTokensLocked); the tokens
  // of another configuration raise and are not touched
  function LoadOwnTokens(AReads: TValidityReads): Boolean;
  begin
    Result := FSession.TryLoadTokensOf(ASetup, LTokens, LLoadedGeneration, LAccessTokenValid, LRefreshTokenValid, AReads);
  end;

begin
  // Only tokens of ASetup: the caller may send the access token to an endpoint of ASetup
  // (UserInfo). Validity read with the tokens: those of another login are not judged by these
  if LoadOwnTokens([vrAccess]) and LAccessTokenValid and not LTokens.AccessToken.IsEmpty then
    Exit(LTokens);

  FRefreshLock.Acquire;
  try
    // Logins save without this lock: the generation tells whether one did during the refresh
    LGeneration := FSession.CurrentTokenGeneration;
    if LoadOwnTokens([vrAccess]) and LAccessTokenValid and not LTokens.AccessToken.IsEmpty then
      Exit(LTokens);

    case ASetup.Config.GrantType of
      gtAuthorizationCode, gtPassword:
        begin
          // The refresh token of a configuration published meanwhile never goes to the token
          // endpoint of ASetup, with its credentials (TryLoadTokensOf raises)
          if LoadOwnTokens([vrRefresh]) and LRefreshTokenValid then
          begin
            // The generation read with these tokens: a login stored before the load is the one
            // refreshed, its result is stored
            LGeneration := LLoadedGeneration;
            var LCurrentTokens := LTokens;
            try
              Result := RefreshTokensInternal(ASetup, LCurrentTokens, LGeneration, LStored);
              if not LStored then
              begin
                // Another login came first: its tokens, never those of the old session, and
                // only if of ASetup (the caller may send the access token to an endpoint of ASetup)
                Result := Default(TIAM4DTokens);
                if LoadOwnTokens([vrAccess]) and LAccessTokenValid then
                  Result := LTokens;
                if Result.AccessToken.IsEmpty then
                  raise EIAM4DException.Create('The session changed while its tokens were being refreshed: '
                    + 'call GetAccessToken again');
              end;
            except
              // Keycloak refused the refresh token: the session is over. A login saved meanwhile is
              // not the refused session: it stays (ClearTokensOf). After a network error, a timeout
              // or a server error the tokens stay and the next call refreshes them. The errors that
              // come after the answer of Keycloak (id_token, storage) leave the session as
              // RefreshTokensInternal says
              on E: EIAM4DRefreshTokenExpiredException do
              begin
                FSession.ClearTokensOf(LGeneration);
                raise;
              end;
            end;
          end
          else
            raise EIAM4DRefreshTokenExpiredException.Create;
        end;

      gtClientCredentials:
        begin
          try
            Result := Self.RequestClientCredentialsToken(ASetup);
          except
            on E: EIAM4DException do
            begin
              // Kept as is: e.g. EIAM4DNetworkTimeoutException
              FSession.ClearTokensOf(LGeneration);
              raise;
            end;
            on E: Exception do
            begin
              FSession.ClearTokensOf(LGeneration);
              raise EIAM4DException.Create('Failed to re-authenticate client for a new access token: ' + E.Message);
            end;
          end;
        end;
    else
      raise EIAM4DException.Create('Unsupported grant type in GetSessionTokens');
    end;
  finally
    FRefreshLock.Release;
  end;
end;

function TIAM4DKeycloakClient.GetAccessTokenAsync: IAsyncPromise<string>;
var
  LSelf: IIAM4DClient;
begin
  LSelf := Self;
  Result := TAsyncCore.New<string>(
    function(const AOperation: IAsyncOperation): string
    begin
      Result := LSelf.GetAccessToken;
    end);
end;

function TIAM4DKeycloakClient.GetUserInfoAsync: IAsyncPromise<TIAM4DUserInfo>;
var
  LSelf: IIAM4DClient;
begin
  LSelf := Self;
  Result := TAsyncCore.New<TIAM4DUserInfo>(
    function(const AOperation: IAsyncOperation): TIAM4DUserInfo
    begin
      Result := LSelf.GetUserInfo;
    end);
end;

function TIAM4DKeycloakClient.GetIsAuthenticated: Boolean;
var
  LGrantType: TIAM4DGrantType;
begin
  LGrantType := GetSetup.Config.GrantType;
  Result := FSession.IsAuthenticated(LGrantType);
end;

function TIAM4DKeycloakClient.GetIssuer: string;
begin
  Result := GetSetup.Endpoints.Issuer;
end;

function TIAM4DKeycloakClient.GetJWKSUri: string;
begin
  Result := GetSetup.Endpoints.JWKSUri;
end;

function TIAM4DKeycloakClient.GetKeycloakActionStatus: string;
begin
  FAuthCompletionLock.Acquire;
  try
    Result := FKeycloakActionStatus;
  finally
    FAuthCompletionLock.Release;
  end;
end;

function TIAM4DKeycloakClient.GetRedirectURI: string;
begin
  Result := TSetup.RedirectURIOf(GetSetup);
end;

function TIAM4DKeycloakClient.FetchSessionUserInfo(const ASetup: TSetup; out AIDToken: string): TJSONObject;
var
  LTokens: TIAM4DTokens;
begin
  LTokens := GetSessionTokens(ASetup);
  AIDToken := LTokens.IDToken;
  try
    Exit(FHTTP.FetchUserInfo(ASetup, LTokens.AccessToken));
  except
    // Refused before it expired (revoked, keys rotated): one more try with a renewed token. A
    // refused refresh raises EIAM4DRefreshTokenExpiredException and clears the tokens
    on EIAM4DSessionEndedException do
      InvalidateAccessToken(LTokens.AccessToken);
  end;
  LTokens := GetSessionTokens(ASetup);
  AIDToken := LTokens.IDToken;
  try
    Result := FHTTP.FetchUserInfo(ASetup, LTokens.AccessToken);
  except
    // Refused again with a fresh token: the session is over. The session of this token: a login
    // saved meanwhile, even between the two lines above, has another one and stays
    on EIAM4DSessionEndedException do
    begin
      FSession.ClearTokensWith(LTokens.AccessToken);
      raise;
    end;
  end;
end;

procedure TIAM4DKeycloakClient.CheckUserInfoSubject(const AUserInfo, AIDClaims: TJSONObject);
begin
  if AUserInfo.GetValue<string>('sub', '') <> AIDClaims.GetValue<string>('sub', '') then
    raise EIAM4DSecurityValidationException.Create(
      'UserInfo response rejected: its subject (sub) is not the one of the ID Token.', ecTokenInvalid);
end;

function TIAM4DKeycloakClient.GetUserInfoInternal: TJSONObject;
var
  LSetup: TSetup;
  LIDToken: string;
  LIDClaims: TJSONObject;
begin
  LSetup := GetSetup;
  if LSetup.Config.GrantType = gtClientCredentials then
    raise EIAM4DException.Create('GetUserInfoInternal is not applicable for the Client Credentials grant type.');

  Result := FetchSessionUserInfo(LSetup, LIDToken);
  try
    // OpenID Connect Core 5.3.2: the sub of the UserInfo response is the one of the ID Token, the
    // one stored with the access token sent: a login stored meanwhile has another subject
    if not LIDToken.Trim.IsEmpty then
    begin
      LIDClaims := IDTokenClaims(LIDToken);
      try
        CheckUserInfoSubject(Result, LIDClaims);
      finally
        LIDClaims.Free;
      end;
    end;
  except
    Result.Free;
    raise;
  end;
end;

function TIAM4DKeycloakClient.BuildUser(const ASetup: TSetup; const AIDToken: string;
  const AFetchUserInfo: TUserInfoFetch; AForceUserInfo: Boolean): IIAM4DUser;
var
  LOptions: TIAM4DUserOptions;
  LIDToken: string;
  LIDClaims, LUserInfo, LMerged: TJSONObject;
begin
  Result := nil;
  // No id_token, no identity to bind the data to
  if AIDToken.Trim.IsEmpty then
    Exit;
  LOptions := ASetup.Config.UserOptions;
  LIDToken := AIDToken;
  LIDClaims := IDTokenClaims(LIDToken);
  try
    // The id_token is for this client: the access token stays opaque here
    if (LOptions.LoadMode = ulmTokenOnly) or (not AForceUserInfo and LOptions.UseToken(LIDClaims)) then
      Exit(TIAM4DUserFactory.FromClaims(LIDClaims, LIDClaims, LOptions.ClaimMap, usIDToken));

    LUserInfo := AFetchUserInfo(LIDToken);
    try
      // A newer id_token of the session (a refresh during the request): the user is of that one
      if LIDToken <> AIDToken then
      begin
        FreeAndNil(LIDClaims);
        LIDClaims := IDTokenClaims(LIDToken);
      end;
      CheckUserInfoSubject(LUserInfo, LIDClaims);
      // Data of the person from UserInfo, what only the id_token has kept; identity, auth_time and
      // roles stay the ones of the id_token
      LMerged := TIAM4DUserFactory.MergeClaims(LIDClaims, LUserInfo);
      try
        Result := TIAM4DUserFactory.FromClaims(LMerged, LIDClaims, LOptions.ClaimMap, usUserInfo);
      finally
        LMerged.Free;
      end;
    finally
      LUserInfo.Free;
    end;
  finally
    LIDClaims.Free;
  end;
end;

function TIAM4DKeycloakClient.LoadUserForLogin(const ASetup: TSetup; const ATokens: TIAM4DTokens): IIAM4DUser;
var
  LAccessToken: string;
  LSetup: TSetup;
begin
  if ASetup.Config.GrantType = gtClientCredentials then
    Exit(nil);
  LAccessToken := ATokens.AccessToken;
  // The closure needs a variable of its own: a const parameter cannot be captured
  LSetup := ASetup;
  try
    // The access token of this login, not the stored one (of the previous session, if any)
    Result := BuildUser(ASetup, ATokens.IDToken,
      function(var AIDToken: string): TJSONObject
      begin
        Result := FHTTP.FetchUserInfo(LSetup, LAccessToken);
      end);
  except
    EndUnstoredSession(ASetup, ATokens);
    raise;
  end;
end;

procedure TIAM4DKeycloakClient.EndUnstoredSession(const ASetup: TSetup; const ARefreshToken: string;
  const ASession: TIAM4DTokens);
begin
  if ARefreshToken.Trim.IsEmpty then
    Exit;
  try
    // Decided before the request, outside the lock: a login stored meanwhile may still share it
    if (ASetup.Config.GrantType <> gtAuthorizationCode) or FSession.MayEndUnstoredSession(ASession) then
      FHTTP.LogoutWithRefreshToken(ASetup, ARefreshToken);
  except
    // The operation fails or ends anyway: the session ends at its idle timeout
  end;
end;

procedure TIAM4DKeycloakClient.EndUnstoredSession(const ASetup: TSetup; const ATokens: TIAM4DTokens);
begin
  EndUnstoredSession(ASetup, ATokens.RefreshToken, ATokens);
end;

procedure TIAM4DKeycloakClient.DropRefreshedSession(const ASetup: TSetup; AGeneration: Int64;
  const ARefreshToken: string; const ACurrent: TIAM4DTokens; const AError: Exception);
begin
  // A login saved meanwhile stays (ClearTokensOf)
  try
    FSession.ClearTokensOf(AGeneration);
  except
    // AError is the one raised, with this one as context. The session is dropped all the same
    // (DropSessionLocked): tokens the storage kept are never read again and do not stop its end
    on EClear: Exception do
      if AError is EIAM4DException then
        EIAM4DException(AError).WithContext(IAM4D_CONTEXT_TOKEN_STORAGE_ERROR,
          EClear.ClassName + ': ' + EClear.Message);
  end;
  EndUnstoredSession(ASetup, ARefreshToken, ACurrent);
end;

function TIAM4DKeycloakClient.LoadUser: IIAM4DUser;
var
  LSetup: TSetup;
  LSession: Int64;
  LTokens: TIAM4DTokens;
begin
  LSetup := GetSetup;
  if LSetup.Config.GrantType = gtClientCredentials then
    raise EIAM4DException.Create('LoadUser is not applicable for the Client Credentials grant type.');
  // The id_token and the session it belongs to, in one lock
  if not FSession.TryLoadSessionOf(LSetup, LTokens, LSession) then
    raise EIAM4DRefreshTokenExpiredException.Create;

  // An explicit reload reads UserInfo also in ulmAuto: the id_token may be older than the profile
  Result := BuildUser(LSetup, LTokens.IDToken,
    function(var AIDToken: string): TJSONObject
    var
      LIDToken: string;
    begin
      Result := FetchSessionUserInfo(LSetup, LIDToken);
      try
        // Session generations only grow: unchanged here, the tokens sent were of the session of
        // LTokens. Changed (a login, a logout): the answer is of another one, not to be checked
        // against this id_token
        if not FSession.IsCurrentSession(LSession) then
          raise EIAM4DException.Create(SESSION_CHANGED_DURING_USER_LOAD_MESSAGE);
        // The id_token stored with the access token sent: newer after a refresh during the request
        if not LIDToken.Trim.IsEmpty then
          AIDToken := LIDToken;
      except
        Result.Free;
        raise;
      end;
    end, True);
  if not FSession.TryStoreUser(Result, LSession) then
    raise EIAM4DException.Create(SESSION_CHANGED_DURING_USER_LOAD_MESSAGE);
end;

function TIAM4DKeycloakClient.LoadUserAsync: IAsyncPromise<IIAM4DUser>;
var
  LSelf: IIAM4DClient;
begin
  LSelf := Self;
  Result := TAsyncCore.New<IIAM4DUser>(
    function(const AOperation: IAsyncOperation): IIAM4DUser
    begin
      Result := LSelf.LoadUser;
    end);
end;

procedure TIAM4DKeycloakClient.LogoutInternal;
var
  LSetup: TSetup;
  LTokens: TIAM4DTokens;
  LGeneration: Int64;
  LHasTokens, LAccessTokenValid, LRefreshTokenValid: Boolean;
  LResponse: IHTTPResponse;
  LParams: TStringList;
begin
  // Under the refresh lock: a refresh in progress ends first, and none saves tokens after the logout
  FRefreshLock.Acquire;
  try
  LSetup := GetSetup;
  LGeneration := NO_TOKEN_GENERATION;
  try
    // Configuration, generation and tokens in one lock. Configured again since LSetup was read: the
    // tokens of the new configuration are neither sent to the endpoints of LSetup nor cleared
    // (LGeneration stays NO_TOKEN_GENERATION). A storage that cannot be read: cleared all the same
    LHasTokens := FSession.TryLoadTokensOf(LSetup, LTokens, LGeneration, LAccessTokenValid, LRefreshTokenValid, []);
    if LHasTokens and (LSetup.Config.GrantType in [gtAuthorizationCode, gtPassword]) then
    begin
      // With a refresh token: back-channel logout. A server-side logout request carries no browser
      // cookie, so Keycloak may not find the session it should end.
      // Sent without a local expiry check (its buffer is for the refresh): an expired or revoked
      // refresh token gets invalid_grant, which LogoutWithRefreshToken takes as a session over
      if not LTokens.RefreshToken.Trim.IsEmpty then
        FHTTP.LogoutWithRefreshToken(LSetup, LTokens.RefreshToken)
      else if LSetup.Config.GrantType = gtAuthorizationCode then
      begin
        // Without id_token_hint Keycloak answers 200 with a page asking the user to confirm, and the
        // session stays: not a success
        if LTokens.IDToken.Trim.IsEmpty then
          raise EIAM4DException.Create('Logout: no refresh token and no id_token stored, the Keycloak ' +
            'session cannot be ended without the browser (GenerateLogoutURL). The local tokens are cleared.');
        // RP-Initiated Logout request as a form POST (the OP must accept GET and POST, 1.0 section 2):
        // the id_token stays out of the URL, which servers and proxies log
        LParams := TStringList.Create;
        try
          TIAM4DKeycloakAuthURL.AddLogoutParams(LSetup, LTokens.IDToken, '', '', LParams);
          // Trimmed as in the check of AddLogoutParams
          LResponse := FHTTP.SendFormRequest(LSetup, LSetup.Endpoints.EndSessionEndpoint.Trim, LParams);
        finally
          LParams.Free;
        end;
        TIAM4DKeycloakHTTP.EnsureResponseHTTP200OrFail(LResponse, 'Logout');
      end;
    end;
  finally
    // The tokens go even when Keycloak cannot be reached: this client has no session any more. A
    // login stored meanwhile is another session, not ended here: it stays. A login in progress is
    // not a session: its callback server stays (CancelAuthorizationFlow ends it)
    if LGeneration <> NO_TOKEN_GENERATION then
      FSession.ClearTokensOf(LGeneration);
  end;
  finally
    FRefreshLock.Release;
  end;
end;

function TIAM4DKeycloakClient.LogoutAsync: IAsyncVoidPromise;
var
  LSelf: IIAM4DClient;
begin
  LSelf := Self;
  Result := TAsyncCore.New(
    procedure(const AOperation: IAsyncOperation)
    begin
      LSelf.Logout;
    end);
end;

function TIAM4DKeycloakClient.RevokeTokensAsync: IAsyncVoidPromise;
var
  LSelf: IIAM4DClient;
begin
  LSelf := Self;
  Result := TAsyncCore.New(
    procedure(const AOperation: IAsyncOperation)
    begin
      LSelf.RevokeTokens;
    end);
end;

procedure TIAM4DKeycloakClient.RevokeTokens;
var
  LSetup: TSetup;
  LTokens: TIAM4DTokens;
  LGeneration: Int64;
  LHasTokens, LAccessTokenValid, LRefreshTokenValid, LKeepTokens: Boolean;
  LFirstError: TObject;

  procedure TryRevoke(const AToken, ATokenTypeHint: string);
  begin
    if AToken.Trim.IsEmpty then
      Exit;
    try
      FHTTP.RevokeToken(LSetup, AToken, ATokenTypeHint);
    except
      // The first error is raised at the end; a later one is dropped
      if not Assigned(LFirstError) then
        LFirstError := AcquireExceptionObject;
    end;
  end;

begin
  // Under the refresh lock, as Logout: no refresh stores tokens after the revocation
  FRefreshLock.Acquire;
  try
    LSetup := GetSetup;
    LGeneration := NO_TOKEN_GENERATION;
    LKeepTokens := False;
    try
      // Configuration, generation and tokens in one lock. Configured again since LSetup was read:
      // the tokens of the new configuration are neither revoked at the endpoint of LSetup nor
      // cleared (LGeneration stays NO_TOKEN_GENERATION). A storage that cannot be read: cleared
      // all the same
      LHasTokens := FSession.TryLoadTokensOf(LSetup, LTokens, LGeneration, LAccessTokenValid, LRefreshTokenValid, []);
      // Nothing can be revoked: the tokens stay, so Logout can still end the session
      LKeepTokens := LHasTokens and LSetup.Endpoints.RevocationEndpoint.Trim.IsEmpty;
      if LKeepTokens then
        TSetup.RaiseNoEndpoint(LSetup, 'revocation');
      if LHasTokens then
      begin
        LFirstError := nil;
        // The refresh token first: it ends the session that would issue new access tokens. The
        // access token is revoked also when that fails
        TryRevoke(LTokens.RefreshToken, IAM4D_OAUTH2_TOKEN_TYPE_HINT_REFRESH_TOKEN);
        TryRevoke(LTokens.AccessToken, IAM4D_OAUTH2_TOKEN_TYPE_HINT_ACCESS_TOKEN);
        if Assigned(LFirstError) then
          raise LFirstError;
      end;
    finally
      // A login stored meanwhile is another session, not revoked: it stays. A login in progress is
      // not a session: its callback server stays
      if (not LKeepTokens) and (LGeneration <> NO_TOKEN_GENERATION) then
        FSession.ClearTokensOf(LGeneration);
    end;
  finally
    FRefreshLock.Release;
  end;
end;

// ============================================================================
// Synchronous Operations
// ============================================================================

function TIAM4DKeycloakClient.GetAccessToken: string;
begin
  Result := GetAccessTokenInternal(GetSetup);
end;

function TIAM4DKeycloakClient.AuthenticateClient: string;
begin
  // The token obtained, not the one stored now (another request may have stored after it)
  Result := RequestClientCredentialsToken(GetSetup).AccessToken;
end;

function TIAM4DKeycloakClient.AuthenticatePassword(const AUserName, APassword: string): string;
begin
  Result := RequestPasswordToken(AUserName, APassword).AccessToken;
end;

function TIAM4DKeycloakClient.CompleteAuthorizationFlow(const ACode, AState, AIss: string): string;
begin
  Result := CompleteAuthorizationFlowInternal(ACode, AState, AIss).AccessToken;
end;

function TIAM4DKeycloakClient.GetUserInfo: TIAM4DUserInfo;
var
  LJSONObj: TJSONObject;
begin
  LJSONObj := GetUserInfoInternal;
  try
    Result := TIAM4DUserInfo.FromJSONObject(LJSONObj);
  finally
    LJSONObj.Free;
  end;
end;

procedure TIAM4DKeycloakClient.Logout;
begin
  LogoutInternal;
end;

procedure TIAM4DKeycloakClient.RaisePasswordGrantError(const AResponse: IHTTPResponse);
var
  LDescription: string;
begin
  if not TIAM4DKeycloakHTTP.IsInvalidGrant(AResponse, LDescription) then
    Exit;

  // Keycloak 26 answers a user locked by the brute force detection with "Invalid user
  // credentials", also for the right password: a temporary lock is not told apart
  if SameText(LDescription, IAM4D_KEYCLOAK_ERROR_INVALID_USER_CREDENTIALS) then
    raise EIAM4DInvalidCredentialsException.Create;
  if SameText(LDescription, IAM4D_KEYCLOAK_ERROR_ACCOUNT_NOT_FULLY_SET_UP) then
    raise EIAM4DAccountNotFullySetUpException.Create;
  if SameText(LDescription, IAM4D_KEYCLOAK_ERROR_ACCOUNT_DISABLED) or
    SameText(LDescription, IAM4D_KEYCLOAK_ERROR_ACCOUNT_TEMPORARILY_DISABLED) then
    raise EIAM4DAccountDisabledException.Create(LDescription);
end;

function TIAM4DKeycloakClient.RequestPasswordToken(const AUserName, APassword: string): TIAM4DTokens;
var
  LSetup: TSetup;
  LParams: TStringList;
  LResponse: IHTTPResponse;
  LJSONObj: TJSONObject;
  LUser: IIAM4DUser;
  LReplaced: string;
begin
  LSetup := GetSetup;
  if LSetup.Config.GrantType <> gtPassword then
    raise EIAM4DException.Create('AuthenticatePassword is only for the Password grant type.');
  if AUserName.Trim.IsEmpty then
    raise EIAM4DInvalidCredentialsException.Create;

  LParams := TStringList.Create;
  try
    LParams.AddPair(IAM4D_OAUTH2_PARAM_GRANT_TYPE, IAM4D_OAUTH2_GRANT_TYPE_PASSWORD);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_ID, LSetup.Config.ClientID);
    if not LSetup.Config.ClientSecret.Trim.IsEmpty then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_SECRET, LSetup.Config.ClientSecret);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_USERNAME, AUserName);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_PASSWORD, APassword);
    // With openid (ScopesOf): the id_token is needed by Logout
    LParams.AddPair(IAM4D_OAUTH2_PARAM_SCOPE, string.Join(' ', LSetup.Scopes));

    LResponse := FHTTP.SendTokenRequest(LSetup, LParams);
  finally
    LParams.Free;
  end;

  RaisePasswordGrantError(LResponse);
  TIAM4DKeycloakHTTP.EnsureResponseHTTP200OrFail(LResponse, 'Token endpoint');

  LJSONObj := TIAM4DJSONUtils.SafeParseJSONObject(LResponse.ContentAsString, 'Token response');
  try
    Result := TIAM4DTokens.FromJSONObject(LJSONObj);
  finally
    LJSONObj.Free;
  end;

  // Before anything changes: a refused id_token keeps the previous session
  try
    FIDToken.ValidateDirectIDToken(LSetup, Result.IDToken, Result.AccessToken);
  except
    EndUnstoredSession(LSetup, Result);
    raise;
  end;
  // Before anything changes too: a user that cannot be loaded fails the login
  LUser := LoadUserForLogin(LSetup, Result);

  // A new login replaces the tokens of the previous one: without its refresh token that
  // session could not be ended any more. Taken by the save, ended once the new tokens are stored
  try
    LReplaced := FSession.StoreTokens(LSetup, Result, LUser, True);
  except
    // Tokens not stored (e.g. a custom storage that fails): the session they opened is ended,
    // the previous one stays
    EndUnstoredSession(LSetup, Result);
    raise;
  end;
  EndReplacedSession(LSetup, LReplaced);
end;

procedure TIAM4DKeycloakClient.EndReplacedSession(const ASetup: TSetup; const ARefreshToken: string);
begin
  if ARefreshToken.IsEmpty then
    Exit;
  try
    FHTTP.LogoutWithRefreshToken(ASetup, ARefreshToken);
  except
    // The new login counts: the old session ends at its idle timeout
  end;
end;

function TIAM4DKeycloakClient.RefreshTokensInternal(const ASetup: TSetup; const ACurrent: TIAM4DTokens;
  AGeneration: Int64; out AStored: Boolean): TIAM4DTokens;
var
  LParams: TStringList;
  LResponse: IHTTPResponse;
  LJSONObj: TJSONObject;
  LDescription: string;
  LIDTokenError, LError: TObject;
  LStore: TRefreshStore;
  LClaims: TJSONObject;
begin
  AStored := False;
  LParams := TStringList.Create;
  try
    LParams.AddPair(IAM4D_OAUTH2_PARAM_GRANT_TYPE, IAM4D_OAUTH2_GRANT_TYPE_REFRESH_TOKEN);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_ID, ASetup.Config.ClientID);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_REFRESH_TOKEN, ACurrent.RefreshToken);
    if not (ASetup.Config.ClientSecret.Trim.IsEmpty) then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_SECRET, ASetup.Config.ClientSecret);
    LResponse := FHTTP.SendTokenRequest(ASetup, LParams);
  finally
    LParams.Free;
  end;

  // Refused by Keycloak ("Session not active", "Token is not active", ...): a new login is needed
  if TIAM4DKeycloakHTTP.IsInvalidGrant(LResponse, LDescription) then
    raise EIAM4DRefreshTokenExpiredException.Create.WithContext(IAM4D_OAUTH2_ERROR_DESCRIPTION, LDescription);
  TIAM4DKeycloakHTTP.EnsureResponseHTTP200OrFail(LResponse, 'Token endpoint');

  LJSONObj := TIAM4DJSONUtils.SafeParseJSONObject(LResponse.ContentAsString, 'Token response');
  try
    Result := TIAM4DTokens.FromJSONObject(LJSONObj);
  finally
    LJSONObj.Free;
  end;

  if Result.RefreshToken.Trim.IsEmpty then
  begin
    // Not rotated: the refresh token keeps the expiry it came with (this response states none)
    Result.RefreshToken := ACurrent.RefreshToken;
    Result.RefreshExpiresIn := ACurrent.RefreshExpiresIn;
    Result.RefreshTokenExpiry := ACurrent.RefreshTokenExpiry;
  end;

  // From here Keycloak has issued Result: with rotation its refresh token is the only one that
  // still ends the session. Each way out stores Result or ends that session on the server, unless
  // the session stored has its sid (EndUnstoredSession). Its sid is the one of ACurrent: the
  // refreshed id_token may be missing or refused
  try
    TIAM4DKeycloakIDTokenVerifier.CheckRefreshedIdentity(Result.IDToken, ACurrent.IDToken, ASetup.Config.ClientID);
  except
    // Another identity: the session can no longer be trusted
    on E: Exception do
    begin
      DropRefreshedSession(ASetup, AGeneration, Result.RefreshToken, ACurrent, E);
      raise;
    end;
  end;

  LIDTokenError := nil;
  try
    if not Result.IDToken.Trim.IsEmpty then
    begin
      LClaims := nil;
      try
        LClaims := FIDToken.VerifyIDTokenClaims(ASetup, Result.IDToken);
      except
        // Same identity, refused for its signature or its times (keys in cache, clock), or keys
        // not reachable: the access and refresh tokens come from the token endpoint over the
        // validated connection and are stored with the id_token of ACurrent. The error is raised
        // after the save; keys not reachable are not an error of this call
        on EIAM4DJWKSUnavailableException do
          Result.IDToken := '';
        on Exception do
        begin
          Result.IDToken := '';
          LIDTokenError := AcquireExceptionObject;
        end;
      end;
      if Assigned(LClaims) then
        try
          // Verified: at_hash binds it to the access token of this response. One that does not
          // (another hash, not a string, an alg without hash) is not explained by the clock or the
          // keys: the response cannot be trusted, as with another identity
          try
            TIAM4DKeycloakIDTokenVerifier.CheckAccessTokenHash(Result.IDToken, LClaims, Result.AccessToken);
          except
            on E: Exception do
            begin
              DropRefreshedSession(ASetup, AGeneration, Result.RefreshToken, ACurrent, E);
              raise;
            end;
          end;
        finally
          LClaims.Free;
        end;
    end;
    if Result.IDToken.Trim.IsEmpty then
      Result.IDToken := ACurrent.IDToken;
    // RFC 6749 5.1: scope omitted when unchanged
    if Result.Scope.Trim.IsEmpty then
      Result.Scope := ACurrent.Scope;

    try
      LStore := FSession.StoreRefreshedTokens(ASetup, Result, AGeneration);
    except
      // Refused by the storage: the session is gone here (StoreRefreshedTokens), ended on the server
      EndUnstoredSession(ASetup, Result.RefreshToken, ACurrent);
      raise;
    end;
    // Not stored: tokens of the configuration of before, or another write came first (a login,
    // whose tokens win, or the session ended in the client). Nobody will store them
    AStored := LStore = rsStored;
    if not AStored then
      EndUnstoredSession(ASetup, Result.RefreshToken, ACurrent);
    if AStored and Assigned(LIDTokenError) then
    begin
      LError := LIDTokenError;
      LIDTokenError := nil;
      raise LError;
    end;
  finally
    LIDTokenError.Free;
  end;
end;

function TIAM4DKeycloakClient.RequestClientCredentialsToken(const ASetup: TSetup): TIAM4DTokens;
var
  LParams: TStringList;
  LJSONObj: TJSONObject;
begin
  if ASetup.Config.GrantType <> gtClientCredentials then
    raise EIAM4DException.Create('This method is only for the Client Credentials grant type.');
  if ASetup.Config.ClientSecret.Trim.IsEmpty then
    raise EIAM4DException.Create('Client Secret is required for Client Credentials grant type.');

  LParams := TStringList.Create;
  try
    LParams.AddPair(IAM4D_OAUTH2_PARAM_GRANT_TYPE, IAM4D_OAUTH2_GRANT_TYPE_CLIENT_CREDENTIALS);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_ID, ASetup.Config.ClientID);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_SECRET, ASetup.Config.ClientSecret);
    if not string.Join(' ', ASetup.Scopes).Trim.IsEmpty then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_SCOPE, string.Join(' ', ASetup.Scopes));

    LJSONObj := FHTTP.PostToTokenEndpoint(ASetup, LParams);
    try
      Result := TIAM4DTokens.FromJSONObject(LJSONObj);
    finally
      LJSONObj.Free;
    end;
  finally
    LParams.Free;
  end;

  // Keycloak issues no id_token for this grant unless asked for (scope openid): one is validated too
  FIDToken.ValidateDirectIDToken(ASetup, Result.IDToken, Result.AccessToken);
  FSession.StoreTokens(ASetup, Result);
end;

function TIAM4DKeycloakClient.GetSSLValidator: IIAM4DSSLCertificateValidator;
begin
  Result := FSSLValidator;
end;

procedure TIAM4DKeycloakClient.AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
begin
  // After a Configure in progress: its id_token validator is the one created again
  FConfigLock.Acquire;
  try
    FSSLValidator.AddPinnedPublicKeys(APublicKeyHashes);
    PinnedPublicKeysChanged;
  finally
    FConfigLock.Release;
  end;
end;

procedure TIAM4DKeycloakClient.ClearPinnedPublicKeys;
begin
  FConfigLock.Acquire;
  try
    FSSLValidator.ClearPinnedPublicKeys;
    PinnedPublicKeysChanged;
  finally
    FConfigLock.Release;
  end;
end;

procedure TIAM4DKeycloakClient.PinnedPublicKeysChanged;
var
  LSetup: TSetup;
  LGeneration: Int64;
begin
  // Under FConfigLock: the current setup does not change meanwhile
  LSetup := GetSetup;
  // The pins changed: the pooled clients and those of CreateHTTPClientOf belong to the previous
  // generation (one bump: the discard records the pins of now)
  FHTTP.DiscardHTTPClients(LSetup.Config, LSetup.Generation);
  // Assigned needs a variable: the result of a function is compared with nil
  if FIDToken.GetIDTokenValidator(LGeneration) <> nil then
    try
      FIDToken.CreateIDTokenValidator(LSetup, FSSLValidator, OwnRequestsOnly);
    except
      // The previous validator would fetch keys without the new pins (shared provider): none, the
      // id_tokens are refused until the next configuration
      FIDToken.SetIDTokenValidator(nil, LSetup.Generation);
      raise;
    end;
end;

procedure TIAM4DKeycloakClient.CancelAuthorizationFlow;
begin
  // No flow starts meanwhile: the context cleared is the one of the flow cancelled
  FAuthStartLock.Acquire;
  try
    CancelAuthorizationFlowLocked;
  finally
    FAuthStartLock.Release;
  end;
end;

procedure TIAM4DKeycloakClient.CancelAuthorizationFlowLocked;
var
  LHandler: IIAM4DCallbackHandler;
begin
  StopCallbackServer(GetSetup.CallbackHandler);

  // Cancelled, not faulted: the promise runs OnFinally but not OnError
  FAuthCompletionLock.Acquire;
  try
    if Assigned(FAuthCompletionSource) then
      FAuthCompletionSource.TrySetCancelled;
    FAuthCompletionSource := nil;
    // The server of the flow, when it started with a previous configuration
    LHandler := FAuthSetup.CallbackHandler;
    FAuthSetup := Default(TSetup);
  finally
    FAuthCompletionLock.Release;
  end;
  StopCallbackServer(LHandler);

  ClearAuthorizationContext;
end;

end.
