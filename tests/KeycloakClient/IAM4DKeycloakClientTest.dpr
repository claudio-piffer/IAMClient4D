program IAM4DKeycloakClientTest;

{ Runtime test of the TIAM4DKeycloakClient login flow (Authorization Code with PKCE).

  A fake OIDC provider (Indy HTTP server on 127.0.0.1, free port) serves discovery, the
  authorization endpoint (302 to redirect_uri with code and state) and the token endpoint.
  TIAM4DPlatformUtils.OpenURLHandler replaces the system browser: a thread GETs the
  authorization URL and follows the redirect to the local callback server of the client.
  No browser and no Keycloak are needed.
  The id_tokens are signed RS256 with a key generated at startup (TestRSASignerU) and published
  at the jwks_uri of the discovery, so the client validates them as it does with Keycloak.

  Usage : IAM4DKeycloakClientTest [--gate-kept]
          Builds for Win32, Win64 and Linux64. --gate-kept: only the check of the managed globals of
          the units whose gate does not close (test hook IAM4D_TEST_HOOKS, defined by the project).
  Exit  : number of failed checks (0 = all passed, 98 = a test hung, 99 = startup error). }

{$APPTYPE CONSOLE}

uses
  LateFinalizationU in '..\LateFinalizationU.pas',
  {$IFDEF MSWINDOWS}
  Winapi.Windows,
  {$ELSE}
  Posix.Unistd,
  {$ENDIF}
  System.SysUtils,
  System.StrUtils,
  System.Classes,
  System.SyncObjs,
  System.Hash,
  System.DateUtils,
  System.NetEncoding,
  System.Generics.Collections,
  System.Net.URLClient,
  System.Net.HttpClient,
  System.JSON,
  IdContext,
  IdCustomHTTPServer,
  IdHTTPServer,
  IdTCPClient,
  IdException,
  IdStack,
  Async.Core,
  IAMClient4D.Core,
  IAMClient4D.Keycloak,
  IAMClient4D.Keycloak.Setup,
  IAMClient4D.Keycloak.HTTP,
  IAMClient4D.Exceptions,
  IAMClient4D.User,
  IAMClient4D.Config.Builder,
  IAMClient4D.Storage.Core,
  IAMClient4D.Storage.AESMemoryTokenStorage,
  IAMClient4D.Storage.Crypto.Interfaces,
  IAMClient4D.Storage.Crypto.Factory,
  IAMClient4D.Common.Constants,
  IAMClient4D.Common.CryptoUtils,
  IAMClient4D.Common.Security,
  IAMClient4D.Common.SecureMemory,
  IAMClient4D.Common.PlatformUtils,
  IAMClient4D.Common.UnitGate,
  IAMClient4D.Common.OAuth2URLParser,
  IAMClient4D.Callback.Handler,
  IAMClient4D.Callback.Handler.AppRedirect,
  IAMClient4D.Callback.Handler.External,
  IAMClient4D.Callback.Handler.Local,
  IAMClient4D.Server.Callback.Core,
  IAMClient4D.Server.Callback.IndyHttpServer,
  IAMClient4D.Discovery.Cache,
  IAMClient4D.Security.JWT.JWKS,
  IAMClient4D.Security.Core,
  IAMClient4D.Security.JWT,
  IAMClient4D.UserInfo,
  IAMClient4D.AuthorizedHTTP,
  IAMClient4D.UserManagement.Validation,
  TestRSASignerU in 'TestRSASignerU.pas';

const
  REALM = 'test';
  CLIENT_ID = 'iam4d-test';
  WAIT_MS = 10000;
  SLOW_TOKEN_MS = 1500;
  // uiSlowOnce: delay of the first UserInfo answer
  SLOW_USERINFO_MS = 1500;
  // Delay of a discovery that fails, well under its wait of 10 seconds
  SLOW_DISCOVERY_MS = 1500;
  // External callback with its own query: redirect_uri must be encoded as a whole
  EXTERNAL_CALLBACK = 'https://app.example.com/cb?tenant=a&x=1+2';
  // Redirect URI on a private-use scheme (RFC 8252 7.1), as a mobile app would register it
  APP_REDIRECT = 'it.iam4d.test:/oauth2callback';
  // Characters with a meaning in a query (space, &, =, +, /, %) and non-ASCII ones (e acute, u umlaut, emoji)
  SPECIAL_LOGIN_HINT = 'mario.rossi+test@example.com & a=b Jos'#$00E9' '#$D83D#$DE00' 100%';
  SPECIAL_IDP_HINT = 'a b&c=d+e/'#$00FC'%';
  SPECIAL_SCOPE = 'x&y=z+w';
  NON_ASCII_SCOPE = 'caf'#$00E9;
  SPECIAL_ACR = 'gold&silver=1';
  // error_description of the error responses: markup and characters to escape in the callback page
  ERROR_DESCRIPTION = 'User <b>denied</b> the "consent" & left';
  // A test running longer is reported as hung (exit code 98)
  TEST_DEADLINE_MS = 90000;
  // Probe and Cancel rounds of the Stop stress
  STOP_STRESS_ROUNDS = 40;
  // Stop with an idle connection open: rounds, and bound of their median (Indy alone waits 500 ms)
  STOP_OPEN_CONNECTION_ROUNDS = 5;
  STOP_OPEN_CONNECTION_MAX_MS = 250;
  // Password grant: the only valid user, and users answered with the other Keycloak errors
  PWD_USER = 'mario.rossi';
  // Characters with a meaning in a form (&, =, +, %, space), others the form encoding escapes
  // (@, $, !, ', (, ), ~) and non-ASCII
  PWD_PASSWORD = 'p&ss=w+rd %'#$00E8'@$!''()~*';
  PWD_USER_SETUP = 'must.update';
  PWD_USER_DISABLED = 'disabled.user';
  PWD_USER_NO_DIRECT_GRANT = 'no.direct.grant';
  PWD_CLIENT_SECRET = 'the-client-secret';
  // Signing key of the fake identity provider (RS256, generated at startup)
  SIGNING_KEY_BITS = 2048;
  SIGNING_KID = 'fake-idp-rs256';
  SUBJECT = 'user-1';
  // TFakeIdP.SetSessionID: the id_tokens of the next logins carry no sid
  NO_SID = '-';
  // Default UserInfo answer after sub; the id_tokens have no data of the person unless a test adds them
  USERINFO_CLAIMS = ',"preferred_username":"mario.rossi","given_name":"Mario","family_name":"Rossi",' +
    '"name":"Mario Rossi","email":"mario.rossi@example.com","email_verified":true';

type
  TParam = record
    Name: string;
    Value: string;
  end;

  TParams = TArray<TParam>;

  TTokenMode = (
    tmTokens,
    tmInvalidGrant,
    tmWrongNonce,
    /// <summary>
    /// Access tokens of the password and code grants expire at once (expires_in 0; with 1 the buffer,
    /// at most half the lifetime, keeps them for 0.5 s): GetAccessToken refreshes
    /// </summary>
    tmShortLived,
    /// <summary>
    /// The refresh token of the password grant lasts 1 s (refresh_expires_in 1): stale for the client
    /// after 0.5 s (half its lifetime), still alive for the fake identity provider
    /// </summary>
    tmRefreshShortLived,
    /// <summary>
    /// The refresh token of the password grant lasts 60 s (refresh_expires_in 60), shorter than twice
    /// the default expiry buffer (120 s): valid for the client for its first 30 s
    /// </summary>
    tmRefreshWithinBuffer,
    /// <summary>Refresh refused: 400 invalid_grant "Session not active" (session closed on Keycloak)</summary>
    tmRefreshRefused,
    /// <summary>Refresh answered 500 (Keycloak failing)</summary>
    tmRefreshServerError,
    /// <summary>
    /// Refresh answered without refresh_token and id_token (no rotation), access token stale at once
    /// (expires_in 0)
    /// </summary>
    tmRefreshNoRotation,
    /// <summary>Password grant answered without id_token (an identity provider that sends none)</summary>
    tmNoIDToken,
    /// <summary>
    /// Offline token: refresh_expires_in 0 (password and refresh_token grants); the access token of
    /// the password grant is stale at once (expires_in 0)
    /// </summary>
    tmOfflineToken);

  /// <summary>What is wrong with the next id_tokens of the token endpoint</summary>
  TIDTokenFault = (
    ifNone,
    /// <summary>A byte of the signature changed</summary>
    ifBadSignature,
    /// <summary>kid not in the JWKS</summary>
    ifUnknownKid,
    /// <summary>alg none, no signature</summary>
    ifAlgNone,
    ifWrongIssuer,
    /// <summary>aud without the client</summary>
    ifWrongAudience,
    /// <summary>aud with the client and another audience, no azp</summary>
    ifMultiAudNoAzp,
    /// <summary>aud with the client and another audience, azp the client (valid)</summary>
    ifMultiAudWithAzp,
    /// <summary>azp another client</summary>
    ifWrongAzp,
    /// <summary>exp beyond the clock skew in the past</summary>
    ifExpired,
    /// <summary>iat beyond the clock skew in the future</summary>
    ifIatInFuture,
    /// <summary>sub another user (refresh: not the user of the login)</summary>
    ifOtherSubject,
    /// <summary>nonce not the one of the login (refresh)</summary>
    ifOtherNonce,
    /// <summary>no nonce claim</summary>
    ifNoNonce,
    /// <summary>typ "Bearer": a Keycloak access token presented as id_token</summary>
    ifAccessTokenTyp,
    /// <summary>iat a day ago, exp still valid: not issued for this token request</summary>
    ifIatTooOld,
    /// <summary>at_hash of another access token (the default is the one of the response)</summary>
    ifWrongAtHash,
    /// <summary>no at_hash claim</summary>
    ifNoAtHash,
    /// <summary>at_hash a number</summary>
    ifAtHashNotString);

  TLogoutMode = (
    /// <summary>204 No Content, as Keycloak also for a session already closed</summary>
    lmNoContent,
    /// <summary>400 invalid_grant "Invalid refresh token"</summary>
    lmInvalidGrant,
    /// <summary>500</summary>
    lmServerError);

  TAuthMode = (
    amCode,
    amWrongState,
    /// <summary>error=access_denied with the state of the request</summary>
    amAccessDenied,
    /// <summary>error=access_denied with another state (forged)</summary>
    amErrorWrongState,
    /// <summary>error=access_denied without state (forged)</summary>
    amErrorNoState);

  /// <summary>iss of the redirect to the client (RFC 9207)</summary>
  TIssMode = (
    imNone,
    imCorrect,
    /// <summary>iss of another issuer (mix-up)</summary>
    imWrong);

  TAuthRequest = record
    Code: string;
    Nonce: string;
    ClientID: string;
    RedirectURI: string;
    Challenge: string;
    ChallengeMethod: string;
    /// <summary>Exchanged once: a second exchange is refused (RFC 6749 4.1.2)</summary>
    Used: Boolean;
  end;

  /// <summary>Answer of the revocation endpoint</summary>
  /// <summary>rvNoEndpoint: no revocation_endpoint in the discovery document</summary>
  TRevokeMode = (rvOK, rvServerError, rvUnsupportedAccessToken, rvNoEndpoint);

  /// <summary>Answer of the UserInfo endpoint</summary>
  TUserInfoMode = (
    uiOK,
    /// <summary>401 with WWW-Authenticate error="invalid_token" (session over)</summary>
    uiUnauthorized,
    /// <summary>401 to the first request after SetUserInfo, then 200</summary>
    uiUnauthorizedOnce,
    /// <summary>500</summary>
    uiServerError,
    /// <summary>500 to the first request after SetUserInfo, then 200</summary>
    uiServerErrorOnce,
    /// <summary>403 error="insufficient_scope"</summary>
    uiForbidden,
    /// <summary>200 with the sub of another user</summary>
    uiOtherSubject,
    /// <summary>203 Non-Authoritative Information (a proxy) with the claims and a fiscal code in the body</summary>
    uiNonAuthoritative,
    /// <summary>429 with Retry-After: 7</summary>
    uiTooManyRequests,
    /// <summary>
    /// The first request after SetUserInfo signals UserInfoRequested and is answered (200) after
    /// SLOW_USERINFO_MS; the others at once
    /// </summary>
    uiSlowOnce,
    /// <summary>200 application/jwt: a signed UserInfo response (not supported)</summary>
    uiSignedJWT,
    /// <summary>302 to another address (never followed: the bearer token would travel there)</summary>
    uiRedirect);

  /// <summary>Fake OIDC provider: discovery, authorization and token endpoints of one realm.</summary>
  TFakeIdP = class
  private
    FServer: TIdHTTPServer;
    FLock: TCriticalSection;
    FPort: Word;
    FSeq: Integer;
    FRequests: TList<TAuthRequest>;
    FLastAuth: TParams;
    FLastToken: TParams;
    FLastCode: string;
    FAuthCount: Integer;
    FTokenCount: Integer;
    FTokensInFlight: Integer;
    FMaxTokensInFlight: Integer;
    FTokenDelayMs: Integer;
    // Extra delay of the refresh_token grant only
    FRefreshDelayMs: Integer;
    // RFC 9207: discovery says the redirect carries iss, and what it carries
    FAdvertiseIss: Boolean;
    FIssMode: TIssMode;
    // The token endpoint answers 307 to another URL (a proxy configured badly)
    FTokenRedirect: Boolean;
    FTokenMode: TTokenMode;
    FAuthMode: TAuthMode;
    FTokenRequested: TEvent;
    FTokenResponded: TEvent;
    FUserInfoRequested: TEvent;
    FLastLogout: TParams;
    FLastLogoutMethod: string;
    FLastLogoutQuery: string;
    FLogoutCount: Integer;
    // refresh_token of each logout, in order, each followed by a space
    FLogoutRefreshTokens: string;
    FLogoutMode: TLogoutMode;
    // Called by each request to the end session endpoint, before it is answered (Reset: none)
    FOnLogout: TProc;
    // Each revocation as token_type_hint|token|client_id
    FRevocations: TList<string>;
    FRevokeMode: TRevokeMode;
    // scope of the password and refresh_token answers ('' omitted); claims added to their id_token
    FGrantedScope: string;
    FExtraIDClaims: string;
    FDiscoveryCount: Integer;
    // Discovery requests whose delay is over (answered or about to be)
    FDiscoveryAnswered: Integer;
    // kc_action_status sent back when the request has kc_action
    FActionStatus: string;
    // auth_time of the id_token of the code exchange (Unix time); 0: claim omitted
    FAuthTime: Int64;
    FIDTokenFault: TIDTokenFault;
    // nonce of the login of each refresh token (Keycloak repeats it in the refreshed id_token)
    FRefreshNonces: TDictionary<string, string>;
    // sid of the session of each refresh token (Keycloak repeats it in the refreshed id_token)
    FRefreshSids: TDictionary<string, string>;
    // sid of the next logins: '' a new one each (another browser), NO_SID none, else that one (Reset: '')
    FSessionID: string;
    FSidSeq: Integer;
    FJWKSCount: Integer;
    // Status of the JWKS answer (Reset: 0 = 200 with the keys)
    FJWKSStatus: Integer;
    // RSA signing key: modulus, private exponent, modulus length in bytes
    FSigner: TTestRSASigner;
    FSignLock: TCriticalSection;
    // UserInfo endpoint: answer, JSON members after sub, requests and the last Authorization header
    FUserInfoMode: TUserInfoMode;
    FUserInfoClaims: string;
    FUserInfoCount: Integer;
    // Requests since the last SetUserInfo (uiUnauthorizedOnce)
    FUserInfoSinceSet: Integer;
    FLastUserInfoAuthorization: string;
    // Claims added to the id_token of the code exchange (Reset: none)
    FCodeIDClaims: string;
    // issuer of the discovery document ('' = RealmURL)
    FDiscoveryIssuer: string;
    // Delay of the discovery document (Reset: 0)
    FDiscoveryDelayMs: Integer;
    // Status of the discovery answer (Reset: 0 = 200 with the document)
    FDiscoveryStatus: Integer;
    // Retry-After of a discovery answered with FDiscoveryStatus (Reset: '' = none)
    FDiscoveryRetryAfter: string;
    // Discovery document without userinfo_endpoint (Reset: False)
    FDiscoveryWithoutUserInfo: Boolean;
    // Base of the endpoints of the discovery document (Reset: '' = RealmURL)
    FDiscoveryEndpointBase: string;
    procedure ParseAuthentication(AContext: TIdContext; const AAuthType, AAuthData: string;
      var VUsername, VPassword: string; var VHandled: Boolean);
    procedure HandleUserInfo(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
    /// <summary>RSASSA-PKCS1-v1_5 with SHA-256 (RS256) of AInput</summary>
    function SignRS256(const AInput: string): TBytes;
    function JWKS: string;
    /// <summary>
    /// id_token signed RS256 with the current fault; ANonce empty: no nonce claim; ASid empty, or a
    /// sid in AExtraClaims: no sid claim of its own
    /// </summary>
    function MakeIDToken(const ANonce, AExtraClaims: string; const ASid: string = '';
      const AAccessToken: string = ''): string;
    /// <summary>sid of a new login (FSessionID); '' none</summary>
    function NewLoginSid: string;
    procedure CommandGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo;
      AResponseInfo: TIdHTTPResponseInfo);
    procedure HandleAuth(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
    procedure HandleToken(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
    /// <summary>password and refresh_token grants</summary>
    procedure HandleDirectGrant(const AGrant: string; const AParams: TParams; AMode: TTokenMode;
      AResponseInfo: TIdHTTPResponseInfo);
    procedure HandleLogout(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
    procedure HandleRevoke(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
  public
    constructor Create;
    destructor Destroy; override;
    procedure Reset(ATokenMode: TTokenMode = tmTokens; AAuthMode: TAuthMode = amCode;
      ATokenDelayMs: Integer = 0);
    /// <summary>Changes the answers without resetting the counters (e.g. after a login)</summary>
    procedure SetBehavior(ATokenMode: TTokenMode; ATokenDelayMs: Integer = 0; ALogoutMode: TLogoutMode = lmNoContent);
    /// <summary>auth_time of the next id_tokens of the code exchange (0: omitted, as after Reset)</summary>
    procedure SetAuthTime(AValue: Int64);
    /// <summary>Fault of the next id_tokens of every grant (Reset: none)</summary>
    procedure SetIDTokenFault(AFault: TIDTokenFault);
    /// <summary>
    /// sid of the next logins (code exchange and password grant): '' a new one for each login, as
    /// from different browsers (Reset); NO_SID none; any other value that one for all, as Keycloak
    /// does for the logins of one browser (same SSO session). A refresh keeps the sid of its session
    /// </summary>
    procedure SetSessionID(const AValue: string);
    /// <summary>GETs of the JWKS of the realm</summary>
    function JWKSCount: Integer;
    /// <summary>Status of the next JWKS answers (Reset: 0, 200 with the keys)</summary>
    procedure SetJWKSStatus(AStatus: Integer);
    /// <summary>GETs of the discovery document of the realm</summary>
    function DiscoveryCount: Integer;
    /// <summary>GETs of the discovery document past their delay: the answer is being written</summary>
    function DiscoveryAnsweredCount: Integer;
    function BaseURL: string;
    function RealmURL: string;
    function AuthEndpoint: string;
    function LastAuth: TParams;
    function LastToken: TParams;
    function LastCode: string;
    function AuthCount: Integer;
    function TokenCount: Integer;
    /// <summary>Most token requests served at the same time since Reset or SetBehavior</summary>
    function MaxTokensInFlight: Integer;
    /// <summary>Called by each request to the end session endpoint, before it is answered</summary>
    procedure SetOnLogout(const AProc: TProc);
    /// <summary>Form of the last POST to the end session endpoint (query of a GET)</summary>
    function LastLogout: TParams;
    /// <summary>Method and raw URL query of the last request to the end session endpoint</summary>
    function LastLogoutMethod: string;
    function LastLogoutQuery: string;
    function LogoutCount: Integer;
    /// <summary>refresh_token of each POST to the end session endpoint, each followed by a space</summary>
    function LogoutRefreshTokens: string;
    /// <summary>kc_action_status of the next logins with kc_action (Reset: success)</summary>
    procedure SetActionStatus(const AStatus: string);
    /// <summary>Delay of the refresh_token grant only, on top of the token delay (Reset: 0)</summary>
    procedure SetRefreshDelay(AMs: Integer);
    /// <summary>RFC 9207: authorization_response_iss_parameter_supported and the iss of the redirect (Reset: off, none)</summary>
    procedure SetIss(AAdvertise: Boolean; AMode: TIssMode);
    /// <summary>The token endpoint answers 307 Temporary Redirect (Reset: off)</summary>
    procedure SetTokenRedirect(AValue: Boolean);
    /// <summary>Revocations since Reset, as token_type_hint|token|client_id</summary>
    function Revocations: TArray<string>;
    procedure SetRevokeMode(AMode: TRevokeMode);
    /// <summary>scope of the password and refresh_token grants (Reset: openid; '' omitted) and extra id_token claims</summary>
    procedure SetDirectGrantClaims(const AScope, AExtraIDClaims: string);
    /// <summary>
    /// Answer of the UserInfo endpoint and the JSON members after sub, each with its leading comma
    /// (Reset: uiOK, USERINFO_CLAIMS)
    /// </summary>
    procedure SetUserInfo(AMode: TUserInfoMode; const AClaims: string);
    /// <summary>GETs of the UserInfo endpoint since Reset</summary>
    function UserInfoCount: Integer;
    function LastUserInfoAuthorization: string;
    /// <summary>Claims added to the id_token of the code exchange, each with its leading comma (Reset: none)</summary>
    procedure SetCodeIDClaims(const AClaims: string);
    /// <summary>
    /// Access token as Keycloak issues it, signed with the key of the JWKS: iss of the realm, sub
    /// SUBJECT, aud account, azp AAzp, typ ATyp, valid for 300 s (AExpired: expired beyond any clock
    /// skew), no data of the person; AExtraClaims each with its leading comma. AWithSubject False: no sub
    /// </summary>
    function MakeAccessToken(const AAzp, ATyp, AExtraClaims: string; AExpired: Boolean = False;
      AWithSubject: Boolean = True): string;
    /// <summary>issuer written in the discovery document ('' = RealmURL, as after Reset)</summary>
    procedure SetDiscoveryIssuer(const AValue: string);
    /// <summary>Delay of the answer with the discovery document (0, as after Reset: none)</summary>
    procedure SetDiscoveryDelay(AMs: Integer);
    /// <summary>Status of the discovery answer, without document (0, as after Reset: 200 with it)</summary>
    procedure SetDiscoveryStatus(AStatus: Integer);
    /// <summary>Retry-After of the status of SetDiscoveryStatus ('', as after Reset: none)</summary>
    procedure SetDiscoveryRetryAfter(const AValue: string);
    /// <summary>Discovery document without userinfo_endpoint (False after Reset)</summary>
    procedure SetDiscoveryWithoutUserInfo(AValue: Boolean);
    /// <summary>Base of the endpoints of the discovery document ('', as after Reset: RealmURL)</summary>
    procedure SetDiscoveryEndpointBase(const AValue: string);
    property TokenRequested: TEvent read FTokenRequested;
    property TokenResponded: TEvent read FTokenResponded;
    /// <summary>Set by the first UserInfo request of uiSlowOnce (reset by SetUserInfo and Reset)</summary>
    property UserInfoRequested: TEvent read FUserInfoRequested;
  end;

  TBrowserMode = (
    /// <summary>GET the URL on a thread, following the redirect to the callback server</summary>
    bmFollow,
    /// <summary>Accept the URL and do nothing: the user never comes back</summary>
    bmIgnore,
    /// <summary>Report that the browser cannot be opened</summary>
    bmRefuse,
    /// <summary>GET the URL without following the redirect and give its Location to TIAM4DAppRedirect.HandleURL</summary>
    bmAppRedirect);

  /// <summary>Stands for the system browser through TIAM4DPlatformUtils.OpenURLHandler.</summary>
  TFakeBrowser = class
  private
    FLock: TCriticalSection;
    FMode: TBrowserMode;
    FURLs: TList<string>;
    FThreads: TList<TThread>;
    FLastStatus: Integer;
    FLastBody: string;
    FLastLocation: string;
    FLastHandled: Boolean;
    FRedirectGate: TEvent;
    // Called by Open with the URL, before the browser acts (Reset: none)
    FOnOpen: TProc<string>;
  public
    constructor Create;
    destructor Destroy; override;
    function Open(const AURL: string): Boolean;
    /// <summary>Called by Open with the URL, on the thread that opens it, before the browser acts</summary>
    procedure SetOnOpen(const AProc: TProc<string>);
    procedure Reset(AMode: TBrowserMode);
    /// <summary>bmAppRedirect: the redirects wait for ReleaseRedirects (Reset releases them too)</summary>
    procedure HoldRedirects;
    procedure ReleaseRedirects;
    function URLCount: Integer;
    function LastURL: string;
    /// <summary>Status and body of the last page shown (after the redirects)</summary>
    procedure LastPage(out AStatus: Integer; out ABody: string);
    /// <summary>bmAppRedirect: Location of the last redirect and whether the app took it</summary>
    procedure LastRedirect(out ALocation: string; out AHandled: Boolean);
    /// <summary>Waits for the running GETs</summary>
    procedure WaitIdle;
  end;

  /// <summary>Records the callbacks of a login promise; kept alive by the callbacks themselves.</summary>
  ILoginProbe = interface
    ['{5E0B7A3C-2D41-4F8E-9B6A-7C3D1E2F4A50}']
    procedure HandleSuccess(const AToken: string);
    procedure HandleError(const AException: Exception);
    procedure HandleFinally;
    function WaitDone(ATimeoutMs: Cardinal = WAIT_MS): Boolean;
    function Successes: Integer;
    function Errors: Integer;
    function Finallies: Integer;
    function Token: string;
    function ErrorClass: TClass;
    function ErrorText: string;
    /// <summary>Context value of the EIAM4DException received by OnError</summary>
    function ErrorContext(const AKey: string): string;
    /// <summary>ErrorCode of the EIAM4DException received by OnError (ecUnknown: none)</summary>
    function ErrorCode: TIAM4DErrorCode;
    function Outcome: string;
  end;

  TLoginProbe = class(TInterfacedObject, ILoginProbe)
  private
    FLock: TCriticalSection;
    FDone: TEvent;
    FSuccesses: Integer;
    FErrors: Integer;
    FFinallies: Integer;
    FToken: string;
    FErrorClass: TClass;
    FErrorText: string;
    FErrorContext: TStringList;
    FErrorCode: TIAM4DErrorCode;
  public
    constructor Create;
    destructor Destroy; override;
    procedure HandleSuccess(const AToken: string);
    procedure HandleError(const AException: Exception);
    procedure HandleFinally;
    function WaitDone(ATimeoutMs: Cardinal = WAIT_MS): Boolean;
    function Successes: Integer;
    function Errors: Integer;
    function Finallies: Integer;
    function Token: string;
    function ErrorClass: TClass;
    function ErrorText: string;
    function ErrorContext(const AKey: string): string;
    /// <summary>ErrorCode of the EIAM4DException received by OnError (ecUnknown: none)</summary>
    function ErrorCode: TIAM4DErrorCode;
    function Outcome: string;
  end;

var
  GPassed: Integer = 0;
  GFailed: Integer = 0;
  GIdP: TFakeIdP;
  GBrowser: TFakeBrowser;
  // Watchdog: tick count by which the running test must end (0: none)
  GDeadline: UInt64 = 0;
  GCurrentTest: string;
  GWatchdog: TThread;
  GWatchdogStop: TEvent;

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

/// <summary>Records the check; returns ACondition, so dependent checks can be skipped</summary>
function Check(const AName: string; ACondition: Boolean; const ADetail: string = ''): Boolean;
begin
  Result := ACondition;
  if ACondition then
  begin
    Inc(GPassed);
    Writeln('  PASS  ', AName);
  end
  else
  begin
    Inc(GFailed);
    if ADetail = '' then
      Writeln('  FAIL  ', AName)
    else
      Writeln('  FAIL  ', AName, ' (', ADetail, ')');
  end;
  // A hang shows the last check even when the output is redirected
  Flush(Output);
end;

// Polls ACondition until it holds or ATimeoutMs pass
function WaitUntil(const ACondition: TFunc<Boolean>; ATimeoutMs: Cardinal = WAIT_MS): Boolean;
var
  LStart: UInt64;
begin
  LStart := TThread.GetTickCount64;
  repeat
    if ACondition() then
      Exit(True);
    Sleep(10);
  until TThread.GetTickCount64 - LStart >= ATimeoutMs;
  Result := ACondition();
end;

procedure CheckEquals(const AName, AExpected, AActual: string);
begin
  Check(AName, AExpected = AActual, Format('expected "%s", got "%s"', [AExpected, AActual]));
end;

// ---------------------------------------------------------------------------
// URL and query helpers
// ---------------------------------------------------------------------------

function IsHexDigit(AChar: Char): Boolean;
begin
  Result := CharInSet(AChar, ['0'..'9', 'A'..'F', 'a'..'f']);
end;

/// <summary>
/// Strict application/x-www-form-urlencoded decoding: '+' is a space, %XX are UTF-8 bytes.
/// False on a malformed escape or on a character that must be percent-encoded.
/// </summary>
function FormDecode(const AText: string; out AValue: string): Boolean;
const
  // Allowed unencoded in a query value (RFC 3986 query characters without &, = and +)
  RAW_CHARS = ['A'..'Z', 'a'..'z', '0'..'9', '-', '.', '_', '~', '!', '$', '''', '(', ')', '*',
    ',', ';', ':', '@', '/', '?'];
var
  LBytes: TBytes;
  LCount: Integer;
  I: Integer;
begin
  Result := False;
  AValue := '';
  SetLength(LBytes, Length(AText));
  LCount := 0;
  I := 1;
  while I <= Length(AText) do
  begin
    if AText[I] = '+' then
      LBytes[LCount] := $20
    else if AText[I] = '%' then
    begin
      if (I + 2 > Length(AText)) or (not IsHexDigit(AText[I + 1])) or (not IsHexDigit(AText[I + 2])) then
        Exit;
      LBytes[LCount] := StrToInt('$' + AText[I + 1] + AText[I + 2]);
      Inc(I, 2);
    end
    else if CharInSet(AText[I], RAW_CHARS) then
      LBytes[LCount] := Ord(AText[I])
    else
      Exit;
    Inc(LCount);
    Inc(I);
  end;
  SetLength(LBytes, LCount);
  AValue := TEncoding.UTF8.GetString(LBytes);
  Result := True;
end;

function ParseQuery(const AQuery: string; out AParams: TParams; out AError: string): Boolean;
var
  LPair: string;
  LPos: Integer;
  LParam: TParam;
begin
  Result := False;
  AParams := nil;
  AError := '';
  if AQuery = '' then
    Exit(True);
  for LPair in AQuery.Split(['&']) do
  begin
    LPos := LPair.IndexOf('=');
    if LPos < 1 then
    begin
      AError := 'malformed pair "' + LPair + '"';
      Exit;
    end;
    if (not FormDecode(LPair.Substring(0, LPos), LParam.Name)) or
       (not FormDecode(LPair.Substring(LPos + 1), LParam.Value)) then
    begin
      AError := 'not correctly encoded: "' + LPair + '"';
      Exit;
    end;
    AParams := AParams + [LParam];
  end;
  Result := True;
end;

/// <summary>Splits AURL at the first '?' and parses the query; AError explains a failure.</summary>
function ParseURL(const AURL: string; out ABase: string; out AParams: TParams; out AError: string): Boolean;
var
  LPos: Integer;
begin
  AParams := nil;
  if AURL.Contains('#') then
  begin
    ABase := AURL;
    AError := 'unencoded "#" in "' + AURL + '"';
    Exit(False);
  end;
  LPos := AURL.IndexOf('?');
  if LPos < 0 then
  begin
    ABase := AURL;
    AError := '';
    Exit(True);
  end;
  ABase := AURL.Substring(0, LPos);
  Result := ParseQuery(AURL.Substring(LPos + 1), AParams, AError);
end;

function ParamCount(const AParams: TParams; const AName: string): Integer;
var
  LParam: TParam;
begin
  Result := 0;
  for LParam in AParams do
    if LParam.Name = AName then
      Inc(Result);
end;

function ParamValue(const AParams: TParams; const AName: string): string;
var
  LParam: TParam;
begin
  Result := '';
  for LParam in AParams do
    if LParam.Name = AName then
      Exit(LParam.Value);
end;

function ParamNames(const AParams: TParams): string;
var
  LParam: TParam;
begin
  Result := '';
  for LParam in AParams do
  begin
    if Result <> '' then
      Result := Result + ',';
    Result := Result + LParam.Name;
  end;
end;

function IsHexString(const AValue: string; ALength: Integer): Boolean;
var
  LChar: Char;
begin
  Result := Length(AValue) = ALength;
  if Result then
    for LChar in AValue do
      if not IsHexDigit(LChar) then
        Exit(False);
end;

function IsBase64URL(const AValue: string): Boolean;
var
  LChar: Char;
begin
  Result := AValue <> '';
  for LChar in AValue do
    if not CharInSet(LChar, ['A'..'Z', 'a'..'z', '0'..'9', '-', '_']) then
      Exit(False);
end;

function Base64URLNoPad(const ABytes: TBytes): string;
begin
  Result := TNetEncoding.Base64URL.EncodeBytesToString(ABytes)
    .Replace('=', '').Replace(#13, '').Replace(#10, '');
end;

function Base64URLText(const AText: string): string;
begin
  Result := Base64URLNoPad(TEncoding.UTF8.GetBytes(AText));
end;

/// <summary>at_hash of an RS256 id_token: BASE64URL of the left half of SHA256(ASCII(access_token))</summary>
function AtHashRS256(const AAccessToken: string): string;
begin
  Result := Base64URLNoPad(Copy(THashSHA2.GetHashBytes(AAccessToken), 0, 16));
end;

/// <summary>RFC 7636 S256: BASE64URL(SHA256(ASCII(code_verifier)))</summary>
function S256(const AVerifier: string): string;
begin
  Result := Base64URLNoPad(THashSHA2.GetHashBytes(AVerifier));
end;

function IsCodeVerifier(const AValue: string): Boolean;
var
  LChar: Char;
begin
  // RFC 7636 4.1: 43 to 128 unreserved characters
  Result := (Length(AValue) >= 43) and (Length(AValue) <= 128);
  if Result then
    for LChar in AValue do
      if not CharInSet(LChar, ['A'..'Z', 'a'..'z', '0'..'9', '-', '.', '_', '~']) then
        Exit(False);
end;

function PortOfURL(const AURL: string): Integer;
begin
  try
    Result := TURI.Create(AURL).Port;
  except
    Result := 0;
  end;
end;

/// <summary>True if something accepts connections on 127.0.0.1:APort</summary>
function IsListening(APort: Integer): Boolean;
var
  LClient: TIdTCPClient;
begin
  Result := False;
  if APort <= 0 then
    Exit;
  LClient := TIdTCPClient.Create(nil);
  try
    LClient.Host := '127.0.0.1';
    LClient.Port := APort;
    // The loopback handshake of a listening socket is immediate; Windows retries a refused one for ~2 s
    LClient.ConnectTimeout := 500;
    try
      LClient.Connect;
      Result := True;
      LClient.Disconnect;
    except
      Result := False;
    end;
  finally
    LClient.Free;
  end;
end;

procedure CheckStopped(const AName: string; APort: Integer);
begin
  Check(AName, (APort > 0) and (not IsListening(APort)), 'port ' + IntToStr(APort));
end;

// A login that ended leaves no state, nonce or PKCE pair: no URL can be built with them
procedure CheckLoginParamsWiped(const AName: string; const AClient: IIAM4DClient);
var
  LRaised: Boolean;
begin
  LRaised := False;
  try
    AClient.GenerateAuthURL;
  except
    on E: EIAM4DException do
      LRaised := E.Message.Contains('not initialized');
  end;
  Check(AName, LRaised);
end;

// ---------------------------------------------------------------------------
// TFakeIdP
// ---------------------------------------------------------------------------

constructor TFakeIdP.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FSignLock := TCriticalSection.Create;
  FRequests := TList<TAuthRequest>.Create;
  FRefreshNonces := TDictionary<string, string>.Create;
  FRefreshSids := TDictionary<string, string>.Create;
  FRevocations := TList<string>.Create;
  FSigner := TTestRSASigner.Create(SIGNING_KEY_BITS);
  FTokenRequested := TEvent.Create(nil, True, False, '');
  FTokenResponded := TEvent.Create(nil, True, False, '');
  FUserInfoRequested := TEvent.Create(nil, True, False, '');
  FUserInfoClaims := USERINFO_CLAIMS;
  FServer := TIdHTTPServer.Create(nil);
  FServer.Bindings.Clear;
  with FServer.Bindings.Add do
  begin
    IP := '127.0.0.1';
    // Free port chosen by the system
    Port := 0;
  end;
  FServer.OnCommandGet := CommandGet;
  // Without it Indy answers 401 to the Bearer scheme by itself
  FServer.OnParseAuthentication := ParseAuthentication;
  FServer.Active := True;
  FPort := FServer.Bindings[0].Port;
end;

procedure TFakeIdP.ParseAuthentication(AContext: TIdContext; const AAuthType, AAuthData: string;
  var VUsername, VPassword: string; var VHandled: Boolean);
begin
  // The handlers read the Authorization header themselves
  VHandled := True;
end;

procedure TFakeIdP.HandleUserInfo(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
var
  LMode: TUserInfoMode;
  LClaims: string;
  LCount: Integer;
begin
  FLock.Acquire;
  try
    Inc(FUserInfoCount);
    Inc(FUserInfoSinceSet);
    LCount := FUserInfoSinceSet;
    FLastUserInfoAuthorization := ARequestInfo.RawHeaders.Values['Authorization'];
    LMode := FUserInfoMode;
    LClaims := FUserInfoClaims;
  finally
    FLock.Release;
  end;
  if not FLastUserInfoAuthorization.StartsWith('Bearer ') then
    LMode := uiUnauthorized;
  case LMode of
    uiUnauthorized:
      begin
        AResponseInfo.ResponseNo := 401;
        AResponseInfo.CustomHeaders.Values['WWW-Authenticate'] :=
          'Bearer realm="test", error="invalid_token", error_description="Token verification failed"';
        AResponseInfo.ContentText := '{"error":"invalid_token"}';
      end;
    uiUnauthorizedOnce:
      if LCount = 1 then
      begin
        AResponseInfo.ResponseNo := 401;
        AResponseInfo.CustomHeaders.Values['WWW-Authenticate'] := 'Bearer realm="test", error="invalid_token"';
        AResponseInfo.ContentText := '{"error":"invalid_token"}';
      end
      else
        AResponseInfo.ContentText := Format('{"sub":"%s"%s}', [SUBJECT, LClaims]);
    uiServerError:
      begin
        AResponseInfo.ResponseNo := 500;
        AResponseInfo.ContentText := '{"error":"server_error","fiscal_code":"RSSMRA80A01H501U"}';
      end;
    uiServerErrorOnce:
      if LCount = 1 then
      begin
        AResponseInfo.ResponseNo := 500;
        AResponseInfo.ContentText := '{"error":"server_error"}';
      end
      else
        AResponseInfo.ContentText := Format('{"sub":"%s"%s}', [SUBJECT, LClaims]);
    uiForbidden:
      begin
        AResponseInfo.ResponseNo := 403;
        AResponseInfo.CustomHeaders.Values['WWW-Authenticate'] := 'Bearer realm="test", error="insufficient_scope"';
        AResponseInfo.ContentText := '{"error":"insufficient_scope"}';
      end;
    uiOtherSubject:
      AResponseInfo.ContentText := Format('{"sub":"user-2"%s}', [LClaims]);
    uiNonAuthoritative:
      begin
        AResponseInfo.ResponseNo := 203;
        AResponseInfo.ContentText := Format('{"sub":"%s"%s,"fiscal_code":"RSSMRA80A01H501U"}', [SUBJECT, LClaims]);
      end;
    uiTooManyRequests:
      begin
        AResponseInfo.ResponseNo := 429;
        AResponseInfo.CustomHeaders.Values['Retry-After'] := '7';
        AResponseInfo.ContentText := '{"error":"too_many_requests"}';
      end;
    uiSlowOnce:
      begin
        if LCount = 1 then
        begin
          FUserInfoRequested.SetEvent;
          Sleep(SLOW_USERINFO_MS);
        end;
        AResponseInfo.ContentText := Format('{"sub":"%s"%s}', [SUBJECT, LClaims]);
      end;
    uiSignedJWT:
      begin
        AResponseInfo.ContentType := 'application/jwt';
        AResponseInfo.ContentText := Base64URLText('{"alg":"RS256"}') + '.' +
          Base64URLText(Format('{"sub":"%s"%s}', [SUBJECT, LClaims])) + '.c2ln';
      end;
    uiRedirect:
      begin
        AResponseInfo.ResponseNo := 302;
        AResponseInfo.Location := 'https://elsewhere.example/userinfo';
      end;
  else
    AResponseInfo.ContentText := Format('{"sub":"%s"%s}', [SUBJECT, LClaims]);
  end;
end;

procedure TFakeIdP.SetUserInfo(AMode: TUserInfoMode; const AClaims: string);
begin
  FLock.Acquire;
  try
    FUserInfoMode := AMode;
    FUserInfoClaims := AClaims;
    FUserInfoSinceSet := 0;
    FUserInfoRequested.ResetEvent;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.UserInfoCount: Integer;
begin
  FLock.Acquire;
  try
    Result := FUserInfoCount;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetCodeIDClaims(const AClaims: string);
begin
  FLock.Acquire;
  try
    FCodeIDClaims := AClaims;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetDiscoveryIssuer(const AValue: string);
begin
  FLock.Acquire;
  try
    FDiscoveryIssuer := AValue;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetDiscoveryDelay(AMs: Integer);
begin
  FLock.Acquire;
  try
    FDiscoveryDelayMs := AMs;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetDiscoveryStatus(AStatus: Integer);
begin
  FLock.Acquire;
  try
    FDiscoveryStatus := AStatus;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetDiscoveryRetryAfter(const AValue: string);
begin
  FLock.Acquire;
  try
    FDiscoveryRetryAfter := AValue;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetDiscoveryWithoutUserInfo(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FDiscoveryWithoutUserInfo := AValue;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetDiscoveryEndpointBase(const AValue: string);
begin
  FLock.Acquire;
  try
    FDiscoveryEndpointBase := AValue;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.MakeAccessToken(const AAzp, ATyp, AExtraClaims: string; AExpired, AWithSubject: Boolean): string;
var
  LNow, LIat, LExp: Int64;
  LInput, LSubject: string;
begin
  LSubject := '';
  if AWithSubject then
    LSubject := '"sub":"' + SUBJECT + '",';
  LNow := DateTimeToUnix(TDateTime.NowUTC);
  LIat := LNow;
  LExp := LNow + 300;
  if AExpired then
  begin
    LIat := LNow - 900;
    LExp := LNow - 600;
  end;
  LInput := Base64URLText(Format('{"alg":"RS256","typ":"JWT","kid":"%s"}', [SIGNING_KID])) + '.' +
    Base64URLText(Format('{"iss":"%s","aud":"account","azp":"%s",%s"typ":"%s","iat":%d,"exp":%d,' +
    '"sid":"sid-1","scope":"openid profile email"%s}', [RealmURL, AAzp, LSubject, ATyp, LIat, LExp, AExtraClaims]));
  Result := LInput + '.' + Base64URLNoPad(SignRS256(LInput));
end;

function TFakeIdP.LastUserInfoAuthorization: string;
begin
  FLock.Acquire;
  try
    Result := FLastUserInfoAuthorization;
  finally
    FLock.Release;
  end;
end;

destructor TFakeIdP.Destroy;
begin
  if Assigned(FServer) then
    FServer.Active := False;
  FServer.Free;
  FUserInfoRequested.Free;
  FTokenResponded.Free;
  FTokenRequested.Free;
  FRefreshNonces.Free;
  FRefreshSids.Free;
  FRevocations.Free;
  FRequests.Free;
  FSigner.Free;
  FSignLock.Free;
  FLock.Free;
  inherited;
end;

function TFakeIdP.SignRS256(const AInput: string): TBytes;
begin
  // The key is shared by the threads of the server
  FSignLock.Acquire;
  try
    Result := FSigner.SignSHA256(THashSHA2.GetHashBytes(AInput));
  finally
    FSignLock.Release;
  end;
end;

function TFakeIdP.JWKS: string;
begin
  Result := Format('{"keys":[{"kty":"RSA","kid":"%s","use":"sig","alg":"RS256","n":"%s","e":"%s"}]}',
    [SIGNING_KID, Base64URLNoPad(FSigner.Modulus), Base64URLNoPad(FSigner.Exponent)]);
end;

function TFakeIdP.NewLoginSid: string;
begin
  FLock.Acquire;
  try
    if FSessionID = NO_SID then
      Result := ''
    else if FSessionID <> '' then
      Result := FSessionID
    else
    begin
      Inc(FSidSeq);
      Result := Format('sid-%d', [FSidSeq]);
    end;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetSessionID(const AValue: string);
begin
  FLock.Acquire;
  try
    FSessionID := AValue;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.MakeIDToken(const ANonce, AExtraClaims, ASid, AAccessToken: string): string;
var
  LFault: TIDTokenFault;
  LNow, LIat, LExp: Int64;
  LIssuer, LAud, LAzp, LSub, LNonce, LTyp, LHeader, LInput, LSid, LAtHash: string;
  LSignature: TBytes;
begin
  FLock.Acquire;
  try
    LFault := FIDTokenFault;
  finally
    FLock.Release;
  end;

  LNow := DateTimeToUnix(TDateTime.NowUTC);
  LIat := LNow;
  LExp := LNow + 300;
  LIssuer := RealmURL;
  LAud := Format('"%s"', [CLIENT_ID]);
  LAzp := Format(',"azp":"%s"', [CLIENT_ID]);
  LSub := SUBJECT;
  LNonce := ANonce;
  LTyp := 'ID';
  case LFault of
    ifWrongIssuer:
      LIssuer := BaseURL + '/realms/other';
    ifWrongAudience:
      LAud := '"other-client"';
    ifMultiAudNoAzp:
      begin
        LAud := Format('["%s","account"]', [CLIENT_ID]);
        LAzp := '';
      end;
    ifMultiAudWithAzp:
      LAud := Format('["%s","account"]', [CLIENT_ID]);
    ifWrongAzp:
      LAzp := ',"azp":"other-client"';
    ifExpired:
      begin
        // Issued 330 s ago with a lifespan of 10 s: expired beyond the clock skew (300 s)
        LIat := LNow - 330;
        LExp := LNow - 320;
      end;
    ifIatInFuture:
      begin
        LIat := LNow + 600;
        LExp := LNow + 900;
      end;
    ifOtherSubject:
      LSub := 'user-2';
    ifOtherNonce:
      LNonce := 'other-nonce';
    ifNoNonce:
      LNonce := '';
    ifAccessTokenTyp:
      LTyp := 'Bearer';
    ifIatTooOld:
      begin
        LIat := LNow - 86400;
        LExp := LNow + 300;
      end;
  end;
  if LNonce <> '' then
    LNonce := Format(',"nonce":"%s"', [LNonce]);
  // A sid set by the test in AExtraClaims wins: no duplicate member
  LSid := '';
  if (ASid <> '') and not AExtraClaims.Contains('"sid"') then
    LSid := Format(',"sid":"%s"', [ASid]);
  // Keycloak sends at_hash with the access token of the same response
  LAtHash := '';
  if AAccessToken <> '' then
    case LFault of
      ifWrongAtHash:
        LAtHash := Format(',"at_hash":"%s"', [AtHashRS256(AAccessToken + 'x')]);
      ifNoAtHash:
        ;
      ifAtHashNotString:
        LAtHash := ',"at_hash":1';
    else
      LAtHash := Format(',"at_hash":"%s"', [AtHashRS256(AAccessToken)]);
    end;

  case LFault of
    ifAlgNone:
      LHeader := '{"alg":"none","typ":"JWT"}';
    ifUnknownKid:
      LHeader := '{"alg":"RS256","typ":"JWT","kid":"unknown-kid"}';
  else
    LHeader := Format('{"alg":"RS256","typ":"JWT","kid":"%s"}', [SIGNING_KID]);
  end;

  LInput := Base64URLText(LHeader) + '.' + Base64URLText(Format(
    '{"iss":"%s","aud":%s%s,"sub":"%s","typ":"%s","iat":%d,"exp":%d%s%s%s%s}',
    [LIssuer, LAud, LAzp, LSub, LTyp, LIat, LExp, LNonce, LSid, LAtHash, AExtraClaims]));
  if LFault = ifAlgNone then
    Exit(LInput + '.');
  LSignature := SignRS256(LInput);
  if LFault = ifBadSignature then
    LSignature[Length(LSignature) div 2] := LSignature[Length(LSignature) div 2] xor $01;
  Result := LInput + '.' + Base64URLNoPad(LSignature);
end;

procedure TFakeIdP.Reset(ATokenMode: TTokenMode; AAuthMode: TAuthMode; ATokenDelayMs: Integer);
begin
  FLock.Acquire;
  try
    FTokenMode := ATokenMode;
    FAuthMode := AAuthMode;
    FTokenDelayMs := ATokenDelayMs;
    FRefreshDelayMs := 0;
    FAdvertiseIss := False;
    FIssMode := imNone;
    FTokenRedirect := False;
    FAuthCount := 0;
    FTokenCount := 0;
    FMaxTokensInFlight := 0;
    FLogoutCount := 0;
    FLogoutRefreshTokens := '';
    FLogoutMode := lmNoContent;
    FOnLogout := nil;
    FRevocations.Clear;
    FRevokeMode := rvOK;
    FGrantedScope := 'openid';
    FExtraIDClaims := '';
    FLastAuth := nil;
    FLastToken := nil;
    FLastLogout := nil;
    FLastLogoutMethod := '';
    FLastLogoutQuery := '';
    FLastCode := '';
    // Codes of an earlier test are not exchangeable
    FRequests.Clear;
    FActionStatus := IAM4D_KC_ACTION_STATUS_SUCCESS;
    FAuthTime := 0;
    FIDTokenFault := ifNone;
    FSessionID := '';
    FUserInfoMode := uiOK;
    FUserInfoClaims := USERINFO_CLAIMS;
    FUserInfoCount := 0;
    FUserInfoSinceSet := 0;
    FLastUserInfoAuthorization := '';
    FCodeIDClaims := '';
    FDiscoveryIssuer := '';
    FDiscoveryDelayMs := 0;
    FDiscoveryStatus := 0;
    FDiscoveryRetryAfter := '';
    FDiscoveryWithoutUserInfo := False;
    FDiscoveryEndpointBase := '';
    FJWKSStatus := 0;
    FTokenRequested.ResetEvent;
    FTokenResponded.ResetEvent;
    FUserInfoRequested.ResetEvent;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetBehavior(ATokenMode: TTokenMode; ATokenDelayMs: Integer; ALogoutMode: TLogoutMode);
begin
  FLock.Acquire;
  try
    FTokenMode := ATokenMode;
    FTokenDelayMs := ATokenDelayMs;
    FLogoutMode := ALogoutMode;
    FMaxTokensInFlight := 0;
    FTokenRequested.ResetEvent;
    FTokenResponded.ResetEvent;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetRefreshDelay(AMs: Integer);
begin
  FLock.Acquire;
  try
    FRefreshDelayMs := AMs;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetIss(AAdvertise: Boolean; AMode: TIssMode);
begin
  FLock.Acquire;
  try
    FAdvertiseIss := AAdvertise;
    FIssMode := AMode;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetTokenRedirect(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FTokenRedirect := AValue;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetActionStatus(const AStatus: string);
begin
  FLock.Acquire;
  try
    FActionStatus := AStatus;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetAuthTime(AValue: Int64);
begin
  FLock.Acquire;
  try
    FAuthTime := AValue;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetIDTokenFault(AFault: TIDTokenFault);
begin
  FLock.Acquire;
  try
    FIDTokenFault := AFault;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.JWKSCount: Integer;
begin
  FLock.Acquire;
  try
    Result := FJWKSCount;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetJWKSStatus(AStatus: Integer);
begin
  FLock.Acquire;
  try
    FJWKSStatus := AStatus;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.DiscoveryCount: Integer;
begin
  FLock.Acquire;
  try
    Result := FDiscoveryCount;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.DiscoveryAnsweredCount: Integer;
begin
  FLock.Acquire;
  try
    Result := FDiscoveryAnswered;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.BaseURL: string;
begin
  Result := Format('http://127.0.0.1:%d', [FPort]);
end;

function TFakeIdP.RealmURL: string;
begin
  Result := BaseURL + '/realms/' + REALM;
end;

function TFakeIdP.AuthEndpoint: string;
begin
  Result := RealmURL + '/protocol/openid-connect/auth';
end;

function TFakeIdP.LastAuth: TParams;
begin
  FLock.Acquire;
  try
    Result := Copy(FLastAuth);
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.LastToken: TParams;
begin
  FLock.Acquire;
  try
    Result := Copy(FLastToken);
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.LastCode: string;
begin
  FLock.Acquire;
  try
    Result := FLastCode;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.AuthCount: Integer;
begin
  FLock.Acquire;
  try
    Result := FAuthCount;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.MaxTokensInFlight: Integer;
begin
  FLock.Acquire;
  try
    Result := FMaxTokensInFlight;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.TokenCount: Integer;
begin
  FLock.Acquire;
  try
    Result := FTokenCount;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetOnLogout(const AProc: TProc);
begin
  FLock.Acquire;
  try
    FOnLogout := AProc;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.LastLogout: TParams;
begin
  FLock.Acquire;
  try
    Result := Copy(FLastLogout);
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.LastLogoutMethod: string;
begin
  FLock.Acquire;
  try
    Result := FLastLogoutMethod;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.LastLogoutQuery: string;
begin
  FLock.Acquire;
  try
    Result := FLastLogoutQuery;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.LogoutCount: Integer;
begin
  FLock.Acquire;
  try
    Result := FLogoutCount;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.LogoutRefreshTokens: string;
begin
  FLock.Acquire;
  try
    Result := FLogoutRefreshTokens;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.CommandGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo;
  AResponseInfo: TIdHTTPResponseInfo);
var
  LRealmPath, LIssuer, LRetryAfter, LEndpointBase: string;
  LDelay, LDiscoveryStatus, LStatus: Integer;
  LWithoutUserInfo: Boolean;
begin
  LRealmPath := '/realms/' + REALM;
  AResponseInfo.ContentType := 'application/json';
  AResponseInfo.CharSet := 'utf-8';
  if ARequestInfo.Document = LRealmPath + '/.well-known/openid-configuration' then
  begin
    FLock.Acquire;
    try
      Inc(FDiscoveryCount);
      LIssuer := FDiscoveryIssuer;
      LDelay := FDiscoveryDelayMs;
      LDiscoveryStatus := FDiscoveryStatus;
      LRetryAfter := FDiscoveryRetryAfter;
      LWithoutUserInfo := FDiscoveryWithoutUserInfo;
      LEndpointBase := FDiscoveryEndpointBase;
    finally
      FLock.Release;
    end;
    if LDelay > 0 then
      Sleep(LDelay);
    FLock.Acquire;
    try
      Inc(FDiscoveryAnswered);
    finally
      FLock.Release;
    end;
    if LDiscoveryStatus <> 0 then
    begin
      AResponseInfo.ResponseNo := LDiscoveryStatus;
      if LRetryAfter <> '' then
        AResponseInfo.CustomHeaders.Values['Retry-After'] := LRetryAfter;
      AResponseInfo.ContentText := '{"error":"unavailable"}';
      Exit;
    end;
    if LIssuer = '' then
      LIssuer := RealmURL;
    if LEndpointBase = '' then
      LEndpointBase := RealmURL;
    AResponseInfo.ContentText := Format(
      '{"issuer":"%3:s","authorization_endpoint":"%0:s/protocol/openid-connect/auth",' +
      '"token_endpoint":"%0:s/protocol/openid-connect/token",' +
      '%4:s' +
      '"end_session_endpoint":"%0:s/protocol/openid-connect/logout",' +
      '%2:s' +
      '"jwks_uri":"%0:s/protocol/openid-connect/certs"%1:s}',
      [LEndpointBase, IfThen(FAdvertiseIss, ',"authorization_response_iss_parameter_supported":true', ''),
      IfThen(FRevokeMode = rvNoEndpoint, '', Format('"revocation_endpoint":"%s/protocol/openid-connect/revoke",',
      [LEndpointBase])), LIssuer, IfThen(LWithoutUserInfo, '',
      Format('"userinfo_endpoint":"%s/protocol/openid-connect/userinfo",', [LEndpointBase]))]);
  end
  else if ARequestInfo.Document = LRealmPath + '/protocol/openid-connect/certs' then
  begin
    FLock.Acquire;
    try
      Inc(FJWKSCount);
      LStatus := FJWKSStatus;
    finally
      FLock.Release;
    end;
    if LStatus <> 0 then
    begin
      AResponseInfo.ResponseNo := LStatus;
      AResponseInfo.ContentText := '{"error":"unavailable"}';
    end
    else
      AResponseInfo.ContentText := JWKS;
  end
  else if ARequestInfo.Document = LRealmPath + '/protocol/openid-connect/auth' then
    HandleAuth(ARequestInfo, AResponseInfo)
  else if ARequestInfo.Document = LRealmPath + '/protocol/openid-connect/token' then
    HandleToken(ARequestInfo, AResponseInfo)
  else if ARequestInfo.Document = LRealmPath + '/protocol/openid-connect/logout' then
    HandleLogout(ARequestInfo, AResponseInfo)
  else if ARequestInfo.Document = LRealmPath + '/protocol/openid-connect/revoke' then
    HandleRevoke(ARequestInfo, AResponseInfo)
  else if ARequestInfo.Document = LRealmPath + '/protocol/openid-connect/userinfo' then
    HandleUserInfo(ARequestInfo, AResponseInfo)
  else
  begin
    AResponseInfo.ResponseNo := 404;
    AResponseInfo.ContentText := '{"error":"not_found"}';
  end;
end;

procedure TFakeIdP.HandleAuth(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
var
  LParams: TParams;
  LError, LCode, LState, LRedirect, LSeparator, LActionStatus: string;
  LRequest: TAuthRequest;
  LMode: TAuthMode;
  LIssMode: TIssMode;
  LIss: string;
begin
  if not ParseQuery(ARequestInfo.QueryParams, LParams, LError) then
  begin
    AResponseInfo.ResponseNo := 400;
    AResponseInfo.ContentText := '{"error":"invalid_request"}';
    Exit;
  end;

  FLock.Acquire;
  try
    Inc(FAuthCount);
    Inc(FSeq);
    LCode := Format('code-%d', [FSeq]);
    LRequest.Code := LCode;
    LRequest.Nonce := ParamValue(LParams, 'nonce');
    LRequest.ClientID := ParamValue(LParams, 'client_id');
    LRequest.RedirectURI := ParamValue(LParams, 'redirect_uri');
    LRequest.Challenge := ParamValue(LParams, 'code_challenge');
    LRequest.ChallengeMethod := ParamValue(LParams, 'code_challenge_method');
    LRequest.Used := False;
    FRequests.Add(LRequest);
    FLastAuth := LParams;
    FLastCode := LCode;
    LMode := FAuthMode;
    LActionStatus := FActionStatus;
    LIssMode := FIssMode;
  finally
    FLock.Release;
  end;

  LState := ParamValue(LParams, 'state');
  if LMode in [amWrongState, amErrorWrongState] then
    LState := StringOfChar('0', 32);
  LRedirect := ParamValue(LParams, 'redirect_uri');
  if LRedirect.Contains('?') then
    LSeparator := '&'
  else
    LSeparator := '?';
  case LIssMode of
    imCorrect: LIss := '&iss=' + TNetEncoding.URL.Encode(RealmURL);
    imWrong: LIss := '&iss=' + TNetEncoding.URL.Encode(BaseURL + '/realms/attacker');
  else
    LIss := '';
  end;
  if LMode in [amAccessDenied, amErrorWrongState, amErrorNoState] then
  begin
    LRedirect := LRedirect + LSeparator + 'error=access_denied&error_description=' +
      TNetEncoding.URL.Encode(ERROR_DESCRIPTION) + LIss;
    if LMode <> amErrorNoState then
      LRedirect := LRedirect + '&state=' + TNetEncoding.URL.Encode(LState);
    AResponseInfo.Redirect(LRedirect);
  end
  else
  begin
    LRedirect := LRedirect + LSeparator + 'code=' + TNetEncoding.URL.Encode(LCode) +
      '&state=' + TNetEncoding.URL.Encode(LState) + LIss;
    // Keycloak: outcome of the application initiated action, with the code even when cancelled
    if ParamCount(LParams, 'kc_action') > 0 then
      LRedirect := LRedirect + '&kc_action_status=' + TNetEncoding.URL.Encode(LActionStatus);
    AResponseInfo.Redirect(LRedirect);
  end;
end;

procedure TFakeIdP.HandleToken(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
var
  LParams: TParams;
  LError, LCode, LNonce, LIDToken, LGrant, LAuthTimeClaim, LCodeError, LVerifier, LSid: string;
  LDelay: Integer;
  LMode: TTokenMode;
  LFound: Boolean;
  LRequest: TAuthRequest;
  LAuthTime: Int64;
  LExpiresIn, LIndex: Integer;
  LRedirectToken: Boolean;
begin
  if not ParseQuery(ARequestInfo.FormParams, LParams, LError) then
    LParams := nil;
  LCode := ParamValue(LParams, 'code');
  LGrant := ParamValue(LParams, 'grant_type');

  FLock.Acquire;
  try
    Inc(FTokenCount);
    Inc(FTokensInFlight);
    if FTokensInFlight > FMaxTokensInFlight then
      FMaxTokensInFlight := FTokensInFlight;
    FLastToken := LParams;
    LDelay := FTokenDelayMs;
    if LGrant = 'refresh_token' then
      Inc(LDelay, FRefreshDelayMs);
    LRedirectToken := FTokenRedirect;
    LMode := FTokenMode;
    LAuthTime := FAuthTime;
    LFound := False;
    for LIndex := 0 to FRequests.Count - 1 do
      if FRequests[LIndex].Code = LCode then
      begin
        LRequest := FRequests[LIndex];
        LFound := not LRequest.Used;
        LNonce := LRequest.Nonce;
        // The first exchange consumes the code, whatever its outcome (as Keycloak)
        if LGrant = 'authorization_code' then
        begin
          LRequest.Used := True;
          FRequests[LIndex] := LRequest;
        end;
        Break;
      end;
  finally
    FLock.Release;
  end;

  FTokenRequested.SetEvent;
  if LDelay > 0 then
    Sleep(LDelay);
  FLock.Acquire;
  try
    // The answer is being written: the request is no longer waiting
    Dec(FTokensInFlight);
  finally
    FLock.Release;
  end;

  if LRedirectToken then
  begin
    // A followed 307 would POST the form (secret, password, refresh token) to that URL in clear text
    AResponseInfo.ResponseNo := 307;
    AResponseInfo.Location := 'http://127.0.0.1:9/elsewhere/token';
    AResponseInfo.ContentText := '';
    FTokenResponded.SetEvent;
    Exit;
  end;

  if (LGrant = 'password') or (LGrant = 'refresh_token') or (LGrant = 'client_credentials') then
  begin
    HandleDirectGrant(LGrant, LParams, LMode, AResponseInfo);
    FTokenResponded.SetEvent;
    Exit;
  end;

  // RFC 6749 4.1.3 and RFC 7636 4.6: the request of the code decides what the exchange must carry
  LCodeError := '';
  if (LMode = tmInvalidGrant) or (not LFound) or (LGrant <> 'authorization_code') then
    LCodeError := 'Code not valid'
  else if (ParamCount(LParams, 'client_id') > 0) and (ParamValue(LParams, 'client_id') <> LRequest.ClientID) then
    LCodeError := 'Code issued to another client'
  else if (LRequest.RedirectURI <> '') and (ParamValue(LParams, 'redirect_uri') <> LRequest.RedirectURI) then
    LCodeError := 'Incorrect redirect_uri'
  else if LRequest.Challenge <> '' then
  begin
    LVerifier := ParamValue(LParams, 'code_verifier');
    if LVerifier = '' then
      LCodeError := 'PKCE code verifier not specified'
    else if (LRequest.ChallengeMethod = 'S256') and (S256(LVerifier) <> LRequest.Challenge) then
      LCodeError := 'PKCE verification failed'
    else if (LRequest.ChallengeMethod <> 'S256') and (LVerifier <> LRequest.Challenge) then
      LCodeError := 'PKCE verification failed';
  end;

  if LCodeError <> '' then
  begin
    AResponseInfo.ResponseNo := 400;
    AResponseInfo.ContentText := Format('{"error":"invalid_grant","error_description":"%s"}', [LCodeError]);
  end
  else
  begin
    if LMode = tmWrongNonce then
      LNonce := 'x' + LNonce;
    LAuthTimeClaim := '';
    if LAuthTime <> 0 then
      LAuthTimeClaim := Format(',"auth_time":%d', [LAuthTime]);
    FLock.Acquire;
    try
      LAuthTimeClaim := LAuthTimeClaim + FCodeIDClaims;
    finally
      FLock.Release;
    end;
    // Signed RS256 with the key of the JWKS, as Keycloak does
    LSid := NewLoginSid;
    LIDToken := MakeIDToken(LNonce, LAuthTimeClaim, LSid, 'at-' + LCode);
    FLock.Acquire;
    try
      FRefreshNonces.AddOrSetValue('rt-' + LCode, LNonce);
      FRefreshSids.AddOrSetValue('rt-' + LCode, LSid);
    finally
      FLock.Release;
    end;
    // tmShortLived: the access token is stale at once, GetAccessToken refreshes it
    if LMode = tmShortLived then
      LExpiresIn := 0
    else
      LExpiresIn := 300;
    AResponseInfo.ContentText := Format(
      '{"access_token":"at-%0:s","refresh_token":"rt-%0:s","token_type":"Bearer","expires_in":%2:d,' +
      '"refresh_expires_in":1800,"scope":"openid","id_token":"%1:s"}', [LCode, LIDToken, LExpiresIn]);
  end;
  FTokenResponded.SetEvent;
end;

procedure TFakeIdP.HandleDirectGrant(const AGrant: string; const AParams: TParams; AMode: TTokenMode;
  AResponseInfo: TIdHTTPResponseInfo);

  procedure Error(AStatus: Integer; const AError, ADescription: string);
  begin
    AResponseInfo.ResponseNo := AStatus;
    AResponseInfo.ContentText := Format('{"error":"%s","error_description":"%s"}', [AError, ADescription]);
  end;

var
  LUser, LId, LIDToken, LNonce, LScope, LExtra, LSid: string;
  LExpiresIn, LRefreshExpiresIn: Integer;
begin
  LSid := '';
  if AGrant = 'password' then
    LSid := NewLoginSid;
  if AGrant = 'password' then
  begin
    // Answers of Keycloak to the Resource Owner Password Credentials grant
    LUser := ParamValue(AParams, 'username');
    if LUser = PWD_USER_SETUP then
      Error(400, 'invalid_grant', 'Account is not fully set up')
    else if LUser = PWD_USER_DISABLED then
      Error(400, 'invalid_grant', 'Account disabled')
    else if LUser = PWD_USER_NO_DIRECT_GRANT then
      Error(400, 'unauthorized_client', 'Client not allowed for direct access grants')
    else if (LUser <> PWD_USER) or (ParamValue(AParams, 'password') <> PWD_PASSWORD) then
      Error(401, 'invalid_grant', 'Invalid user credentials');
    if AResponseInfo.ResponseNo >= 400 then
      Exit;
  end
  else if AGrant = 'client_credentials' then
  begin
    if ParamValue(AParams, 'client_secret') <> PWD_CLIENT_SECRET then
    begin
      Error(401, 'unauthorized_client', 'Invalid client secret');
      Exit;
    end;
  end
  else if not ParamValue(AParams, 'refresh_token').StartsWith('rt-') then
  begin
    Error(400, 'invalid_grant', 'Invalid refresh token');
    Exit;
  end
  else if AMode = tmRefreshRefused then
  begin
    // Keycloak: the session of the refresh token was closed (admin, SSO timeouts, restart)
    Error(400, 'invalid_grant', 'Session not active');
    Exit;
  end
  else if AMode = tmRefreshServerError then
  begin
    Error(500, 'server_error', 'Unexpected error');
    Exit;
  end;

  FLock.Acquire;
  try
    Inc(FSeq);
    LId := Format('%s-%d', [AGrant, FSeq]);
    // Keycloak: the refreshed id_token repeats the nonce of the login (none for the password grant)
    LNonce := '';
    if AGrant = 'refresh_token' then
    begin
      FRefreshNonces.TryGetValue(ParamValue(AParams, 'refresh_token'), LNonce);
      FRefreshSids.TryGetValue(ParamValue(AParams, 'refresh_token'), LSid);
    end;
    if LNonce <> '' then
      FRefreshNonces.AddOrSetValue('rt-' + LId, LNonce);
    if LSid <> '' then
      FRefreshSids.AddOrSetValue('rt-' + LId, LSid);
  finally
    FLock.Release;
  end;

  if (AGrant = 'password') and (AMode = tmShortLived) then
    LExpiresIn := 0
  else
    LExpiresIn := 300;
  if (AGrant = 'password') and (AMode = tmRefreshShortLived) then
    LRefreshExpiresIn := 1
  else if (AGrant = 'password') and (AMode = tmRefreshWithinBuffer) then
    LRefreshExpiresIn := 60
  else
    LRefreshExpiresIn := 1800;
  if AMode = tmOfflineToken then
  begin
    if AGrant = 'password' then
      LExpiresIn := 0;
    LRefreshExpiresIn := 0;
  end;
  if (AGrant = 'refresh_token') and (AMode = tmRefreshNoRotation) then
  begin
    AResponseInfo.ContentText := Format(
      '{"access_token":"at-%s","token_type":"Bearer","expires_in":0,"scope":"openid"}', [LId]);
    Exit;
  end;
  FLock.Acquire;
  try
    LScope := FGrantedScope;
    LExtra := FExtraIDClaims;
  finally
    FLock.Release;
  end;
  if LScope <> '' then
    LScope := Format(',"scope":"%s"', [LScope]);
  if (AGrant = 'password') and (AMode = tmNoIDToken) then
  begin
    AResponseInfo.ContentText := Format(
      '{"access_token":"at-%0:s","refresh_token":"rt-%0:s","token_type":"Bearer","expires_in":%1:d,' +
      '"refresh_expires_in":%2:d%3:s}', [LId, LExpiresIn, LRefreshExpiresIn, LScope]);
    Exit;
  end;
  LIDToken := MakeIDToken(LNonce, Format(',"preferred_username":"%s"', [PWD_USER]) + LExtra, LSid, 'at-' + LId);
  AResponseInfo.ContentText := Format(
    '{"access_token":"at-%0:s","refresh_token":"rt-%0:s","token_type":"Bearer","expires_in":%2:d,' +
    '"refresh_expires_in":%3:d%4:s,"id_token":"%1:s"}', [LId, LIDToken, LExpiresIn, LRefreshExpiresIn, LScope]);
end;

procedure TFakeIdP.HandleLogout(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
var
  LParams: TParams;
  LError: string;
  LMode: TLogoutMode;
  LOnLogout: TProc;
begin
  // Back-channel logout: a form; logout URL (GET): the query
  if ARequestInfo.FormParams <> '' then
  begin
    if not ParseQuery(ARequestInfo.FormParams, LParams, LError) then
      LParams := nil;
  end
  else if not ParseQuery(ARequestInfo.QueryParams, LParams, LError) then
    LParams := nil;
  FLock.Acquire;
  try
    Inc(FLogoutCount);
    FLastLogout := LParams;
    FLastLogoutMethod := ARequestInfo.Command;
    FLastLogoutQuery := ARequestInfo.QueryParams;
    FLogoutRefreshTokens := FLogoutRefreshTokens + ParamValue(LParams, 'refresh_token') + ' ';
    LMode := FLogoutMode;
    LOnLogout := FOnLogout;
  finally
    FLock.Release;
  end;
  if Assigned(LOnLogout) then
    LOnLogout();
  if LMode = lmInvalidGrant then
  begin
    AResponseInfo.ResponseNo := 400;
    AResponseInfo.ContentText := '{"error":"invalid_grant","error_description":"Invalid refresh token"}';
  end
  else if LMode = lmServerError then
  begin
    AResponseInfo.ResponseNo := 500;
    AResponseInfo.ContentText := '{"error":"server_error"}';
  end
  // Keycloak: back-channel logout with the refresh token answers 204 No Content
  else if (ARequestInfo.CommandType = hcPOST) and ParamValue(LParams, 'refresh_token').StartsWith('rt-') then
  begin
    AResponseInfo.ResponseNo := 204;
    AResponseInfo.ContentText := '';
  end
  // Keycloak: an RP-Initiated Logout form with id_token_hint answers with its "logged out" page
  else if (ARequestInfo.CommandType = hcPOST) and (ParamValue(LParams, 'refresh_token') = '') and
    (ParamValue(LParams, 'id_token_hint') <> '') then
  begin
    AResponseInfo.ResponseNo := 200;
    AResponseInfo.ContentType := 'text/html';
    AResponseInfo.ContentText := '<html><body>You are logged out</body></html>';
  end
  else
  begin
    AResponseInfo.ResponseNo := 400;
    AResponseInfo.ContentText := '{"error":"invalid_request"}';
  end;
end;

procedure TFakeIdP.HandleRevoke(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
var
  LParams: TParams;
  LError, LHint: string;
  LMode: TRevokeMode;
begin
  if not ParseQuery(ARequestInfo.FormParams, LParams, LError) then
    LParams := nil;
  LHint := ParamValue(LParams, 'token_type_hint');
  FLock.Acquire;
  try
    FRevocations.Add(LHint + '|' + ParamValue(LParams, 'token') + '|' + ParamValue(LParams, 'client_id'));
    LMode := FRevokeMode;
  finally
    FLock.Release;
  end;
  if LMode = rvServerError then
  begin
    AResponseInfo.ResponseNo := 500;
    AResponseInfo.ContentText := '{"error":"server_error"}';
  end
  else if (LMode = rvUnsupportedAccessToken) and (LHint = 'access_token') then
  begin
    AResponseInfo.ResponseNo := 400;
    AResponseInfo.ContentText := '{"error":"unsupported_token_type"}';
  end
  else
  begin
    AResponseInfo.ResponseNo := 200;
    AResponseInfo.ContentText := '';
  end;
end;

procedure TFakeIdP.SetDirectGrantClaims(const AScope, AExtraIDClaims: string);
begin
  FLock.Acquire;
  try
    FGrantedScope := AScope;
    FExtraIDClaims := AExtraIDClaims;
  finally
    FLock.Release;
  end;
end;

function TFakeIdP.Revocations: TArray<string>;
begin
  FLock.Acquire;
  try
    Result := FRevocations.ToArray;
  finally
    FLock.Release;
  end;
end;

procedure TFakeIdP.SetRevokeMode(AMode: TRevokeMode);
begin
  FLock.Acquire;
  try
    FRevokeMode := AMode;
  finally
    FLock.Release;
  end;
end;

// ---------------------------------------------------------------------------
// TFakeBrowser
// ---------------------------------------------------------------------------

constructor TFakeBrowser.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FURLs := TList<string>.Create;
  FThreads := TList<TThread>.Create;
  FRedirectGate := TEvent.Create(nil, True, True, '');
end;

destructor TFakeBrowser.Destroy;
begin
  ReleaseRedirects;
  WaitIdle;
  FThreads.Free;
  FURLs.Free;
  FRedirectGate.Free;
  FLock.Free;
  inherited;
end;

procedure TFakeBrowser.HoldRedirects;
begin
  FRedirectGate.ResetEvent;
end;

procedure TFakeBrowser.ReleaseRedirects;
begin
  FRedirectGate.SetEvent;
end;

procedure TFakeBrowser.SetOnOpen(const AProc: TProc<string>);
begin
  FLock.Acquire;
  try
    FOnOpen := AProc;
  finally
    FLock.Release;
  end;
end;

function TFakeBrowser.Open(const AURL: string): Boolean;
var
  LMode: TBrowserMode;
  LThread: TThread;
  LOnOpen: TProc<string>;
begin
  FLock.Acquire;
  try
    FURLs.Add(AURL);
    LMode := FMode;
    LOnOpen := FOnOpen;
  finally
    FLock.Release;
  end;
  if Assigned(LOnOpen) then
    LOnOpen(AURL);

  // Only the fake identity provider is ever contacted
  if (not Assigned(GIdP)) or (not AURL.StartsWith(GIdP.AuthEndpoint + '?')) then
    Exit(False);

  case LMode of
    bmIgnore:
      Exit(True);
    bmRefuse:
      Exit(False);
  end;

  LThread := TThread.CreateAnonymousThread(
    procedure
    var
      LHTTP: THTTPClient;
      LResponse: IHTTPResponse;
      LLocation: string;
      LHandled: Boolean;
    begin
      LHTTP := THTTPClient.Create;
      try
        LHTTP.HandleRedirects := LMode <> bmAppRedirect;
        LHTTP.ConnectionTimeout := 5000;
        LHTTP.ResponseTimeout := 10000;
        try
          LResponse := LHTTP.Get(AURL);
          if LMode = bmAppRedirect then
          begin
            // The operating system hands the redirect to the app (when the test lets it)
            FRedirectGate.WaitFor(WAIT_MS);
            LLocation := LResponse.HeaderValue['Location'];
            LHandled := TIAM4DAppRedirect.HandleURL(LLocation);
            FLock.Acquire;
            try
              FLastLocation := LLocation;
              FLastHandled := LHandled;
            finally
              FLock.Release;
            end;
          end;
          FLock.Acquire;
          try
            FLastStatus := LResponse.StatusCode;
            FLastBody := LResponse.ContentAsString(TEncoding.UTF8);
          finally
            FLock.Release;
          end;
        except
          // The callback server may be stopped meanwhile (cancel tests)
        end;
      finally
        LHTTP.Free;
      end;
    end);
  LThread.FreeOnTerminate := False;
  FLock.Acquire;
  try
    FThreads.Add(LThread);
  finally
    FLock.Release;
  end;
  LThread.Start;
  Result := True;
end;

procedure TFakeBrowser.Reset(AMode: TBrowserMode);
begin
  ReleaseRedirects;
  WaitIdle;
  FLock.Acquire;
  try
    FMode := AMode;
    FOnOpen := nil;
    FURLs.Clear;
    FLastStatus := 0;
    FLastBody := '';
    FLastLocation := '';
    FLastHandled := False;
  finally
    FLock.Release;
  end;
end;

procedure TFakeBrowser.LastRedirect(out ALocation: string; out AHandled: Boolean);
begin
  FLock.Acquire;
  try
    ALocation := FLastLocation;
    AHandled := FLastHandled;
  finally
    FLock.Release;
  end;
end;

procedure TFakeBrowser.LastPage(out AStatus: Integer; out ABody: string);
begin
  FLock.Acquire;
  try
    AStatus := FLastStatus;
    ABody := FLastBody;
  finally
    FLock.Release;
  end;
end;

function TFakeBrowser.URLCount: Integer;
begin
  FLock.Acquire;
  try
    Result := FURLs.Count;
  finally
    FLock.Release;
  end;
end;

function TFakeBrowser.LastURL: string;
begin
  FLock.Acquire;
  try
    if FURLs.Count > 0 then
      Result := FURLs.Last
    else
      Result := '';
  finally
    FLock.Release;
  end;
end;

procedure TFakeBrowser.WaitIdle;
var
  LThreads: TArray<TThread>;
  LThread: TThread;
begin
  FLock.Acquire;
  try
    LThreads := FThreads.ToArray;
    FThreads.Clear;
  finally
    FLock.Release;
  end;
  for LThread in LThreads do
  begin
    LThread.WaitFor;
    LThread.Free;
  end;
end;

// ---------------------------------------------------------------------------
// TLoginProbe
// ---------------------------------------------------------------------------

constructor TLoginProbe.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FDone := TEvent.Create(nil, True, False, '');
  FErrorContext := TStringList.Create;
end;

destructor TLoginProbe.Destroy;
begin
  FErrorContext.Free;
  FDone.Free;
  FLock.Free;
  inherited;
end;

procedure TLoginProbe.HandleSuccess(const AToken: string);
begin
  FLock.Acquire;
  try
    Inc(FSuccesses);
    FToken := AToken;
  finally
    FLock.Release;
  end;
end;

procedure TLoginProbe.HandleError(const AException: Exception);
begin
  FLock.Acquire;
  try
    Inc(FErrors);
    FErrorClass := AException.ClassType;
    FErrorText := AException.ClassName + ': ' + AException.Message;
    if AException is EIAM4DException then
    begin
      FErrorCode := EIAM4DException(AException).ErrorCode;
      for var LPair in EIAM4DException(AException).Context do
        FErrorContext.Values[LPair.Key] := LPair.Value;
    end;
  finally
    FLock.Release;
  end;
end;

procedure TLoginProbe.HandleFinally;
begin
  FLock.Acquire;
  try
    Inc(FFinallies);
  finally
    FLock.Release;
  end;
  FDone.SetEvent;
end;

function TLoginProbe.WaitDone(ATimeoutMs: Cardinal): Boolean;
begin
  Result := FDone.WaitFor(ATimeoutMs) = wrSignaled;
end;

function TLoginProbe.Successes: Integer;
begin
  FLock.Acquire;
  try
    Result := FSuccesses;
  finally
    FLock.Release;
  end;
end;

function TLoginProbe.Errors: Integer;
begin
  FLock.Acquire;
  try
    Result := FErrors;
  finally
    FLock.Release;
  end;
end;

function TLoginProbe.Finallies: Integer;
begin
  FLock.Acquire;
  try
    Result := FFinallies;
  finally
    FLock.Release;
  end;
end;

function TLoginProbe.Token: string;
begin
  FLock.Acquire;
  try
    Result := FToken;
  finally
    FLock.Release;
  end;
end;

function TLoginProbe.ErrorClass: TClass;
begin
  FLock.Acquire;
  try
    Result := FErrorClass;
  finally
    FLock.Release;
  end;
end;

function TLoginProbe.ErrorText: string;
begin
  FLock.Acquire;
  try
    Result := FErrorText;
  finally
    FLock.Release;
  end;
end;

function TLoginProbe.ErrorContext(const AKey: string): string;
begin
  FLock.Acquire;
  try
    Result := FErrorContext.Values[AKey];
  finally
    FLock.Release;
  end;
end;

function TLoginProbe.ErrorCode: TIAM4DErrorCode;
begin
  FLock.Acquire;
  try
    Result := FErrorCode;
  finally
    FLock.Release;
  end;
end;

function TLoginProbe.Outcome: string;
begin
  FLock.Acquire;
  try
    Result := Format('success %d, error %d, finally %d', [FSuccesses, FErrors, FFinallies]);
    if FErrorText <> '' then
      Result := Result + ', ' + FErrorText;
  finally
    FLock.Release;
  end;
end;

// ---------------------------------------------------------------------------
// Client helpers
// ---------------------------------------------------------------------------

function NewLocalClient(const AConfigIdpHint: string = ''): IIAM4DClient;
var
  LBuilder: IIAM4DClientConfigBuilder;
begin
  LBuilder := TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID);
  if AConfigIdpHint <> '' then
    LBuilder.WithIdentityProvider(AConfigIdpHint);
  Result := LBuilder.Build;
end;

function NewExternalClient(const AConfigIdpHint: string = ''): IIAM4DClient;
var
  LBuilder: IIAM4DClientConfigBuilder;
begin
  LBuilder := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithExternalCallback(EXTERNAL_CALLBACK);
  if AConfigIdpHint <> '' then
    LBuilder.WithIdentityProvider(AConfigIdpHint);
  Result := LBuilder.Build;
end;

function NewAppClient: IIAM4DClient;
begin
  Result := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithAppRedirect(APP_REDIRECT)
    .Build;
end;

/// <summary>GET without following the redirect: the Location of the answer (the redirect of the app)</summary>
function FetchRedirect(const AURL: string): string;
var
  LHTTP: THTTPClient;
  LResponse: IHTTPResponse;
begin
  LHTTP := THTTPClient.Create;
  try
    LHTTP.HandleRedirects := False;
    LResponse := LHTTP.Get(AURL);
    Result := LResponse.HeaderValue['Location'];
  finally
    LHTTP.Free;
  end;
end;

function StartLogin(const AClient: IIAM4DClient; const AProbe: ILoginProbe;
  const AIdpHint: string = ''): IAsyncOperation<string>;
begin
  Result := AClient.StartAuthorizationFlowAsync(AIdpHint)
    .OnSuccess(
      procedure(const AToken: string)
      begin
        AProbe.HandleSuccess(AToken);
      end)
    .OnError(
      procedure(const AException: Exception)
      begin
        AProbe.HandleError(AException);
      end)
    .OnFinally(
      procedure
      begin
        AProbe.HandleFinally;
      end)
    .DispatchMode(TAsyncCallbackDispatchMode.dmInline)
    .Run;
end;

function IsCancelledOnce(const AProbe: ILoginProbe): Boolean;
begin
  Result := (AProbe.Finallies = 1) and (AProbe.Successes = 0) and (AProbe.Errors = 0);
end;

/// <summary>Redirect URI sent by the last login, as seen by the browser</summary>
function LastRedirectURI: string;
var
  LBase, LError: string;
  LParams: TParams;
begin
  if ParseURL(GBrowser.LastURL, LBase, LParams, LError) then
    Result := ParamValue(LParams, 'redirect_uri')
  else
    Result := '';
end;

/// <summary>Checks the kc_idp_hint of an authorization request: AExpected empty means absent.</summary>
procedure CheckIdpHint(const AName: string; const AParams: TParams; const AExpected: string);
begin
  if AExpected = '' then
    Check(AName + ': no kc_idp_hint', ParamCount(AParams, 'kc_idp_hint') = 0,
      'kc_idp_hint=' + ParamValue(AParams, 'kc_idp_hint'))
  else
    Check(AName + ': kc_idp_hint=' + AExpected,
      (ParamCount(AParams, 'kc_idp_hint') = 1) and (ParamValue(AParams, 'kc_idp_hint') = AExpected),
      'got ' + IntToStr(ParamCount(AParams, 'kc_idp_hint')) + ' "' + ParamValue(AParams, 'kc_idp_hint') + '"');
end;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

procedure TestOpenURLHandler;
var
  LSaved: TIAM4DOpenURLHandler;
  LCalls: Integer;
  LSeen: string;
  LAnswer: Boolean;
begin
  LSaved := TIAM4DPlatformUtils.OpenURLHandler;
  // Precondition: the fake browser of GBrowser is installed, no test reaches the real browser
  Check('fake browser handler installed', Assigned(LSaved));
  LCalls := 0;
  LAnswer := True;
  TIAM4DPlatformUtils.OpenURLHandler :=
    function(const AURL: string): Boolean
    begin
      Inc(LCalls);
      LSeen := AURL;
      if AURL.EndsWith('raise') then
        raise Exception.Create('handler failure');
      Result := LAnswer;
    end;
  try
    Check('OpenURL returns True from the handler',
      TIAM4DPlatformUtils.OpenURL('https://idp.invalid/auth?a=1&b=%20') and (LCalls = 1));
    CheckEquals('handler receives the URL unchanged', 'https://idp.invalid/auth?a=1&b=%20', LSeen);
    LAnswer := False;
    Check('OpenURL returns False from the handler',
      (not TIAM4DPlatformUtils.OpenURL('https://idp.invalid/auth')) and (LCalls = 2));
    Check('handler exception: OpenURL returns False',
      (not TIAM4DPlatformUtils.OpenURL('https://idp.invalid/raise')) and (LCalls = 3));
    Check('only http(s): file:, javascript:, data:, ms-*:, custom, no scheme and empty never reach the handler',
      (not TIAM4DPlatformUtils.OpenURL('file:///etc/passwd')) and
      (not TIAM4DPlatformUtils.OpenURL('search-ms:query=x')) and
      (not TIAM4DPlatformUtils.OpenURL('ms-settings:privacy')) and
      (not TIAM4DPlatformUtils.OpenURL('myapp://run')) and
      (not TIAM4DPlatformUtils.OpenURL('javascript:alert(1)')) and
      (not TIAM4DPlatformUtils.OpenURL('data:text/html,x')) and
      (not TIAM4DPlatformUtils.OpenURL('no-scheme')) and
      (not TIAM4DPlatformUtils.OpenURL('')) and
      (LCalls = 3), 'calls ' + IntToStr(LCalls));
  finally
    // Never nil here: the next tests must not reach the real browser
    TIAM4DPlatformUtils.OpenURLHandler := LSaved;
  end;
end;

function SameHandler(const A, B: TIAM4DOpenURLHandler): Boolean;
begin
  Result := PPointer(@A)^ = PPointer(@B)^;
end;

procedure TestReplaceOpenURLHandler;
var
  LSaved: TIAM4DOpenURLHandler;
  LFirst: TIAM4DOpenURLHandler;
  LSecond: TIAM4DOpenURLHandler;
  LThird: TIAM4DOpenURLHandler;
  LSecondURLs: string;
begin
  LSaved := TIAM4DPlatformUtils.OpenURLHandler;
  LSecondURLs := '';
  LFirst :=
    function(const AURL: string): Boolean
    begin
      Result := True;
    end;
  // Records its calls: its False alone is also what a failed default handler gives (xdg-open)
  LSecond :=
    function(const AURL: string): Boolean
    begin
      LSecondURLs := LSecondURLs + '[' + AURL + ']';
      Result := False;
    end;
  LThird :=
    function(const AURL: string): Boolean
    begin
      Result := AURL <> '';
    end;
  TIAM4DPlatformUtils.OpenURLHandler := LFirst;
  try
    // A listener that installed LSecond and finds LFirst, assigned after it: LFirst stays
    Check('ReplaceOpenURLHandler: another handler in place is not replaced',
      (not TIAM4DPlatformUtils.ReplaceOpenURLHandler(LSecond, LThird)) and
      SameHandler(TIAM4DPlatformUtils.OpenURLHandler, LFirst));
    Check('ReplaceOpenURLHandler: nil expected, a handler in place is not replaced',
      (not TIAM4DPlatformUtils.ReplaceOpenURLHandler(nil, LThird)) and
      SameHandler(TIAM4DPlatformUtils.OpenURLHandler, LFirst));
    Check('ReplaceOpenURLHandler: the expected handler is replaced',
      TIAM4DPlatformUtils.ReplaceOpenURLHandler(LFirst, LSecond) and
      SameHandler(TIAM4DPlatformUtils.OpenURLHandler, LSecond));
    Check('ReplaceOpenURLHandler: the replaced one no longer matches',
      (not TIAM4DPlatformUtils.ReplaceOpenURLHandler(LFirst, LThird)) and
      SameHandler(TIAM4DPlatformUtils.OpenURLHandler, LSecond));
    LSecondURLs := '';
    Check('ReplaceOpenURLHandler: OpenURL calls the new handler, once, with the URL, and returns its result',
      (not TIAM4DPlatformUtils.OpenURL('https://idp.invalid/auth')) and
      (LSecondURLs = '[https://idp.invalid/auth]'), LSecondURLs);
  finally
    // Never nil here: the next tests must not reach the real browser
    TIAM4DPlatformUtils.OpenURLHandler := LSaved;
  end;
end;

procedure TestLoginPKCE;
var
  LClient: IIAM4DClient;
  LProbe, LSecond: ILoginProbe;
  LOp, LOp2: IAsyncOperation<string>;
  LAuth, LToken, LSent: TParams;
  LBase, LError, LCode, LRedirect, LChallenge, LVerifier, LBody: string;
  LStatus: Integer;
begin
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('completes', LProbe.WaitDone);
  GBrowser.WaitIdle;
  LCode := GIdP.LastCode;
  Check('OnSuccess and OnFinally once', (LProbe.Successes = 1) and (LProbe.Errors = 0) and
    (LProbe.Finallies = 1), LProbe.Outcome);
  CheckEquals('access token of the exchanged code', 'at-' + LCode, LProbe.Token);
  Check('authenticated', LClient.IsAuthenticated);
  Check('operation completed', LOp.State = TAsyncOperationState.Completed);

  // Authorization request: the URL given to the browser is the one the identity provider received
  Check('browser opened once', GBrowser.URLCount = 1, IntToStr(GBrowser.URLCount));
  Check('authorization URL parses', ParseURL(GBrowser.LastURL, LBase, LSent, LError), LError);
  CheckEquals('authorization endpoint', GIdP.AuthEndpoint, LBase);
  LAuth := GIdP.LastAuth;
  Check('one authorization request', GIdP.AuthCount = 1);
  CheckEquals('state received as sent', ParamValue(LSent, 'state'), ParamValue(LAuth, 'state'));
  CheckEquals('response_type', 'code', ParamValue(LAuth, 'response_type'));
  CheckEquals('client_id', CLIENT_ID, ParamValue(LAuth, 'client_id'));
  LRedirect := ParamValue(LAuth, 'redirect_uri');
  Check('redirect_uri on the loopback callback server',
    LRedirect.StartsWith('http://localhost:') and LRedirect.EndsWith('/oauth2callback'), LRedirect);
  Check('scope has openid', (' ' + ParamValue(LAuth, 'scope') + ' ').Contains(' openid '),
    ParamValue(LAuth, 'scope'));
  Check('state: 32 hex digits', IsHexString(ParamValue(LAuth, 'state'), 32), ParamValue(LAuth, 'state'));
  Check('nonce: 32 hex digits', IsHexString(ParamValue(LAuth, 'nonce'), 32), ParamValue(LAuth, 'nonce'));
  Check('nonce differs from state', ParamValue(LAuth, 'nonce') <> ParamValue(LAuth, 'state'));
  CheckEquals('code_challenge_method', 'S256', ParamValue(LAuth, 'code_challenge_method'));
  LChallenge := ParamValue(LAuth, 'code_challenge');
  Check('code_challenge: 43 base64url characters', (Length(LChallenge) = 43) and IsBase64URL(LChallenge),
    LChallenge);
  CheckIdpHint('no hint configured', LAuth, '');
  CheckLoginParamsWiped('login completed: parameters wiped', LClient);

  // Token request
  LToken := GIdP.LastToken;
  Check('one token request', GIdP.TokenCount = 1, IntToStr(GIdP.TokenCount));
  CheckEquals('grant_type', 'authorization_code', ParamValue(LToken, 'grant_type'));
  CheckEquals('code', LCode, ParamValue(LToken, 'code'));
  CheckEquals('token redirect_uri equals the authorization one', LRedirect, ParamValue(LToken, 'redirect_uri'));
  CheckEquals('token client_id', CLIENT_ID, ParamValue(LToken, 'client_id'));
  LVerifier := ParamValue(LToken, 'code_verifier');
  Check('code_verifier: 43-128 unreserved characters', IsCodeVerifier(LVerifier), LVerifier);
  CheckEquals('S256(code_verifier) = code_challenge', LChallenge, S256(LVerifier));
  Check('no client_secret for a public client', ParamCount(LToken, 'client_secret') = 0);

  CheckStopped('callback server stopped', PortOfURL(LRedirect));
  // The exchange stops the server at once: the page must still reach the browser
  GBrowser.LastPage(LStatus, LBody);
  // Sent before the code exchange: it sends the user back to the application, with no outcome
  Check('browser got the page of an accepted callback', (LStatus = 200) and
    LBody.Contains('Go back to the application to continue.'), IntToStr(LStatus));
  Check('page of an accepted callback: no outcome of the login', not LBody.ToLower.Contains('success'));

  // A second login gets new state, nonce and PKCE pair
  LSecond := TLoginProbe.Create;
  LOp2 := StartLogin(LClient, LSecond);
  Check('second login completes', LSecond.WaitDone and (LSecond.Successes = 1), LSecond.Outcome);
  GBrowser.WaitIdle;
  Check('new state, nonce and code_challenge',
    (ParamValue(GIdP.LastAuth, 'state') <> ParamValue(LAuth, 'state')) and
    (ParamValue(GIdP.LastAuth, 'nonce') <> ParamValue(LAuth, 'nonce')) and
    (ParamValue(GIdP.LastAuth, 'code_challenge') <> LChallenge));
  Check('first promise settled once', (LProbe.Successes = 1) and (LProbe.Errors = 0) and
    (LProbe.Finallies = 1), LProbe.Outcome);
  LOp := nil;
  LOp2 := nil;
  LClient := nil;
end;

procedure TestIdpHintLogin;
type
  TCase = record
    Config: string;
    Arg: string;
    Expected: string;
  end;
const
  CASES: array[0..5] of TCase = (
    (Config: ''; Arg: ''; Expected: ''),
    (Config: ''; Arg: 'entra'; Expected: 'entra'),
    (Config: 'spid-test'; Arg: ''; Expected: 'spid-test'),
    (Config: 'spid-test'; Arg: 'cie'; Expected: 'cie'),
    (Config: 'spid-test'; Arg: '  '; Expected: 'spid-test'),
    (Config: 'spid-test'; Arg: IAM4D_IDP_HINT_NONE; Expected: ''));
var
  LCase: TCase;
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LName, LBase, LError: string;
  LSent: TParams;
begin
  for LCase in CASES do
  begin
    LName := Format('config "%s", argument "%s"', [LCase.Config, LCase.Arg]);
    GIdP.Reset;
    GBrowser.Reset(bmFollow);
    LClient := NewLocalClient(LCase.Config);
    LProbe := TLoginProbe.Create;
    LOp := StartLogin(LClient, LProbe, LCase.Arg);
    Check(LName + ': login completes', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
    GBrowser.WaitIdle;
    CheckIdpHint(LName + ' (identity provider)', GIdP.LastAuth, LCase.Expected);
    if ParseURL(GBrowser.LastURL, LBase, LSent, LError) then
      CheckIdpHint(LName + ' (browser URL)', LSent, LCase.Expected)
    else
      Check(LName + ' (browser URL parses)', False, LError);
    LOp := nil;
    LClient := nil;
  end;
end;

procedure TestIdpHintGenerateAuthURL;
type
  TCase = record
    Config: string;
    Arg: string;
    Expected: string;
  end;
const
  CASES: array[0..8] of TCase = (
    (Config: ''; Arg: ''; Expected: ''),
    (Config: ''; Arg: 'entra'; Expected: 'entra'),
    (Config: ''; Arg: IAM4D_IDP_HINT_NONE; Expected: ''),
    (Config: 'spid-test'; Arg: ''; Expected: 'spid-test'),
    (Config: 'spid-test'; Arg: 'cie'; Expected: 'cie'),
    (Config: 'spid-test'; Arg: ' cie '; Expected: 'cie'),
    (Config: 'spid-test'; Arg: IAM4D_IDP_HINT_NONE; Expected: ''),
    (Config: IAM4D_IDP_HINT_NONE; Arg: ''; Expected: ''),
    (Config: IAM4D_IDP_HINT_NONE; Arg: 'cie'; Expected: 'cie'));
var
  LCase: TCase;
  LClient: IIAM4DClient;
  LName, LBase, LError: string;
  LParams: TParams;
  LRaised: Boolean;
begin
  GIdP.Reset;
  LClient := NewExternalClient;
  LRaised := False;
  try
    LClient.GenerateAuthURL;
  except
    on E: EIAM4DException do
      LRaised := True;
  end;
  Check('GenerateAuthURL before InitializeAuthorizationFlow raises', LRaised);

  for LCase in CASES do
  begin
    LName := Format('config "%s", argument "%s"', [LCase.Config, LCase.Arg]);
    LClient := NewExternalClient(LCase.Config);
    LClient.InitializeAuthorizationFlow;
    if ParseURL(LClient.GenerateAuthURL('', LCase.Arg), LBase, LParams, LError) then
      CheckIdpHint(LName, LParams, LCase.Expected)
    else
      Check(LName + ': URL parses', False, LError);
  end;
  Check('no request to the authorization endpoint', GIdP.AuthCount = 0);
  LClient := nil;
end;

procedure TestEncoding;
const
  EXPECTED_NAMES: array[0..10] of string = ('client_id', 'redirect_uri', 'response_type', 'scope', 'state',
    'nonce', 'login_hint', 'acr_values', 'kc_idp_hint', 'code_challenge', 'code_challenge_method');
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LURL, LBase, LError, LName: string;
  LParams: TParams;
  LNamesOK: Boolean;
begin
  GIdP.Reset;
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithScopes(['openid', 'profile', SPECIAL_SCOPE, NON_ASCII_SCOPE])
    .WithAcrValues(['urn:keycloak:acr:2fa', SPECIAL_ACR])
    .WithExternalCallback(EXTERNAL_CALLBACK)
    .Build;
  LClient.InitializeAuthorizationFlow;
  LURL := LClient.GenerateAuthURL(SPECIAL_LOGIN_HINT, SPECIAL_IDP_HINT);

  Check('GenerateAuthURL: query correctly encoded', ParseURL(LURL, LBase, LParams, LError), LError + ' in ' + LURL);
  CheckEquals('GenerateAuthURL: endpoint', GIdP.AuthEndpoint, LBase);
  LNamesOK := Length(LParams) = Length(EXPECTED_NAMES);
  for LName in EXPECTED_NAMES do
    LNamesOK := LNamesOK and (ParamCount(LParams, LName) = 1);
  Check('GenerateAuthURL: each parameter once, nothing split by & or =', LNamesOK, ParamNames(LParams));
  CheckEquals('login_hint (space, &, =, +, %, non-ASCII, emoji)', SPECIAL_LOGIN_HINT,
    ParamValue(LParams, 'login_hint'));
  CheckEquals('kc_idp_hint (space, &, =, +, /, %, non-ASCII)', SPECIAL_IDP_HINT, ParamValue(LParams, 'kc_idp_hint'));
  CheckEquals('scope (spaces between scopes, &, =, +, non-ASCII)',
    'openid profile ' + SPECIAL_SCOPE + ' ' + NON_ASCII_SCOPE, ParamValue(LParams, 'scope'));
  CheckEquals('acr_values', 'urn:keycloak:acr:2fa ' + SPECIAL_ACR, ParamValue(LParams, 'acr_values'));
  CheckEquals('redirect_uri with its own query', EXTERNAL_CALLBACK, ParamValue(LParams, 'redirect_uri'));
  CheckEquals('client_id', CLIENT_ID, ParamValue(LParams, 'client_id'));
  LClient := nil;

  // The URL handed to the browser by StartAuthorizationFlowAsync
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe, SPECIAL_IDP_HINT);
  Check('login URL: query correctly encoded', ParseURL(GBrowser.LastURL, LBase, LParams, LError),
    LError + ' in ' + GBrowser.LastURL);
  CheckEquals('login URL: kc_idp_hint', SPECIAL_IDP_HINT, ParamValue(LParams, 'kc_idp_hint'));
  LOp.Cancel;
  Check('login cancelled', LProbe.WaitDone and IsCancelledOnce(LProbe), LProbe.Outcome);
  LOp := nil;
  LClient := nil;
end;

procedure TestExternalCallback;
var
  LClient: IIAM4DClient;
  LHTTP: THTTPClient;
  LResponse: IHTTPResponse;
  LLocation, LBase, LError, LCode, LState, LToken, LChallenge: string;
  LParams: TParams;
  LRaised: Boolean;
begin
  GIdP.Reset;
  LClient := NewExternalClient;
  LClient.InitializeAuthorizationFlow;

  // The browser part: the identity provider redirects to the web application
  LHTTP := THTTPClient.Create;
  try
    LHTTP.HandleRedirects := False;
    LResponse := LHTTP.Get(LClient.GenerateAuthURL);
    Check('302 from the authorization endpoint', LResponse.StatusCode = 302, IntToStr(LResponse.StatusCode));
    LLocation := LResponse.HeaderValue['Location'];
  finally
    LHTTP.Free;
  end;
  LChallenge := ParamValue(GIdP.LastAuth, 'code_challenge');
  Check('redirect to the external callback', LLocation.StartsWith(EXTERNAL_CALLBACK + '&code='), LLocation);
  Check('callback URL parses', ParseURL(LLocation, LBase, LParams, LError), LError);
  CheckEquals('callback keeps its own parameters', 'a', ParamValue(LParams, 'tenant'));
  LCode := ParamValue(LParams, 'code');
  LState := ParamValue(LParams, 'state');

  LRaised := False;
  try
    LClient.CompleteAuthorizationFlow(LCode, StringOfChar('0', 32));
  except
    on E: EIAM4DStateMismatchException do
      LRaised := True;
  end;
  Check('wrong state: EIAM4DStateMismatchException', LRaised);
  Check('wrong state: no token request', GIdP.TokenCount = 0);
  Check('wrong state: not authenticated', not LClient.IsAuthenticated);

  LToken := LClient.CompleteAuthorizationFlow(LCode, LState);
  CheckEquals('CompleteAuthorizationFlow returns the access token', 'at-' + LCode, LToken);
  Check('authenticated', LClient.IsAuthenticated);
  CheckEquals('token redirect_uri', EXTERNAL_CALLBACK, ParamValue(GIdP.LastToken, 'redirect_uri'));
  CheckEquals('S256(code_verifier) = code_challenge', LChallenge,
    S256(ParamValue(GIdP.LastToken, 'code_verifier')));
  CheckLoginParamsWiped('external login completed: parameters wiped', LClient);

  // The same callback again (reload): the context was taken, the code is not exchanged twice
  LRaised := False;
  try
    LClient.CompleteAuthorizationFlow(LCode, LState);
  except
    on E: EIAM4DException do
      LRaised := E.Message.Contains('No authorization flow is waiting');
  end;
  Check('repeated external callback refused', LRaised);
  Check('repeated external callback: one token request', GIdP.TokenCount = 1, IntToStr(GIdP.TokenCount));
  Check('repeated external callback: still authenticated', LClient.IsAuthenticated);
  LClient := nil;
end;

procedure CheckLoginError(const AName: string; ATokenMode: TTokenMode; AAuthMode: TAuthMode;
  const AMessagePart: string; AExpectTokenRequest: Boolean; AExpectedClass: ExceptClass = nil;
  AExpectedCode: TIAM4DErrorCode = ecUnknown);
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
begin
  GIdP.Reset(ATokenMode, AAuthMode);
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check(AName + ': ends', LProbe.WaitDone);
  GBrowser.WaitIdle;
  Sleep(100);
  Check(AName + ': OnError and OnFinally once', (LProbe.Errors = 1) and (LProbe.Successes = 0) and
    (LProbe.Finallies = 1), LProbe.Outcome);
  if AExpectedClass = nil then
    AExpectedClass := EIAM4DException;
  Check(AName + ': ' + AExpectedClass.ClassName, Assigned(LProbe.ErrorClass) and
    LProbe.ErrorClass.InheritsFrom(AExpectedClass), LProbe.ErrorText);
  Check(AName + ': message', LProbe.ErrorText.Contains(AMessagePart), LProbe.ErrorText);
  if AExpectedCode <> ecUnknown then
    Check(AName + ': error code', LProbe.ErrorCode = AExpectedCode, IntToStr(Ord(LProbe.ErrorCode)));
  Check(AName + ': operation faulted', LOp.State = TAsyncOperationState.Faulted);
  Check(AName + ': not authenticated', not LClient.IsAuthenticated);
  if AExpectTokenRequest then
    Check(AName + ': one token request', GIdP.TokenCount = 1)
  else
    Check(AName + ': no token request', GIdP.TokenCount = 0);
  CheckStopped(AName + ': callback server stopped', PortOfURL(LastRedirectURI));
  CheckLoginParamsWiped(AName + ': parameters wiped', LClient);
  LOp := nil;
  LClient := nil;
end;

/// <summary>
/// The token endpoint of the fake refuses what Keycloak refuses: otherwise every login test
/// would pass also with a wrong code_verifier or redirect_uri.
/// </summary>
procedure TestFakeTokenEndpoint;
const
  VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  REDIRECT = 'http://127.0.0.1:9/cb';

  function NewCode(AHTTP: THTTPClient; const AChallenge: string): string;
  var
    LResponse: IHTTPResponse;
    LLocation: string;
    LParams: TParams;
    LError: string;
  begin
    LResponse := AHTTP.Get(GIdP.RealmURL + '/protocol/openid-connect/auth?response_type=code&client_id=' +
      CLIENT_ID + '&redirect_uri=' + TNetEncoding.URL.Encode(REDIRECT) + '&state=s&nonce=n' +
      '&code_challenge=' + AChallenge + '&code_challenge_method=S256');
    LLocation := LResponse.HeaderValue['Location'];
    Result := '';
    if ParseQuery(LLocation.Substring(LLocation.IndexOf('?') + 1), LParams, LError) then
      Result := ParamValue(LParams, 'code');
  end;

  function Exchange(AHTTP: THTTPClient; const ACode, AVerifier, ARedirect: string; out ABody: string): Integer;
  var
    LForm: TStringList;
    LResponse: IHTTPResponse;
  begin
    LForm := TStringList.Create;
    try
      LForm.AddPair('grant_type', 'authorization_code');
      LForm.AddPair('client_id', CLIENT_ID);
      LForm.AddPair('code', ACode);
      LForm.AddPair('redirect_uri', ARedirect);
      if AVerifier <> '' then
        LForm.AddPair('code_verifier', AVerifier);
      LResponse := AHTTP.Post(GIdP.RealmURL + '/protocol/openid-connect/token', LForm);
      ABody := LResponse.ContentAsString;
      Result := LResponse.StatusCode;
    finally
      LForm.Free;
    end;
  end;

var
  LHTTP: THTTPClient;
  LCode, LBody: string;
begin
  GIdP.Reset;
  LHTTP := THTTPClient.Create;
  try
    LHTTP.HandleRedirects := False;

    LCode := NewCode(LHTTP, S256(VERIFIER));
    Check('fake: code issued', LCode <> '');
    Check('fake: wrong code_verifier refused', (Exchange(LHTTP, LCode, VERIFIER + 'x', REDIRECT, LBody) = 400) and
      LBody.Contains('PKCE verification failed'), LBody);
    Check('fake: code consumed by the failed exchange', (Exchange(LHTTP, LCode, VERIFIER, REDIRECT, LBody) = 400) and
      LBody.Contains('Code not valid'), LBody);

    LCode := NewCode(LHTTP, S256(VERIFIER));
    Check('fake: missing code_verifier refused', (Exchange(LHTTP, LCode, '', REDIRECT, LBody) = 400) and
      LBody.Contains('code verifier not specified'), LBody);

    LCode := NewCode(LHTTP, S256(VERIFIER));
    Check('fake: other redirect_uri refused', (Exchange(LHTTP, LCode, VERIFIER, REDIRECT + 'x', LBody) = 400) and
      LBody.Contains('Incorrect redirect_uri'), LBody);

    LCode := NewCode(LHTTP, S256(VERIFIER));
    Check('fake: right verifier and redirect_uri accepted', Exchange(LHTTP, LCode, VERIFIER, REDIRECT, LBody) = 200,
      LBody);
    Check('fake: code used once', (Exchange(LHTTP, LCode, VERIFIER, REDIRECT, LBody) = 400) and
      LBody.Contains('Code not valid'), LBody);

    LCode := NewCode(LHTTP, S256(VERIFIER));
    GIdP.Reset;
    Check('fake: codes of an earlier test refused', (Exchange(LHTTP, LCode, VERIFIER, REDIRECT, LBody) = 400) and
      LBody.Contains('Code not valid'), LBody);
  finally
    LHTTP.Free;
  end;
end;

procedure TestLoginErrors;
begin
  CheckLoginError('token endpoint error', tmInvalidGrant, amCode, 'invalid_grant', True);
  CheckLoginError('nonce mismatch', tmWrongNonce, amCode, 'Nonce mismatch', True,
    EIAM4DSecurityValidationException, ecNonceValidationFailed);
end;

/// <summary>
/// A discovery document that cannot be read raises EIAM4DDiscoveryFailedException (ecDiscoveryFailed)
/// from Build: here a realm the fake does not know (404).
/// </summary>
procedure TestDiscoveryFailure;
var
  LClass: string;
  LCode: TIAM4DErrorCode;
  LText: string;
begin
  LClass := '';
  LCode := ecUnknown;
  LText := '';
  try
    TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, 'missing', CLIENT_ID).Build;
  except
    on E: EIAM4DException do
    begin
      LClass := E.ClassName;
      LCode := E.ErrorCode;
      LText := E.Message;
    end;
  end;
  Check('unknown realm: EIAM4DDiscoveryFailedException', LClass = EIAM4DDiscoveryFailedException.ClassName,
    LClass + ': ' + LText);
  Check('unknown realm: ecDiscoveryFailed', LCode = ecDiscoveryFailed, IntToStr(Ord(LCode)));
  Check('unknown realm: URL and status in the message',
    LText.Contains('/realms/missing/.well-known/openid-configuration') and LText.Contains('404'), LText);
end;

/// <summary>
/// Login through the local callback server with max_age AMaxAge (IAM4D_MAX_AGE_NONE: not
/// configured), the identity provider sending auth_time AAuthTime (0: omitted). AMessagePart
/// empty: the login succeeds; otherwise it fails with EIAM4DSecurityValidationException.
/// </summary>
procedure CheckAuthTimeLogin(const AName: string; AMaxAge: Integer; AAuthTime: Int64; const AMessagePart: string);
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
begin
  GIdP.Reset;
  GIdP.SetAuthTime(AAuthTime);
  GBrowser.Reset(bmFollow);
  if AMaxAge = IAM4D_MAX_AGE_NONE then
    LClient := NewLocalClient
  else
    LClient := TIAM4DClientConfigBuilder.New
      .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
      .WithMaxAge(AMaxAge)
      .Build;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check(AName + ': ends', LProbe.WaitDone);
  GBrowser.WaitIdle;
  if AMessagePart = '' then
  begin
    Check(AName + ': logged in', (LProbe.Successes = 1) and (LProbe.Errors = 0), LProbe.Outcome);
    Check(AName + ': authenticated', LClient.IsAuthenticated);
  end
  else
  begin
    Check(AName + ': OnError', (LProbe.Errors = 1) and (LProbe.Successes = 0), LProbe.Outcome);
    Check(AName + ': EIAM4DSecurityValidationException', Assigned(LProbe.ErrorClass) and
      LProbe.ErrorClass.InheritsFrom(EIAM4DSecurityValidationException), LProbe.ErrorText);
    Check(AName + ': message', LProbe.ErrorText.Contains(AMessagePart), LProbe.ErrorText);
    CheckEquals(AName + ': max_age in the Context', IntToStr(AMaxAge), LProbe.ErrorContext('max_age'));
    Check(AName + ': one token request', GIdP.TokenCount = 1);
    Check(AName + ': tokens discarded', not LClient.IsAuthenticated);
    Check(AName + ': the session of the refused tokens is ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  end;
  LOp := nil;
  LClient := nil;
end;

procedure TestAuthTime;
var
  LNow: Int64;
  LClient: IIAM4DClient;
  LHTTP: THTTPClient;
  LLocation, LBase, LError: string;
  LParams: TParams;
  LRaised: Boolean;
begin
  LNow := DateTimeToUnix(TDateTime.NowUTC);
  CheckAuthTimeLogin('max_age=0, fresh auth_time', 0, LNow, '');
  CheckAuthTimeLogin('max_age=0, auth_time within the clock skew', 0,
    LNow - IAM4D_AUTH_TIME_CLOCK_SKEW_SECONDS + 60, '');
  CheckAuthTimeLogin('max_age=0, no auth_time', 0, 0, 'Missing auth_time');
  // max_age removed from the URL: Keycloak reuses the SSO session of an hour ago
  CheckAuthTimeLogin('max_age=0, SSO session of an hour ago', 0, LNow - 3600, 'Authentication too old');
  CheckAuthTimeLogin('max_age=3600, authentication 30 minutes ago', 3600, LNow - 1800, '');
  CheckAuthTimeLogin('max_age=600, authentication 30 minutes ago', 600, LNow - 1800, 'Authentication too old');
  // Without max_age auth_time is neither required nor checked
  CheckAuthTimeLogin('no max_age, no auth_time', IAM4D_MAX_AGE_NONE, 0, '');
  CheckAuthTimeLogin('no max_age, auth_time of yesterday', IAM4D_MAX_AGE_NONE, LNow - 86400, '');

  // External callback: CompleteAuthorizationFlow checks auth_time as well
  GIdP.Reset;
  GIdP.SetAuthTime(LNow - 3600);
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithMaxAge(0)
    .WithExternalCallback(EXTERNAL_CALLBACK)
    .Build;
  LClient.InitializeAuthorizationFlow;
  LHTTP := THTTPClient.Create;
  try
    LHTTP.HandleRedirects := False;
    LLocation := LHTTP.Get(LClient.GenerateAuthURL).HeaderValue['Location'];
  finally
    LHTTP.Free;
  end;
  Check('external: callback URL parses', ParseURL(LLocation, LBase, LParams, LError), LError);
  LRaised := False;
  try
    LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state'));
  except
    on E: EIAM4DSecurityValidationException do
      LRaised := E.Message.Contains('Authentication too old');
  end;
  Check('external: old auth_time refused', LRaised);
  Check('external: tokens discarded', not LClient.IsAuthenticated);
  Check('external: the session of the refused tokens is ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
end;

procedure TestBrowserRefused;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LRaised: Boolean;
  LMessage: string;
begin
  GIdP.Reset;
  GBrowser.Reset(bmRefuse);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LRaised := False;
  try
    StartLogin(LClient, LProbe);
  except
    on E: EIAM4DException do
    begin
      LRaised := True;
      LMessage := E.Message;
    end;
  end;
  Check('StartAuthorizationFlowAsync raises EIAM4DException', LRaised and LMessage.Contains('Failed to open browser'),
    LMessage);
  Check('no callback', LProbe.Finallies = 0, LProbe.Outcome);
  CheckStopped('callback server stopped', PortOfURL(LastRedirectURI));

  // The client is still usable
  GBrowser.Reset(bmFollow);
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('next login completes', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
  GBrowser.WaitIdle;
  LOp := nil;
  LClient := nil;
end;

procedure TestCancelWhileWaiting;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LPort: Integer;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  LPort := PortOfURL(LastRedirectURI);
  // The probe connection is accepted while Cancel stops the server
  Check('callback server listening', IsListening(LPort));
  LOp.Cancel;
  Check('ends', LProbe.WaitDone(5000));
  Sleep(100);
  Check('cancelled: OnFinally once, no OnSuccess/OnError', IsCancelledOnce(LProbe), LProbe.Outcome);
  Check('operation cancelled', LOp.State = TAsyncOperationState.Cancelled);
  CheckStopped('callback server stopped', LPort);
  Check('not authenticated', not LClient.IsAuthenticated);
  CheckLoginParamsWiped('cancelled: parameters wiped', LClient);
  LOp := nil;
  LClient := nil;
end;

procedure TestCancelAuthorizationFlow;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  LClient.CancelAuthorizationFlow;
  Check('ends', LProbe.WaitDone(5000));
  Sleep(100);
  Check('cancelled: OnFinally once, no OnSuccess/OnError', IsCancelledOnce(LProbe), LProbe.Outcome);
  CheckStopped('callback server stopped', PortOfURL(LastRedirectURI));
  LOp := nil;
  LClient := nil;
end;

/// <summary>The time limit of the docs: a timeout token linked to the login, disposed in OnFinally</summary>
function StartLoginWithTimeout(const AClient: IIAM4DClient; const AProbe: ILoginProbe; ATimeoutMs: Cardinal;
  out ATimeout: IAsyncOperation): IAsyncOperation<string>;
var
  LTimeout: IAsyncOperation;
begin
  LTimeout := TAsyncCore.CreateCancellationTokenWithTimeout(ATimeoutMs, TAsyncCallbackDispatchMode.dmInline);
  Result := AClient.StartAuthorizationFlowAsync
    .OnSuccess(
      procedure(const AToken: string)
      begin
        AProbe.HandleSuccess(AToken);
      end)
    .OnError(
      procedure(const AException: Exception)
      begin
        AProbe.HandleError(AException);
      end)
    .OnFinally(
      procedure
      begin
        LTimeout.Cancel;
        AProbe.HandleFinally;
      end)
    .DispatchMode(TAsyncCallbackDispatchMode.dmInline)
    .Run;
  TAsyncCore.LinkCancellationToken(Result, LTimeout);
  ATimeout := LTimeout;
end;

procedure TestAppTimeoutWhileWaiting;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LTimeout: IAsyncOperation;
  LPort: Integer;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLoginWithTimeout(LClient, LProbe, 300, LTimeout);
  LPort := PortOfURL(LastRedirectURI);
  Check('callback server listening', IsListening(LPort));
  Check('ends at the timeout', LProbe.WaitDone(5000));
  Sleep(100);
  Check('cancelled: OnFinally once, no OnSuccess/OnError', IsCancelledOnce(LProbe), LProbe.Outcome);
  Check('operation cancelled', LOp.State = TAsyncOperationState.Cancelled);
  Check('timeout token completed: a timeout, not a cancel of the user', LTimeout.State = TAsyncOperationState.Completed);
  CheckStopped('callback server stopped', LPort);
  Check('not authenticated', not LClient.IsAuthenticated);
  CheckLoginParamsWiped('timed out: parameters wiped', LClient);
  LOp := nil;
  LTimeout := nil;
  LClient := nil;
end;

procedure TestAppTimeoutNotReached;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LTimeout: IAsyncOperation;
begin
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLoginWithTimeout(LClient, LProbe, 10000, LTimeout);
  Check('completes', LProbe.WaitDone);
  GBrowser.WaitIdle;
  Sleep(100);
  Check('succeeds once', (LProbe.Successes = 1) and (LProbe.Finallies = 1) and (LProbe.Errors = 0), LProbe.Outcome);
  Check('timeout token cancelled by OnFinally', LTimeout.State = TAsyncOperationState.Cancelled);
  Check('authenticated', LClient.IsAuthenticated);
  LOp := nil;
  LTimeout := nil;
  LClient := nil;
end;

procedure TestDestroyWhileWaiting;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  LClient := nil;
  Check('ends', LProbe.WaitDone(5000));
  Sleep(100);
  Check('cancelled: OnFinally once, no OnSuccess/OnError', IsCancelledOnce(LProbe), LProbe.Outcome);
  CheckStopped('callback server stopped', PortOfURL(LastRedirectURI));
  LOp := nil;
end;

procedure TestSecondLoginCancelsFirst;
var
  LClient: IIAM4DClient;
  LFirst, LSecond: ILoginProbe;
  LOp1, LOp2: IAsyncOperation<string>;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LFirst := TLoginProbe.Create;
  LOp1 := StartLogin(LClient, LFirst);
  GBrowser.Reset(bmFollow);
  LSecond := TLoginProbe.Create;
  LOp2 := StartLogin(LClient, LSecond);
  Check('first ends', LFirst.WaitDone(5000));
  Check('second completes', LSecond.WaitDone);
  GBrowser.WaitIdle;
  Sleep(100);
  Check('first cancelled once', IsCancelledOnce(LFirst), LFirst.Outcome);
  Check('second succeeds once', (LSecond.Successes = 1) and (LSecond.Finallies = 1) and (LSecond.Errors = 0),
    LSecond.Outcome);
  Check('authenticated', LClient.IsAuthenticated);
  LOp1 := nil;
  LOp2 := nil;
  LClient := nil;
end;

procedure TestCancelDuringExchange;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
begin
  GIdP.Reset(tmTokens, amCode, SLOW_TOKEN_MS);
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('token endpoint reached', GIdP.TokenRequested.WaitFor(WAIT_MS) = wrSignaled);
  LOp.Cancel;
  Check('ends at once', LProbe.WaitDone(1000));
  Check('token response sent afterwards', GIdP.TokenResponded.WaitFor(WAIT_MS) = wrSignaled);
  GBrowser.WaitIdle;
  Sleep(300);
  Check('cancelled once: the late tokens settle nothing', IsCancelledOnce(LProbe), LProbe.Outcome);
  Check('tokens discarded: not authenticated', not LClient.IsAuthenticated);
  LOp := nil;
  LClient := nil;
end;

procedure TestDestroyDuringExchange;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LResponded: Boolean;
begin
  GIdP.Reset(tmTokens, amCode, SLOW_TOKEN_MS);
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('token endpoint reached', GIdP.TokenRequested.WaitFor(WAIT_MS) = wrSignaled);
  // The destructor waits for the running exchange, which discards its tokens
  LClient := nil;
  LResponded := GIdP.TokenResponded.WaitFor(0) = wrSignaled;
  Check('destructor waited for the exchange', LResponded);
  Check('ends', LProbe.WaitDone(5000));
  GBrowser.WaitIdle;
  Sleep(300);
  Check('cancelled once', IsCancelledOnce(LProbe), LProbe.Outcome);
  LOp := nil;
end;

procedure TestCancelAfterCompletion;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
begin
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('completes', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
  GBrowser.WaitIdle;
  LOp.Cancel;
  LClient.CancelAuthorizationFlow;
  Sleep(200);
  Check('outcome unchanged', (LProbe.Successes = 1) and (LProbe.Errors = 0) and (LProbe.Finallies = 1),
    LProbe.Outcome);
  Check('operation still completed', LOp.State = TAsyncOperationState.Completed);
  Check('still authenticated', LClient.IsAuthenticated);
  LOp := nil;
  LClient := nil;
end;

procedure TestErrorResponse;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LStatus: Integer;
  LBody: string;
begin
  GIdP.Reset(tmTokens, amAccessDenied);
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('ends', LProbe.WaitDone);
  GBrowser.WaitIdle;
  Sleep(100);
  Check('OnError and OnFinally once', (LProbe.Errors = 1) and (LProbe.Successes = 0) and
    (LProbe.Finallies = 1), LProbe.Outcome);
  Check('EIAM4DOAuth2CallbackException', LProbe.ErrorClass = EIAM4DOAuth2CallbackException, LProbe.ErrorText);
  CheckEquals('Context error', 'access_denied', LProbe.ErrorContext('error'));
  CheckEquals('Context error_description', ERROR_DESCRIPTION, LProbe.ErrorContext('error_description'));
  Check('message', LProbe.ErrorText.Contains('access_denied'), LProbe.ErrorText);
  Check('operation faulted', LOp.State = TAsyncOperationState.Faulted);
  Check('not authenticated', not LClient.IsAuthenticated);
  Check('no token request', GIdP.TokenCount = 0);
  CheckStopped('callback server stopped', PortOfURL(LastRedirectURI));
  GBrowser.LastPage(LStatus, LBody);
  Check('page: 400 with error and escaped description', (LStatus = 400) and LBody.Contains('access_denied') and
    LBody.Contains('User &lt;b&gt;denied&lt;/b&gt; the &quot;consent&quot; &amp; left'), IntToStr(LStatus));
  Check('page: no markup from the request', not LBody.Contains('<b>denied'));
  CheckLoginParamsWiped('error response: parameters wiped', LClient);
  LOp := nil;
  LClient := nil;
end;

// Texts of the callback pages: neutral default, set by the configuration (plain text, escaped)
procedure TestCallbackPages;

  function LoginPage(const AClient: IIAM4DClient; AMode: TAuthMode; out AStatus: Integer): string;
  var
    LProbe: ILoginProbe;
    LOp: IAsyncOperation<string>;
  begin
    GIdP.Reset(tmTokens, AMode);
    GBrowser.Reset(bmFollow);
    LProbe := TLoginProbe.Create;
    LOp := StartLogin(AClient, LProbe);
    LProbe.WaitDone;
    GBrowser.WaitIdle;
    GBrowser.LastPage(AStatus, Result);
    LOp := nil;
  end;

var
  LClient: IIAM4DClient;
  LStatus: Integer;
  LBody: string;
begin
  LClient := NewLocalClient;
  LBody := LoginPage(LClient, amCode, LStatus);
  Check('default accepted page: back to the application',
    (LStatus = 200) and LBody.Contains('<title>Return to the application</title>') and
    LBody.Contains('Go back to the application to continue.'), LBody);
  Check('default accepted page: does not tell to close the window', not LBody.ToLower.Contains('close'), LBody);
  LClient := nil;

  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithCallbackPages(TIAM4DCallbackPages.Create('Accesso <in corso>', 'Torna all''app & continua',
      'Accesso "negato"', 'Non riuscito'))
    .Build;
  LBody := LoginPage(LClient, amCode, LStatus);
  Check('configured accepted page: title and heading escaped', (LStatus = 200) and
    LBody.Contains('<title>Accesso &lt;in corso&gt;</title>') and LBody.Contains('>Accesso &lt;in corso&gt;</h1>'),
    LBody);
  Check('configured accepted page: message escaped', LBody.Contains('<p>Torna all&#39;app &amp; continua</p>'),
    LBody);
  LBody := LoginPage(LClient, amAccessDenied, LStatus);
  Check('configured error page: title, heading and message escaped', (LStatus = 400) and
    LBody.Contains('<title>Accesso &quot;negato&quot;</title>') and
    LBody.Contains('>Accesso &quot;negato&quot;</h1>') and LBody.Contains('<p>Non riuscito<br><br>access_denied'),
    LBody);
  LClient := nil;

  // Only the error page configured: the accepted page keeps the default texts
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithCallbackPages(TIAM4DCallbackPages.Create('', '', '', 'Non riuscito'))
    .Build;
  LBody := LoginPage(LClient, amCode, LStatus);
  Check('error message only: default accepted page', (LStatus = 200) and
    LBody.Contains('Go back to the application to continue.'), LBody);
  LBody := LoginPage(LClient, amAccessDenied, LStatus);
  Check('error message only: default title, configured message', (LStatus = 400) and
    LBody.Contains('<title>Authentication Error</title>') and LBody.Contains('<p>Non riuscito<br><br>'), LBody);
  LClient := nil;

  // The builder keeps the texts when it rebuilds the configuration
  Check('builder: pages kept by the timeout methods', TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithCallbackPages(TIAM4DCallbackPages.Create('T', 'M'))
    .WithConnectionTimeout(1000)
    .WithResponseTimeout(2000)
    .Config.CallbackPages.SuccessMessage = 'M');
  try
    TIAM4DClientConfigBuilder.New
      .ForClientCredentials(GIdP.BaseURL, REALM, CLIENT_ID, 'secret')
      .WithCallbackPages(TIAM4DCallbackPages.Create('T', 'M'));
    Check('builder: Client Credentials refuses callback pages', False);
  except
    on E: EInvalidOpException do
      Check('builder: Client Credentials refuses callback pages', True);
  end;
end;

// error and code in the same callback: an error response, never the page of an accepted callback
procedure TestErrorResponseWithCode;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LBase, LError, LRedirect, LBody: string;
  LSent: TParams;
  LHTTP: THTTPClient;
  LResponse: IHTTPResponse;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  LRedirect := LastRedirectURI;
  Check('authorization URL parses', ParseURL(GBrowser.LastURL, LBase, LSent, LError), LError);
  LHTTP := THTTPClient.Create;
  try
    LResponse := LHTTP.Get(LRedirect + '?code=c1&error=access_denied&error_description=denied&state=' +
      TNetEncoding.URL.Encode(ParamValue(LSent, 'state')));
    LBody := LResponse.ContentAsString;
    Check('page: 400 with the error', (LResponse.StatusCode = 400) and LBody.Contains('access_denied'),
      IntToStr(LResponse.StatusCode));
    Check('page: not the one of an accepted callback', not LBody.Contains('return to the application'));
  finally
    LHTTP.Free;
  end;
  Check('ends', LProbe.WaitDone);
  Check('OnError and OnFinally once', (LProbe.Errors = 1) and (LProbe.Successes = 0) and
    (LProbe.Finallies = 1), LProbe.Outcome);
  Check('EIAM4DOAuth2CallbackException', LProbe.ErrorClass = EIAM4DOAuth2CallbackException, LProbe.ErrorText);
  CheckEquals('Context error', 'access_denied', LProbe.ErrorContext('error'));
  Check('no token request', GIdP.TokenCount = 0, IntToStr(GIdP.TokenCount));
  Check('not authenticated', not LClient.IsAuthenticated);
  LOp := nil;
  LClient := nil;

  // A blank error is no error response for the handler (IsError): the page agrees, the code counts
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  LHTTP := THTTPClient.Create;
  try
    LHTTP.HandleRedirects := False;
    LResponse := LHTTP.Get(GBrowser.LastURL);
    LRedirect := LResponse.HeaderValue['Location'];
    Check('blank error: redirect with a code', (LResponse.StatusCode = 302) and LRedirect.Contains('code='),
      LRedirect);
    LResponse := LHTTP.Get(LRedirect + '&error=%20');
    LBody := LResponse.ContentAsString;
    Check('blank error with a code: page of an accepted callback', (LResponse.StatusCode = 200) and
      LBody.Contains('Go back to the application to continue.'), IntToStr(LResponse.StatusCode));
  finally
    LHTTP.Free;
  end;
  Check('blank error with a code: the login completes', LProbe.WaitDone and (LProbe.Successes = 1) and
    (LProbe.Errors = 0) and (LProbe.Finallies = 1), LProbe.Outcome);
  Check('blank error with a code: authenticated', LClient.IsAuthenticated);
  LOp := nil;
  LClient := nil;
end;

procedure CheckForgedError(const AName: string; AAuthMode: TAuthMode);
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LStatus: Integer;
  LBody, LBase, LError, LRedirect: string;
  LSent: TParams;
  LHTTP: THTTPClient;
begin
  GIdP.Reset(tmTokens, AAuthMode);
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  // The browser GET ends with the page of the callback server
  GBrowser.WaitIdle;
  Check(AName + ': the login keeps waiting', not LProbe.WaitDone(500), LProbe.Outcome);
  GBrowser.LastPage(LStatus, LBody);
  Check(AName + ': error page, nothing reflected', (LStatus = 400) and (not LBody.Contains('denied')) and
    LBody.ToLower.Contains('state'), IntToStr(LStatus));
  LRedirect := LastRedirectURI;
  Check(AName + ': callback server still listening', IsListening(PortOfURL(LRedirect)));

  // The callback of the authorization server still completes the login
  if ParseURL(GBrowser.LastURL, LBase, LSent, LError) then
  begin
    LHTTP := THTTPClient.Create;
    try
      LHTTP.Get(LRedirect + '?code=' + TNetEncoding.URL.Encode(GIdP.LastCode) + '&state=' +
        TNetEncoding.URL.Encode(ParamValue(LSent, 'state')));
    finally
      LHTTP.Free;
    end;
  end;
  Check(AName + ': the real callback then completes it', LProbe.WaitDone and (LProbe.Successes = 1) and
    (LProbe.Errors = 0) and (LProbe.Finallies = 1), LProbe.Outcome);
  Check(AName + ': authenticated', LClient.IsAuthenticated);
  LOp := nil;
  LClient := nil;
end;

procedure TestForgedErrors;
begin
  // Any web page can call the loopback URL: without the state of the flow nothing ends the login
  CheckForgedError('code with another state', amWrongState);
  CheckForgedError('error with another state', amErrorWrongState);
  CheckForgedError('error without state', amErrorNoState);
end;

const
  CALLBACK_PAGE_CSP = 'default-src ''none''; style-src ''unsafe-inline''; frame-ancestors ''none''';

// The same callback twice (reload, double request): one code exchange, and a foreign Host is refused
procedure TestRepeatedCallback;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LStatus: Integer;
  LBody, LBase, LError, LRedirect, LCallbackURL: string;
  LSent: TParams;
  LHTTP: THTTPClient;
  LResponse: IHTTPResponse;
begin
  // The exchange of the first callback is still running when the second arrives
  GIdP.Reset(tmTokens, amCode, 800);
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  GBrowser.WaitIdle;
  GBrowser.LastPage(LStatus, LBody);
  Check('repeated callback: the first is accepted', LStatus = 200, IntToStr(LStatus));
  LRedirect := LastRedirectURI;
  if ParseURL(GBrowser.LastURL, LBase, LSent, LError) then
  begin
    LCallbackURL := LRedirect + '?code=' + TNetEncoding.URL.Encode(GIdP.LastCode) + '&state=' +
      TNetEncoding.URL.Encode(ParamValue(LSent, 'state'));
    LHTTP := THTTPClient.Create;
    try
      LResponse := LHTTP.Get(LCallbackURL);
      Check('repeated callback: the second is refused', (LResponse.StatusCode = 400) and
        LResponse.ContentAsString.Contains('already received'), IntToStr(LResponse.StatusCode));
      Check('callback pages: no-store', LResponse.HeaderValue['Cache-Control'] = 'no-store',
        LResponse.HeaderValue['Cache-Control']);
      Check('callback pages: Content-Security-Policy', LResponse.HeaderValue['Content-Security-Policy'] =
        CALLBACK_PAGE_CSP, LResponse.HeaderValue['Content-Security-Policy']);
      Check('callback pages: X-Frame-Options DENY', LResponse.HeaderValue['X-Frame-Options'] = 'DENY',
        LResponse.HeaderValue['X-Frame-Options']);
      LHTTP.CustomHeaders['Host'] := 'attacker.example';
      LResponse := LHTTP.Get(LCallbackURL);
      Check('callback with a foreign Host: 400', LResponse.StatusCode = 400, IntToStr(LResponse.StatusCode));
      Check('callback with a foreign Host: Content-Security-Policy and X-Frame-Options',
        (LResponse.HeaderValue['Content-Security-Policy'] = CALLBACK_PAGE_CSP) and
        (LResponse.HeaderValue['X-Frame-Options'] = 'DENY'));
    finally
      LHTTP.Free;
    end;
  end;
  Check('repeated callback: the login completes once', LProbe.WaitDone and (LProbe.Successes = 1) and
    (LProbe.Errors = 0), LProbe.Outcome);
  Check('repeated callback: one code exchange', GIdP.TokenCount = 1, IntToStr(GIdP.TokenCount));
  LOp := nil;
  LClient := nil;
end;

procedure TestStopWhileAccepting;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LRound, LCancelled: Integer;
  LStart, LSlowest: UInt64;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LCancelled := 0;
  LSlowest := 0;
  for LRound := 1 to STOP_STRESS_ROUNDS do
  begin
    LProbe := TLoginProbe.Create;
    LOp := StartLogin(LClient, LProbe);
    // Connection still being accepted when Cancel stops the server (it used to hang there)
    IsListening(PortOfURL(LastRedirectURI));
    LStart := TThread.GetTickCount64;
    LOp.Cancel;
    if TThread.GetTickCount64 - LStart > LSlowest then
      LSlowest := TThread.GetTickCount64 - LStart;
    if LProbe.WaitDone(5000) and IsCancelledOnce(LProbe) then
      Inc(LCancelled);
    LOp := nil;
  end;
  Check(Format('%d rounds: every login cancelled once (slowest Cancel %d ms)', [STOP_STRESS_ROUNDS, LSlowest]),
    LCancelled = STOP_STRESS_ROUNDS, IntToStr(LCancelled));
  LClient := nil;
end;

procedure TestStopWithOpenConnection;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LConnection: TIdTCPClient;
  LTimes: TArray<UInt64>;
  LRound, LCancelled: Integer;
  LStart: UInt64;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LCancelled := 0;
  SetLength(LTimes, STOP_OPEN_CONNECTION_ROUNDS);
  for LRound := 0 to High(LTimes) do
  begin
    LProbe := TLoginProbe.Create;
    LOp := StartLogin(LClient, LProbe);
    LConnection := TIdTCPClient.Create(nil);
    try
      LConnection.Host := '127.0.0.1';
      LConnection.Port := PortOfURL(LastRedirectURI);
      LConnection.ConnectTimeout := 2000;
      LConnection.Connect;
      // Idle connection, like a browser preconnect: accepted, its thread waits for a request
      Sleep(300);
      LStart := TThread.GetTickCount64;
      LClient.CancelAuthorizationFlow;
      LTimes[LRound] := TThread.GetTickCount64 - LStart;
    finally
      LConnection.Free;
    end;
    if LProbe.WaitDone(5000) and IsCancelledOnce(LProbe) then
      Inc(LCancelled);
    LOp := nil;
  end;
  Check(Format('%d rounds: every login cancelled once', [STOP_OPEN_CONNECTION_ROUNDS]),
    LCancelled = STOP_OPEN_CONNECTION_ROUNDS, IntToStr(LCancelled));
  TArray.Sort<UInt64>(LTimes);
  Check(Format('Stop does not wait 500 ms for the connection thread (median %d ms, at most %d)',
    [LTimes[Length(LTimes) div 2], STOP_OPEN_CONNECTION_MAX_MS]),
    LTimes[Length(LTimes) div 2] <= STOP_OPEN_CONNECTION_MAX_MS);
  LClient := nil;
end;

/// <summary>True if the server closes AConnection within ATimeoutMs (it may answer first)</summary>
function ClosedByServer(AConnection: TIdTCPClient; ATimeoutMs: Integer): Boolean;
var
  LStart: UInt64;
begin
  Result := False;
  LStart := TThread.GetTickCount64;
  try
    while TThread.GetTickCount64 - LStart < UInt64(ATimeoutMs) do
      // '' after 100 ms without a line; raises once the server has closed
      AConnection.IOHandler.ReadLn(#10, 100);
  except
    on EIdConnClosedGracefully do
      Result := True;
    on EIdSocketError do
      Result := True;
  end;
end;

// A connection that sends nothing, or stops before the end of its headers, does not keep its thread
procedure TestIdleConnectionTimeout;
const
  READ_TIMEOUT_MS = 300;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LConnection: TIdTCPClient;
  LRound, LPort: Integer;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  TIAM4DIndyHttpCallbackServer.TestReadTimeoutMs := READ_TIMEOUT_MS;
  try
    LOp := StartLogin(LClient, LProbe);
    LPort := PortOfURL(LastRedirectURI);
    for LRound := 0 to 1 do
    begin
      LConnection := TIdTCPClient.Create(nil);
      try
        LConnection.Host := '127.0.0.1';
        LConnection.Port := LPort;
        LConnection.ConnectTimeout := 2000;
        LConnection.Connect;
        if LRound = 0 then
          // Like a browser preconnect
          Check('connection that sends nothing: closed by the server', ClosedByServer(LConnection, 5000))
        else
        begin
          LConnection.IOHandler.Write('GET / HTTP/1.1'#13#10);
          Check('request line without the end of the headers: answered and closed',
            ClosedByServer(LConnection, 5000));
        end;
      finally
        LConnection.Free;
      end;
    end;
    Check('after the timeouts: the callback server still listens', IsListening(LPort), 'port ' + IntToStr(LPort));
    LOp.Cancel;
    Check('after the timeouts: the login is cancelled once', LProbe.WaitDone(5000) and IsCancelledOnce(LProbe),
      LProbe.Outcome);
  finally
    TIAM4DIndyHttpCallbackServer.TestReadTimeoutMs := 0;
  end;
  LOp := nil;
  LClient := nil;
end;

function NewPasswordClient(const AClientSecret: string = ''): IIAM4DClient;
begin
  Result := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID, AClientSecret).Build;
end;

/// <summary>Class of the exception raised by AuthenticatePassword (nil: none)</summary>
function PasswordLoginError(const AClient: IIAM4DClient; const AUser, APassword: string;
  out AMessage: string): TClass;
begin
  Result := nil;
  AMessage := '';
  try
    AClient.AuthenticatePassword(AUser, APassword);
  except
    on E: Exception do
    begin
      Result := E.ClassType;
      AMessage := E.Message;
    end;
  end;
end;

procedure TestPasswordGrant;
var
  LClient: IIAM4DClient;
  LToken: string;
  LParams: TParams;
begin
  GIdP.Reset;
  LClient := NewPasswordClient;
  Check('not authenticated before the login', not LClient.IsAuthenticated);
  CheckEquals('no redirect URI for the password grant', '', LClient.RedirectURI);
  LToken := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('access token returned', LToken.StartsWith('at-password-'), LToken);
  Check('authenticated', LClient.IsAuthenticated);
  CheckEquals('GetAccessToken returns the stored token', LToken, LClient.GetAccessToken);
  Check('one token request, no authorization request', (GIdP.TokenCount = 1) and (GIdP.AuthCount = 0),
    Format('%d token, %d auth', [GIdP.TokenCount, GIdP.AuthCount]));

  LParams := GIdP.LastToken;
  CheckEquals('grant_type', 'password', ParamValue(LParams, 'grant_type'));
  CheckEquals('client_id', CLIENT_ID, ParamValue(LParams, 'client_id'));
  CheckEquals('username', PWD_USER, ParamValue(LParams, 'username'));
  CheckEquals('password (&, =, +, %, space, @$!''()~*, non-ASCII) encoded in the form', PWD_PASSWORD,
    ParamValue(LParams, 'password'));
  Check('scope has openid (id_token for the logout)', (' ' + ParamValue(LParams, 'scope') + ' ').Contains(' openid '),
    ParamValue(LParams, 'scope'));
  Check('no client_secret for a public client', ParamCount(LParams, 'client_secret') = 0);
  Check('no PKCE nor redirect_uri', (ParamCount(LParams, 'code_verifier') = 0) and
    (ParamCount(LParams, 'redirect_uri') = 0));

  // Confidential client
  GIdP.Reset;
  LClient := NewPasswordClient(PWD_CLIENT_SECRET);
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  CheckEquals('client_secret of a confidential client', PWD_CLIENT_SECRET,
    ParamValue(GIdP.LastToken, 'client_secret'));

  // Async
  GIdP.Reset;
  LToken := LClient.AuthenticatePasswordAsync(PWD_USER, PWD_PASSWORD).Run.WaitForResult(WAIT_MS);
  Check('AuthenticatePasswordAsync returns the access token', LToken.StartsWith('at-password-'), LToken);
  LClient := nil;
end;

procedure TestPasswordGrantErrors;
type
  TCase = record
    Name: string;
    User: string;
    Password: string;
    Expected: TClass;
  end;
var
  LCases: TArray<TCase>;
  LCase: TCase;
  LClient: IIAM4DClient;
  LClass: TClass;
  LMessage: string;
  LCode: TIAM4DErrorCode;

  function NewCase(const AName, AUser, APassword: string; AExpected: TClass): TCase;
  begin
    Result.Name := AName;
    Result.User := AUser;
    Result.Password := APassword;
    Result.Expected := AExpected;
  end;

begin
  LCases := [
    NewCase('wrong password', PWD_USER, 'wrong', EIAM4DInvalidCredentialsException),
    NewCase('unknown user', 'nobody', PWD_PASSWORD, EIAM4DInvalidCredentialsException),
    NewCase('empty username (no request)', '  ', PWD_PASSWORD, EIAM4DInvalidCredentialsException),
    NewCase('required action pending', PWD_USER_SETUP, PWD_PASSWORD, EIAM4DAccountNotFullySetUpException),
    NewCase('account disabled', PWD_USER_DISABLED, PWD_PASSWORD, EIAM4DAccountDisabledException)];

  for LCase in LCases do
  begin
    GIdP.Reset;
    LClient := NewPasswordClient;
    LClass := PasswordLoginError(LClient, LCase.User, LCase.Password, LMessage);
    Check(LCase.Name + ': ' + LCase.Expected.ClassName, LClass = LCase.Expected, LMessage);
    Check(LCase.Name + ': not authenticated', not LClient.IsAuthenticated);
  end;
  GIdP.Reset;
  LClient := NewPasswordClient;
  PasswordLoginError(LClient, '', PWD_PASSWORD, LMessage);
  Check('empty username: no token request', GIdP.TokenCount = 0, IntToStr(GIdP.TokenCount));

  // Error codes, for callers that do not know the classes (e.g. across a DLL boundary)
  GIdP.Reset;
  LClient := NewPasswordClient;
  LCode := ecUnknown;
  try
    LClient.AuthenticatePassword(PWD_USER_SETUP, PWD_PASSWORD);
  except
    on E: EIAM4DException do
      LCode := E.ErrorCode;
  end;
  Check('required action pending: ecAccountNotFullySetUp', LCode = ecAccountNotFullySetUp);

  // Another OAuth2 error: a plain EIAM4DException carrying the answer
  LClass := PasswordLoginError(LClient, PWD_USER_NO_DIRECT_GRANT, PWD_PASSWORD, LMessage);
  Check('direct grants disabled: EIAM4DException', Assigned(LClass) and LClass.InheritsFrom(EIAM4DException) and
    not LClass.InheritsFrom(EIAM4DInvalidCredentialsException), LMessage);
  Check('direct grants disabled: message has the error', LMessage.Contains('unauthorized_client'), LMessage);

  // A failed login keeps the tokens of the previous one
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  PasswordLoginError(LClient, PWD_USER, 'wrong', LMessage);
  Check('failed login keeps the previous session', LClient.IsAuthenticated);

  // The other grants refuse it
  GIdP.Reset;
  LClient := NewLocalClient;
  LClass := PasswordLoginError(LClient, PWD_USER, PWD_PASSWORD, LMessage);
  Check('Authorization Code client refuses AuthenticatePassword', Assigned(LClass) and
    LClass.InheritsFrom(EIAM4DException) and (GIdP.TokenCount = 0), LMessage);
  LClient := nil;
end;

procedure TestPasswordRefreshAndLogout;
var
  LClient: IIAM4DClient;
  LFirst, LSecond: string;
  LToken, LLogout: TParams;
begin
  GIdP.Reset(tmShortLived);
  LClient := NewPasswordClient;
  LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  // expires_in 0: the access token is already stale
  LSecond := LClient.GetAccessToken;
  Check('GetAccessToken refreshes an expired token', LSecond.StartsWith('at-refresh_token-'), LSecond);
  Check('refreshed token differs', LSecond <> LFirst);
  LToken := GIdP.LastToken;
  CheckEquals('refresh: grant_type', 'refresh_token', ParamValue(LToken, 'grant_type'));
  CheckEquals('refresh: refresh token of the login', 'rt-' + LFirst.Substring(3),
    ParamValue(LToken, 'refresh_token'));
  CheckEquals('refresh: client_id', CLIENT_ID, ParamValue(LToken, 'client_id'));
  Check('still authenticated', LClient.IsAuthenticated);

  LClient.Logout;
  Check('logout: one POST to the end session endpoint', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  LLogout := GIdP.LastLogout;
  CheckEquals('logout: refresh token of the session', 'rt-' + LSecond.Substring(3),
    ParamValue(LLogout, 'refresh_token'));
  CheckEquals('logout: client_id', CLIENT_ID, ParamValue(LLogout, 'client_id'));
  Check('logout: not authenticated', not LClient.IsAuthenticated);

  // Nothing to end: no request
  LClient.Logout;
  Check('logout without session: no request', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));

  // A new login after the logout
  CheckEquals('login again after logout', 'at-password-', LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD).Substring(0, 12));
  Check('authenticated again', LClient.IsAuthenticated);
  LClient := nil;
end;

procedure TestAuthCodeLogout;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LCode: string;
begin
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('login completes', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
  GBrowser.WaitIdle;
  LCode := GIdP.LastCode;
  LClient.Logout;
  Check('logout: one POST to the end session endpoint', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  CheckEquals('logout: refresh token of the login', 'rt-' + LCode, ParamValue(GIdP.LastLogout, 'refresh_token'));
  CheckEquals('logout: client_id', CLIENT_ID, ParamValue(GIdP.LastLogout, 'client_id'));
  Check('logout: not authenticated', not LClient.IsAuthenticated);
  LOp := nil;
  LClient := nil;
end;

procedure TestAuthRequestOptions;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LBase, LError: string;
  LParams: TParams;
begin
  GIdP.Reset;
  // Not configured: neither prompt nor max_age
  LClient := NewExternalClient;
  LClient.InitializeAuthorizationFlow;
  Check('default URL parses', ParseURL(LClient.GenerateAuthURL, LBase, LParams, LError), LError);
  Check('default: no prompt, no max_age, no login_hint', (ParamCount(LParams, 'prompt') = 0) and
    (ParamCount(LParams, 'max_age') = 0) and (ParamCount(LParams, 'login_hint') = 0), ParamNames(LParams));

  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithPrompt(IAM4D_PROMPT_LOGIN)
    .WithMaxAge(0)
    .WithExternalCallback(EXTERNAL_CALLBACK)
    .WithScopes(['openid', 'profile'])
    .Build;
  LClient.InitializeAuthorizationFlow;
  Check('URL parses', ParseURL(LClient.GenerateAuthURL, LBase, LParams, LError), LError);
  CheckEquals('prompt=login (kept by the later With* calls)', IAM4D_PROMPT_LOGIN, ParamValue(LParams, 'prompt'));
  CheckEquals('max_age=0', '0', ParamValue(LParams, 'max_age'));
  Check('prompt and max_age once', (ParamCount(LParams, 'prompt') = 1) and (ParamCount(LParams, 'max_age') = 1));

  // login_hint of StartAuthorizationFlowAsync
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := LClient.StartAuthorizationFlowAsync('entra', SPECIAL_LOGIN_HINT)
    .OnFinally(
      procedure
      begin
        LProbe.HandleFinally;
      end)
    .DispatchMode(TAsyncCallbackDispatchMode.dmInline)
    .Run;
  Check('login URL parses', ParseURL(GBrowser.LastURL, LBase, LParams, LError), LError);
  CheckEquals('login_hint in the login URL', SPECIAL_LOGIN_HINT, ParamValue(LParams, 'login_hint'));
  CheckIdpHint('login with login_hint', LParams, 'entra');
  LOp.Cancel;
  Check('login cancelled', LProbe.WaitDone and IsCancelledOnce(LProbe), LProbe.Outcome);
  LOp := nil;
  LClient := nil;
end;

/// <summary>True when AProc raises EArgumentException</summary>
function RaisesArgument(const AProc: TProc): Boolean;
begin
  Result := False;
  try
    AProc();
  except
    on EArgumentException do
      Result := True;
  end;
end;

/// <summary>Local login with AOptions, the identity provider sending auth_time AAuthTime</summary>
procedure CheckOptionsLogin(const AName: string; const AClient: IIAM4DClient;
  const AOptions: TIAM4DAuthRequestOptions; AAuthTime: Int64; const AMessagePart, AMaxAge: string);
var
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
begin
  GIdP.Reset;
  GIdP.SetAuthTime(AAuthTime);
  GBrowser.Reset(bmFollow);
  LProbe := TLoginProbe.Create;
  LOp := AClient.StartAuthorizationFlowAsync(AOptions)
    .OnSuccess(
      procedure(const AToken: string)
      begin
        LProbe.HandleSuccess(AToken);
      end)
    .OnError(
      procedure(const AException: Exception)
      begin
        LProbe.HandleError(AException);
      end)
    .OnFinally(
      procedure
      begin
        LProbe.HandleFinally;
      end)
    .DispatchMode(TAsyncCallbackDispatchMode.dmInline)
    .Run;
  Check(AName + ': ends', LProbe.WaitDone);
  GBrowser.WaitIdle;
  if AMessagePart = '' then
    Check(AName + ': logged in', (LProbe.Successes = 1) and (LProbe.Errors = 0), LProbe.Outcome)
  else
  begin
    Check(AName + ': OnError', (LProbe.Errors = 1) and (LProbe.Successes = 0), LProbe.Outcome);
    Check(AName + ': message', LProbe.ErrorText.Contains(AMessagePart), LProbe.ErrorText);
    CheckEquals(AName + ': max_age in the Context', AMaxAge, LProbe.ErrorContext('max_age'));
  end;
  LOp := nil;
end;

procedure TestPerLoginOptions;
var
  LClient: IIAM4DClient;
  LOptions: TIAM4DAuthRequestOptions;
  LHTTP: THTTPClient;
  LNow: Int64;
  LLocation, LBase, LError, LLoginURL: string;
  LParams: TParams;
  LRaised: Boolean;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LWaited: Cardinal;
begin
  LNow := DateTimeToUnix(TDateTime.NowUTC);

  // Values that would break the request are refused when set
  Check('prompt not in the OIDC list refused', RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithPrompt('bogus'); end));
  Check('prompt none with another value refused', RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithPrompt('none login'); end));
  Check('prompt login consent accepted', not RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithPrompt(' login  consent '); end));
  // The prompt of the configuration has the same check
  Check('configured prompt not in the OIDC list refused', RaisesArgument(procedure
    begin
      TIAM4DClientConfigBuilder.New.ForAuthorizationCode('https://idp.invalid', REALM, CLIENT_ID).WithPrompt('bogus');
    end));
  Check('configured prompt none with another value refused', RaisesArgument(procedure
    begin
      TIAM4DClientConfigBuilder.New.ForAuthorizationCode('https://idp.invalid', REALM, CLIENT_ID)
        .WithPrompt('none login');
    end));
  CheckEquals('configured prompt: values separated by one space', 'login consent',
    TIAM4DClientConfigBuilder.New.ForAuthorizationCode('https://idp.invalid', REALM, CLIENT_ID)
      .WithPrompt(' login  consent ').Config.Prompt);
  // create (OIDC user registration) is accepted by both, not with none
  CheckEquals('configured prompt create accepted', IAM4D_PROMPT_CREATE,
    TIAM4DClientConfigBuilder.New.ForAuthorizationCode('https://idp.invalid', REALM, CLIENT_ID)
      .WithPrompt('create').Config.Prompt);
  Check('prompt create accepted', not RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithPrompt(IAM4D_PROMPT_CREATE); end));
  Check('prompt none create refused', RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithPrompt('none create'); end));
  Check('WithAuthRequestOptions: prompt not in the OIDC list refused', RaisesArgument(procedure
    begin
      TIAM4DClientConfigBuilder.New.ForAuthorizationCode('https://idp.invalid', REALM, CLIENT_ID).Config
        .WithAuthRequestOptions('bogus', IAM4D_MAX_AGE_NONE);
    end));
  Check('max_age below IAM4D_MAX_AGE_CONFIGURED refused', RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithMaxAge(-3); end));
  Check('acr value with a space refused', RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithAcrValues(['gold silver']); end));
  Check('empty ui_locales value refused', RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithUILocales(['it', ' ']); end));
  Check('reserved parameter refused', RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithParameter('state', 'x'); end));
  Check('reserved parameter of another case refused', RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithParameter('Redirect_URI', 'https://evil.example'); end));
  Check('parameter name with "&" refused', RaisesArgument(procedure
    begin TIAM4DAuthRequestOptions.Create.WithParameter('a&b', 'x'); end));
  Check('default MaxAge keeps the configuration',
    TIAM4DAuthRequestOptions.Create.MaxAge = IAM4D_MAX_AGE_CONFIGURED);
  Check('a local without With* has the defaults', LOptions.MaxAge = IAM4D_MAX_AGE_CONFIGURED);
  LOptions := TIAM4DAuthRequestOptions.Create.WithParameter('Tenant', 'a').WithParameter('tenant', 'b')
    .WithParameter('tenant', 'c');
  Check('parameter names are case-sensitive: same case replaced, other case kept',
    (Length(LOptions.ParameterNames) = 2) and (LOptions.ParameterValues[0] = 'a') and
    (LOptions.ParameterValues[1] = 'c'), string.Join(',', LOptions.ParameterNames));

  // The options replace the configured values for one login
  GIdP.Reset;
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithPrompt(IAM4D_PROMPT_LOGIN)
    .WithMaxAge(0)
    .WithAcrValues(['silver'])
    .WithExternalCallback(EXTERNAL_CALLBACK)
    .Build;
  LOptions := TIAM4DAuthRequestOptions.Create
    .WithAcrValues(['gold', 'silver'])
    .WithPrompt(IAM4D_PROMPT_CONSENT)
    .WithMaxAge(IAM4D_MAX_AGE_NONE)
    .WithUILocales(['it', 'en'])
    .WithParameter('kc_theme', 'dark')
    .WithParameter('kc_theme', 'light & more');
  LClient.InitializeAuthorizationFlow(LOptions);
  Check('options: URL parses', ParseURL(LClient.GenerateAuthURL, LBase, LParams, LError), LError);
  CheckEquals('options: acr_values of the login', 'gold silver', ParamValue(LParams, 'acr_values'));
  CheckEquals('options: prompt of the login', IAM4D_PROMPT_CONSENT, ParamValue(LParams, 'prompt'));
  Check('options: max_age not sent', ParamCount(LParams, 'max_age') = 0, ParamNames(LParams));
  CheckEquals('options: ui_locales', 'it en', ParamValue(LParams, 'ui_locales'));
  CheckEquals('options: same parameter twice keeps the last value', 'light & more', ParamValue(LParams, 'kc_theme'));
  Check('options: each parameter once', (ParamCount(LParams, 'kc_theme') = 1) and
    (ParamCount(LParams, 'acr_values') = 1) and (ParamCount(LParams, 'prompt') = 1), ParamNames(LParams));
  Check('options: login_hint of GenerateAuthURL added', ParseURL(LClient.GenerateAuthURL('mario'), LBase,
    LParams, LError) and (ParamValue(LParams, 'login_hint') = 'mario') and
    (ParamValue(LParams, 'acr_values') = 'gold silver'), ParamNames(LParams));

  // A new flow without options is back to the configuration
  LClient.InitializeAuthorizationFlow;
  Check('configuration: URL parses', ParseURL(LClient.GenerateAuthURL, LBase, LParams, LError), LError);
  CheckEquals('configuration: acr_values', 'silver', ParamValue(LParams, 'acr_values'));
  CheckEquals('configuration: prompt', IAM4D_PROMPT_LOGIN, ParamValue(LParams, 'prompt'));
  CheckEquals('configuration: max_age', '0', ParamValue(LParams, 'max_age'));
  Check('configuration: no ui_locales, no kc_theme', (ParamCount(LParams, 'ui_locales') = 0) and
    (ParamCount(LParams, 'kc_theme') = 0), ParamNames(LParams));

  // auth_time is checked against the max_age of the login, not the configured one
  LClient := NewLocalClient;
  CheckOptionsLogin('max_age=600 of the login, authentication 30 minutes ago', LClient,
    TIAM4DAuthRequestOptions.Create.WithMaxAge(600), LNow - 1800, 'Authentication too old', '600');
  Check('max_age=600 of the login: in the login URL', ParseURL(GBrowser.LastURL, LBase, LParams, LError) and
    (ParamValue(LParams, 'max_age') = '600'), GBrowser.LastURL);
  CheckOptionsLogin('max_age=3600 of the login, authentication 30 minutes ago', LClient,
    TIAM4DAuthRequestOptions.Create.WithMaxAge(3600), LNow - 1800, '', '');
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithMaxAge(0)
    .Build;
  CheckOptionsLogin('max_age=0 configured, none for the login, authentication of yesterday', LClient,
    TIAM4DAuthRequestOptions.Create.WithMaxAge(IAM4D_MAX_AGE_NONE), LNow - 86400, '', '');
  CheckOptionsLogin('max_age=0 configured, kept by the options, authentication of yesterday', LClient,
    TIAM4DAuthRequestOptions.Create.WithAcrValues(['gold']), LNow - 86400, 'Authentication too old', '0');
  LClient := nil;

  // External callback: GenerateAuthURL(AOptions) changes the max_age the flow checks
  GIdP.Reset;
  GIdP.SetAuthTime(LNow - 1800);
  LClient := NewExternalClient;
  LClient.InitializeAuthorizationFlow;
  LHTTP := THTTPClient.Create;
  try
    LHTTP.HandleRedirects := False;
    LLocation := LHTTP.Get(LClient.GenerateAuthURL(TIAM4DAuthRequestOptions.Create.WithMaxAge(600)))
      .HeaderValue['Location'];
  finally
    LHTTP.Free;
  end;
  Check('external options: callback URL parses', ParseURL(LLocation, LBase, LParams, LError), LError);
  LRaised := False;
  try
    LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state'));
  except
    on E: EIAM4DSecurityValidationException do
      LRaised := E.Message.Contains('Authentication too old');
  end;
  Check('external options: max_age of GenerateAuthURL checked', LRaised);
  Check('external options: tokens discarded', not LClient.IsAuthenticated);
  // The login ended: its parameters are wiped, no URL is built with its state
  LRaised := False;
  try
    LClient.GenerateAuthURL(TIAM4DAuthRequestOptions.Create.WithMaxAge(60));
  except
    on E: EIAM4DException do
      LRaised := E.Message.Contains('not initialized');
  end;
  Check('external options: no URL after the login ended', LRaised);
  // The context consumed by that exchange stays consumed
  LRaised := False;
  try
    LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state'));
  except
    on E: EIAM4DException do
      LRaised := True;
  end;
  Check('external options: consumed state stays consumed', LRaised);
  LClient := nil;

  // Local server: a URL built during a login does not relax the max_age that login checks
  GIdP.Reset;
  GIdP.SetAuthTime(LNow - 86400);
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := LClient.StartAuthorizationFlowAsync(TIAM4DAuthRequestOptions.Create.WithMaxAge(0))
    .OnSuccess(
      procedure(const AToken: string)
      begin
        LProbe.HandleSuccess(AToken);
      end)
    .OnError(
      procedure(const AException: Exception)
      begin
        LProbe.HandleError(AException);
      end)
    .OnFinally(
      procedure
      begin
        LProbe.HandleFinally;
      end)
    .DispatchMode(TAsyncCallbackDispatchMode.dmInline)
    .Run;
  LWaited := 0;
  while (GBrowser.URLCount = 0) and (LWaited < WAIT_MS) do
  begin
    Sleep(10);
    Inc(LWaited, 10);
  end;
  LLoginURL := GBrowser.LastURL;
  LClient.GenerateAuthURL(TIAM4DAuthRequestOptions.Create.WithMaxAge(IAM4D_MAX_AGE_NONE));
  GBrowser.Reset(bmFollow);
  GBrowser.Open(LLoginURL);
  Check('local login, URL built meanwhile: ends', LProbe.WaitDone);
  GBrowser.WaitIdle;
  Check('local login, URL built meanwhile: max_age=0 still checked', (LProbe.Errors = 1) and
    LProbe.ErrorText.Contains('Authentication too old'), LProbe.Outcome + ' ' + LProbe.ErrorText);
  LOp := nil;
  LClient := nil;
end;

type
  /// <summary>
  /// Resource server: records the bearer and body of each request, answers 401 to the refused
  /// tokens, 302 on /redirect, 200 with the bearer otherwise.
  /// </summary>
  TFakeAPI = class
  private
    FServer: TIdHTTPServer;
    FLock: TCriticalSection;
    FBearers: TList<string>;
    FBodies: TList<string>;
    FRefused: TList<string>;
    FRefuseAll: Boolean;
    FDelayMs: Integer;
    procedure CommandGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo;
      AResponseInfo: TIdHTTPResponseInfo);
    procedure ParseAuthentication(AContext: TIdContext; const AAuthType, AAuthData: string;
      var VUsername, VPassword: string; var VHandled: Boolean);
  public
    constructor Create;
    destructor Destroy; override;
    procedure Reset;
    procedure Refuse(const AToken: string);
    procedure SetRefuseAll(AValue: Boolean);
    procedure SetDelay(AMs: Integer);
    function URL(const APath: string): string;
    function Count: Integer;
    function Bearer(AIndex: Integer): string;
    function Body(AIndex: Integer): string;
  end;

constructor TFakeAPI.Create;
begin
  inherited;
  FLock := TCriticalSection.Create;
  FBearers := TList<string>.Create;
  FBodies := TList<string>.Create;
  FRefused := TList<string>.Create;
  FServer := TIdHTTPServer.Create(nil);
  FServer.Bindings.Clear;
  with FServer.Bindings.Add do
  begin
    IP := '127.0.0.1';
    Port := 0;
  end;
  FServer.OnCommandGet := CommandGet;
  FServer.OnCommandOther := CommandGet;
  // Indy answers 401 itself to a scheme other than Basic
  FServer.OnParseAuthentication := ParseAuthentication;
  FServer.Active := True;
end;

procedure TFakeAPI.ParseAuthentication(AContext: TIdContext; const AAuthType, AAuthData: string;
  var VUsername, VPassword: string; var VHandled: Boolean);
begin
  VHandled := True;
end;

destructor TFakeAPI.Destroy;
begin
  FServer.Active := False;
  FServer.Free;
  FRefused.Free;
  FBodies.Free;
  FBearers.Free;
  FLock.Free;
  inherited;
end;

procedure TFakeAPI.Reset;
begin
  FLock.Acquire;
  try
    FBearers.Clear;
    FBodies.Clear;
    FRefused.Clear;
    FRefuseAll := False;
    FDelayMs := 0;
  finally
    FLock.Release;
  end;
end;

procedure TFakeAPI.Refuse(const AToken: string);
begin
  FLock.Acquire;
  try
    FRefused.Add(AToken);
  finally
    FLock.Release;
  end;
end;

procedure TFakeAPI.SetRefuseAll(AValue: Boolean);
begin
  FLock.Acquire;
  try
    FRefuseAll := AValue;
  finally
    FLock.Release;
  end;
end;

procedure TFakeAPI.SetDelay(AMs: Integer);
begin
  FLock.Acquire;
  try
    FDelayMs := AMs;
  finally
    FLock.Release;
  end;
end;

function TFakeAPI.URL(const APath: string): string;
begin
  Result := Format('http://127.0.0.1:%d%s', [FServer.Bindings[0].Port, APath]);
end;

function TFakeAPI.Count: Integer;
begin
  FLock.Acquire;
  try
    Result := FBearers.Count;
  finally
    FLock.Release;
  end;
end;

function TFakeAPI.Bearer(AIndex: Integer): string;
begin
  FLock.Acquire;
  try
    Result := FBearers[AIndex];
  finally
    FLock.Release;
  end;
end;

function TFakeAPI.Body(AIndex: Integer): string;
begin
  FLock.Acquire;
  try
    Result := FBodies[AIndex];
  finally
    FLock.Release;
  end;
end;

procedure TFakeAPI.CommandGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo;
  AResponseInfo: TIdHTTPResponseInfo);
var
  LAuthorization, LToken, LBody: string;
  LRefused: Boolean;
  LDelay, LCount, I: Integer;
  LBytes: TBytes;
begin
  LAuthorization := ARequestInfo.RawHeaders.Values['Authorization'];
  LToken := '';
  if LAuthorization.StartsWith('Bearer ') then
    LToken := LAuthorization.Substring(7);
  // Exactly one Authorization header
  LCount := 0;
  for I := 0 to ARequestInfo.RawHeaders.Count - 1 do
    if SameText(ARequestInfo.RawHeaders.Names[I], 'Authorization') then
      Inc(LCount);
  if LCount > 1 then
    LToken := 'DUPLICATE';
  LBody := '';
  if Assigned(ARequestInfo.PostStream) and (ARequestInfo.PostStream.Size > 0) then
  begin
    SetLength(LBytes, ARequestInfo.PostStream.Size);
    ARequestInfo.PostStream.Position := 0;
    ARequestInfo.PostStream.ReadBuffer(LBytes, Length(LBytes));
    LBody := TEncoding.UTF8.GetString(LBytes);
  end;
  FLock.Acquire;
  try
    FBearers.Add(LToken);
    FBodies.Add(LBody);
    LRefused := FRefuseAll or FRefused.Contains(LToken) or LToken.IsEmpty;
    LDelay := FDelayMs;
  finally
    FLock.Release;
  end;
  if LDelay > 0 then
    Sleep(LDelay);
  if ARequestInfo.Document = '/redirect' then
  begin
    AResponseInfo.ResponseNo := 302;
    AResponseInfo.Location := URL('/elsewhere');
  end
  else if LRefused then
  begin
    AResponseInfo.ResponseNo := 401;
    AResponseInfo.CustomHeaders.Values['WWW-Authenticate'] := 'Bearer error="invalid_token"';
  end
  else
  begin
    AResponseInfo.ResponseNo := 200;
    AResponseInfo.ContentType := 'text/plain';
    AResponseInfo.ContentText := 'ok ' + LToken;
  end;
end;

/// <summary>Class of the exception AProc raises (nil: none)</summary>
function ProcRaisedClass(const AProc: TProc): ExceptClass;
begin
  Result := nil;
  try
    AProc();
  except
    on E: Exception do
      Result := ExceptClass(E.ClassType);
  end;
end;

procedure TestSessionClaims;
var
  LClient: IIAM4DClient;
  LClaims: TIAM4DIDTokenClaims;
  LScopes: TArray<string>;
  LRaised: Boolean;
begin
  // Nothing before the login
  GIdP.Reset;
  LClient := NewPasswordClient;
  Check('not authenticated: claims empty', LClient.GetIDTokenClaims.IsEmpty);
  Check('not authenticated: no granted scope', Length(LClient.GetGrantedScopes) = 0);

  GIdP.SetDirectGrantClaims('openid email roles',
    ',"acr":"gold","amr":["pwd","otp"],"sid":"sess-1","auth_time":1700000000,"email":"mario@example.com",' +
    '"name":"Mario Rossi","tenant":{"id":7}');
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LClaims := LClient.GetIDTokenClaims;
  Check('claims: not empty', not LClaims.IsEmpty);
  CheckEquals('claims: sub', 'user-1', LClaims.Subject);
  CheckEquals('claims: iss', GIdP.RealmURL, LClaims.Issuer);
  Check('claims: aud', (Length(LClaims.Audience) = 1) and (LClaims.Audience[0] = CLIENT_ID));
  CheckEquals('claims: azp', CLIENT_ID, LClaims.AuthorizedParty);
  CheckEquals('claims: acr', 'gold', LClaims.Acr);
  Check('claims: amr', (Length(LClaims.Amr) = 2) and (LClaims.Amr[1] = 'otp'), string.Join(',', LClaims.Amr));
  CheckEquals('claims: sid', 'sess-1', LClaims.SessionID);
  CheckEquals('claims: auth_time', '1700000000', IntToStr(LClaims.AuthTime));
  Check('claims: iat and exp', (LClaims.IssuedAt > 0) and (LClaims.ExpiresAt > LClaims.IssuedAt));
  CheckEquals('claims: preferred_username', PWD_USER, LClaims.PreferredUsername);
  CheckEquals('claims: email', 'mario@example.com', LClaims.Email);
  CheckEquals('claims: name', 'Mario Rossi', LClaims.Name);
  CheckEquals('claims: custom object claim as JSON', '{"id":7}', LClaims.GetClaim('tenant'));
  Check('claims: HasClaim', LClaims.HasClaim('tenant') and not LClaims.HasClaim('missing'));
  CheckEquals('claims: missing claim empty', '', LClaims.GetClaim('missing'));

  LScopes := LClient.GetGrantedScopes;
  CheckEquals('granted scopes of the token response', 'openid email roles', string.Join(' ', LScopes));
  Check('HasGrantedScope', LClient.HasGrantedScope('email') and not LClient.HasGrantedScope('EMAIL') and
    not LClient.HasGrantedScope('profile'));

  // A refresh without scope keeps the granted ones (RFC 6749 5.1); the new id_token is read
  GIdP.SetDirectGrantClaims('', ',"acr":"silver"');
  LClient.InvalidateAccessToken(LClient.GetAccessToken);
  LClient.GetAccessToken;
  CheckEquals('refresh without scope: granted scopes kept', 'openid email roles',
    string.Join(' ', LClient.GetGrantedScopes));
  CheckEquals('refresh: claims of the refreshed id_token', 'silver', LClient.GetIDTokenClaims.Acr);

  // Login without scope in the answer: the requested scopes
  GIdP.Reset;
  GIdP.SetDirectGrantClaims('', '');
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithScopes(['openid', 'profile'])
    .Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('no scope in the answer: the requested ones', LClient.HasGrantedScope('profile'),
    string.Join(' ', LClient.GetGrantedScopes));

  LClient.Logout;
  Check('after Logout: claims empty, no scope', LClient.GetIDTokenClaims.IsEmpty and
    (Length(LClient.GetGrantedScopes) = 0));

  // Decoding without a client
  Check('FromIDToken of an empty token: empty', TIAM4DIDTokenClaims.FromIDToken('').IsEmpty);
  LRaised := False;
  try
    TIAM4DIDTokenClaims.FromIDToken('not-a-jwt');
  except
    on EIAM4DException do
      LRaised := True;
  end;
  Check('FromIDToken of a malformed token raises', LRaised);
  // NumericDate with a fraction or an exponent (accepted by the validation): read, not an error
  LClaims := TIAM4DIDTokenClaims.FromIDToken(
    TNetEncoding.Base64URL.Encode('{"alg":"none"}') + '.' +
    TNetEncoding.Base64URL.Encode('{"sub":"s","auth_time":1700000000.75,"iat":1.7E9,"exp":17000006E2}') + '.x');
  Check('FromIDToken: fractional and exponent NumericDate', (LClaims.AuthTime = 1700000000) and
    (LClaims.IssuedAt = 1700000000) and (LClaims.ExpiresAt = 1700000600),
    Format('%d %d %d', [LClaims.AuthTime, LClaims.IssuedAt, LClaims.ExpiresAt]));
  LClient := nil;
end;

procedure TestRevokeAndLogoutURL;
var
  LClient: IIAM4DClient;
  LAccess: string;
  LRevocations: TArray<string>;
  LClass: ExceptClass;
  LBase, LError: string;
  LParams: TParams;
begin
  // Refresh token first, then access token, then cleared
  GIdP.Reset;
  LClient := NewPasswordClient;
  LAccess := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LClient.RevokeTokens;
  LRevocations := GIdP.Revocations;
  Check('RevokeTokens: two revocations', Length(LRevocations) = 2, string.Join(', ', LRevocations));
  if Length(LRevocations) = 2 then
  begin
    Check('RevokeTokens: refresh token first, with client_id',
      LRevocations[0].StartsWith('refresh_token|rt-') and LRevocations[0].EndsWith('|' + CLIENT_ID), LRevocations[0]);
    CheckEquals('RevokeTokens: then the access token', 'access_token|' + LAccess + '|' + CLIENT_ID, LRevocations[1]);
  end;
  Check('RevokeTokens: tokens cleared', not LClient.IsAuthenticated);
  Check('RevokeTokens: no logout request', GIdP.LogoutCount = 0);

  // Nothing stored: nothing sent
  LClient.RevokeTokens;
  Check('RevokeTokens without tokens: no request', Length(GIdP.Revocations) = 2);

  // A server that cannot revoke access tokens is not an error
  GIdP.Reset;
  GIdP.SetRevokeMode(rvUnsupportedAccessToken);
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LClass := ProcRaisedClass(procedure begin LClient.RevokeTokens; end);
  Check('unsupported_token_type for the access token: no error', LClass = nil);
  Check('unsupported_token_type: tokens cleared', not LClient.IsAuthenticated);

  // An error answer raises, the tokens go anyway
  GIdP.Reset;
  GIdP.SetRevokeMode(rvServerError);
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LClass := ProcRaisedClass(procedure begin LClient.RevokeTokens; end);
  Check('revocation endpoint 500: EIAM4DException', Assigned(LClass) and LClass.InheritsFrom(EIAM4DException));
  Check('revocation endpoint 500: tokens cleared anyway', not LClient.IsAuthenticated);
  LRevocations := GIdP.Revocations;
  Check('revocation endpoint 500: the access token revoked too', (Length(LRevocations) = 2) and
    LRevocations[1].StartsWith('access_token|'), string.Join(', ', LRevocations));

  // No revocation endpoint: nothing sent, the tokens kept, Logout still ends the session
  GIdP.Reset;
  GIdP.SetRevokeMode(rvNoEndpoint);
  TIAM4DDiscoveryCache.Clear;
  try
    LClient := NewPasswordClient;
    LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    LClass := ProcRaisedClass(procedure begin LClient.RevokeTokens; end);
    Check('no revocation endpoint: EIAM4DException', Assigned(LClass) and LClass.InheritsFrom(EIAM4DException));
    Check('no revocation endpoint: nothing sent, tokens kept',
      (Length(GIdP.Revocations) = 0) and LClient.IsAuthenticated);
    LClient.Logout;
    Check('no revocation endpoint: Logout ends the session', (GIdP.LogoutCount = 1) and not LClient.IsAuthenticated);
  finally
    GIdP.SetRevokeMode(rvOK);
    TIAM4DDiscoveryCache.Clear;
  end;
  LClient := NewPasswordClient;

  // Logout URL for the browser
  GIdP.Reset;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('logout URL parses', ParseURL(LClient.GenerateLogoutURL('https://app.example.com/bye?x=1&y=2', 'st-1'),
    LBase, LParams, LError), LError);
  CheckEquals('logout URL: end session endpoint', GIdP.RealmURL + '/protocol/openid-connect/logout', LBase);
  CheckEquals('logout URL: client_id', CLIENT_ID, ParamValue(LParams, 'client_id'));
  Check('logout URL: id_token_hint of the session', ParamValue(LParams, 'id_token_hint').CountChar('.') = 2,
    ParamValue(LParams, 'id_token_hint'));
  CheckEquals('logout URL: post_logout_redirect_uri encoded', 'https://app.example.com/bye?x=1&y=2',
    ParamValue(LParams, 'post_logout_redirect_uri'));
  CheckEquals('logout URL: state', 'st-1', ParamValue(LParams, 'state'));
  Check('logout URL: nothing sent', GIdP.LogoutCount = 0);
  Check('logout URL: plain HTTP to the loopback accepted', ProcRaisedClass(procedure
    begin LClient.GenerateLogoutURL('http://127.0.0.1:8080/bye'); end) = nil);
  LClass := ProcRaisedClass(procedure begin LClient.GenerateLogoutURL('http://app.example.com/bye'); end);
  Check('logout URL: plain HTTP to another host refused',
    Assigned(LClass) and LClass.InheritsFrom(EIAM4DInvalidConfigurationException));
  LClass := ProcRaisedClass(procedure begin LClient.GenerateLogoutURL('javascript:alert(1)'); end);
  Check('logout URL: scheme other than HTTP(S) refused',
    Assigned(LClass) and LClass.InheritsFrom(EIAM4DInvalidConfigurationException));
  LClient.Logout;
  Check('logout URL without tokens parses', ParseURL(LClient.GenerateLogoutURL, LBase, LParams, LError), LError);
  Check('logout URL without tokens: no id_token_hint, no state', (ParamCount(LParams, 'id_token_hint') = 0) and
    (ParamCount(LParams, 'state') = 0) and (ParamCount(LParams, 'post_logout_redirect_uri') = 0), ParamNames(LParams));
  LClient := nil;
end;

/// <summary>Thread doing one GET with its own authorized client; AStatus[AIndex]: status, -1 on exception</summary>
function StartAuthorizedGet(const AClient: IIAM4DClient; const AURL: string; const AStatus: TArray<Integer>;
  AIndex: Integer): TThread;
begin
  Result := TThread.CreateAnonymousThread(
    procedure
    var
      LOwn: TIAM4DAuthorizedHTTPClient;
    begin
      LOwn := TIAM4DAuthorizedHTTPClient.Create(AClient);
      try
        try
          AStatus[AIndex] := LOwn.Get(AURL).StatusCode;
        except
          AStatus[AIndex] := -1;
        end;
      finally
        LOwn.Free;
      end;
    end);
  Result.FreeOnTerminate := False;
  Result.Start;
end;

procedure TestAuthorizedHTTPClient;
const
  THREADS = 8;
  // Not ASCII: the body goes as UTF-8
  JSON_BODY = '{"citt' + #$00E0 + '":"Trento"}';
var
  LAPI: TFakeAPI;
  LClient: IIAM4DClient;
  LHTTP: TIAM4DAuthorizedHTTPClient;
  LResponse: IHTTPResponse;
  LToken1, LToken2, LToken3: string;
  LTokens: Integer;
  LClass: ExceptClass;
  LTasks: TArray<TThread>;
  LStatus: TArray<Integer>;
  I, LOK: Integer;
begin
  LAPI := TFakeAPI.Create;
  try
    GIdP.Reset;
    LClient := NewPasswordClient;
    LToken1 := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    LHTTP := TIAM4DAuthorizedHTTPClient.Create(LClient);
    try
      // Bearer of the client, no renewal while the token is valid
      LTokens := GIdP.TokenCount;
      LResponse := LHTTP.Get(LAPI.URL('/api'));
      CheckEquals('GET: 200', '200', IntToStr(LResponse.StatusCode));
      CheckEquals('GET: bearer of the client', LToken1, LAPI.Bearer(0));
      CheckEquals('GET: body of the API', 'ok ' + LToken1, LResponse.ContentAsString);
      Check('GET: no token request', GIdP.TokenCount = LTokens);

      // 401 to a valid token (revoked): renewed once, the request sent again
      LAPI.Reset;
      LAPI.Refuse(LToken1);
      LResponse := LHTTP.Get(LAPI.URL('/api'));
      CheckEquals('401 then retry: 200', '200', IntToStr(LResponse.StatusCode));
      CheckEquals('401 then retry: two requests', '2', IntToStr(LAPI.Count));
      LToken2 := LClient.GetAccessToken;
      Check('401 then retry: token renewed', (LToken2 <> LToken1) and (LAPI.Bearer(1) = LToken2),
        LToken1 + ' / ' + LToken2);
      CheckEquals('401 then retry: one token request', IntToStr(LTokens + 1), IntToStr(GIdP.TokenCount));
      Check('401 then retry: session kept', LClient.IsAuthenticated);

      // The body is sent again from its start
      LAPI.Reset;
      LAPI.Refuse(LToken2);
      LResponse := LHTTP.Post(LAPI.URL('/api'), JSON_BODY, 'application/json');
      CheckEquals('POST retry: 200', '200', IntToStr(LResponse.StatusCode));
      Check('POST retry: same body twice', (LAPI.Count = 2) and (LAPI.Body(0) = JSON_BODY) and
        (LAPI.Body(1) = LAPI.Body(0)), LAPI.Body(0));
      LToken3 := LClient.GetAccessToken;

      // A second 401 is returned: one retry only
      LAPI.Reset;
      LAPI.SetRefuseAll(True);
      LTokens := GIdP.TokenCount;
      LResponse := LHTTP.Get(LAPI.URL('/api'));
      CheckEquals('always 401: returned', '401', IntToStr(LResponse.StatusCode));
      CheckEquals('always 401: two requests', '2', IntToStr(LAPI.Count));
      CheckEquals('always 401: one renewal', IntToStr(LTokens + 1), IntToStr(GIdP.TokenCount));
      LAPI.Reset;
      LAPI.SetRefuseAll(True);
      LHTTP.RetryOnUnauthorized := False;
      LResponse := LHTTP.Get(LAPI.URL('/api'));
      Check('RetryOnUnauthorized False: one request, 401',
        (LAPI.Count = 1) and (LResponse.StatusCode = 401), IntToStr(LAPI.Count));
      LHTTP.RetryOnUnauthorized := True;

      // A redirect is not followed: the bearer stays on the host that got it
      LAPI.Reset;
      LResponse := LHTTP.Get(LAPI.URL('/redirect'));
      Check('302 returned, not followed', (LResponse.StatusCode = 302) and (LAPI.Count = 1),
        IntToStr(LResponse.StatusCode) + ' / ' + IntToStr(LAPI.Count));
      // Also when HTTPClient is set to follow redirects after the constructor
      LAPI.Reset;
      LHTTP.HTTPClient.HandleRedirects := True;
      LResponse := LHTTP.Get(LAPI.URL('/redirect'));
      Check('HandleRedirects set later: 302 returned, not followed', (LResponse.StatusCode = 302) and
        (LAPI.Count = 1), IntToStr(LResponse.StatusCode) + ' / ' + IntToStr(LAPI.Count));

      // An Authorization in HTTPClient.CustomHeaders is replaced by the bearer: one header
      LAPI.Reset;
      LHTTP.HTTPClient.CustomHeaders['Authorization'] := 'Basic dXNlcjpwYXNz';
      LResponse := LHTTP.Get(LAPI.URL('/api'));
      CheckEquals('CustomHeaders Authorization: 200', '200', IntToStr(LResponse.StatusCode));
      CheckEquals('CustomHeaders Authorization: one header, the bearer', LClient.GetAccessToken, LAPI.Bearer(0));
      FreeAndNil(LHTTP);
      LHTTP := TIAM4DAuthorizedHTTPClient.Create(LClient);

      // Requests refused before sending anything
      LAPI.Reset;
      LClass := ProcRaisedClass(procedure
        begin
          LHTTP.Get(LAPI.URL('/api'), [TNetHeader.Create('authorization', 'Bearer other')]);
        end);
      Check('Authorization in AHeaders: EArgumentException', LClass = EArgumentException);
      LClass := ProcRaisedClass(procedure
        begin
          LHTTP.Get('http://api.example.com/data');
        end);
      Check('bearer over plain HTTP to another host refused',
        Assigned(LClass) and LClass.InheritsFrom(EIAM4DInvalidConfigurationException));
      LClass := ProcRaisedClass(procedure
        begin
          LHTTP.Get('ftp://127.0.0.1/data');
        end);
      Check('not HTTP(S): EArgumentException', LClass = EArgumentException);
      CheckEquals('refused requests: nothing sent', '0', IntToStr(LAPI.Count));
    finally
      LHTTP.Free;
    end;

    // InvalidateAccessToken leaves another token alone
    LTokens := GIdP.TokenCount;
    LToken3 := LClient.GetAccessToken;
    LClient.InvalidateAccessToken('at-not-the-current-one');
    LClient.InvalidateAccessToken('');
    Check('InvalidateAccessToken of another token: same token, no renewal',
      (LClient.GetAccessToken = LToken3) and (GIdP.TokenCount = LTokens));
    LClient.InvalidateAccessToken(LToken3);
    Check('InvalidateAccessToken of the current token: renewed once',
      (LClient.GetAccessToken <> LToken3) and (GIdP.TokenCount = LTokens + 1) and LClient.IsAuthenticated);

    // Concurrent 401s to the same token: one renewal, every request retried with the new token
    LAPI.Reset;
    LToken3 := LClient.GetAccessToken;
    LAPI.Refuse(LToken3);
    LAPI.SetDelay(50);
    LTokens := GIdP.TokenCount;
    SetLength(LTasks, THREADS);
    SetLength(LStatus, THREADS);
    for I := 0 to THREADS - 1 do
      LTasks[I] := StartAuthorizedGet(LClient, LAPI.URL('/api'), LStatus, I);
    LOK := 0;
    for I := 0 to THREADS - 1 do
    begin
      LTasks[I].WaitFor;
      LTasks[I].Free;
      if LStatus[I] = 200 then
        Inc(LOK);
    end;
    CheckEquals('concurrent 401s: every request 200', IntToStr(THREADS), IntToStr(LOK));
    CheckEquals('concurrent 401s: one renewal', IntToStr(LTokens + 1), IntToStr(GIdP.TokenCount));
    LClient := nil;
  finally
    LAPI.Free;
  end;
end;

/// <summary>A TCP port nobody listens on (bound and released at once)</summary>
function FreePort: Integer;
var
  LServer: TIdHTTPServer;
begin
  LServer := TIdHTTPServer.Create(nil);
  try
    LServer.Bindings.Clear;
    with LServer.Bindings.Add do
    begin
      IP := '127.0.0.1';
      Port := 0;
    end;
    LServer.Active := True;
    Result := LServer.Bindings[0].Port;
    LServer.Active := False;
  finally
    LServer.Free;
  end;
end;

procedure TestCallbackPort;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LPort: Integer;
begin
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LPort := FreePort;
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithCallbackPort(LPort)
    .Build;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('login on the fixed port completes', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
  GBrowser.WaitIdle;
  CheckEquals('redirect_uri on the configured port', Format('http://localhost:%d/oauth2callback', [LPort]),
    ParamValue(GIdP.LastAuth, 'redirect_uri'));
  LOp := nil;
  LClient := nil;
end;

procedure TestLoopbackRedirectHost;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LPort: Integer;
  LRaised: Boolean;
begin
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LPort := FreePort;
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithCallbackPort(LPort)
    .WithLoopbackRedirectHost(lrhLoopbackIP)
    .Build;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('login with the loopback IP redirect completes', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
  GBrowser.WaitIdle;
  CheckEquals('redirect_uri on 127.0.0.1', Format('http://127.0.0.1:%d/oauth2callback', [LPort]),
    ParamValue(GIdP.LastAuth, 'redirect_uri'));
  CheckEquals('the token request repeats it', Format('http://127.0.0.1:%d/oauth2callback', [LPort]),
    ParamValue(GIdP.LastToken, 'redirect_uri'));
  LOp := nil;
  LClient := nil;

  LRaised := False;
  try
    TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
      .WithLoopbackRedirectHost(lrhLoopbackIP);
  except
    on EInvalidOpException do
      LRaised := True;
  end;
  Check('password grant: loopback redirect host refused', LRaised);
end;

// The local callback server on its own: one set of page texts per answer, a failed Create
procedure TestCallbackServerDirect;
var
  LServer: IIAM4DHttpCallbackServer;
  LNew: TIAM4DCallbackPageTexts;
  LMessages: TStringList;
  LHTTP: THTTPClient;
  LResponse: IHTTPResponse;
  LBody, LError: string;
  LPort: Integer;
begin
  // A6: an empty redirect path raises its own error, not an access violation of the destructor
  LError := '';
  try
    TIAM4DIndyHttpCallbackServer.Create(FreePort, ' ');
  except
    on E: Exception do
      LError := E.ClassName + ': ' + E.Message;
  end;
  Check('empty redirect path: EIAM4DServerCallbackException', LError.StartsWith('EIAM4DServerCallbackException'),
    LError);

  // A5: the handler replaces the texts while the answer is built; the answer keeps the texts it started with
  LNew := TIAM4DCallbackPageTexts.CreateDefault;
  LNew.PageTitleIamCallback := 'NEW title';
  LNew.AuthSuccessHeading := 'NEW heading';
  LNew.AuthSuccessBody := 'NEW body';
  LNew.AppListeningHeading := 'NEW listening';
  LNew.AppListeningBody := 'NEW listening body';
  LPort := FreePort;
  LMessages := TStringList.Create;
  LHTTP := THTTPClient.Create;
  try
    LServer := TIAM4DIndyHttpCallbackServer.Create(LPort, '/cb');
    LServer.SetCallbackHandler(
      procedure(AType: TIAM4DCallbackResponseType; AValue: string)
      begin
        TMonitor.Enter(LMessages);
        try
          LMessages.Add(AValue);
        finally
          TMonitor.Exit(LMessages);
        end;
        LServer.PageTexts := LNew;
      end);
    LServer.Start;
    try
      LResponse := LHTTP.Get(Format('http://127.0.0.1:%d/cb?code=c&state=s', [LPort]));
      LBody := LResponse.ContentAsString(TEncoding.UTF8);
      Check('texts replaced by the handler: accepted page with the texts of before', (LResponse.StatusCode = 200) and
        LBody.Contains('<title>Return to the application</title>') and not LBody.Contains('NEW'), LBody);

      LServer.PageTexts := TIAM4DCallbackPageTexts.CreateDefault;
      LResponse := LHTTP.Get(Format('http://127.0.0.1:%d/', [LPort]));
      LBody := LResponse.ContentAsString(TEncoding.UTF8);
      Check('texts replaced by the handler: page and message of the handler from one set',
        (LResponse.StatusCode = 200) and not LBody.Contains('NEW') and (LMessages.Count = 2) and
        LBody.Contains(LMessages[1]), LBody + ' / ' + LMessages.Text);
      Check('the next answer has the new texts', LHTTP.Get(Format('http://127.0.0.1:%d/', [LPort]))
        .ContentAsString(TEncoding.UTF8).Contains('NEW listening'));
    finally
      // Stop drops the handler, which holds LServer
      LServer.Stop;
      LServer := nil;
    end;
  finally
    LHTTP.Free;
    LMessages.Free;
  end;
end;

procedure TestAppActivation;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LMode: TIAM4DAppActivation;
  {$IFDEF MSWINDOWS}
  LWindow: HWND;
  LError: string;
  {$ENDIF}
begin
  // Without a visible window of the process, or with one: it never raises
  for LMode := Low(TIAM4DAppActivation) to High(TIAM4DAppActivation) do
    TIAM4DPlatformUtils.ActivateApplication(LMode);
  {$IFDEF MSWINDOWS}
  LWindow := CreateWindowEx(0, 'STATIC', 'IAM4D activation test', WS_OVERLAPPEDWINDOW or WS_VISIBLE,
    0, 0, 200, 100, 0, 0, HInstance, nil);
  try
    Check('test window created', LWindow <> 0);
    LError := '';
    for LMode := Low(TIAM4DAppActivation) to High(TIAM4DAppActivation) do
      try
        TIAM4DPlatformUtils.ActivateApplication(LMode);
      except
        on E: Exception do
          LError := LError + Format('mode %d: %s %s; ', [Ord(LMode), E.ClassName, E.Message]);
      end;
    Check('activation with a window: every mode returns without raising', LError = '', LError);
  finally
    if LWindow <> 0 then
      DestroyWindow(LWindow);
  end;
  {$ENDIF}

  // The login with the local server completes with each mode
  for LMode := Low(TIAM4DAppActivation) to High(TIAM4DAppActivation) do
  begin
    GIdP.Reset;
    GBrowser.Reset(bmFollow);
    LClient := TIAM4DClientConfigBuilder.New
      .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
      .WithAppActivation(LMode)
      .Build;
    LProbe := TLoginProbe.Create;
    LOp := StartLogin(LClient, LProbe);
    Check(Format('login with app activation %d completes', [Ord(LMode)]),
      LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
    GBrowser.WaitIdle;
    LOp := nil;
    LClient := nil;
  end;
end;

procedure TestKeycloakAction;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LBase, LError: string;
  LParams: TParams;
begin
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithKeycloakAction(IAM4D_KC_ACTION_UPDATE_PASSWORD)
    .WithScopes(['openid', 'profile'])
    .Build;
  CheckEquals('no status before a login', '', LClient.KeycloakActionStatus);
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('login with kc_action completes', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
  GBrowser.WaitIdle;
  CheckEquals('kc_action in the login URL (kept by the later With* calls)', IAM4D_KC_ACTION_UPDATE_PASSWORD,
    ParamValue(GIdP.LastAuth, 'kc_action'));
  Check('kc_action once', ParamCount(GIdP.LastAuth, 'kc_action') = 1);
  CheckEquals('kc_action_status success', IAM4D_KC_ACTION_STATUS_SUCCESS, LClient.KeycloakActionStatus);

  // Cancelled on the Keycloak page: the login succeeds anyway, only the status tells
  GIdP.SetActionStatus(IAM4D_KC_ACTION_STATUS_CANCELLED);
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('login with the action cancelled completes', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
  GBrowser.WaitIdle;
  CheckEquals('kc_action_status cancelled', IAM4D_KC_ACTION_STATUS_CANCELLED, LClient.KeycloakActionStatus);

  // A login cancelled by the user before the callback leaves no status of the previous one
  GBrowser.Reset(bmIgnore);
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  CheckEquals('status cleared when a flow starts', '', LClient.KeycloakActionStatus);
  LOp.Cancel;
  Check('login cancelled', LProbe.WaitDone and IsCancelledOnce(LProbe), LProbe.Outcome);
  CheckEquals('no status after a cancelled flow', '', LClient.KeycloakActionStatus);

  // Without kc_action: nothing sent, no status
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('login without kc_action completes', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
  GBrowser.WaitIdle;
  Check('no kc_action by default', ParamCount(GIdP.LastAuth, 'kc_action') = 0, ParamNames(GIdP.LastAuth));
  CheckEquals('no status without kc_action', '', LClient.KeycloakActionStatus);

  // External callback: GenerateAuthURL carries kc_action too
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithExternalCallback(EXTERNAL_CALLBACK)
    .WithKeycloakAction(IAM4D_KC_ACTION_UPDATE_PASSWORD)
    .Build;
  LClient.InitializeAuthorizationFlow;
  Check('external URL parses', ParseURL(LClient.GenerateAuthURL, LBase, LParams, LError), LError);
  CheckEquals('kc_action in GenerateAuthURL', IAM4D_KC_ACTION_UPDATE_PASSWORD, ParamValue(LParams, 'kc_action'));
  LOp := nil;
  LClient := nil;
end;

procedure TestBuilderPassword;
var
  LBuilder: IIAM4DClientConfigBuilder;
  LConfig: TIAM4DClientConfig;

  function Raises(const AProc: TProc): Boolean;
  begin
    Result := False;
    try
      AProc();
    except
      on E: EInvalidOpException do
        Result := True;
    end;
  end;

begin
  LBuilder := TIAM4DClientConfigBuilder.New
    .ForPassword('https://idp.invalid', REALM, CLIENT_ID, PWD_CLIENT_SECRET)
    .WithScopes(['openid', 'profile'])
    .WithConnectionTimeout(1234)
    .WithResponseTimeout(5678)
    .WithAllowSelfSignedSSL
    .WithTokenExpiryBuffer(7);
  LConfig := LBuilder.Config;
  Check('grant type stays gtPassword', LConfig.GrantType = gtPassword);
  CheckEquals('client secret kept', PWD_CLIENT_SECRET, LConfig.ClientSecret);
  Check('scopes applied', Length(LConfig.Scopes) = 2);
  Check('timeouts applied', (LConfig.ConnectionTimeout = 1234) and (LConfig.ResponseTimeout = 5678));
  Check('SSL mode applied', LConfig.SSLValidationMode = svmAllowSelfSigned);
  Check('expiry buffer applied', LConfig.TokenExpiryBufferSeconds = 7);
  Check('WithPrompt refused', Raises(procedure begin LBuilder.WithPrompt('login') end));
  Check('WithMaxAge refused', Raises(procedure begin LBuilder.WithMaxAge(0) end));
  Check('WithCallbackPort refused', Raises(procedure begin LBuilder.WithCallbackPort(8080) end));
  Check('WithAppActivation refused', Raises(procedure begin LBuilder.WithAppActivation(aaFlash) end));
  Check('WithIdentityProvider refused', Raises(procedure begin LBuilder.WithIdentityProvider('x') end));
  Check('WithKeycloakAction refused', Raises(procedure begin LBuilder.WithKeycloakAction('UPDATE_PASSWORD') end));

  // Authorization Code: prompt, max_age and port survive the other With* calls
  LConfig := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('https://idp.invalid', REALM, CLIENT_ID, PWD_CLIENT_SECRET)
    .WithPrompt(IAM4D_PROMPT_LOGIN)
    .WithMaxAge(60)
    .WithCallbackPort(8765)
    .WithAppActivation(aaFlash)
    .WithConnectionTimeout(1000)
    .WithResponseTimeout(2000)
    .WithIdentityProvider('spid')
    .Config;
  Check('authorization code keeps prompt, max_age, port, secret and hint',
    (LConfig.Prompt = IAM4D_PROMPT_LOGIN) and (LConfig.MaxAge = 60) and (LConfig.CallbackPort = 8765) and
    (LConfig.ClientSecret = PWD_CLIENT_SECRET) and (LConfig.IdpHint = 'spid') and (LConfig.ResponseTimeout = 2000));
  Check('app activation survives the other With* calls', LConfig.AppActivation = aaFlash);
  Check('app activation default: none', TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('https://idp.invalid', REALM, CLIENT_ID).Config.AppActivation = aaNone);
  Check('max_age default: not sent', TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('https://idp.invalid', REALM, CLIENT_ID).Config.MaxAge = IAM4D_MAX_AGE_NONE);
end;

/// <summary>Class of the exception raised by AProc (nil: none), with its message</summary>
function RaisedClass(const AProc: TProc; out AMessage: string; out ADescription: string): TClass;
begin
  Result := nil;
  AMessage := '';
  ADescription := '';
  try
    AProc();
  except
    on E: Exception do
    begin
      Result := E.ClassType;
      AMessage := E.Message;
      if (E is EIAM4DException) and EIAM4DException(E).Context.ContainsKey('error_description') then
        ADescription := EIAM4DException(E).Context['error_description'];
    end;
  end;
end;

procedure TestRefreshErrors;
var
  LClient: IIAM4DClient;
  LClass: TClass;
  LMessage, LDescription, LToken: string;
begin
  // Keycloak refuses the refresh token: the session is over
  GIdP.Reset(tmShortLived);
  LClient := NewPasswordClient;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetBehavior(tmRefreshRefused);
  LClass := RaisedClass(procedure begin LClient.GetAccessToken end, LMessage, LDescription);
  Check('refused refresh: EIAM4DRefreshTokenExpiredException', LClass = EIAM4DRefreshTokenExpiredException,
    LMessage);
  CheckEquals('refused refresh: Keycloak''s reason in the context', 'Session not active', LDescription);
  Check('refused refresh: tokens cleared', not LClient.IsAuthenticated);

  // Keycloak failing (500): the tokens stay
  GIdP.Reset(tmShortLived);
  LClient := NewPasswordClient;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetBehavior(tmRefreshServerError);
  LClass := RaisedClass(procedure begin LClient.GetAccessToken end, LMessage, LDescription);
  Check('server error on refresh: an EIAM4DException, not RefreshTokenExpired', Assigned(LClass) and
    LClass.InheritsFrom(EIAM4DException) and not LClass.InheritsFrom(EIAM4DRefreshTokenExpiredException), LMessage);
  Check('server error on refresh: still authenticated', LClient.IsAuthenticated);
  GIdP.SetBehavior(tmShortLived);
  LToken := LClient.GetAccessToken;
  Check('server error on refresh: the next call refreshes', LToken.StartsWith('at-refresh_token-'), LToken);

  // Network error (response timeout): the tokens stay
  GIdP.Reset(tmShortLived);
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithConnectionTimeout(2000).WithResponseTimeout(400).Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetBehavior(tmShortLived, 1500);
  LClass := RaisedClass(procedure begin LClient.GetAccessToken end, LMessage, LDescription);
  Check('timeout on refresh: EIAM4DNetworkTimeoutException', LClass = EIAM4DNetworkTimeoutException, LMessage);
  Check('timeout on refresh: still authenticated', LClient.IsAuthenticated);
  // The delayed answer of the fake identity provider must not overlap the next request
  GIdP.TokenResponded.WaitFor(5000);
  GIdP.SetBehavior(tmShortLived);
  LToken := LClient.GetAccessToken;
  Check('timeout on refresh: the next call refreshes', LToken.StartsWith('at-refresh_token-'), LToken);

  // No refresh_token in the refresh response (RFC 6749 6): the one of the login is kept
  GIdP.Reset(tmShortLived);
  LClient := NewPasswordClient;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetBehavior(tmRefreshNoRotation);
  LToken := LClient.GetAccessToken;
  Check('refresh without rotation: refreshed', LToken.StartsWith('at-refresh_token-'), LToken);
  LClass := RaisedClass(procedure begin LToken := LClient.GetAccessToken end, LMessage, LDescription);
  Check('refresh without rotation: the next refresh uses the kept refresh token', (LClass = nil) and
    LToken.StartsWith('at-refresh_token-'), LMessage + LToken);
  Check('refresh without rotation: still authenticated', LClient.IsAuthenticated);
  LClient := nil;
end;

procedure TestLogoutErrors;
var
  LClient: IIAM4DClient;
  LClass: TClass;
  LMessage, LDescription, LName, LSent: string;
  LMode: TTokenMode;
begin
  // Refresh token refused at logout (already ended, revoked): nothing to end, no error
  GIdP.Reset;
  LClient := NewPasswordClient;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetBehavior(tmTokens, 0, lmInvalidGrant);
  LClass := RaisedClass(procedure begin LClient.Logout end, LMessage, LDescription);
  Check('logout refused (invalid_grant): no exception', LClass = nil, LMessage);
  Check('logout refused: one request', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  Check('logout refused: not authenticated', not LClient.IsAuthenticated);

  // Keycloak failing: the error is raised, the tokens go anyway
  GIdP.Reset;
  LClient := NewPasswordClient;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetBehavior(tmTokens, 0, lmServerError);
  LClass := RaisedClass(procedure begin LClient.Logout end, LMessage, LDescription);
  Check('logout with a server error: EIAM4DException', Assigned(LClass) and LClass.InheritsFrom(EIAM4DException),
    LMessage);
  Check('logout with a server error: tokens cleared anyway', not LClient.IsAuthenticated);
  GIdP.SetBehavior(tmTokens);
  LClient.Logout;
  Check('logout again: no request (no tokens)', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));

  // Refresh token stale for the client (refresh_expires_in 1, past half its lifetime) but alive on
  // Keycloak, or shorter than twice the expiry buffer (refresh_expires_in 60): the session is ended
  // all the same (a refused one is the invalid_grant case above)
  for LMode in [tmRefreshShortLived, tmRefreshWithinBuffer] do
  begin
    LName := IfThen(LMode = tmRefreshShortLived, 'refresh_expires_in 1', 'refresh_expires_in 60');
    GIdP.Reset(LMode);
    LClient := NewPasswordClient;
    LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    if LMode = tmRefreshShortLived then
    begin
      Sleep(600);
      Check(LName + ': stale for the client after half its lifetime', not LClient.IsAuthenticated);
    end
    else
      Check(LName + ': authenticated (buffer at most half the lifetime)', LClient.IsAuthenticated);
    LClass := RaisedClass(procedure begin LClient.Logout end, LMessage, LDescription);
    LSent := ParamValue(GIdP.LastLogout, 'refresh_token');
    Check(LName + ': logout without exception', LClass = nil, LMessage);
    Check(LName + ': one logout request with the refresh token of the login',
      (GIdP.LogoutCount = 1) and LSent.StartsWith('rt-password-'), IntToStr(GIdP.LogoutCount) + ' ' + LSent);
    Check(LName + ': not authenticated', not LClient.IsAuthenticated);
    LClient := nil;
  end;
end;

procedure TestScopesAfterLogout;
var
  LClient: IIAM4DClient;

  function Scope: string;
  begin
    Result := ' ' + ParamValue(GIdP.LastToken, 'scope') + ' ';
  end;

begin
  GIdP.Reset;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithScopes(['openid', 'profile', 'roles-ris']).Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('first login: configured scopes', Scope.Contains(' profile ') and Scope.Contains(' roles-ris '), Scope);
  LClient.Logout;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('login after logout: configured scopes kept', Scope.Contains(' profile ') and Scope.Contains(' roles-ris ') and
    Scope.Contains(' openid '), Scope);
  LClient := nil;
end;

procedure TestPasswordLoginAgain;
var
  LClient: IIAM4DClient;
  LFirst, LSecond: string;
begin
  GIdP.Reset;
  LClient := NewPasswordClient;
  LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LSecond := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('second login: the first session is ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  CheckEquals('second login: refresh token of the first session', 'rt-' + LFirst.Substring(3),
    ParamValue(GIdP.LastLogout, 'refresh_token'));
  CheckEquals('second login: tokens of the second one', LSecond, LClient.GetAccessToken);

  // Ending the previous session fails: the new login counts anyway
  GIdP.SetBehavior(tmTokens, 0, lmServerError);
  LSecond := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('previous session not ended (500): the login succeeds', LSecond.StartsWith('at-password-') and
    LClient.IsAuthenticated, LSecond);

  // A failed login ends nothing
  GIdP.SetBehavior(tmTokens);
  PasswordLoginError(LClient, PWD_USER, 'wrong', LFirst);
  Check('failed login: the session is not ended', (GIdP.LogoutCount = 2) and LClient.IsAuthenticated,
    IntToStr(GIdP.LogoutCount));
  LClient := nil;

  // Refresh token of the session replaced stale for the client (past half its lifetime) but alive
  // on Keycloak: ended
  GIdP.Reset(tmRefreshShortLived);
  LClient := NewPasswordClient;
  LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Sleep(600);
  Check('refresh_expires_in 1: stale for the client', not LClient.IsAuthenticated);
  LSecond := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('refresh_expires_in 1, second login: the first session is ended', GIdP.LogoutCount = 1,
    IntToStr(GIdP.LogoutCount));
  CheckEquals('refresh_expires_in 1, second login: refresh token of the first session', 'rt-' + LFirst.Substring(3),
    ParamValue(GIdP.LastLogout, 'refresh_token'));
  LClient := nil;
end;

procedure TestShortRefreshToken;
var
  LClient: IIAM4DClient;
  LFirst, LToken: string;
begin
  // Refresh token of 60 s, shorter than twice the expiry buffer (120 s): valid for its first half
  GIdP.Reset(tmRefreshWithinBuffer);
  LClient := NewPasswordClient;
  LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('refresh_expires_in 60: authenticated after the login', LClient.IsAuthenticated);
  // Access token refused (401): renewed with that refresh token, no new login
  LClient.InvalidateAccessToken(LFirst);
  LToken := LClient.GetAccessToken;
  Check('refresh_expires_in 60: GetAccessToken refreshes', LToken.StartsWith('at-refresh_token-') and
    (ParamValue(GIdP.LastToken, 'refresh_token') = 'rt-' + LFirst.Substring(3)), LToken);
  LClient := nil;
end;

procedure TestBuilderNoInheritedState;
var
  LConfig: TIAM4DClientConfig;
begin
  LConfig := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('https://a.invalid', REALM, CLIENT_ID)
    .WithIdentityProvider('spid')
    .WithAcrValues(['gold'])
    .ForAuthorizationCode('https://b.invalid', REALM, CLIENT_ID)
    .WithScopes(['openid'])
    .Config;
  Check('a second ForAuthorizationCode does not inherit the identity provider', LConfig.IdpHint = '', LConfig.IdpHint);
  Check('a second ForAuthorizationCode does not inherit the ACR values', Length(LConfig.AcrValues) = 0);

  LConfig := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('https://a.invalid', REALM, CLIENT_ID)
    .WithIdentityProvider('spid')
    .ForPassword('https://b.invalid', REALM, CLIENT_ID)
    .WithConnectionTimeout(1000)
    .WithResponseTimeout(2000)
    .Config;
  Check('ForPassword after an identity provider: no hint', LConfig.IdpHint = '', LConfig.IdpHint);

  LConfig := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('https://a.invalid', REALM, CLIENT_ID)
    .WithAcrValues(['gold', 'silver'])
    .WithIdentityProvider(' cie ')
    .WithConnectionTimeout(1000)
    .WithResponseTimeout(2000)
    .Config;
  Check('ACR values and identity provider kept by later With* calls', (Length(LConfig.AcrValues) = 2) and
    (LConfig.AcrValues[1] = 'silver') and (LConfig.IdpHint = 'cie'));
end;

procedure TestDiscoveryCache;
var
  LClient: IIAM4DClient;
  LCount: Integer;
  LFailed: Boolean;
begin
  GIdP.Reset;
  TIAM4DDiscoveryCache.Clear;
  LCount := GIdP.DiscoveryCount;
  LClient := NewPasswordClient;
  LClient := NewPasswordClient;
  LClient := NewLocalClient;
  Check('three clients of the realm: one discovery request', GIdP.DiscoveryCount = LCount + 1,
    IntToStr(GIdP.DiscoveryCount - LCount));
  CheckEquals('cached endpoints work', 'at-password-',
    NewPasswordClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD).Substring(0, 12));

  // Pinned public keys: always the client's own request, and nothing stored
{$IFDEF LINUX}
  // Not supported on Linux (see TestCertificatePinning): a discovery of its own keeps the counts below
  TIAM4DDiscoveryCache.Clear;
  NewPasswordClient;
{$ELSE}
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithPinnedPublicKeys([StringOfChar('a', 64)]).Build;
{$ENDIF}
  Check('pinned keys: own discovery request', GIdP.DiscoveryCount = LCount + 2, IntToStr(GIdP.DiscoveryCount - LCount));

  // Another SSL validation mode: another entry
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithAllowSelfSignedSSL.Build;
  Check('other SSL mode: own entry', GIdP.DiscoveryCount = LCount + 3, IntToStr(GIdP.DiscoveryCount - LCount));

  // A failed discovery is not stored
  LCount := TIAM4DDiscoveryCache.Count;
  LFailed := False;
  try
    TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, 'missing', CLIENT_ID).Build;
  except
    LFailed := True;
  end;
  Check('unknown realm: Build fails, nothing stored', LFailed and (TIAM4DDiscoveryCache.Count = LCount),
    IntToStr(TIAM4DDiscoveryCache.Count));

  // Disabled, then expired
  LCount := GIdP.DiscoveryCount;
  TIAM4DDiscoveryCache.Enabled := False;
  try
    LClient := NewPasswordClient;
    LClient := NewPasswordClient;
    Check('disabled: a request per client', GIdP.DiscoveryCount = LCount + 2, IntToStr(GIdP.DiscoveryCount - LCount));
  finally
    TIAM4DDiscoveryCache.Enabled := True;
  end;
  TIAM4DDiscoveryCache.TimeToLiveSeconds := 1;
  try
    LClient := NewPasswordClient;
    LCount := GIdP.DiscoveryCount;
    // Well past the TTL of 1 s: a slow machine does not turn the expiry into a cache hit
    Sleep(1600);
    LClient := NewPasswordClient;
    Check('expired entry: fetched again', GIdP.DiscoveryCount = LCount + 1, IntToStr(GIdP.DiscoveryCount - LCount));
  finally
    TIAM4DDiscoveryCache.TimeToLiveSeconds := TIAM4DDiscoveryCache.DEFAULT_TIME_TO_LIVE_SECONDS;
  end;
  LClient := nil;
end;

function TestCertificate(const APublicKey: string; AExpired: Boolean = False): TCertificate;
begin
  Result := Default(TCertificate);
  Result.Subject := 'CN=idp.example.com';
  Result.Start := Now - 1;
  if AExpired then
    Result.Expiry := Now - 0.5
  else
    Result.Expiry := Now + 1;
  Result.PublicKey := APublicKey;
end;

/// <summary>
/// The HTTP calls of one client run in parallel (pool of HTTP clients, no lock held during the request)
/// </summary>
procedure TestHTTPClientConcurrency;
const
  DELAY_MS = 700;
var
  LClient: IIAM4DClient;
  LThreads: array[0..1] of TThread;
  LErrors, LTokensBefore, LMaxInFlight, I: Integer;
  LStart, LElapsed: UInt64;
begin
  GIdP.Reset;
  LClient := NewPasswordClient;
  // Discovery and the first pooled client
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetBehavior(tmTokens, DELAY_MS);
  LTokensBefore := GIdP.TokenCount;
  LErrors := 0;
  LStart := TThread.GetTickCount64;
  for I := Low(LThreads) to High(LThreads) do
  begin
    LThreads[I] := TThread.CreateAnonymousThread(
      procedure
      begin
        try
          LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
        except
          AtomicIncrement(LErrors);
        end;
      end);
    LThreads[I].FreeOnTerminate := False;
    LThreads[I].Start;
  end;
  for I := Low(LThreads) to High(LThreads) do
  begin
    LThreads[I].WaitFor;
    LThreads[I].Free;
  end;
  LElapsed := TThread.GetTickCount64 - LStart;
  // Before SetBehavior, which resets it
  LMaxInFlight := GIdP.MaxTokensInFlight;
  GIdP.SetBehavior(tmTokens);

  Check('concurrent logins succeed', LErrors = 0, Format('%d errors', [LErrors]));
  Check('two token requests', GIdP.TokenCount - LTokensBefore = 2,
    Format('%d', [GIdP.TokenCount - LTokensBefore]));
  // Measured by the identity provider, not by the clock: serialized they would never be two at once
  Check('the two requests overlap (served at the same time)', LMaxInFlight = 2,
    Format('%d at most, %d ms', [LMaxInFlight, LElapsed]));

  // A new configuration while the pool holds clients: the next call uses the new one
  LClient.ConfigureAsync(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).GetConfig)
    .Run.WaitForCompletion(WAIT_MS);
  Check('works after a new configuration', LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD).StartsWith('at-password-'));
end;

// Certificate valid from AStartMinutes to AExpiryMinutes from now, in UTC as THTTPClient reports it
function UTCCertificate(AStartMinutes, AExpiryMinutes: Integer): TCertificate;
begin
  Result := Default(TCertificate);
  Result.Subject := 'CN=idp.example.com';
  Result.Start := TDateTime.NowUTC + AStartMinutes / MinsPerDay;
  Result.Expiry := TDateTime.NowUTC + AExpiryMinutes / MinsPerDay;
end;

procedure TestCertificatePinning;
const
  // RSA modulus in uppercase hex, as THTTPClient reports it on Windows and Android
  SERVER_KEY = 'C3A1F00D5EEDBEEF0123456789ABCDEF';
  OTHER_KEY = 'D4B2E11E6FFECFF01234567890ABCDEF';
var
  LValidator, LSelfSigned: IIAM4DSSLCertificateValidator;
  LPin: string;
{$IFDEF LINUX}
  LRaised: Boolean;
{$ELSE}
  LClient: IIAM4DClient;
  LHTTP: THTTPClient;
{$ENDIF}
begin
  LValidator := TIAM4DSSLCertificateValidator.Create;
  // CalculatePublicKeyHash returns uppercase hex; the pins are compared in any case
  LPin := TIAM4DSSLCertificateValidator.CalculatePublicKeyHash(SERVER_KEY);

  Check('strict, no pins: system verdict accepted', LValidator.ValidateCertificate(TestCertificate(OTHER_KEY), True));
  Check('strict, no pins: system verdict refused', not LValidator.ValidateCertificate(TestCertificate(SERVER_KEY), False));
{$IFDEF ANDROID}
  // Android: the RTL ignores a refused chain without a callback, so a strict client always has one
  Check('strict, no pins: callback needed on Android',
    TIAM4DHTTPClientSSLHelper.IsCallbackNeeded(svmStrict, LValidator));
{$ELSE}
  Check('strict, no pins: no callback needed',
    not TIAM4DHTTPClientSSLHelper.IsCallbackNeeded(svmStrict, LValidator));
{$ENDIF}
  Check('self-signed: callback needed', TIAM4DHTTPClientSSLHelper.IsCallbackNeeded(svmAllowSelfSigned, LValidator));

  // Self-signed mode checks the validity dates only, against the UTC clock: windows of minutes
  // around now tell it from the local clock in every time zone but UTC
  LSelfSigned := TIAM4DSSLCertificateValidator.Create;
  LSelfSigned.SetValidationMode(svmAllowSelfSigned);
  Check('self-signed: certificate valid now (UTC) accepted',
    LSelfSigned.ValidateCertificate(UTCCertificate(-2, 2), False));
  Check('self-signed: certificate expired two minutes ago (UTC) refused',
    not LSelfSigned.ValidateCertificate(UTCCertificate(-600, -2), False));
  Check('self-signed: certificate valid in two minutes (UTC) refused',
    not LSelfSigned.ValidateCertificate(UTCCertificate(2, 600), False));

{$IFDEF LINUX}
  LRaised := False;
  try
    LValidator.AddPinnedPublicKeys([LPin]);
  except
    on ENotSupportedException do
      LRaised := True;
  end;
  Check('Linux: pinning refused', LRaised and not LValidator.HasPinnedPublicKeys);
{$ELSE}
  LValidator.AddPinnedPublicKeys([LPin]);
  Check('pin added (uppercase hash)', LValidator.HasPinnedPublicKeys);
  Check('strict with pins: callback needed', TIAM4DHTTPClientSSLHelper.IsCallbackNeeded(svmStrict, LValidator));

  Check('strict: pinned key accepted', LValidator.ValidateCertificate(TestCertificate(SERVER_KEY), True));
  Check('strict: other key refused although the system accepts it',
    not LValidator.ValidateCertificate(TestCertificate(OTHER_KEY), True));
  Check('strict: pinned key refused when the system refuses it',
    not LValidator.ValidateCertificate(TestCertificate(SERVER_KEY), False));
  Check('strict: no public key reported (not RSA) refused, no exception',
    not LValidator.ValidateCertificate(TestCertificate(''), True));

  LValidator.SetValidationMode(svmAllowSelfSigned);
  Check('self-signed: pinned key accepted without the system', LValidator.ValidateCertificate(TestCertificate(SERVER_KEY), False));
  Check('self-signed: other key refused', not LValidator.ValidateCertificate(TestCertificate(OTHER_KEY), False));
  Check('self-signed: expired certificate refused', not LValidator.ValidateCertificate(TestCertificate(SERVER_KEY, True), False));

  LValidator.SetValidationMode(svmStrict);
  LValidator.ClearPinnedPublicKeys;
  Check('pins cleared: system verdict again', LValidator.ValidateCertificate(TestCertificate(OTHER_KEY), True) and
    not LValidator.HasPinnedPublicKeys);

  // A strict client calls the validator only when it has pins
  GIdP.Reset;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).Build;
  LHTTP := LClient.CreateHTTPClient;
  try
    Check('strict client without pins: platform validation only',
      {$IFDEF ANDROID}Assigned{$ELSE}not Assigned{$ENDIF}(LHTTP.OnValidateServerCertificate));
  finally
    LHTTP.Free;
  end;
  LClient.AddPinnedPublicKeys([LPin]);
  LHTTP := LClient.CreateHTTPClient;
  try
    Check('strict client with pins: validator called', Assigned(LHTTP.OnValidateServerCertificate));
  finally
    LHTTP.Free;
  end;
  CheckEquals('pinned client still works over HTTP', 'at-password-',
    LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD).Substring(0, 12));
  LClient.ClearPinnedPublicKeys;
  LHTTP := LClient.CreateHTTPClient;
  try
    Check('pins cleared: platform validation only',
      {$IFDEF ANDROID}Assigned{$ELSE}not Assigned{$ENDIF}(LHTTP.OnValidateServerCertificate));
  finally
    LHTTP.Free;
  end;
  LClient := nil;
{$ENDIF}
end;

type
  /// <summary>
  /// A validator of the caller (not a TIAM4DSSLCertificateValidator): accepts any certificate in
  /// svmAllowSelfSigned, the system verdict in svmStrict
  /// </summary>
  TCustomModeValidator = class(TInterfacedObject, IIAM4DSSLCertificateValidator)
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

procedure TCustomModeValidator.SetValidationMode(AMode: TIAM4DSSLValidationMode);
begin
  FMode := AMode;
end;

function TCustomModeValidator.GetValidationMode: TIAM4DSSLValidationMode;
begin
  Result := FMode;
end;

procedure TCustomModeValidator.AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
begin
end;

procedure TCustomModeValidator.ClearPinnedPublicKeys;
begin
end;

function TCustomModeValidator.HasPinnedPublicKeys: Boolean;
begin
  Result := False;
end;

function TCustomModeValidator.ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
begin
  Result := (FMode = svmAllowSelfSigned) or ASystemAccepted;
end;

/// <summary>
/// A validator of the caller cannot validate in a given mode: a strict client refuses the
/// certificate while its owner has switched it to svmAllowSelfSigned
/// </summary>
procedure TestCustomValidatorOtherMode;
var
  LValidator: IIAM4DSSLCertificateValidator;
  LHelper: TIAM4DHTTPClientSSLHelper;
  LAccepted: Boolean;
begin
  LValidator := TCustomModeValidator.Create;
  LHelper := TIAM4DHTTPClientSSLHelper.Create(LValidator);
  try
    LAccepted := True;
    LHelper.HandlerFor(svmStrict)(nil, nil, TestCertificate(''), LAccepted);
    Check('custom validator in the mode of the client: its verdict', LAccepted);
    LValidator.SetValidationMode(svmAllowSelfSigned);
    LAccepted := False;
    LHelper.HandlerFor(svmStrict)(nil, nil, TestCertificate(''), LAccepted);
    Check('custom validator switched to self-signed, strict client: refused', not LAccepted);
    LAccepted := False;
    LHelper.HandlerFor(svmAllowSelfSigned)(nil, nil, TestCertificate(''), LAccepted);
    Check('custom validator switched to self-signed, self-signed client: its verdict', LAccepted);
  finally
    LHelper.Free;
  end;
end;

/// <summary>
/// An HTTP client checks certificates in the SSL mode it was created for, also after the shared
/// validator changed mode (a new configuration while its requests run)
/// </summary>
procedure TestCallbackKeepsClientMode;
const
  SERVER_KEY = 'C3A1F00D5EEDBEEF0123456789ABCDEF';
var
  LValidator: IIAM4DSSLCertificateValidator;
  LHelper: TIAM4DHTTPClientSSLHelper;
  LAccepted: Boolean;
{$IFNDEF LINUX}
  LClient: IIAM4DClient;
  LHTTP: THTTPClient;
{$ENDIF}
begin
  LValidator := TIAM4DSSLCertificateValidator.Create;
  LHelper := TIAM4DHTTPClientSSLHelper.Create(LValidator);
  try
    LValidator.SetValidationMode(svmAllowSelfSigned);
    LAccepted := False;
    LHelper.HandlerFor(svmStrict)(nil, nil, TestCertificate(SERVER_KEY), LAccepted);
    Check('strict handler, validator now self-signed: a certificate the system refuses stays refused',
      not LAccepted);
    LAccepted := False;
    LHelper.HandlerFor(svmAllowSelfSigned)(nil, nil, TestCertificate(SERVER_KEY), LAccepted);
    Check('self-signed handler: valid dates accepted without the system', LAccepted);
    LValidator.SetValidationMode(svmStrict);
    LAccepted := False;
    LHelper.HandlerFor(svmAllowSelfSigned)(nil, nil, TestCertificate(SERVER_KEY), LAccepted);
    Check('self-signed handler, validator now strict: still self-signed', LAccepted);
  finally
    LHelper.Free;
  end;

{$IFNDEF LINUX}
  // The client of a strict configuration with pins (so with a callback), then a configuration in
  // svmAllowSelfSigned: the shared validator changes mode, the client created before does not
  GIdP.Reset;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).Build;
  LClient.AddPinnedPublicKeys([TIAM4DSSLCertificateValidator.CalculatePublicKeyHash(SERVER_KEY)]);
  LHTTP := LClient.CreateHTTPClient;
  try
    Check('strict client with pins: callback installed', Assigned(LHTTP.OnValidateServerCertificate));
    (LClient as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
      CLIENT_ID).WithAllowSelfSignedSSL.Config);
    LAccepted := False;
    LHTTP.OnValidateServerCertificate(LHTTP, nil, TestCertificate(SERVER_KEY), LAccepted);
    Check('strict client after a self-signed configuration: refused certificate stays refused', not LAccepted);
  finally
    LHTTP.Free;
  end;
  LClient := nil;
{$ENDIF}
end;

procedure TestReleaseDuringAsync;
var
  LClient: IIAM4DClient;
  LOp: IAsyncOperation<string>;
  LStart: UInt64;
  LReleaseMs: UInt64;
  LToken: string;
begin
  GIdP.Reset(tmTokens, amCode, SLOW_TOKEN_MS);
  LClient := NewPasswordClient;
  LOp := LClient.AuthenticatePasswordAsync(PWD_USER, PWD_PASSWORD).Run;
  Check('token endpoint reached', GIdP.TokenRequested.WaitFor(WAIT_MS) = wrSignaled);
  // The task holds a reference: releasing the last one of the caller frees nothing in use
  LStart := TThread.GetTickCount64;
  LClient := nil;
  LReleaseMs := TThread.GetTickCount64 - LStart;
  Check('release does not wait for the request', LReleaseMs < SLOW_TOKEN_MS div 2, IntToStr(LReleaseMs) + ' ms');
  try
    LToken := LOp.WaitForResult(WAIT_MS);
  except
    on E: Exception do
      LToken := E.ClassName + ': ' + E.Message;
  end;
  Check('operation completes with the token', LToken.StartsWith('at-password-'), LToken);
  LOp := nil;
end;

type
  /// <summary>Keeps its lines on Clear while Hold: what SecureZeroStrings left in them can be read</summary>
  TKeepingStringList = class(TStringList)
  public
    Hold: Boolean;
    ClearCalls: Integer;
    procedure Clear; override;
  end;

procedure TKeepingStringList.Clear;
begin
  Inc(ClearCalls);
  if not Hold then
    inherited;
end;

procedure TestSecureZeroStrings;
var
  LList: TStringList;
  LKeeping: TKeepingStringList;
  LShared, LLine: string;
  LPasswordLength: Integer;
begin
  LList := TStringList.Create;
  try
    LList.AddPair('client_id', CLIENT_ID);
    LList.AddPair('password', PWD_PASSWORD);
    LShared := LList[0];
    SecureZeroStrings(LList);
    Check('list cleared', LList.Count = 0);
    CheckEquals('a line shared with another variable is not overwritten', 'client_id=' + CLIENT_ID, LShared);
  finally
    LList.Free;
  end;

  // The memory of a line held by the list alone is zeroed before Clear
  LKeeping := TKeepingStringList.Create;
  try
    LKeeping.Hold := True;
    LKeeping.AddPair('client_id', CLIENT_ID);
    LKeeping.AddPair('password', PWD_PASSWORD);
    LPasswordLength := Length('password=' + PWD_PASSWORD);
    LShared := LKeeping[0];
    SecureZeroStrings(LKeeping);
    LLine := LKeeping[1];
    Check('Clear called', LKeeping.ClearCalls = 1);
    CheckEquals('the line held by the list alone is zeroed', StringOfChar(#0, LPasswordLength), LLine);
    CheckEquals('the shared line keeps its value', 'client_id=' + CLIENT_ID, LKeeping[0]);
    LLine := '';
    LKeeping.Hold := False;
  finally
    LKeeping.Free;
  end;
end;

procedure StartWatchdog;
begin
  GWatchdogStop := TEvent.Create(nil, True, False, '');
  GWatchdog := TThread.CreateAnonymousThread(
    procedure
    begin
      while GWatchdogStop.WaitFor(250) = wrTimeout do
      begin
        if (GDeadline <> 0) and (TThread.GetTickCount64 > GDeadline) then
        begin
          Writeln('  FAIL  hang in "', GCurrentTest, '"');
          Flush(Output);
          {$IFDEF MSWINDOWS}
          ExitProcess(98);
          {$ELSE}
          _exit(98);
          {$ENDIF}
        end;
      end;
    end);
  GWatchdog.FreeOnTerminate := False;
  GWatchdog.Start;
end;

procedure StopWatchdog;
begin
  GWatchdogStop.SetEvent;
  GWatchdog.WaitFor;
  FreeAndNil(GWatchdog);
  FreeAndNil(GWatchdogStop);
end;

// ---------------------------------------------------------------------------
// App redirect (private-use URI scheme, mobile apps)
// ---------------------------------------------------------------------------

function RaisesClass(const AProc: TProc; AClass: ExceptClass): Boolean;
begin
  Result := False;
  try
    AProc();
  except
    on E: Exception do
      Result := E.InheritsFrom(AClass);
  end;
end;

function IsValidAppRedirect(const AURI: string): Boolean;
var
  LError: string;
begin
  Result := TIAM4DAppRedirectCallbackHandler.IsValidRedirectURI(AURI, LError);
end;

procedure TestAppRedirectValidation;
var
  LURIs: TArray<string>;
  LURI, LError: string;
  LClient: IIAM4DClient;
begin
  LURIs := ['it.iam4d.identitybrokering:/oauth2callback', 'com.example.app:/cb', 'com.example.app://cb',
    'a.b:/x', 'com.example.app:/', 'com.example-app+x.y2:/cb'];
  for LURI in LURIs do
    Check('valid: ' + LURI, IsValidAppRedirect(LURI));

  LURIs := ['', '   ', 'http://localhost/cb', 'https://app.example.com/cb', 'com.example.app:/cb?x=1',
    'com.example.app:/cb#f', 'noscheme', ':/cb', 'myapp:/cb', 'Com.Example.App:/cb', 'com..example:/cb',
    '.com.example:/cb', 'com.example.:/cb', 'com.example.app:cb', '1com.example:/cb', 'com.exa mple:/cb',
    'com.example_x.app:/cb'];
  for LURI in LURIs do
    Check('invalid: "' + LURI + '"', not IsValidAppRedirect(LURI));

  Check('http: the message points to WithExternalCallback',
    (not TIAM4DAppRedirectCallbackHandler.IsValidRedirectURI('http://localhost/cb', LError)) and
    LError.Contains('WithExternalCallback'), LError);
  Check('no dot: the message says reverse domain name',
    (not TIAM4DAppRedirectCallbackHandler.IsValidRedirectURI('myapp:/cb', LError)) and
    LError.Contains('reverse domain'), LError);

  Check('builder, password grant: EInvalidOpException',
    RaisesClass(
      procedure
      begin
        TIAM4DClientConfigBuilder.New.ForPassword('https://idp.invalid', REALM, CLIENT_ID)
          .WithAppRedirect(APP_REDIRECT);
      end, EInvalidOpException));
  Check('builder, http URI: EArgumentException',
    RaisesClass(
      procedure
      begin
        TIAM4DClientConfigBuilder.New.ForAuthorizationCode('https://idp.invalid', REALM, CLIENT_ID)
          .WithAppRedirect('http://localhost/cb');
      end, EArgumentException));
  Check('builder, empty URI: EArgumentException',
    RaisesClass(
      procedure
      begin
        TIAM4DClientConfigBuilder.New.ForAuthorizationCode('https://idp.invalid', REALM, CLIENT_ID)
          .WithAppRedirect('');
      end, EArgumentException));
  Check('handler, invalid URI: EIAM4DCallbackHandlerException',
    RaisesClass(
      procedure
      begin
        TIAM4DAppRedirectCallbackHandler.Create('http://localhost/cb');
      end, EIAM4DCallbackHandlerException));

  LClient := NewAppClient;
  Check('builder, valid URI: client built', Assigned(LClient));
  LClient := nil;
  Check('cbmExternal: StartAuthorizationFlowAsync still raises',
    RaisesClass(
      procedure
      var
        LExternal: IIAM4DClient;
      begin
        LExternal := NewExternalClient;
        LExternal.StartAuthorizationFlowAsync('');
      end, EIAM4DException));
end;

procedure TestAppRedirectParser;
var
  LResult: TIAM4DOAuth2CallbackResult;
  LURL, LMessage: string;
begin
  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback(
    'it.iam4d.test:/oauth2callback?code=a%2Bb%2Fc%3D&state=s%20t');
  CheckEquals('scheme:/path: code decoded', 'a+b/c=', LResult.Code);
  CheckEquals('scheme:/path: state decoded', 's t', LResult.State);
  Check('scheme:/path: success', LResult.IsSuccess);

  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback(
    'it.iam4d.test:/oauth2callback?error=access_denied&error_description=No%20way%20%26%20out&state=s1');
  CheckEquals('error', 'access_denied', LResult.Error);
  CheckEquals('error_description decoded', 'No way & out', LResult.ErrorDescription);
  CheckEquals('error: state', 's1', LResult.State);
  Check('error: IsError', LResult.IsError);

  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback('it.iam4d.test:/oauth2callback?code=c1&state=s1#frag');
  Check('fragment ends the query', (LResult.Code = 'c1') and (LResult.State = 's1'), LResult.State);

  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback('it.iam4d.test:/oauth2callback#code=c1&state=s1');
  Check('parameters in the fragment are not read', (LResult.Code = '') and (LResult.State = ''));

  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback(
    'it.iam4d.test:/oauth2callback?code=c1&state=s1&session_state=zz&iss=https%3A%2F%2Fidp.example.com');
  Check('session_state and iss do not disturb', (LResult.Code = 'c1') and (LResult.State = 's1'));

  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback(
    'it.iam4d.test:/oauth2callback?code=c1&state=s1&kc_action_status=success');
  CheckEquals('kc_action_status', 'success', LResult.KeycloakActionStatus);

  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback('it.iam4d.test:/oauth2callback');
  Check('no query', (LResult.Code = '') and (LResult.State = '') and (not LResult.IsError));

  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback('it.iam4d.test://oauth2callback?code=c1&state=s1');
  Check('scheme://path', (LResult.Code = 'c1') and (LResult.State = 's1'));

  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback('http://localhost:18080/oauth2callback?code=c1&state=s1');
  Check('http unchanged', (LResult.Code = 'c1') and (LResult.State = 's1'));

  for LURL in ['', 'garbage', '/cb?code=c1&state=s1', '1bad:/x?code=c1', 'http://host:abc/cb?code=c1'] do
    Check('malformed URL "' + LURL + '": EIAM4DOAuth2CallbackException',
      RaisesClass(
        procedure
        begin
          TIAM4DOAuth2URLParser.ParseOAuth2Callback(LURL);
        end, EIAM4DOAuth2CallbackException));

  // The message never holds the URL: it carries the authorization code
  for LURL in ['/cb?code=SECRET-CODE&state=s1', 'http://host:abc/cb?code=SECRET-CODE&state=s1',
    'it.iam4d.test:/cb?code=SECRET-CODE&state=%zz'] do
  begin
    LMessage := '';
    try
      TIAM4DOAuth2URLParser.ParseOAuth2Callback(LURL);
    except
      on E: EIAM4DOAuth2CallbackException do
        LMessage := E.Message;
    end;
    Check('malformed URL "' + LURL + '": message without the URL',
      (LMessage <> '') and not LMessage.Contains('SECRET-CODE'), LMessage);
  end;

  // Malformed percent-encoding: the error of the decoder, and no list left allocated (leak report at exit)
  Check('query with %zz: EConvertError', RaisesClass(
    procedure
    begin
      TIAM4DOAuth2URLParser.ParseQueryString('a=1&b=%zz').Free;
    end, EConvertError));
  // scheme:/path: the raw query reaches the decoder (TURI encodes the % of an http URL again)
  CheckEquals('http callback with %zz: kept as text', '%zz', TIAM4DOAuth2URLParser.ParseOAuth2Callback(
    'http://localhost:18080/oauth2callback?code=%zz&state=s1').Code);
  Check('callback with %zz: EIAM4DOAuth2CallbackException', RaisesClass(
    procedure
    begin
      TIAM4DOAuth2URLParser.ParseOAuth2Callback('it.iam4d.test:/oauth2callback?code=%zz&state=s1');
    end, EIAM4DOAuth2CallbackException));
end;

procedure TestAppRedirectLogin;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LAuth, LToken: TParams;
  LLocation, LCode: string;
  LHandled: Boolean;
begin
  GIdP.Reset;
  GBrowser.Reset(bmAppRedirect);
  LClient := NewAppClient;
  LProbe := TLoginProbe.Create;
  // The redirect is held: the login must be waiting for it, not done
  GBrowser.HoldRedirects;
  LOp := StartLogin(LClient, LProbe);
  Check('login waits for the redirect', WaitUntil(
    function: Boolean
    begin
      Result := TIAM4DAppRedirect.IsWaiting;
    end) and not LProbe.WaitDone(200));
  GBrowser.ReleaseRedirects;
  Check('completes', LProbe.WaitDone);
  GBrowser.WaitIdle;
  LCode := GIdP.LastCode;
  Check('OnSuccess and OnFinally once', (LProbe.Successes = 1) and (LProbe.Errors = 0) and
    (LProbe.Finallies = 1), LProbe.Outcome);
  CheckEquals('access token of the exchanged code', 'at-' + LCode, LProbe.Token);
  Check('authenticated', LClient.IsAuthenticated);
  Check('operation completed', LOp.State = TAsyncOperationState.Completed);

  LAuth := GIdP.LastAuth;
  CheckEquals('redirect_uri is the app URI', APP_REDIRECT, ParamValue(LAuth, 'redirect_uri'));
  CheckEquals('code_challenge_method', 'S256', ParamValue(LAuth, 'code_challenge_method'));
  Check('state: 32 hex digits', IsHexString(ParamValue(LAuth, 'state'), 32), ParamValue(LAuth, 'state'));
  LToken := GIdP.LastToken;
  Check('one token request', GIdP.TokenCount = 1, IntToStr(GIdP.TokenCount));
  CheckEquals('token redirect_uri equals the authorization one', APP_REDIRECT, ParamValue(LToken, 'redirect_uri'));
  CheckEquals('code', LCode, ParamValue(LToken, 'code'));
  CheckEquals('S256(code_verifier) = code_challenge', ParamValue(LAuth, 'code_challenge'),
    S256(ParamValue(LToken, 'code_verifier')));

  GBrowser.LastRedirect(LLocation, LHandled);
  Check('the redirect reached the app and was taken', LHandled and LLocation.StartsWith(APP_REDIRECT + '?code='),
    LLocation);
  Check('no login waits afterwards', not TIAM4DAppRedirect.IsWaiting);
  Check('replay of the redirect is not taken', not TIAM4DAppRedirect.HandleURL(LLocation));
  Sleep(200);
  Check('replay: no second token request', GIdP.TokenCount = 1, IntToStr(GIdP.TokenCount));
  Check('replay: settled once', (LProbe.Successes = 1) and (LProbe.Finallies = 1), LProbe.Outcome);
  LOp := nil;
  LClient := nil;
end;

procedure TestAppRedirectConcurrent;
const
  DELIVERIES = 4;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LLocation: string;
  LTaken: Integer;
  LGate: TEvent;
  LThreads: array[0..DELIVERIES - 1] of TThread;
  I: Integer;
begin
  GIdP.Reset(tmTokens, amCode, SLOW_TOKEN_MS);
  GBrowser.Reset(bmIgnore);
  LClient := NewAppClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  LLocation := FetchRedirect(GBrowser.LastURL);
  LTaken := 0;
  LGate := TEvent.Create;
  try
    for I := 0 to DELIVERIES - 1 do
    begin
      LThreads[I] := TThread.CreateAnonymousThread(
        procedure
        begin
          LGate.WaitFor(WAIT_MS);
          if TIAM4DAppRedirect.HandleURL(LLocation) then
            TInterlocked.Increment(LTaken);
        end);
      LThreads[I].FreeOnTerminate := False;
      LThreads[I].Start;
    end;
    LGate.SetEvent;
    for I := 0 to DELIVERIES - 1 do
    begin
      LThreads[I].WaitFor;
      LThreads[I].Free;
    end;
  finally
    LGate.Free;
  end;
  Check('concurrent deliveries: taken once', LTaken = 1, IntToStr(LTaken));
  Check('completes', LProbe.WaitDone and (LProbe.Successes = 1) and (LProbe.Finallies = 1), LProbe.Outcome);
  Check('one token request', GIdP.TokenCount = 1, IntToStr(GIdP.TokenCount));
  LOp := nil;
  LClient := nil;
end;

procedure TestAppRedirectAccessDenied;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
begin
  GIdP.Reset(tmTokens, amAccessDenied);
  GBrowser.Reset(bmAppRedirect);
  LClient := NewAppClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('ends', LProbe.WaitDone);
  GBrowser.WaitIdle;
  Sleep(100);
  Check('OnError and OnFinally once', (LProbe.Errors = 1) and (LProbe.Successes = 0) and
    (LProbe.Finallies = 1), LProbe.Outcome);
  Check('EIAM4DOAuth2CallbackException', LProbe.ErrorClass = EIAM4DOAuth2CallbackException, LProbe.ErrorText);
  CheckEquals('Context error', 'access_denied', LProbe.ErrorContext('error'));
  CheckEquals('Context error_description', ERROR_DESCRIPTION, LProbe.ErrorContext('error_description'));
  Check('operation faulted', LOp.State = TAsyncOperationState.Faulted);
  Check('not authenticated', not LClient.IsAuthenticated);
  Check('no token request', GIdP.TokenCount = 0);
  Check('no login waits afterwards', not TIAM4DAppRedirect.IsWaiting);
  LOp := nil;
  LClient := nil;
end;

procedure TestAppRedirectForged;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LReal, LBase, LError, LState, LZeros: string;
  LSent: TParams;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewAppClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('a login waits', TIAM4DAppRedirect.IsWaiting);
  Check('authorization URL parses', ParseURL(GBrowser.LastURL, LBase, LSent, LError), LError);
  LState := ParamValue(LSent, 'state');
  LReal := FetchRedirect(GBrowser.LastURL);
  Check('the identity provider redirects to the app URI', LReal.StartsWith(APP_REDIRECT + '?code='), LReal);
  LZeros := StringOfChar('0', 32);

  Check('code with another state', not TIAM4DAppRedirect.HandleURL(APP_REDIRECT + '?code=x&state=' + LZeros));
  Check('error with another state',
    not TIAM4DAppRedirect.HandleURL(APP_REDIRECT + '?error=access_denied&state=' + LZeros));
  Check('error without state', not TIAM4DAppRedirect.HandleURL(APP_REDIRECT + '?error=access_denied'));
  Check('code without state', not TIAM4DAppRedirect.HandleURL(APP_REDIRECT + '?code=x'));
  Check('state too long', not TIAM4DAppRedirect.HandleURL(APP_REDIRECT + '?code=x&state=' + StringOfChar('a', 300)));
  Check('another scheme with the state of the flow',
    not TIAM4DAppRedirect.HandleURL('it.other.app:/oauth2callback?code=x&state=' + LState));
  Check('another path with the state of the flow',
    not TIAM4DAppRedirect.HandleURL('it.iam4d.test:/other?code=x&state=' + LState));
  Check('http URL with the state of the flow',
    not TIAM4DAppRedirect.HandleURL('http://localhost/oauth2callback?code=x&state=' + LState));
  Check('malformed', not TIAM4DAppRedirect.HandleURL('garbage'));
  Check('empty', not TIAM4DAppRedirect.HandleURL(''));

  Check('the login keeps waiting', (not LProbe.WaitDone(500)) and TIAM4DAppRedirect.IsWaiting, LProbe.Outcome);
  Check('no token request', GIdP.TokenCount = 0);

  Check('the real redirect is taken', TIAM4DAppRedirect.HandleURL(LReal));
  Check('then it completes', LProbe.WaitDone and (LProbe.Successes = 1) and (LProbe.Errors = 0) and
    (LProbe.Finallies = 1), LProbe.Outcome);
  Check('authenticated', LClient.IsAuthenticated);
  LOp := nil;
  LClient := nil;
end;

procedure TestAppRedirectCancel;
var
  LClient: IIAM4DClient;
  LProbe, LSecond: ILoginProbe;
  LOp, LOp2: IAsyncOperation<string>;
  LLate: string;
begin
  // Cancel on the operation
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewAppClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  LLate := FetchRedirect(GBrowser.LastURL);
  Check('Cancel: a login waits', TIAM4DAppRedirect.IsWaiting);
  LOp.Cancel;
  Check('Cancel: ends', LProbe.WaitDone(5000));
  Sleep(100);
  Check('Cancel: OnFinally once, no OnSuccess/OnError', IsCancelledOnce(LProbe), LProbe.Outcome);
  Check('Cancel: operation cancelled', LOp.State = TAsyncOperationState.Cancelled);
  Check('Cancel: no login waits', not TIAM4DAppRedirect.IsWaiting);
  Check('Cancel: a late redirect is not taken', not TIAM4DAppRedirect.HandleURL(LLate));
  Sleep(200);
  Check('Cancel: no token request, not authenticated', (GIdP.TokenCount = 0) and (not LClient.IsAuthenticated));
  Check('Cancel: still cancelled once', IsCancelledOnce(LProbe), LProbe.Outcome);
  LOp := nil;
  LClient := nil;

  // CancelAuthorizationFlow
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewAppClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  LClient.CancelAuthorizationFlow;
  Check('CancelAuthorizationFlow: ends', LProbe.WaitDone(5000));
  Sleep(100);
  Check('CancelAuthorizationFlow: cancelled once', IsCancelledOnce(LProbe), LProbe.Outcome);
  Check('CancelAuthorizationFlow: no login waits', not TIAM4DAppRedirect.IsWaiting);
  LOp := nil;
  LClient := nil;

  // Client released while waiting
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewAppClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  LClient := nil;
  Check('released: ends', LProbe.WaitDone(5000));
  Sleep(100);
  Check('released: cancelled once', IsCancelledOnce(LProbe), LProbe.Outcome);
  Check('released: no login waits', not TIAM4DAppRedirect.IsWaiting);
  LOp := nil;

  // A second login cancels the first one
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewAppClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  GBrowser.Reset(bmAppRedirect);
  LSecond := TLoginProbe.Create;
  LOp2 := StartLogin(LClient, LSecond);
  Check('second login: first ends', LProbe.WaitDone(5000));
  Check('second login: second completes', LSecond.WaitDone);
  GBrowser.WaitIdle;
  Sleep(100);
  Check('second login: first cancelled once', IsCancelledOnce(LProbe), LProbe.Outcome);
  Check('second login: second succeeds once', (LSecond.Successes = 1) and (LSecond.Finallies = 1) and
    (LSecond.Errors = 0), LSecond.Outcome);
  Check('second login: authenticated', LClient.IsAuthenticated);
  LOp := nil;
  LOp2 := nil;
  LClient := nil;
end;

procedure TestAppRedirectNoLogin;
begin
  Check('no login: IsWaiting is False', not TIAM4DAppRedirect.IsWaiting);
  Check('no login: the redirect is not taken',
    not TIAM4DAppRedirect.HandleURL(APP_REDIRECT + '?code=x&state=' + StringOfChar('a', 32)));
  Check('no login: still not waiting', not TIAM4DAppRedirect.IsWaiting);
end;

procedure TestAppRedirectTwoClients;
var
  LClient1, LClient2: IIAM4DClient;
  LProbe1, LProbe2: ILoginProbe;
  LOp1, LOp2: IAsyncOperation<string>;
  LLocation1, LLocation2: string;
begin
  // Same redirect URI: the state tells the logins apart
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient1 := NewAppClient;
  LProbe1 := TLoginProbe.Create;
  LOp1 := StartLogin(LClient1, LProbe1);
  LLocation1 := FetchRedirect(GBrowser.LastURL);
  LClient2 := NewAppClient;
  LProbe2 := TLoginProbe.Create;
  LOp2 := StartLogin(LClient2, LProbe2);
  LLocation2 := FetchRedirect(GBrowser.LastURL);
  Check('two redirects', LLocation1 <> LLocation2);

  Check('redirect of the second client is taken', TIAM4DAppRedirect.HandleURL(LLocation2));
  Check('second completes', LProbe2.WaitDone and (LProbe2.Successes = 1), LProbe2.Outcome);
  Check('first keeps waiting', (not LProbe1.WaitDone(300)) and TIAM4DAppRedirect.IsWaiting, LProbe1.Outcome);
  Check('only the second is authenticated', LClient2.IsAuthenticated and (not LClient1.IsAuthenticated));

  Check('redirect of the first client is taken', TIAM4DAppRedirect.HandleURL(LLocation1));
  Check('first completes', LProbe1.WaitDone and (LProbe1.Successes = 1), LProbe1.Outcome);
  Check('each client got its own tokens', LProbe1.Token <> LProbe2.Token);
  Check('no login waits afterwards', not TIAM4DAppRedirect.IsWaiting);
  LOp1 := nil;
  LOp2 := nil;
  LClient1 := nil;
  LClient2 := nil;
end;

// ---------------------------------------------------------------------------
// id_token validation
// ---------------------------------------------------------------------------

/// <summary>
/// True if AProc raises EIAM4DSecurityValidationException with an error code (ecTokenInvalid, or the one of
/// the JWT validator such as ecJWTExpired) and a message
/// containing AMessagePart and not the token (a JWT part starts with "eyJ")
/// </summary>
function IDTokenRefused(const AProc: TProc; const AMessagePart: string; out AMessage: string): Boolean;
begin
  Result := False;
  AMessage := 'no exception';
  try
    AProc();
  except
    on E: EIAM4DSecurityValidationException do
    begin
      AMessage := Format('%s (code %d): %s', [E.ClassName, Ord(E.ErrorCode), E.Message]);
      Result := (E.ErrorCode <> ecUnknown) and E.Message.Contains(AMessagePart) and
        not E.Message.Contains('eyJ');
    end;
    on E: Exception do
      AMessage := E.ClassName + ': ' + E.Message;
  end;
end;

/// <summary>
/// Login through the local callback server with the id_tokens of AFault. AMessagePart empty: the
/// login succeeds; otherwise it fails with EIAM4DSecurityValidationException (ErrorCode ACode)
/// </summary>
procedure CheckIDTokenLogin(const AName: string; AFault: TIDTokenFault; const AMessagePart: string;
  ACode: TIAM4DErrorCode = ecTokenInvalid);
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
begin
  GIdP.Reset;
  GIdP.SetIDTokenFault(AFault);
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check(AName + ': ends', LProbe.WaitDone);
  GBrowser.WaitIdle;
  Sleep(100);
  if AMessagePart = '' then
  begin
    Check(AName + ': OnSuccess and OnFinally once', (LProbe.Successes = 1) and (LProbe.Errors = 0) and
      (LProbe.Finallies = 1), LProbe.Outcome);
    Check(AName + ': authenticated', LClient.IsAuthenticated);
  end
  else
  begin
    Check(AName + ': OnError and OnFinally once', (LProbe.Errors = 1) and (LProbe.Successes = 0) and
      (LProbe.Finallies = 1), LProbe.Outcome);
    Check(AName + ': EIAM4DSecurityValidationException, error code ' + IntToStr(Ord(ACode)),
      Assigned(LProbe.ErrorClass) and LProbe.ErrorClass.InheritsFrom(EIAM4DSecurityValidationException) and
      (LProbe.ErrorCode = ACode), IntToStr(Ord(LProbe.ErrorCode)) + ' ' + LProbe.ErrorText);
    Check(AName + ': reason in the message', LProbe.ErrorText.Contains(AMessagePart), LProbe.ErrorText);
    Check(AName + ': token not in the message', not LProbe.ErrorText.Contains('eyJ'), LProbe.ErrorText);
    Check(AName + ': operation faulted', LOp.State = TAsyncOperationState.Faulted);
    Check(AName + ': one token request', GIdP.TokenCount = 1, IntToStr(GIdP.TokenCount));
    Check(AName + ': tokens discarded', not LClient.IsAuthenticated);
    Check(AName + ': the session of the refused tokens is ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
    CheckEquals(AName + ': logout of its refresh token', 'rt-' + GIdP.LastCode,
      ParamValue(GIdP.LastLogout, 'refresh_token'));
    CheckStopped(AName + ': callback server stopped', PortOfURL(LastRedirectURI));
  end;
  LOp := nil;
  LClient := nil;
end;

procedure TestIDTokenLogin;
begin
  CheckIDTokenLogin('RS256, one audience', ifNone, '');
  CheckIDTokenLogin('several audiences with azp', ifMultiAudWithAzp, '');
  CheckIDTokenLogin('altered signature', ifBadSignature, 'signature verification failed', ecJWTSignatureInvalid);
  CheckIDTokenLogin('unknown kid', ifUnknownKid, 'kid "unknown-kid"', ecJWKSKeyNotFound);
  CheckIDTokenLogin('alg none', ifAlgNone, 'alg=none');
  CheckIDTokenLogin('other issuer', ifWrongIssuer, 'Invalid issuer', ecJWTIssuerMismatch);
  CheckIDTokenLogin('audience without the client', ifWrongAudience, 'Invalid audience', ecJWTAudienceMismatch);
  CheckIDTokenLogin('several audiences without azp', ifMultiAudNoAzp, 'Authorized party (azp) is required');
  CheckIDTokenLogin('azp of another client', ifWrongAzp, 'authorized party (azp) is not the client');
  CheckIDTokenLogin('expired', ifExpired, 'Token expired', ecJWTExpired);
  CheckIDTokenLogin('iat in the future', ifIatInFuture, 'iat claim is in the future');
  CheckIDTokenLogin('iat a day ago, exp valid', ifIatTooOld, 'Token is too old');
  CheckIDTokenLogin('access token as id_token (typ Bearer)', ifAccessTokenTyp, 'is not the expected token type');
  CheckIDTokenLogin('nonce of another login', ifOtherNonce, 'Nonce mismatch', ecNonceValidationFailed);
  CheckIDTokenLogin('no nonce', ifNoNonce, 'Missing nonce', ecNonceValidationFailed);
  // at_hash of the access token of the response: checked when present (OpenID Connect Core 3.1.3.8)
  CheckIDTokenLogin('at_hash of another access token', ifWrongAtHash, 'at_hash is not the hash',
    ecAccessTokenHashMismatch);
  CheckIDTokenLogin('at_hash not a string', ifAtHashNotString, 'at_hash is not a string');
  CheckIDTokenLogin('no at_hash', ifNoAtHash, '');
end;

procedure TestIDTokenKeys;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LDiscovery, LJWKS, I: Integer;

  procedure LoginWith(const AClient: IIAM4DClient; const AName: string);
  begin
    LProbe := TLoginProbe.Create;
    LOp := StartLogin(AClient, LProbe);
    Check(AName + ' completes', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
    GBrowser.WaitIdle;
  end;

begin
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  // Keys fetched by earlier tests forgotten: the first login downloads them
  TIAM4DSharedJWKSProviders.Clear;
  LClient := NewLocalClient;
  LDiscovery := GIdP.DiscoveryCount;
  LJWKS := GIdP.JWKSCount;
  for I := 1 to 2 do
    LoginWith(LClient, Format('login %d', [I]));
  Check('keys from the jwks_uri of the discovery, fetched once for two logins', GIdP.JWKSCount = LJWKS + 1,
    IntToStr(GIdP.JWKSCount - LJWKS));
  Check('no second discovery request for the keys', GIdP.DiscoveryCount = LDiscovery,
    IntToStr(GIdP.DiscoveryCount - LDiscovery));

  // A client per login (uniGUI, DLL): the keys of the process, no download per client
  LJWKS := GIdP.JWKSCount;
  for I := 1 to 3 do
  begin
    LClient := NewLocalClient;
    LoginWith(LClient, Format('new client %d', [I]));
  end;
  Check('a new client per login: keys shared in the process, no JWKS request', GIdP.JWKSCount = LJWKS,
    IntToStr(GIdP.JWKSCount - LJWKS));
  Check('one shared provider for one HTTP configuration', TIAM4DSharedJWKSProviders.Count = 1,
    IntToStr(TIAM4DSharedJWKSProviders.Count));

  // Disabled: every client its own provider, its first id_token downloads the keys
  TIAM4DSharedJWKSProviders.Enabled := False;
  try
    LJWKS := GIdP.JWKSCount;
    LClient := NewLocalClient;
    LoginWith(LClient, 'sharing disabled');
    Check('sharing disabled: the client downloads the keys', GIdP.JWKSCount = LJWKS + 1,
      IntToStr(GIdP.JWKSCount - LJWKS));
    Check('sharing disabled: no shared provider', TIAM4DSharedJWKSProviders.Count = 0,
      IntToStr(TIAM4DSharedJWKSProviders.Count));
  finally
    TIAM4DSharedJWKSProviders.Enabled := True;
  end;
  LOp := nil;
  LClient := nil;
end;

procedure TestIDTokenExternalAndPassword;
var
  LClient: IIAM4DClient;
  LHTTP: THTTPClient;
  LLocation, LBase, LError, LMessage, LFirst: string;
  LParams: TParams;
begin
  // External callback: CompleteAuthorizationFlow validates the id_token too
  GIdP.Reset;
  GIdP.SetIDTokenFault(ifBadSignature);
  LClient := NewExternalClient;
  LClient.InitializeAuthorizationFlow;
  LHTTP := THTTPClient.Create;
  try
    LHTTP.HandleRedirects := False;
    LLocation := LHTTP.Get(LClient.GenerateAuthURL).HeaderValue['Location'];
  finally
    LHTTP.Free;
  end;
  Check('external: callback URL parses', ParseURL(LLocation, LBase, LParams, LError), LError);
  Check('external: altered signature refused',
    IDTokenRefused(
      procedure
      begin
        LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state'));
      end, 'signature verification failed', LMessage), LMessage);
  Check('external: tokens discarded', not LClient.IsAuthenticated);
  Check('external: the session of the refused tokens is ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  CheckEquals('external: logout of its refresh token', 'rt-' + ParamValue(LParams, 'code'),
    ParamValue(GIdP.LastLogout, 'refresh_token'));

  // Password grant: refused id_token, no session
  GIdP.Reset;
  GIdP.SetIDTokenFault(ifWrongIssuer);
  LClient := NewPasswordClient;
  Check('password: other issuer refused',
    IDTokenRefused(
      procedure
      begin
        LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
      end, 'Invalid issuer', LMessage), LMessage);
  Check('password: not authenticated', not LClient.IsAuthenticated);
  Check('password: the session of the refused tokens is ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  GIdP.Reset;
  GIdP.SetIDTokenFault(ifWrongAtHash);
  LClient := NewPasswordClient;
  Check('password: at_hash of another access token refused',
    IDTokenRefused(
      procedure
      begin
        LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
      end, 'at_hash is not the hash', LMessage), LMessage);
  Check('password, at_hash refused: not authenticated', not LClient.IsAuthenticated);

  // Password grant on a client with a session: the refused login keeps it
  GIdP.Reset;
  LClient := NewPasswordClient;
  LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetIDTokenFault(ifExpired);
  Check('password again: expired id_token refused',
    IDTokenRefused(
      procedure
      begin
        LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
      end, 'Token expired', LMessage), LMessage);
  Check('password again: previous session kept', LClient.IsAuthenticated);
  // One logout: the refused session, not the previous one
  Check('password again: only the refused session ended', (GIdP.LogoutCount = 1) and
    ParamValue(GIdP.LastLogout, 'refresh_token').StartsWith('rt-') and
    (ParamValue(GIdP.LastLogout, 'refresh_token') <> 'rt-' + LFirst.Substring(3)),
    IntToStr(GIdP.LogoutCount) + ' ' + ParamValue(GIdP.LastLogout, 'refresh_token'));
  GIdP.SetIDTokenFault(ifNone);
  LClient.Logout;
  CheckEquals('password again: the previous session is the stored one', 'rt-' + LFirst.Substring(3),
    ParamValue(GIdP.LastLogout, 'refresh_token'));
  LClient := nil;
end;

/// <summary>Authorization Code login through the local callback server; True if it succeeded</summary>
function LocalLogin(const AClient: IIAM4DClient): Boolean;
var
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
begin
  GBrowser.Reset(bmFollow);
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(AClient, LProbe);
  Result := LProbe.WaitDone and (LProbe.Successes = 1);
  GBrowser.WaitIdle;
  LOp := nil;
end;

procedure TestIDTokenRefresh;
type
  TCase = record
    Name: string;
    Password: Boolean;
    Fault: TIDTokenFault;
    MessagePart: string;
  end;
const
  // Another identity, or an at_hash that does not bind the verified id_token to the access token of
  // its response: the session is cleared and ended. The refusals of signature and times keep it
  // (TestRefreshedIDTokenRefusedLocally)
  CASES: array[0..8] of TCase = (
    (Name: 'other subject'; Password: True; Fault: ifOtherSubject; MessagePart: 'subject (sub)'),
    (Name: 'other audience'; Password: True; Fault: ifMultiAudWithAzp; MessagePart: 'audience (aud)'),
    (Name: 'azp of another client'; Password: True; Fault: ifWrongAzp;
      MessagePart: 'authorized party (azp) of the refreshed ID Token'),
    (Name: 'nonce after a login without nonce'; Password: True; Fault: ifOtherNonce; MessagePart: 'nonce'),
    (Name: 'other issuer'; Password: True; Fault: ifWrongIssuer; MessagePart: 'issuer (iss)'),
    (Name: 'authorization code, other nonce'; Password: False; Fault: ifOtherNonce; MessagePart: 'nonce'),
    (Name: 'authorization code, other subject'; Password: False; Fault: ifOtherSubject; MessagePart: 'subject (sub)'),
    (Name: 'at_hash of another access token'; Password: True; Fault: ifWrongAtHash; MessagePart: 'at_hash is not the hash'),
    (Name: 'at_hash not a string'; Password: True; Fault: ifAtHashNotString; MessagePart: 'at_hash is not a string'));
var
  LClient: IIAM4DClient;
  LToken, LMessage: string;
  LCase: TCase;
begin
  // Authorization Code: the refreshed id_token repeats sub, aud and nonce of the login
  GIdP.Reset(tmShortLived);
  LClient := NewLocalClient;
  Check('authorization code: login', LocalLogin(LClient));
  LToken := LClient.GetAccessToken;
  Check('authorization code: refresh accepted (same sub, aud and nonce)', LToken.StartsWith('at-refresh_token-'),
    LToken);
  Check('authorization code: still authenticated', LClient.IsAuthenticated);

  // Password grant: no nonce at the login nor in the refresh
  GIdP.Reset(tmShortLived);
  LClient := NewPasswordClient;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LToken := LClient.GetAccessToken;
  Check('password: refresh accepted', LToken.StartsWith('at-refresh_token-'), LToken);

  for LCase in CASES do
  begin
    GIdP.Reset(tmShortLived);
    if LCase.Password then
    begin
      LClient := NewPasswordClient;
      LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end
    else
    begin
      LClient := NewLocalClient;
      Check(LCase.Name + ': login', LocalLogin(LClient));
    end;
    GIdP.SetIDTokenFault(LCase.Fault);
    Check(LCase.Name + ': refresh refused',
      IDTokenRefused(
        procedure
        begin
          LClient.GetAccessToken;
        end, LCase.MessagePart, LMessage), LMessage);
    Check(LCase.Name + ': tokens cleared', not LClient.IsAuthenticated);
    // The refresh token of the refused response: the only one that still ends that session
    Check(LCase.Name + ': its session is ended with the refresh token just issued', (GIdP.LogoutCount = 1) and
      ParamValue(GIdP.LastLogout, 'refresh_token').StartsWith('rt-refresh_token-'), GIdP.LogoutRefreshTokens);
  end;
  LClient := nil;
end;

procedure TestRedirectNotFollowed;
var
  LClient: IIAM4DClient;
  LClass: TClass;
  LMessage, LDescription: string;
begin
  // A 3xx of the token endpoint is an error: never followed with the form (password, secret)
  GIdP.Reset;
  LClient := NewPasswordClient(PWD_CLIENT_SECRET);
  GIdP.SetTokenRedirect(True);
  LClass := RaisedClass(
    procedure
    begin
      LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end, LMessage, LDescription);
  Check('307 of the token endpoint: login fails', LClass <> nil, LMessage);
  Check('307: the message names the redirect not followed', LMessage.Contains('307') and
    LMessage.Contains('not followed') and LMessage.Contains('127.0.0.1:9/elsewhere'), LMessage);
  Check('307: one token request, no second POST', GIdP.TokenCount = 1, IntToStr(GIdP.TokenCount));
  Check('307: not authenticated', not LClient.IsAuthenticated);
  LClient := nil;
end;

procedure TestInsecureHTTP;
var
  LClass: TClass;
  LMessage, LDescription: string;

  // No scheme, another scheme or a misspelled one: refused, also with the opt-in
  procedure CheckBaseURLRefused(const AURL: string);
  var
    LRefusedClass: TClass;
    LRefusedMessage, LRefusedDescription: string;
  begin
    LRefusedClass := RaisedClass(
      procedure
      begin
        TIAM4DClientConfigBuilder.New.ForAuthorizationCode(AURL, REALM, CLIENT_ID).WithAllowInsecureHTTP.Build;
      end, LRefusedMessage, LRefusedDescription);
    Check('BaseURL ' + AURL + ': refused', (LRefusedClass = EIAM4DInvalidConfigurationException) and
      LRefusedMessage.Contains('not an http:// or https:// URL') and LRefusedMessage.Contains(AURL),
      LRefusedMessage);
  end;

begin
  // http:// to a host that is not the loopback: refused without the explicit opt-in
  for var LURL in ['http://localhost:8080', 'http://127.0.0.1', 'http://127.10.0.1:8080/', 'http://[::1]:8080',
    'https://keycloak.example.com', 'it.iam4d.test:/cb', ''] do
    Check('not insecure: ' + LURL, not TIAM4DClientConfig.IsInsecureHTTPURL(LURL));
  for var LURL in ['http://keycloak.example.com', 'HTTP://192.168.1.10:8080', 'http://10.0.2.2:8080',
    'http://localhost.example.com', 'http://127.0.0.1.example.com'] do
    Check('insecure: ' + LURL, TIAM4DClientConfig.IsInsecureHTTPURL(LURL));
  // By the scheme, not by the prefix: the RTL reads a backslash as a slash and sends these in plain HTTP
  for var LURL in ['http:\\keycloak.example.com', 'http:/\keycloak.example.com', 'HTTP:\\localhost:8080',
    ' http:\\127.0.0.1'] do
    Check('insecure (http not spelled http://): ' + LURL, TIAM4DClientConfig.IsInsecureHTTPURL(LURL));
  Check('another scheme: not plain HTTP', not TIAM4DClientConfig.IsInsecureHTTPURL('ftp://keycloak.example.com'));

  for var LURL in ['https://keycloak.example.com', ' HTTP://localhost:8080/auth ', 'http://[::1]:8080',
    'HTTPS://127.0.0.1:8443/'] do
    Check('well formed: ' + LURL, TIAM4DClientConfig.IsWellFormedHTTPURL(LURL));
  for var LURL in ['', 'keycloak.example.com', 'keycloak.example.com:8443/auth', 'ftp://keycloak.example.com',
    'http:\\keycloak.example.com', 'https:/keycloak.example.com', 'https://', 'it.iam4d.test:/cb'] do
    Check('not well formed: ' + LURL, not TIAM4DClientConfig.IsWellFormedHTTPURL(LURL));

  CheckBaseURLRefused('keycloak.example.com');
  CheckBaseURLRefused('ftp://iam4d-test.invalid');
  CheckBaseURLRefused('http:\\iam4d-test.invalid:8080/auth');

  LClass := RaisedClass(
    procedure
    begin
      TIAM4DClientConfigBuilder.New.ForAuthorizationCode('http://iam4d-test.invalid:8080', REALM, CLIENT_ID).Build;
    end, LMessage, LDescription);
  Check('http BaseURL on the LAN refused', (LClass = EIAM4DInvalidConfigurationException) and
    LMessage.Contains('plain HTTP'), LMessage);

  LClass := RaisedClass(
    procedure
    begin
      TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
        .WithExternalCallback('http://app.example.com/cb').Build;
    end, LMessage, LDescription);
  Check('http external callback refused', (LClass = EIAM4DInvalidConfigurationException) and
    LMessage.Contains('Redirect URL'), LMessage);

  // With the opt-in the configuration is accepted: the discovery then fails on the network
  LClass := RaisedClass(
    procedure
    begin
      TIAM4DClientConfigBuilder.New.ForAuthorizationCode('http://iam4d-test.invalid:8080', REALM, CLIENT_ID)
        .WithAllowInsecureHTTP.Build;
    end, LMessage, LDescription);
  Check('opt-in: not refused as plain HTTP', (LClass <> nil) and not LMessage.Contains('plain HTTP'), LMessage);

  Check('opt-in kept by later builder calls', TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithAllowInsecureHTTP
    .WithExternalCallback('http://app.example.com/cb')
    .Build <> nil);

  LClass := RaisedClass(
    procedure
    begin
      TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
        .WithExternalCallback('http:\\app.example.com/cb').Build;
    end, LMessage, LDescription);
  Check('external callback http:\\ refused', (LClass = EIAM4DInvalidConfigurationException) and
    LMessage.Contains('Redirect URL'), LMessage);
end;

procedure TestInsecureDiscoveredEndpoints;
var
  LClass: TClass;
  LMessage, LDescription: string;
  LDiscoveries: Integer;
begin
  GIdP.Reset;
  try
    // Realm on the loopback, its endpoints beyond it in plain HTTP: tokens and credentials would cross
    // the network in clear text
    TIAM4DDiscoveryCache.Clear;
    GIdP.SetDiscoveryEndpointBase('http://iam4d-lan.invalid/realms/' + REALM);
    LClass := RaisedClass(
      procedure
      begin
        TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID).Build;
      end, LMessage, LDescription);
    Check('loopback realm, endpoints in plain HTTP to the LAN: refused',
      (LClass = EIAM4DInvalidConfigurationException) and LMessage.Contains('plain HTTP endpoint') and
      LMessage.Contains('iam4d-lan.invalid'), LMessage);

    // The opt-in accepts them; the document it caches is checked again for a client without it
    TIAM4DDiscoveryCache.Clear;
    LClass := RaisedClass(
      procedure
      begin
        TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
          .WithAllowInsecureHTTP.Build;
      end, LMessage, LDescription);
    Check('loopback realm, endpoints in plain HTTP to the LAN, opt-in: accepted', LClass = nil, LMessage);
    LDiscoveries := GIdP.DiscoveryCount;
    LClass := RaisedClass(
      procedure
      begin
        TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID).Build;
      end, LMessage, LDescription);
    Check('cached document of a client with the opt-in: refused without it',
      (LClass = EIAM4DInvalidConfigurationException) and LMessage.Contains('plain HTTP endpoint'), LMessage);
    Check('cached document: no new discovery', GIdP.DiscoveryCount = LDiscoveries, IntToStr(GIdP.DiscoveryCount));

    // An endpoint not spelled http:// or https://: refused also with the opt-in (JSON: \\ is one \)
    TIAM4DDiscoveryCache.Clear;
    GIdP.SetDiscoveryEndpointBase('http:\\\\iam4d-lan.invalid/realms/' + REALM);
    LClass := RaisedClass(
      procedure
      begin
        TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
          .WithAllowInsecureHTTP.Build;
      end, LMessage, LDescription);
    Check('endpoint http:\\ in the discovery document: refused', (LClass = EIAM4DInvalidConfigurationException)
      and LMessage.Contains('not an http:// or https:// URL'), LMessage);

    // Endpoints on the loopback, as the realm: accepted without the opt-in
    TIAM4DDiscoveryCache.Clear;
    GIdP.SetDiscoveryEndpointBase('');
    LClass := RaisedClass(
      procedure
      begin
        TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID).Build;
      end, LMessage, LDescription);
    Check('loopback realm, endpoints on the loopback: accepted', LClass = nil, LMessage);
  finally
    GIdP.SetDiscoveryEndpointBase('');
    TIAM4DDiscoveryCache.Clear;
  end;
end;

procedure TestIssParameter;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LLocation, LBase, LError: string;
  LParams: TParams;
  LClass: TClass;
  LMessage, LDescription: string;

  function LocalLoginWith(AAdvertise: Boolean; AMode: TIssMode): ILoginProbe;
  begin
    GIdP.Reset;
    GIdP.SetIss(AAdvertise, AMode);
    GBrowser.Reset(bmFollow);
    // The discovery document changes between the cases
    TIAM4DDiscoveryCache.Clear;
    LClient := NewLocalClient;
    Result := TLoginProbe.Create;
    LOp := StartLogin(LClient, Result);
    Result.WaitDone;
    GBrowser.WaitIdle;
  end;

begin
  try
    LProbe := LocalLoginWith(True, imCorrect);
    Check('iss of the issuer: login succeeds', LProbe.Successes = 1, LProbe.Outcome);

    LProbe := LocalLoginWith(True, imWrong);
    Check('iss of another issuer: login fails (mix-up)', (LProbe.Errors = 1) and
      LProbe.ErrorText.Contains('mix-up'), LProbe.Outcome);
    Check('iss of another issuer: no token request', GIdP.TokenCount = 0, IntToStr(GIdP.TokenCount));

    LProbe := LocalLoginWith(True, imNone);
    Check('iss missing while the discovery says it is sent: login fails', (LProbe.Errors = 1) and
      LProbe.ErrorText.Contains('Missing iss'), LProbe.Outcome);

    LProbe := LocalLoginWith(False, imNone);
    Check('iss missing, not announced by the discovery: login succeeds', LProbe.Successes = 1, LProbe.Outcome);

    LProbe := LocalLoginWith(False, imWrong);
    Check('iss of another issuer, not announced: still refused', LProbe.Errors = 1, LProbe.Outcome);

    // External callback: the application passes iss when it has it
    GIdP.Reset;
    GIdP.SetIss(True, imWrong);
    TIAM4DDiscoveryCache.Clear;
    LClient := NewExternalClient;
    LClient.InitializeAuthorizationFlow;
    LLocation := FetchRedirect(LClient.GenerateAuthURL);
    Check('external: callback URL parses', ParseURL(LLocation, LBase, LParams, LError), LError);
    LClass := RaisedClass(
      procedure
      begin
        LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state'),
          ParamValue(LParams, 'iss'));
      end, LMessage, LDescription);
    Check('external: iss of another issuer refused', (LClass <> nil) and LMessage.Contains('mix-up'), LMessage);
    Check('external: no token request', GIdP.TokenCount = 0, IntToStr(GIdP.TokenCount));

    GIdP.SetIss(True, imCorrect);
    LClient.InitializeAuthorizationFlow;
    LLocation := FetchRedirect(LClient.GenerateAuthURL);
    ParseURL(LLocation, LBase, LParams, LError);
    CheckEquals('external: iss of the issuer accepted', 'at-' + ParamValue(LParams, 'code'),
      LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state'),
        ParamValue(LParams, 'iss')));

    GIdP.SetIss(True, imNone);
    LClient.InitializeAuthorizationFlow;
    LLocation := FetchRedirect(LClient.GenerateAuthURL);
    ParseURL(LLocation, LBase, LParams, LError);
    CheckEquals('external: without iss accepted (the application may not forward it)',
      'at-' + ParamValue(LParams, 'code'),
      LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state')));
  finally
    LOp := nil;
    LClient := nil;
    TIAM4DDiscoveryCache.Clear;
  end;
end;

procedure TestRefreshDuringLogin;
var
  LClient: IIAM4DClient;
  LFirst, LSecond, LRefreshResult, LRefreshError, LName, LEnded: string;
  LThread: TThread;
  LSameSid, LCode: Boolean;
begin
  // A refresh still running when a new login is stored must not overwrite the new tokens.
  // Authorization Code: its session is ended only when its sid is not the one of the new login
  // (Keycloak: the logins of one browser share the SSO session). Password grant: no browser, its
  // sessions are never shared, the one of the refresh and the one replaced are always ended
  for LCode in [False, True] do
  for LSameSid in [False, True] do
  begin
    LName := IfThen(LCode, 'authorization code, ', 'password, ') + IfThen(LSameSid, 'same sid: ', 'other sid: ');
    GIdP.Reset(tmShortLived);
    if LSameSid then
      GIdP.SetSessionID('browser-1');
    if LCode then
    begin
      LClient := NewLocalClient;
      LFirst := '';
      if not Check(LName + 'first login', LocalLogin(LClient)) then
        Continue;
    end
    else
    begin
      LClient := NewPasswordClient;
      LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end;
    GIdP.SetRefreshDelay(SLOW_TOKEN_MS);
    GIdP.TokenRequested.ResetEvent;
    LRefreshResult := '';
    LRefreshError := '';
    LThread := TThread.CreateAnonymousThread(
      procedure
      begin
        try
          // expires_in 0: stale at once, this call refreshes
          LRefreshResult := LClient.GetAccessToken;
        except
          on E: Exception do
            LRefreshError := E.ClassName + ': ' + E.Message;
        end;
      end);
    LThread.FreeOnTerminate := False;
    LThread.Start;
    try
      Check(LName + 'refresh request sent', GIdP.TokenRequested.WaitFor(WAIT_MS) = wrSignaled);
      // Second login while the refresh waits for its answer: tokens that stay valid
      GIdP.SetBehavior(tmTokens);
      if LCode then
      begin
        Check(LName + 'second login', LocalLogin(LClient));
        LSecond := LClient.GetAccessToken;
      end
      else
        LSecond := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
      LThread.WaitFor;
    finally
      LThread.Free;
    end;
    GIdP.SetRefreshDelay(0);
    Check(LName + 'second login: tokens of a login', LSecond.StartsWith(IfThen(LCode, 'at-code-', 'at-password-')),
      LSecond);
    CheckEquals(LName + 'the late refresh did not overwrite the new login', LSecond, LClient.GetAccessToken);
    CheckEquals(LName + 'the refreshing call got the token of the new login', LSecond,
      LRefreshResult + LRefreshError);
    LEnded := GIdP.LogoutRefreshTokens;
    if LCode and LSameSid then
      Check(LName + 'the session of the refresh is not ended', GIdP.LogoutCount = 0, LEnded)
    else
      Check(LName + 'the session of the refresh overtaken is ended with the refresh token just issued',
        LEnded.Contains('rt-refresh_token-'), LEnded);
    if not LCode then
      Check(LName + 'the session replaced by the login is ended', LEnded.Contains('rt-' + LFirst.Substring(3) + ' '),
        LEnded);
    LClient := nil;
  end;
end;

/// <summary>
/// A refresh with the setup of A whose result is not stored (the client was configured again and B
/// logged in meanwhile; the answer has no id_token to refuse): it does not return the access token
/// of B, which its caller may send to an endpoint of A (UserInfo)
/// </summary>
procedure TestUnstoredRefreshAfterConfigure;
var
  LClient: IIAM4DClient;
  LResult, LError: string;
  LThread: TThread;
begin
  GIdP.Reset(tmShortLived);
  LClient := NewPasswordClient;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  // The refresh answer: no id_token, no refresh token
  GIdP.SetBehavior(tmRefreshNoRotation);
  GIdP.SetRefreshDelay(SLOW_TOKEN_MS);
  GIdP.TokenRequested.ResetEvent;
  LResult := '';
  LError := '';
  LThread := TThread.CreateAnonymousThread(
    procedure
    begin
      try
        LResult := LClient.GetAccessToken;
      except
        on E: Exception do
          LError := E.ClassName + ': ' + E.Message;
      end;
    end);
  LThread.FreeOnTerminate := False;
  LThread.Start;
  try
    Check('unstored refresh: refresh sent', GIdP.TokenRequested.WaitFor(WAIT_MS) = wrSignaled);
    (LClient as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
      CLIENT_ID).Config);
    // Tokens of B that stay valid
    GIdP.SetBehavior(tmTokens);
    LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  finally
    LThread.WaitFor;
    LThread.Free;
  end;
  GIdP.SetRefreshDelay(0);
  Check('unstored refresh: no access token of the new configuration', LResult = '', LResult);
  Check('unstored refresh: configured again', LError.Contains('configured again'), 'error: ' + LError);
  LClient := nil;
end;

// ---------------------------------------------------------------------------
// User of the session (IIAM4DUser)
// ---------------------------------------------------------------------------

const
  // A fiscal code: never in a message
  SAMPLE_FISCAL_CODE = 'RSSMRA80A01H501U';
  // id_token claims with the default required properties of ulmAuto (username, given and family name)
  TOKEN_PERSON = ',"preferred_username":"mario.rossi","given_name":"Mario","family_name":"Rossi"';

function AutoOptions: TIAM4DUserOptions;
begin
  Result := TIAM4DUserOptions.Default.WithLoadMode(ulmAuto);
end;

function NewUserClient(const AOptions: TIAM4DUserOptions): IIAM4DClient;
begin
  Result := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserOptions(AOptions)
    .Build;
end;

function NewPasswordUserClient(AMode: TIAM4DUserLoadMode): IIAM4DClient;
begin
  Result := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(AMode)
    .Build;
end;

/// <summary>Authorization Code login through the local callback server: its probe</summary>
function UserLogin(const AClient: IIAM4DClient): ILoginProbe;
var
  LOp: IAsyncOperation<string>;
begin
  GBrowser.Reset(bmFollow);
  Result := TLoginProbe.Create;
  LOp := StartLogin(AClient, Result);
  Result.WaitDone;
  GBrowser.WaitIdle;
  LOp := nil;
end;

/// <summary>Login with the given options and UserInfo answer; nil when it failed</summary>
function UserOf(const AOptions: TIAM4DUserOptions; AUserInfo: TUserInfoMode; const AUserInfoClaims,
  ACodeIDClaims: string): IIAM4DUser;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
begin
  GIdP.Reset;
  GIdP.SetUserInfo(AUserInfo, AUserInfoClaims);
  GIdP.SetCodeIDClaims(ACodeIDClaims);
  LClient := NewUserClient(AOptions);
  LProbe := UserLogin(LClient);
  if LProbe.Successes = 1 then
    Result := LClient.GetUser
  else
    Result := nil;
  LClient := nil;
end;

function OptionalText(const AValue: TIAM4DOptional<string>): string;
begin
  if AValue.HasValue then
    Result := '"' + AValue.Value + '"'
  else
    Result := '(absent)';
end;

procedure TestUserLoadModes;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LUser, LSeen: IIAM4DUser;
  LOptions: TIAM4DUserOptions;
begin
  // Default (always UserInfo), id_token without data of the person: one call with the new access token
  Check('default load mode: always UserInfo', TIAM4DUserOptions.Default.LoadMode = ulmAlwaysUserInfo);
  GIdP.Reset;
  LClient := NewUserClient(TIAM4DUserOptions.Default);
  Check('no user before the login', LClient.GetUser = nil);
  GBrowser.Reset(bmFollow);
  LProbe := TLoginProbe.Create;
  LSeen := nil;
  LOp := LClient.StartAuthorizationFlowAsync('')
    .OnSuccess(
      procedure(const AToken: string)
      begin
        LSeen := LClient.GetUser;
        LProbe.HandleSuccess(AToken);
      end)
    .OnError(
      procedure(const AException: Exception)
      begin
        LProbe.HandleError(AException);
      end)
    .OnFinally(
      procedure
      begin
        LProbe.HandleFinally;
      end)
    .DispatchMode(TAsyncCallbackDispatchMode.dmInline)
    .Run;
  Check('auto: login succeeds', LProbe.WaitDone and (LProbe.Successes = 1), LProbe.Outcome);
  GBrowser.WaitIdle;
  LOp := nil;
  Check('auto: the user is ready when the login succeeds', LSeen <> nil);
  LSeen := nil;
  Check('default, no data in the id_token: one UserInfo call', GIdP.UserInfoCount = 1, IntToStr(GIdP.UserInfoCount));
  CheckEquals('auto: UserInfo with the access token of the new login', 'Bearer at-' + GIdP.LastCode,
    GIdP.LastUserInfoAuthorization);
  LUser := LClient.GetUser;
  Check('auto: user', LUser <> nil);
  if LUser <> nil then
  begin
    Check('auto: source UserInfo', LUser.Source = usUserInfo);
    CheckEquals('auto: sub', SUBJECT, LUser.Sub);
    CheckEquals('auto: issuer', GIdP.RealmURL, LUser.Issuer);
    CheckEquals('auto: key = issuer #0 sub', GIdP.RealmURL + #0 + SUBJECT, LUser.Key);
    CheckEquals('auto: username', '"mario.rossi"', OptionalText(LUser.Username));
    CheckEquals('auto: given name', '"Mario"', OptionalText(LUser.GivenName));
    CheckEquals('auto: family name', '"Rossi"', OptionalText(LUser.FamilyName));
    CheckEquals('auto: full name', '"Mario Rossi"', OptionalText(LUser.FullName));
    CheckEquals('auto: email', '"mario.rossi@example.com"', OptionalText(LUser.Email));
    Check('auto: email verified', LUser.EmailVerified.HasValue and LUser.EmailVerified.Value);
    Check('auto: no custom attribute', Length(LUser.AttributeNames) = 0, string.Join(',', LUser.AttributeNames));
    Check('auto: missing standard claim absent', not LUser.Locale.HasValue and not LUser.PhoneNumber.HasValue);
  end;
  LClient := nil;

  // Auto, id_token with username, given and family name: no call, nothing taken from the UserInfo
  LUser := UserOf(AutoOptions, uiOK, USERINFO_CLAIMS,
    ',"preferred_username":"token.user","given_name":"Token","family_name":"User","email":"token.user@example.com"');
  Check('auto, data in the id_token: no UserInfo call', GIdP.UserInfoCount = 0, IntToStr(GIdP.UserInfoCount));
  if Check('auto, data in the id_token: user', LUser <> nil) then
  begin
    Check('auto, data in the id_token: source id_token', LUser.Source = usIDToken);
    CheckEquals('auto, data in the id_token: username of the token', '"token.user"', OptionalText(LUser.Username));
    CheckEquals('auto, data in the id_token: missing claim absent (no fallback)', '(absent)',
      OptionalText(LUser.FullName));
  end;

  // Auto, a required property missing (family name): one call, UserInfo merged over the id_token
  LUser := UserOf(AutoOptions, uiOK, USERINFO_CLAIMS,
    ',"preferred_username":"token.user","given_name":"Token","only_id_token":"kept"');
  Check('auto, family name missing: one UserInfo call', GIdP.UserInfoCount = 1, IntToStr(GIdP.UserInfoCount));
  if Check('auto, family name missing: user', LUser <> nil) then
  begin
    Check('auto, merged: source UserInfo', LUser.Source = usUserInfo);
    CheckEquals('auto, merged: username of the UserInfo', '"mario.rossi"', OptionalText(LUser.Username));
    CheckEquals('auto, merged: family name of the UserInfo', '"Rossi"', OptionalText(LUser.FamilyName));
    CheckEquals('auto, merged: claim only in the id_token kept', 'kept', LUser.Attributes['only_id_token']);
  end;

  // Auto, required properties [upUsername]: username alone is enough
  LUser := UserOf(AutoOptions.WithRequiredProperties([upUsername]), uiOK, USERINFO_CLAIMS,
    ',"preferred_username":"token.user"');
  Check('auto, required [upUsername]: no call', GIdP.UserInfoCount = 0, IntToStr(GIdP.UserInfoCount));

  // email_verified alone is not data of the person
  UserOf(AutoOptions.WithRequiredProperties([]), uiOK, USERINFO_CLAIMS, ',"email_verified":true');
  Check('auto, required [], only email_verified in the id_token: one UserInfo call', GIdP.UserInfoCount = 1,
    IntToStr(GIdP.UserInfoCount));

  // AlwaysUserInfo (default): the call also when the token has the data; UserInfo wins, the rest is kept
  LUser := UserOf(TIAM4DUserOptions.Default, uiOK, USERINFO_CLAIMS,
    StringReplace(TOKEN_PERSON, 'mario.rossi', 'token.user', []) + ',"only_id_token":"kept","locale":"it-IT"');
  Check('always UserInfo: one call', GIdP.UserInfoCount = 1, IntToStr(GIdP.UserInfoCount));
  if Check('always UserInfo: user', LUser <> nil) then
  begin
    CheckEquals('always UserInfo: username of the UserInfo', '"mario.rossi"', OptionalText(LUser.Username));
    CheckEquals('always UserInfo: standard claim only in the id_token kept', '"it-IT"', OptionalText(LUser.Locale));
    CheckEquals('always UserInfo: custom claim only in the id_token kept', 'kept', LUser.Attributes['only_id_token']);
  end;

  // Auto, LoadUser: an explicit reload reads the UserInfo also when the id_token has the data
  GIdP.Reset;
  GIdP.SetUserInfo(uiOK, StringReplace(USERINFO_CLAIMS, 'mario.rossi"', 'mario.updated"', []));
  GIdP.SetCodeIDClaims(TOKEN_PERSON);
  LClient := NewUserClient(AutoOptions);
  LProbe := UserLogin(LClient);
  if Check('auto, LoadUser: login', LProbe.Successes = 1, LProbe.Outcome) then
  begin
    Check('auto, LoadUser: no call at the login', GIdP.UserInfoCount = 0, IntToStr(GIdP.UserInfoCount));
    LUser := LClient.LoadUser;
    Check('auto, LoadUser: one call', GIdP.UserInfoCount = 1, IntToStr(GIdP.UserInfoCount));
    Check('auto, LoadUser: source UserInfo', LUser.Source = usUserInfo);
    CheckEquals('auto, LoadUser: updated username', '"mario.updated"', OptionalText(LUser.Username));
  end;
  LClient := nil;

  // TokenOnly: never the network; what the token lacks is absent
  LUser := UserOf(TIAM4DUserOptions.Default.WithLoadMode(ulmTokenOnly), uiOK, USERINFO_CLAIMS, '');
  Check('token only: no call', GIdP.UserInfoCount = 0, IntToStr(GIdP.UserInfoCount));
  if Check('token only: user', LUser <> nil) then
  begin
    CheckEquals('token only: sub', SUBJECT, LUser.Sub);
    Check('token only: source id_token', LUser.Source = usIDToken);
    Check('token only: data absent', not LUser.Username.HasValue and not LUser.Email.HasValue and
      not LUser.EmailVerified.HasValue);
  end;

  // Roles and auth_time always from the id_token, never from the UserInfo
  GIdP.Reset;
  GIdP.SetAuthTime(1700000000);
  GIdP.SetCodeIDClaims(',"realm_access":{"roles":["admin","user","admin"]}');
  GIdP.SetUserInfo(uiOK, USERINFO_CLAIMS + ',"realm_access":{"roles":["forged"]},"auth_time":1');
  LClient := NewUserClient(TIAM4DUserOptions.Default);
  LProbe := UserLogin(LClient);
  LUser := LClient.GetUser;
  if Check('roles: login', (LProbe.Successes = 1) and (LUser <> nil), LProbe.Outcome) then
  begin
    CheckEquals('roles of the id_token, in order, without duplicates', 'admin,user',
      string.Join(',', LUser.Roles));
    Check('roles: HasRole', LUser.HasRole('admin') and not LUser.HasRole('Admin') and not LUser.HasRole('forged'));
    Check('auth_time of the id_token', LUser.AuthTime.HasValue and (LUser.AuthTime.Value = 1700000000));
  end;

  // Builder: the user options survive later builder calls
  LOptions := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly)
    .WithUserClaim(upUsername, 'upn')
    .WithUserRequiredProperties([upUsername, upEmail])
    .WithUserRequiredClaims(['fiscal_code'])
    .WithScopes(['openid', 'profile'])
    .WithConnectionTimeout(5000)
    .WithResponseTimeout(5000)
    .Config.UserOptions;
  Check('builder: load mode kept', LOptions.LoadMode = ulmTokenOnly);
  CheckEquals('builder: claim map kept', 'upn', LOptions.ClaimMap[upUsername].ToString);
  Check('builder: required properties kept', LOptions.RequiredProperties = [upUsername, upEmail]);
  Check('builder: required claims kept', (Length(LOptions.RequiredClaims) = 1) and
    (LOptions.RequiredClaims[0].ToString = 'fiscal_code'));
  LClient := nil;
end;

procedure TestUserStandardAndCustomClaims;
const
  ALL_CLAIMS = ',"preferred_username":"mario.rossi","name":"Mario G. Rossi","given_name":"Mario",' +
    '"family_name":"Rossi","middle_name":"Giuseppe","nickname":"Mariolino","profile":"https://example.com/p",' +
    '"picture":"https://example.com/p.png","website":"https://example.com","email":"mario.rossi@example.com",' +
    '"email_verified":"TRUE","gender":"male","birthdate":"1980-01-01","zoneinfo":"Europe/Rome",' +
    '"locale":"it-IT","phone_number":"+39 06 1234567","phone_number_verified":false,' +
    '"address":{"formatted":"Via Roma 1\n00100 Roma","street_address":"Via Roma 1","locality":"Roma",' +
    '"region":"RM","postal_code":"00100","country":"IT"},"updated_at":1700000100,' +
    '"fiscal_code":"' + SAMPLE_FISCAL_CODE + '","matricola":12345,"tenant":{"id":7},"groups":["a","b"],' +
    '"https://app.example.com/tenant":"acme","blank":"  ","nothing":null,"allowed-origins":["*"]';
var
  LUser: IIAM4DUser;
  LValue: string;
begin
  LUser := UserOf(TIAM4DUserOptions.Default.WithLoadMode(ulmAlwaysUserInfo), uiOK, ALL_CLAIMS, '');
  if not Check('standard claims: user', LUser <> nil) then
    Exit;
  // Standard claims of OIDC Core 5.1: properties
  CheckEquals('preferred_username', '"mario.rossi"', OptionalText(LUser.Username));
  CheckEquals('name', '"Mario G. Rossi"', OptionalText(LUser.FullName));
  CheckEquals('middle_name', '"Giuseppe"', OptionalText(LUser.MiddleName));
  CheckEquals('nickname', '"Mariolino"', OptionalText(LUser.Nickname));
  CheckEquals('profile', '"https://example.com/p"', OptionalText(LUser.Profile));
  CheckEquals('picture', '"https://example.com/p.png"', OptionalText(LUser.Picture));
  CheckEquals('website', '"https://example.com"', OptionalText(LUser.Website));
  Check('email_verified as the string TRUE', LUser.EmailVerified.HasValue and LUser.EmailVerified.Value);
  CheckEquals('gender', '"male"', OptionalText(LUser.Gender));
  CheckEquals('birthdate', '"1980-01-01"', OptionalText(LUser.Birthdate));
  CheckEquals('zoneinfo', '"Europe/Rome"', OptionalText(LUser.Zoneinfo));
  CheckEquals('locale', '"it-IT"', OptionalText(LUser.Locale));
  CheckEquals('phone_number', '"+39 06 1234567"', OptionalText(LUser.PhoneNumber));
  Check('phone_number_verified false', LUser.PhoneNumberVerified.HasValue and not LUser.PhoneNumberVerified.Value);
  if Check('address', LUser.Address.HasValue) then
  begin
    CheckEquals('address: street', 'Via Roma 1', LUser.Address.Value.StreetAddress);
    CheckEquals('address: locality', 'Roma', LUser.Address.Value.Locality);
    CheckEquals('address: region', 'RM', LUser.Address.Value.Region);
    CheckEquals('address: postal code', '00100', LUser.Address.Value.PostalCode);
    CheckEquals('address: country', 'IT', LUser.Address.Value.Country);
    CheckEquals('address: formatted', 'Via Roma 1'#10'00100 Roma', LUser.Address.Value.Formatted);
  end;
  Check('updated_at', LUser.UpdatedAt.HasValue and (LUser.UpdatedAt.Value = 1700000100));

  // Every other claim: a dynamic attribute, in the order of the source
  CheckEquals('custom attributes, standard and protocol claims excluded',
    'fiscal_code,matricola,tenant,groups,https://app.example.com/tenant', string.Join(',', LUser.AttributeNames));
  CheckEquals('attribute: fiscal code as sent', SAMPLE_FISCAL_CODE, LUser.Attributes['fiscal_code']);
  CheckEquals('attribute: number as its JSON text', '12345', LUser.Attributes['matricola']);
  CheckEquals('attribute: object as JSON', '{"id":7}', LUser.Attributes['tenant']);
  CheckEquals('attribute: array as JSON', '["a","b"]', LUser.Attributes['groups']);
  CheckEquals('attribute: URI name with dots', 'acme', LUser.Attributes['https://app.example.com/tenant']);
  Check('attribute: blank and null are absent', not LUser.HasAttribute('blank') and not LUser.HasAttribute('nothing'));
  Check('attribute: names are case-sensitive', not LUser.HasAttribute('Codice_Fiscale'));
  CheckEquals('attribute: missing is empty', '', LUser.Attributes['missing']);
  Check('attribute: missing is absent', not LUser.GetAttribute('missing').HasValue and
    not LUser.TryGetAttribute('missing', LValue));
  Check('attribute: TryGetAttribute', LUser.TryGetAttribute('matricola', LValue) and (LValue = '12345'));
  Check('standard claims are not attributes', not LUser.HasAttribute('email') and not LUser.HasAttribute('sub') and
    not LUser.HasAttribute('address') and not LUser.HasAttribute('allowed-origins'));
  // Raw claims, nested ones included
  CheckEquals('raw nested claim', '"7"', OptionalText(LUser.GetClaim(TIAM4DClaimRef.Path(['tenant', 'id']))));
  Check('raw claim: a dotted name is literal', not LUser.HasClaim('tenant.id'));
end;

procedure TestUserFiscalCodeAttribute;
var
  LRequired: TIAM4DUserOptions;
  LUser: IIAM4DUser;
begin
  LRequired := AutoOptions.WithRequiredClaims(['fiscal_code']);

  // In the id_token: no call, value as sent (the library does not know fiscal codes)
  LUser := UserOf(LRequired, uiOK, USERINFO_CLAIMS, TOKEN_PERSON + ',"fiscal_code":"rssmra80a01h501u"');
  Check('fiscal code in the id_token: no call', GIdP.UserInfoCount = 0, IntToStr(GIdP.UserInfoCount));
  if Check('fiscal code in the id_token: user', LUser <> nil) then
    CheckEquals('fiscal code in the id_token: as sent', 'rssmra80a01h501u', LUser.Attributes['fiscal_code']);

  // SPID: required, only in the UserInfo
  LUser := UserOf(LRequired, uiOK, USERINFO_CLAIMS + ',"fiscal_code":"' + SAMPLE_FISCAL_CODE + '"',
    TOKEN_PERSON);
  Check('SPID, fiscal code only in the UserInfo: one call', GIdP.UserInfoCount = 1, IntToStr(GIdP.UserInfoCount));
  if Check('SPID: user', LUser <> nil) then
  begin
    CheckEquals('SPID: fiscal code of the UserInfo', SAMPLE_FISCAL_CODE, LUser.Attributes['fiscal_code']);
    Check('SPID: source UserInfo', LUser.Source = usUserInfo);
  end;

  // Default (always UserInfo): the fiscal code of the UserInfo arrives without declaring it
  LUser := UserOf(TIAM4DUserOptions.Default, uiOK, USERINFO_CLAIMS + ',"fiscal_code":"' + SAMPLE_FISCAL_CODE + '"',
    TOKEN_PERSON);
  if Check('default: user', LUser <> nil) then
    CheckEquals('default: fiscal code of the UserInfo, not declared', SAMPLE_FISCAL_CODE,
      LUser.Attributes['fiscal_code']);

  // Auto, not SPID: not required, absent, the login succeeds without a call
  LUser := UserOf(AutoOptions, uiOK, USERINFO_CLAIMS + ',"fiscal_code":"' + SAMPLE_FISCAL_CODE + '"',
    TOKEN_PERSON);
  Check('not SPID: no call', GIdP.UserInfoCount = 0, IntToStr(GIdP.UserInfoCount));
  if Check('not SPID: login succeeds', LUser <> nil) then
    Check('not SPID: fiscal code absent', not LUser.HasAttribute('fiscal_code'));

  // Required but missing from the UserInfo too: absent, not an error
  LUser := UserOf(LRequired, uiOK, USERINFO_CLAIMS, TOKEN_PERSON);
  Check('required, missing everywhere: one call', GIdP.UserInfoCount = 1, IntToStr(GIdP.UserInfoCount));
  if Check('required, missing everywhere: login succeeds', LUser <> nil) then
    Check('required, missing everywhere: absent', not LUser.HasAttribute('fiscal_code'));

  // Unusual value (SPID prefix, spaces): kept as sent, the application decides
  LUser := UserOf(LRequired, uiOK, USERINFO_CLAIMS + ',"fiscal_code":"TINIT-rssmra 80a01 h501u"', '');
  if Check('unusual fiscal code: login succeeds', LUser <> nil) then
    CheckEquals('unusual fiscal code: kept as sent', 'TINIT-rssmra 80a01 h501u', LUser.Attributes['fiscal_code']);

  // Another claim name (e.g. the SPID attribute mapped as it is)
  LUser := UserOf(AutoOptions.WithRequiredClaims(['fiscalNumber']), uiOK,
    USERINFO_CLAIMS + ',"fiscalNumber":"' + SAMPLE_FISCAL_CODE + '"', TOKEN_PERSON);
  if Check('fiscalNumber: user', LUser <> nil) then
    CheckEquals('fiscalNumber: attribute', SAMPLE_FISCAL_CODE, LUser.Attributes['fiscalNumber']);
end;

procedure TestUserClaimMap;
var
  LUser: IIAM4DUser;
  LMap: TIAM4DUserClaimMap;
  LMessage, LDescription: string;
begin
  // Defaults: the OpenID Connect names
  LMap := TIAM4DUserClaimMap.Default;
  CheckEquals('default map: username', 'preferred_username', LMap[upUsername].ToString);
  CheckEquals('default map: phone', 'phone_number', LMap[upPhoneNumber].ToString);
  CheckEquals('default map: roles', 'realm_access.roles', LMap.Roles[0].ToString);

  // Username from upn: the configured claim, not an attribute
  LUser := UserOf(TIAM4DUserOptions.Default.WithLoadMode(ulmAlwaysUserInfo).WithClaim(upUsername, 'upn'), uiOK,
    USERINFO_CLAIMS + ',"upn":"mrossi@corp.example.com"', '');
  if Check('upn: user', LUser <> nil) then
  begin
    CheckEquals('upn: username', '"mrossi@corp.example.com"', OptionalText(LUser.Username));
    Check('upn: not an attribute', not LUser.HasAttribute('upn'));
    Check('upn: preferred_username is not an attribute', not LUser.HasAttribute('preferred_username'));
  end;

  // Configured claim missing: absent, no fallback to preferred_username
  LUser := UserOf(TIAM4DUserOptions.Default.WithLoadMode(ulmAlwaysUserInfo).WithClaim(upUsername, 'upn'), uiOK,
    USERINFO_CLAIMS, '');
  if Check('upn missing: user', LUser <> nil) then
    CheckEquals('upn missing: username absent', '(absent)', OptionalText(LUser.Username));

  // Numeric employee number
  LUser := UserOf(TIAM4DUserOptions.Default.WithLoadMode(ulmAlwaysUserInfo).WithClaim(upUsername, 'matricola'), uiOK,
    ',"matricola":12345', '');
  if Check('matricola: user', LUser <> nil) then
    CheckEquals('matricola: numeric username as text', '"12345"', OptionalText(LUser.Username));

  // The same map on the token and on the UserInfo
  LUser := UserOf(TIAM4DUserOptions.Default.WithLoadMode(ulmTokenOnly).WithClaim(upUsername, 'upn'), uiOK,
    USERINFO_CLAIMS, ',"upn":"token@corp.example.com"');
  if Check('same map, token: user', LUser <> nil) then
    CheckEquals('same map, token: username', '"token@corp.example.com"', OptionalText(LUser.Username));
  // Auto with upn in the token: the token is used (the required username is read through the map)
  UserOf(AutoOptions.WithClaim(upUsername, 'upn'), uiOK, USERINFO_CLAIMS,
    ',"upn":"token@corp.example.com","given_name":"Mario","family_name":"Rossi"');
  Check('auto, mapped claim in the token: no call', GIdP.UserInfoCount = 0, IntToStr(GIdP.UserInfoCount));

  // Nested claim; its outer object stays an attribute
  LUser := UserOf(TIAM4DUserOptions.Default.WithLoadMode(ulmAlwaysUserInfo)
    .WithClaim(upUsername, TIAM4DClaimRef.Path(['employee', 'id'])), uiOK, ',"employee":{"id":"E-42"}', '');
  if Check('nested: user', LUser <> nil) then
  begin
    CheckEquals('nested: username', '"E-42"', OptionalText(LUser.Username));
    CheckEquals('nested: outer object attribute', '{"id":"E-42"}', LUser.Attributes['employee']);
  end;

  // Property disabled: absent, and the standard claim is not an attribute
  LUser := UserOf(TIAM4DUserOptions.Default.WithLoadMode(ulmAlwaysUserInfo).WithClaim(upEmail, ''), uiOK,
    USERINFO_CLAIMS, '');
  if Check('disabled: user', LUser <> nil) then
    Check('disabled: email absent, not an attribute', not LUser.Email.HasValue and not LUser.HasAttribute('email'));

  // Roles from another claim of the token
  LUser := UserOf(TIAM4DUserOptions.Default.WithLoadMode(ulmTokenOnly)
    .WithClaimMap(TIAM4DUserClaimMap.Default.WithRoles(['groups', TIAM4DClaimRef.Path(['realm_access', 'roles'])])),
    uiOK, USERINFO_CLAIMS, ',"groups":["g1","g2"],"realm_access":{"roles":["g2","r1"]}');
  if Check('roles map: user', LUser <> nil) then
  begin
    CheckEquals('roles map: merged in order', 'g1,g2,r1', string.Join(',', LUser.Roles));
    Check('roles map: groups is not an attribute', not LUser.HasAttribute('groups'));
  end;

  // Empty path segment refused
  Check('empty path segment refused', RaisedClass(
    procedure
    begin
      TIAM4DClaimRef.Path(['employee', ' ']);
    end, LMessage, LDescription) = EArgumentException, LMessage);
end;

procedure TestUserInfoErrorsAtLogin;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LFirst: IIAM4DUser;

  function FailedLogin(AMode: TUserInfoMode; const AClaims: string): ILoginProbe;
  begin
    GIdP.Reset;
    GIdP.SetUserInfo(AMode, AClaims);
    LClient := NewUserClient(TIAM4DUserOptions.Default);
    Result := UserLogin(LClient);
  end;

  procedure CheckFailed(const AName: string; const AProbe: ILoginProbe; AClass: ExceptClass);
  begin
    Check(AName + ': login fails with ' + AClass.ClassName, (AProbe.Errors = 1) and (AProbe.Successes = 0) and
      Assigned(AProbe.ErrorClass) and AProbe.ErrorClass.InheritsFrom(AClass), AProbe.Outcome);
    Check(AName + ': not authenticated, no user', not LClient.IsAuthenticated and (LClient.GetUser = nil));
    // The session opened by the code exchange is ended, its tokens were never stored
    Check(AName + ': the new session is ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
    CheckEquals(AName + ': logout of the new refresh token', 'rt-' + GIdP.LastCode,
      ParamValue(GIdP.LastLogout, 'refresh_token'));
    Check(AName + ': no fiscal code in the message', not AProbe.ErrorText.Contains(SAMPLE_FISCAL_CODE) and
      not AProbe.ErrorText.Contains('Mario'), AProbe.ErrorText);
  end;

begin
  LProbe := FailedLogin(uiUnauthorized, USERINFO_CLAIMS);
  CheckFailed('401', LProbe, EIAM4DSessionEndedException);
  Check('401: a kind of EIAM4DRefreshTokenExpiredException', Assigned(LProbe.ErrorClass) and
    LProbe.ErrorClass.InheritsFrom(EIAM4DRefreshTokenExpiredException));
  Check('401: ecSessionEnded', LProbe.ErrorCode = ecSessionEnded);
  CheckEquals('401: error of WWW-Authenticate in the context', 'invalid_token', LProbe.ErrorContext('error'));
  Check('401: one call, no retry with the new session', GIdP.UserInfoCount = 1, IntToStr(GIdP.UserInfoCount));

  LProbe := FailedLogin(uiServerError, USERINFO_CLAIMS);
  CheckFailed('500', LProbe, EIAM4DHTTPServerErrorException);
  Check('500: status in the message', LProbe.ErrorText.Contains('500'), LProbe.ErrorText);
  Check('500: a second attempt before the login fails', GIdP.UserInfoCount = 2, IntToStr(GIdP.UserInfoCount));

  LProbe := FailedLogin(uiForbidden, USERINFO_CLAIMS);
  CheckFailed('403', LProbe, EIAM4DHTTPClientErrorException);
  Check('403: one call, no second attempt', GIdP.UserInfoCount = 1, IntToStr(GIdP.UserInfoCount));
  Check('403: error code in the message', LProbe.ErrorText.Contains('insufficient_scope'), LProbe.ErrorText);

  LProbe := FailedLogin(uiOtherSubject, USERINFO_CLAIMS + ',"fiscal_code":"' + SAMPLE_FISCAL_CODE + '"');
  CheckFailed('other sub', LProbe, EIAM4DSecurityValidationException);
  Check('other sub: exactly EIAM4DSecurityValidationException, ecTokenInvalid',
    (LProbe.ErrorClass = EIAM4DSecurityValidationException) and (LProbe.ErrorCode = ecTokenInvalid), LProbe.Outcome);
  Check('other sub: the message says the subject differs',
    LProbe.ErrorText.Contains('its subject (sub) is not the one of the ID Token'), LProbe.ErrorText);
  Check('other sub: no subject value in the message', not LProbe.ErrorText.Contains('user-2') and
    not LProbe.ErrorText.Contains(SUBJECT), LProbe.ErrorText);

  // A 2xx other than 200 (a proxy): the body, with the data of the person, stays out of the message
  LProbe := FailedLogin(uiNonAuthoritative, USERINFO_CLAIMS);
  CheckFailed('203', LProbe, EIAM4DException);
  CheckEquals('203: status only in the message', 'EIAM4DException: User info failed: unexpected status 203',
    LProbe.ErrorText);

  LProbe := FailedLogin(uiTooManyRequests, USERINFO_CLAIMS);
  CheckFailed('429', LProbe, EIAM4DHTTPServerErrorException);
  Check('429: a second attempt before the login fails', GIdP.UserInfoCount = 2, IntToStr(GIdP.UserInfoCount));

  // A transient 500: the second attempt loads the user, the login is not lost
  GIdP.Reset;
  GIdP.SetUserInfo(uiServerErrorOnce, USERINFO_CLAIMS);
  LClient := NewUserClient(TIAM4DUserOptions.Default);
  LProbe := UserLogin(LClient);
  Check('500 once: login succeeds', (LProbe.Successes = 1) and (LProbe.Errors = 0), LProbe.Outcome);
  Check('500 once: user loaded by the second attempt', LClient.IsAuthenticated and (LClient.GetUser <> nil) and
    (GIdP.UserInfoCount = 2), IntToStr(GIdP.UserInfoCount));
  Check('500 once: the session is not ended', GIdP.LogoutCount = 0, IntToStr(GIdP.LogoutCount));

  // Signed UserInfo: a clear cause, not a JSON parse error
  LProbe := FailedLogin(uiSignedJWT, USERINFO_CLAIMS);
  CheckFailed('application/jwt', LProbe, EIAM4DException);
  Check('application/jwt: the message names the cause', LProbe.ErrorText.Contains('application/jwt'), LProbe.ErrorText);

  // A failed login keeps the session and the user of the previous one
  GIdP.Reset;
  LClient := NewUserClient(TIAM4DUserOptions.Default);
  Check('previous session: login', UserLogin(LClient).Successes = 1);
  LFirst := LClient.GetUser;
  GIdP.SetUserInfo(uiUnauthorized, USERINFO_CLAIMS);
  LProbe := UserLogin(LClient);
  Check('second login fails', LProbe.Errors = 1, LProbe.Outcome);
  Check('previous session kept', LClient.IsAuthenticated);
  Check('previous user kept', (LFirst <> nil) and (LClient.GetUser = LFirst));
  Check('only the new session ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  LFirst := nil;
  LClient := nil;
end;

procedure TestUserLifecycle;
var
  LClient: IIAM4DClient;
  LUser, LLoaded: IIAM4DUser;
  LToken, LMessage, LDescription: string;
  LClass: TClass;
begin
  // Password grant, AlwaysUserInfo: one call at the login
  GIdP.Reset(tmShortLived);
  LClient := NewPasswordUserClient(ulmAlwaysUserInfo);
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LUser := LClient.GetUser;
  Check('password: user loaded at the login', (LUser <> nil) and (GIdP.UserInfoCount = 1),
    IntToStr(GIdP.UserInfoCount));

  // Refresh: same user, no call
  LToken := LClient.GetAccessToken;
  Check('refresh happened', LToken.StartsWith('at-refresh_token-'), LToken);
  Check('refresh: no UserInfo call', GIdP.UserInfoCount = 1, IntToStr(GIdP.UserInfoCount));
  Check('refresh: same user', LClient.GetUser = LUser);

  // LoadUser: explicit reload (e.g. after the profile changed)
  GIdP.SetBehavior(tmTokens);
  GIdP.SetUserInfo(uiOK, ',"preferred_username":"mario.updated"');
  LLoaded := LClient.LoadUser;
  CheckEquals('LoadUser: new data', '"mario.updated"', OptionalText(LLoaded.Username));
  Check('LoadUser: GetUser returns it', LClient.GetUser = LLoaded);
  Check('LoadUser: one more call', GIdP.UserInfoCount = 2, IntToStr(GIdP.UserInfoCount));

  // LoadUserAsync
  GIdP.SetUserInfo(uiOK, ',"preferred_username":"mario.async"');
  LLoaded := LClient.LoadUserAsync.Run.WaitForResult(WAIT_MS);
  CheckEquals('LoadUserAsync: new data', '"mario.async"', OptionalText(LLoaded.Username));

  // 401 once (token revoked before it expired): one retry with a refreshed token
  GIdP.SetUserInfo(uiUnauthorizedOnce, ',"preferred_username":"mario.retry"');
  LLoaded := LClient.LoadUser;
  CheckEquals('401 once: reloaded after a refresh', '"mario.retry"', OptionalText(LLoaded.Username));
  Check('401 once: the retry used a refreshed token', GIdP.LastUserInfoAuthorization.StartsWith('Bearer at-refresh_token-'),
    GIdP.LastUserInfoAuthorization);
  Check('401 once: still authenticated', LClient.IsAuthenticated);

  // Legacy GetUserInfo: same typed errors
  GIdP.SetUserInfo(uiServerError, '');
  LClass := RaisedClass(
    procedure
    begin
      LClient.GetUserInfo;
    end, LMessage, LDescription);
  Check('GetUserInfo 500: EIAM4DHTTPServerErrorException', LClass = EIAM4DHTTPServerErrorException, LMessage);
  Check('GetUserInfo 500: no body in the message', not LMessage.Contains(SAMPLE_FISCAL_CODE), LMessage);
  Check('GetUserInfo 500: session kept', LClient.IsAuthenticated and (LClient.GetUser <> nil));

  // 401 again with a fresh token: the session is over
  GIdP.SetUserInfo(uiUnauthorized, '');
  LClass := RaisedClass(
    procedure
    begin
      LClient.LoadUser;
    end, LMessage, LDescription);
  Check('401 twice: EIAM4DSessionEndedException', LClass = EIAM4DSessionEndedException, LMessage);
  Check('401 twice: tokens and user cleared', not LClient.IsAuthenticated and (LClient.GetUser = nil));
  LClass := RaisedClass(
    procedure
    begin
      LClient.LoadUser;
    end, LMessage, LDescription);
  Check('LoadUser without a session: EIAM4DRefreshTokenExpiredException',
    LClass = EIAM4DRefreshTokenExpiredException, LMessage);

  // A new login with another person: user replaced
  GIdP.SetUserInfo(uiOK, ',"preferred_username":"luigi.verdi"');
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  CheckEquals('new login: user replaced', '"luigi.verdi"', OptionalText(LClient.GetUser.Username));

  // Logout: no user
  LClient.Logout;
  Check('logout: no user', LClient.GetUser = nil);

  // A token response without id_token: a session, no identity to bind the data of the person to
  GIdP.Reset(tmNoIDToken);
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('no id_token: authenticated', LClient.IsAuthenticated);
  Check('no id_token: no user, UserInfo not called', (LClient.GetUser = nil) and (GIdP.UserInfoCount = 0),
    IntToStr(GIdP.UserInfoCount));
  Check('no id_token: LoadUser returns nil', LClient.LoadUser = nil);
  LClient.Logout;

  // Password grant in Auto requiring the username only: the id_token has preferred_username, no call
  GIdP.Reset;
  LClient := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmAuto)
    .WithUserRequiredProperties([upUsername])
    .Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('password, auto: no call', GIdP.UserInfoCount = 0, IntToStr(GIdP.UserInfoCount));
  Check('password, auto: user of the id_token', (LClient.GetUser <> nil) and
    (LClient.GetUser.Source = usIDToken) and (LClient.GetUser.Username.ValueOrDefault = PWD_USER));

  // Password grant failing at the UserInfo: login fails, previous session kept
  GIdP.Reset;
  LClient := NewPasswordUserClient(ulmAlwaysUserInfo);
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LUser := LClient.GetUser;
  GIdP.SetUserInfo(uiServerError, '');
  LClass := PasswordLoginError(LClient, PWD_USER, PWD_PASSWORD, LMessage);
  Check('password, UserInfo 500: login fails', LClass = EIAM4DHTTPServerErrorException, LMessage);
  Check('password, UserInfo 500: previous session and user kept', LClient.IsAuthenticated and
    (LClient.GetUser = LUser));
  Check('password, UserInfo 500: new session ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  LUser := nil;
  LLoaded := nil;
  LClient := nil;
end;

procedure TestCancelDuringUserLoad;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LStart: UInt64;
begin
  GIdP.Reset;
  GIdP.SetUserInfo(uiSlowOnce, USERINFO_CLAIMS);
  GBrowser.Reset(bmFollow);
  LClient := NewUserClient(TIAM4DUserOptions.Default);
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('UserInfo of the login reached', GIdP.UserInfoRequested.WaitFor(WAIT_MS) = wrSignaled);
  LOp.Cancel;
  Check('ends at once', LProbe.WaitDone(1000));
  GBrowser.WaitIdle;
  // The callback ends the session after the late UserInfo answer
  LStart := TThread.GetTickCount64;
  while (GIdP.LogoutCount = 0) and (TThread.GetTickCount64 - LStart < WAIT_MS) do
    Sleep(50);
  Sleep(300);
  Check('cancelled once: the late user settles nothing', IsCancelledOnce(LProbe), LProbe.Outcome);
  Check('tokens and user discarded', not LClient.IsAuthenticated and (LClient.GetUser = nil));
  Check('the session of the cancelled login is ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  CheckEquals('logout of its refresh token', 'rt-' + GIdP.LastCode, ParamValue(GIdP.LastLogout, 'refresh_token'));
  LOp := nil;
  LClient := nil;
end;

procedure TestLoadUserOvertakenByLogin;
var
  LClient: IIAM4DClient;
  LOp: IAsyncOperation<IIAM4DUser>;
  LNew: IIAM4DUser;
  LMessage, LDescription: string;
  LClass: TClass;
begin
  GIdP.Reset;
  LClient := NewPasswordUserClient(ulmAlwaysUserInfo);
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetUserInfo(uiSlowOnce, USERINFO_CLAIMS);
  LOp := LClient.LoadUserAsync.Run;
  Check('UserInfo of LoadUser reached', GIdP.UserInfoRequested.WaitFor(WAIT_MS) = wrSignaled);
  // A new login completes while LoadUser waits for its answer
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LNew := LClient.GetUser;
  Check('new login: its user', LNew <> nil);
  LClass := RaisedClass(
    procedure
    begin
      LOp.WaitForResult(WAIT_MS);
    end, LMessage, LDescription);
  Check('LoadUser overtaken: EIAM4DException', LClass = EIAM4DException, LMessage);
  Check('LoadUser overtaken: says the session changed', LMessage.Contains('The session changed'), LMessage);
  Check('LoadUser overtaken: the user of the new login is kept', LClient.GetUser = LNew);
  Check('two UserInfo calls after the first login', GIdP.UserInfoCount = 3, IntToStr(GIdP.UserInfoCount));
  LNew := nil;
  LOp := nil;
  LClient := nil;
end;

type
  ETestStorage = class(Exception);

  // Tokens in memory, in clear. AfterSave runs after each save, on the thread and inside the locks of
  // the client that saves: what another thread would do right after that save, at a known point.
  // FailSaves: every save raises ETestStorage and stores nothing. FailLoads: LoadTokens raises
  // ETestStorage (a corrupted entry). BeforeSave runs before each save (same thread and locks),
  // OnRead at each read of the tokens
  TTestTokenStorage = class(TInterfacedObject, IIAM4DTokenStorage)
  private
    FTokens: TIAM4DTokens;
    FHasTokens: Boolean;
    FInAfterSave: Boolean;
    procedure DoRead;
  public
    AfterSave: TProc<TIAM4DTokens>;
    BeforeSave: TProc<TIAM4DTokens>;
    OnRead: TProc;
    // Called by LoadTokens after it read the tokens it returns
    AfterLoad: TProc;
    FailSaves: Boolean;
    FailLoads: Boolean;
    // HasTokens raises ETestStorage too (a storage that cannot read its entry at all)
    FailHasTokens: Boolean;
    // IsRefreshTokenValid raises ETestStorage (a corrupted refresh entry)
    FailRefreshValidity: Boolean;
    // IsAccessTokenValid reports False (an access token already past the expiry buffer)
    AccessExpired: Boolean;
    // ClearTokens raises ETestStorage
    FailClears: Boolean;
    procedure SaveTokens(const Tokens: TIAM4DTokens);
    function LoadTokens: TIAM4DTokens;
    procedure ClearTokens;
    function HasTokens: Boolean;
    function IsAccessTokenValid: Boolean;
    function IsRefreshTokenValid: Boolean;
  end;

procedure TTestTokenStorage.DoRead;
var
  LOnRead: TProc;
begin
  LOnRead := OnRead;
  if Assigned(LOnRead) then
    LOnRead();
end;

procedure TTestTokenStorage.SaveTokens(const Tokens: TIAM4DTokens);
var
  LBeforeSave: TProc<TIAM4DTokens>;
begin
  LBeforeSave := BeforeSave;
  if Assigned(LBeforeSave) then
    LBeforeSave(Tokens);
  if FailSaves then
    raise ETestStorage.Create('Test storage: save refused');
  FTokens := Tokens;
  FHasTokens := True;
  if Assigned(AfterSave) and not FInAfterSave then
  begin
    FInAfterSave := True;
    try
      AfterSave(Tokens);
    finally
      FInAfterSave := False;
    end;
  end;
end;

function TTestTokenStorage.LoadTokens: TIAM4DTokens;
var
  LAfterLoad: TProc;
begin
  DoRead;
  if FailLoads then
    raise ETestStorage.Create('Test storage: corrupted entry');
  Result := FTokens;
  LAfterLoad := AfterLoad;
  if Assigned(LAfterLoad) then
    LAfterLoad();
end;

procedure TTestTokenStorage.ClearTokens;
begin
  if FailClears then
    raise ETestStorage.Create('Test storage: clear refused');
  FTokens := Default(TIAM4DTokens);
  FHasTokens := False;
end;

function TTestTokenStorage.HasTokens: Boolean;
begin
  DoRead;
  if FailHasTokens then
    raise ETestStorage.Create('Test storage: entry not readable');
  Result := FHasTokens;
end;

function TTestTokenStorage.IsAccessTokenValid: Boolean;
begin
  Result := FHasTokens and (not AccessExpired) and (TDateTime.NowUTC < FTokens.AccessTokenExpiry);
end;

function TTestTokenStorage.IsRefreshTokenValid: Boolean;
begin
  if FailRefreshValidity then
    raise ETestStorage.Create('Test storage: refresh entry not readable');
  DoRead;
  Result := FHasTokens and (TDateTime.NowUTC < FTokens.RefreshTokenExpiry);
end;

/// <summary>
/// A login stored while Logout ends the session before it: Logout leaves it, and the callback server
/// of a login started after it
/// </summary>
procedure TestLogoutKeepsCallbackOfNewLogin;
var
  LClient: IIAM4DClient;
  LProbe1, LProbe2, LProbe3: ILoginProbe;
  LOp1, LOp2, LOp3: IAsyncOperation<string>;
  LAuthURL2, LRedirect3: string;
  LDone2: Boolean;
begin
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe1 := TLoginProbe.Create;
  LOp1 := StartLogin(LClient, LProbe1);
  Check('logout during other logins: the first login completes', LProbe1.WaitDone, LProbe1.Outcome);
  GBrowser.WaitIdle;

  // Second login: the user is still in the browser
  GBrowser.Reset(bmIgnore);
  LProbe2 := TLoginProbe.Create;
  LOp2 := StartLogin(LClient, LProbe2);
  LAuthURL2 := GBrowser.LastURL;
  LDone2 := False;
  LProbe3 := TLoginProbe.Create;
  // While Logout ends the first session: the second login completes, a third one starts and waits
  GIdP.SetOnLogout(
    procedure
    var
      LHTTP: THTTPClient;
    begin
      LHTTP := THTTPClient.Create;
      try
        LHTTP.Get(FetchRedirect(LAuthURL2));
      finally
        LHTTP.Free;
      end;
      LDone2 := LProbe2.WaitDone;
      LOp3 := StartLogin(LClient, LProbe3);
      LRedirect3 := LastRedirectURI;
    end);
  try
    LClient.Logout;
  finally
    GIdP.SetOnLogout(nil);
  end;
  Check('logout during other logins: the second login completed during the logout',
    LDone2 and (LProbe2.Successes = 1), LProbe2.Outcome);
  Check('logout during other logins: its session stays', LClient.IsAuthenticated);
  Check('logout during other logins: the callback server of the third login still listening',
    (LRedirect3 <> '') and IsListening(PortOfURL(LRedirect3)), LRedirect3);

  LClient.CancelAuthorizationFlow;
  Check('logout during other logins: the third login is cancelled', LProbe3.WaitDone, LProbe3.Outcome);
end;

/// <summary>
/// Logout and RevokeTokens end the session, not a login in progress: its callback server keeps
/// listening and its callback completes it
/// </summary>
procedure TestSessionEndKeepsLoginInProgress(ARevoke: Boolean);
var
  LClient: IIAM4DClient;
  LProbe1, LProbe2: ILoginProbe;
  LOp1, LOp2: IAsyncOperation<string>;
  LName, LAuthURL2: string;
  LHTTP: THTTPClient;
begin
  if ARevoke then
    LName := 'RevokeTokens during a login'
  else
    LName := 'Logout during a login';
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LClient := NewLocalClient;
  LProbe1 := TLoginProbe.Create;
  LOp1 := StartLogin(LClient, LProbe1);
  Check(LName + ': the first login completes', LProbe1.WaitDone, LProbe1.Outcome);
  GBrowser.WaitIdle;

  // Second login: the user is still in the browser
  GBrowser.Reset(bmIgnore);
  LProbe2 := TLoginProbe.Create;
  LOp2 := StartLogin(LClient, LProbe2);
  LAuthURL2 := GBrowser.LastURL;
  if ARevoke then
    LClient.RevokeTokens
  else
    LClient.Logout;
  Check(LName + ': the first session is ended', not LClient.IsAuthenticated);
  Check(LName + ': the callback server of the login keeps listening',
    IsListening(PortOfURL(LastRedirectURI)), LastRedirectURI);

  // The user comes back from the browser: the login completes
  LHTTP := THTTPClient.Create;
  try
    LHTTP.Get(FetchRedirect(LAuthURL2));
  finally
    LHTTP.Free;
  end;
  Check(LName + ': the login completes', LProbe2.WaitDone and (LProbe2.Successes = 1), LProbe2.Outcome);
  Check(LName + ': its session is stored', LClient.IsAuthenticated);
  if not LProbe2.WaitDone(0) then
    LClient.CancelAuthorizationFlow;
end;

/// <summary>
/// Two logins started at the same time: the second replaces the first (the browser of the first is
/// opened outside the lock of the starts); its callback is checked against its own state, nonce and
/// PKCE verifier and completes it
/// </summary>
procedure TestFlowStartsOneAtATime;
var
  LClient: IIAM4DClient;
  LProbeA, LProbeB: ILoginProbe;
  LOpA, LOpB: IAsyncOperation<string>;
  LDoneB: TEvent;
  LThread: TThread;
  LStartedB: Boolean;
  LHTTP: THTTPClient;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbeA := TLoginProbe.Create;
  LProbeB := TLoginProbe.Create;
  LDoneB := TEvent.Create(nil, True, False, '');
  LThread := nil;
  LStartedB := False;
  try
    // While the first start opens the browser, a second one starts on another thread
    GBrowser.SetOnOpen(
      procedure(AURL: string)
      begin
        GBrowser.SetOnOpen(nil);
        LThread := TThread.CreateAnonymousThread(
          procedure
          begin
            LOpB := StartLogin(LClient, LProbeB);
            LDoneB.SetEvent;
          end);
        LThread.FreeOnTerminate := False;
        LThread.Start;
        LStartedB := LDoneB.WaitFor(WAIT_MS) = wrSignaled;
      end);
    LOpA := StartLogin(LClient, LProbeA);
    Check('logins started together: the second starts while the first opens the browser', LStartedB);
    if Assigned(LThread) then
      LThread.WaitFor;
    Check('logins started together: the first is replaced', LProbeA.WaitDone and IsCancelledOnce(LProbeA),
      LProbeA.Outcome);

    // The user completes the second login in the browser
    LHTTP := THTTPClient.Create;
    try
      LHTTP.Get(FetchRedirect(GBrowser.LastURL));
    finally
      LHTTP.Free;
    end;
    Check('logins started together: the second completes', LProbeB.WaitDone and (LProbeB.Successes = 1),
      LProbeB.Outcome);
  finally
    GBrowser.SetOnOpen(nil);
    LThread.Free;
    LDoneB.Free;
    if not LProbeB.WaitDone(0) then
      LClient.CancelAuthorizationFlow;
  end;
end;

/// <summary>
/// A login started while the callback server of the previous one is being stopped (on the thread of
/// its code exchange): that stop does not stop the server of the new login. A request held by the
/// test hook of the server keeps the stop waiting; the new login starts meanwhile
/// </summary>
procedure TestNewLoginWhileServerStops;
const
  // A start that does not wait for the stop returns within this time
  START_MS = 1000;
var
  LClient: IIAM4DClient;
  LProbe1, LProbe2: ILoginProbe;
  LOp1, LOp2: IAsyncOperation<string>;
  LHeld, LRelease, LStarted2: TEvent;
  LRequest, LStart2: TThread;
  LAuthURL1, LAuthURL2, LRedirect1, LRedirect2, LError: string;
  LHTTP: THTTPClient;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe1 := TLoginProbe.Create;
  LProbe2 := TLoginProbe.Create;
  LHeld := TEvent.Create(nil, True, False, '');
  LRelease := TEvent.Create(nil, True, False, '');
  LStarted2 := TEvent.Create(nil, True, False, '');
  LRequest := nil;
  LStart2 := nil;
  try
    LOp1 := StartLogin(LClient, LProbe1);
    LAuthURL1 := GBrowser.LastURL;
    LRedirect1 := LastRedirectURI;
    // A request of another page, held while it is answered: the stop of the server waits for it
    TIAM4DIndyHttpCallbackServer.TestOnRequest :=
      procedure(ADocument: string)
      begin
        if ADocument = '/held' then
        begin
          LHeld.SetEvent;
          LRelease.WaitFor(WAIT_MS);
        end;
      end;
    LRequest := TThread.CreateAnonymousThread(
      procedure
      var
        LGet: THTTPClient;
      begin
        LGet := THTTPClient.Create;
        try
          try
            LGet.Get(Format('http://127.0.0.1:%d/held', [PortOfURL(LRedirect1)]));
          except
            // Cut when the server stops
          end;
        finally
          LGet.Free;
        end;
      end);
    LRequest.FreeOnTerminate := False;
    LRequest.Start;
    Check('login while the server stops: the request is held', LHeld.WaitFor(WAIT_MS) = wrSignaled);

    // The user completes the first login: its server is stopped once the session is stored
    LHTTP := THTTPClient.Create;
    try
      LHTTP.Get(FetchRedirect(LAuthURL1));
    finally
      LHTTP.Free;
    end;
    Check('login while the server stops: the first login stores its session',
      WaitUntil(
        function: Boolean
        begin
          Result := LClient.IsAuthenticated;
        end));
    Check('login while the server stops: its stop waits for the request', not LProbe1.WaitDone(0),
      LProbe1.Outcome);

    // The second login starts while that stop waits. Its start may wait for the stop: the request
    // is released in any case
    LStart2 := TThread.CreateAnonymousThread(
      procedure
      begin
        LOp2 := StartLogin(LClient, LProbe2);
        LStarted2.SetEvent;
      end);
    LStart2.FreeOnTerminate := False;
    LStart2.Start;
    LStarted2.WaitFor(START_MS);
    LRelease.SetEvent;
    LStart2.WaitFor;
    LAuthURL2 := GBrowser.LastURL;
    LRedirect2 := LastRedirectURI;
    Check('login while the server stops: the second login starts', LStarted2.WaitFor(0) = wrSignaled);
    Check('login while the server stops: the first login completes', LProbe1.WaitDone and
      (LProbe1.Successes = 1), LProbe1.Outcome);
    LRequest.WaitFor;
  finally
    LRelease.SetEvent;
    if Assigned(LStart2) then
      LStart2.WaitFor;
    if Assigned(LRequest) then
      LRequest.WaitFor;
    TIAM4DIndyHttpCallbackServer.TestOnRequest := nil;
    LStart2.Free;
    LRequest.Free;
    LStarted2.Free;
    LRelease.Free;
    LHeld.Free;
  end;

  Check('login while the server stops: the server of the second login listens',
    IsListening(PortOfURL(LRedirect2)), LRedirect2);
  LError := '';
  LHTTP := THTTPClient.Create;
  try
    try
      LHTTP.Get(FetchRedirect(LAuthURL2));
    except
      on E: Exception do
        LError := E.ClassName + ': ' + E.Message;
    end;
  finally
    LHTTP.Free;
  end;
  Check('login while the server stops: the callback of the second login arrives', LError.IsEmpty, LError);
  Check('login while the server stops: the second login completes',
    LError.IsEmpty and LProbe2.WaitDone and (LProbe2.Successes = 1), LProbe2.Outcome);
  if not LProbe2.WaitDone(0) then
    LClient.CancelAuthorizationFlow;
end;

/// <summary>
/// A callback whose processing fails stops the local handler, unless another flow started while it
/// was processed (its context set, its start found the server listening): that flow keeps the server
/// </summary>
procedure TestFailedCallbackKeepsNewFlowListening;

  function FlowContext(AFlow: Integer): TIAM4DOAuthContext;
  begin
    Result.Clear;
    Result.State := Format('state-of-flow-%d', [AFlow]);
    Result.Nonce := 'nonce';
    Result.PKCEVerifier := 'verifier';
    Result.PKCEChallenge := 'challenge';
    Result.RedirectURI := 'http://localhost/callback';
  end;

var
  LHandler: TIAM4DLocalCallbackHandler;
  LHandlerRef: IIAM4DCallbackHandler;
  LErrorSeen: TEvent;
  LPort, LRound: Integer;
  LStartNew: Boolean;
  LNewContext: TIAM4DOAuthContext;
  LName, LError: string;
  LHTTP: THTTPClient;
begin
  LPort := FreePort;
  LErrorSeen := TEvent.Create(nil, True, False, '');
  LHandler := TIAM4DLocalCallbackHandler.Create(LPort, '/callback');
  LHandlerRef := LHandler;
  try
    for LRound := 0 to 1 do
    begin
      LStartNew := LRound = 1;
      // Context of the flow started while the callback is processed
      LNewContext := FlowContext(2 * LRound + 1);
      if LStartNew then
        LName := 'failed callback, another flow started meanwhile'
      else
        LName := 'failed callback';
      LErrorSeen.ResetEvent;
      LHandler.SetOAuthContext(FlowContext(2 * LRound));
      LHandler.SetOnCodeReceived(
        procedure(ACode, AState, AKeycloakActionStatus: string)
        begin
          if LStartNew then
          begin
            LHandler.SetOAuthContext(LNewContext);
            LHandler.Start;
          end;
          raise EIAM4DException.Create('Code exchange failed');
        end);
      LHandler.SetOnError(
        procedure(AException: Exception)
        begin
          LErrorSeen.SetEvent;
        end);
      LHandler.Start;

      LError := '';
      LHTTP := THTTPClient.Create;
      try
        try
          LHTTP.Get(Format('http://127.0.0.1:%d/callback?code=c&state=%s', [LPort, FlowContext(2 * LRound).State]));
        except
          on E: Exception do
            LError := E.ClassName + ': ' + E.Message;
        end;
      finally
        LHTTP.Free;
      end;
      Check(LName + ': the callback is accepted', LError.IsEmpty, LError);
      // OnError comes after the stop
      if Check(LName + ': OnError', LErrorSeen.WaitFor(WAIT_MS) = wrSignaled) then
      begin
        if LStartNew then
          Check(LName + ': the server keeps listening', IsListening(LPort))
        else
          Check(LName + ': the server is stopped', not IsListening(LPort));
      end;
    end;
  finally
    LHandler.SetOnCodeReceived(nil);
    LHandler.SetOnError(nil);
    LHandlerRef := nil;
    LErrorSeen.Free;
  end;
end;

/// <summary>
/// The browser is opened outside the lock of the starts: an opening that waits for the main thread
/// (FMX on Android and iOS) does not block a Configure or a CancelAuthorizationFlow called there.
/// The login is ended by them (cancelled)
/// </summary>
procedure TestFlowEndedWhileBrowserOpens(const AName: string; const AEnd: TProc<IIAM4DClient>);
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LEnded: TEvent;
  LThread: TThread;
  LEndedDuringOpen: Boolean;
  LEndError: string;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LEnded := TEvent.Create(nil, True, False, '');
  LThread := nil;
  LEndedDuringOpen := False;
  LEndError := '';
  try
    // While the start opens the browser, another thread ends the login
    GBrowser.SetOnOpen(
      procedure(AURL: string)
      begin
        GBrowser.SetOnOpen(nil);
        LThread := TThread.CreateAnonymousThread(
          procedure
          begin
            try
              try
                AEnd(LClient);
              except
                on E: Exception do
                  LEndError := E.ClassName + ': ' + E.Message;
              end;
            finally
              LEnded.SetEvent;
            end;
          end);
        LThread.FreeOnTerminate := False;
        LThread.Start;
        LEndedDuringOpen := LEnded.WaitFor(WAIT_MS) = wrSignaled;
      end);
    LOp := StartLogin(LClient, LProbe);
    Check(AName + ' while the browser opens: it does not wait for the opening', LEndedDuringOpen);
    Check(AName + ' while the browser opens: no error', (LEnded.WaitFor(WAIT_MS) = wrSignaled) and
      LEndError.IsEmpty, LEndError);
    if Assigned(LThread) then
      LThread.WaitFor;
    Check(AName + ' while the browser opens: the login is cancelled', LProbe.WaitDone and IsCancelledOnce(LProbe),
      LProbe.Outcome);
  finally
    GBrowser.SetOnOpen(nil);
    LThread.Free;
    LEnded.Free;
    LClient.CancelAuthorizationFlow;
  end;
end;

procedure TestFlowEndedWhileBrowserOpensByConfigure;
begin
  TestFlowEndedWhileBrowserOpens('configuration',
    procedure(AClient: IIAM4DClient)
    begin
      (AClient as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New
        .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID).Config);
    end);
end;

procedure TestFlowEndedWhileBrowserOpensByCancel;
begin
  TestFlowEndedWhileBrowserOpens('CancelAuthorizationFlow',
    procedure(AClient: IIAM4DClient)
    begin
      AClient.CancelAuthorizationFlow;
    end);
end;
/// <summary>
/// A login started on a worker thread replaces one whose handlers run on the main thread
/// (dmSynchronize): the start does not wait for the main thread, which may be blocked meanwhile in
/// CancelAuthorizationFlow (it waits for the start)
/// </summary>
procedure TestReplacedFlowWithMainThreadHandlers;
var
  LClient: IIAM4DClient;
  LProbeB: ILoginProbe;
  LOpA, LOpB: IAsyncOperation<string>;
  LFinallyA, LDoneB: TEvent;
  LThread: TThread;
  LStarted: Boolean;
  LWaited: Integer;
begin
  GIdP.Reset;
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbeB := TLoginProbe.Create;
  LFinallyA := TEvent.Create(nil, True, False, '');
  LDoneB := TEvent.Create(nil, True, False, '');
  LThread := nil;
  try
    LOpA := LClient.StartAuthorizationFlowAsync
      .OnFinally(
        procedure
        begin
          LFinallyA.SetEvent;
        end)
      .DispatchMode(TAsyncCallbackDispatchMode.dmSynchronize)
      .Run;
    LThread := TThread.CreateAnonymousThread(
      procedure
      begin
        LOpB := StartLogin(LClient, LProbeB);
        LDoneB.SetEvent;
      end);
    LThread.FreeOnTerminate := False;
    LThread.Start;
    // The main thread does not serve Synchronize here: a start waiting for it would not end
    LStarted := LDoneB.WaitFor(WAIT_MS) = wrSignaled;
    Check('login replacing one with main thread handlers: started without the main thread', LStarted);
    // Now the main thread runs the handlers of the login replaced
    LWaited := 0;
    while (LFinallyA.WaitFor(0) <> wrSignaled) and (LWaited < WAIT_MS) do
    begin
      CheckSynchronize(10);
      Inc(LWaited, 10);
    end;
    Check('login replacing one with main thread handlers: the first ends on the main thread',
      LFinallyA.WaitFor(0) = wrSignaled);
    LThread.WaitFor;
  finally
    LClient.CancelAuthorizationFlow;
    // Handlers still queued for the main thread
    CheckSynchronize(0);
    LThread.Free;
    LDoneB.Free;
    LFinallyA.Free;
  end;
end;

/// <summary>
/// GetIsAuthenticated, GetIDTokenClaims and GetGrantedScopes read the tokens and their validity in
/// one lock: a login on another thread stores its tokens only after the read
/// </summary>
procedure TestTokenReadsInOneLock;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;

  procedure CheckRead(const AName: string; const ARead: TProc);
  var
    LDone: TEvent;
    LThread: TThread;
    LWaited, LArmed: Boolean;
  begin
    LDone := TEvent.Create(nil, True, False, '');
    LThread := nil;
    LWaited := False;
    LArmed := True;
    try
      // At the first read of the storage, a login starts on another thread
      LStorage.OnRead :=
        procedure
        begin
          if not LArmed then
            Exit;
          LArmed := False;
          LThread := TThread.CreateAnonymousThread(
            procedure
            begin
              try
                LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
              finally
                LDone.SetEvent;
              end;
            end);
          LThread.FreeOnTerminate := False;
          LThread.Start;
          LWaited := LDone.WaitFor(300) = wrTimeout;
        end;
      ARead();
      Check(AName + ': a login stores its tokens after the read', LWaited);
      Check(AName + ': the login completes', LDone.WaitFor(WAIT_MS) = wrSignaled);
      if Assigned(LThread) then
        LThread.WaitFor;
    finally
      LStorage.OnRead := nil;
      LThread.Free;
      LDone.Free;
    end;
  end;

begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  CheckRead('IsAuthenticated',
    procedure
    begin
      LClient.IsAuthenticated;
    end);
  CheckRead('GetIDTokenClaims',
    procedure
    begin
      LClient.GetIDTokenClaims;
    end);
  CheckRead('GetGrantedScopes',
    procedure
    begin
      LClient.GetGrantedScopes;
    end);
  LClient := nil;
end;

/// <summary>
/// IsAuthenticated reads presence and validity only: a storage that cannot decode its tokens
/// (LoadTokens raises) does not make the property raise
/// </summary>
procedure TestIsAuthenticatedDoesNotLoadTokens;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LResult: Boolean;
  LError: string;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithCustomStorage(LStorage).Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LStorage.FailLoads := True;
  LResult := False;
  LError := '';
  try
    LResult := LClient.IsAuthenticated;
  except
    on E: Exception do
      LError := E.ClassName + ': ' + E.Message;
  end;
  LStorage.FailLoads := False;
  Check('IsAuthenticated with tokens it cannot load: no error', LError.IsEmpty, LError);
  Check('IsAuthenticated with tokens it cannot load: the refresh token is valid', LResult);
  LClient := nil;
end;

/// <summary>AuthenticateClient returns the token it obtained, not the one stored after it</summary>
procedure TestAuthenticateClientReturnsItsToken;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LToken: string;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New
    .ForClientCredentials(GIdP.BaseURL, REALM, CLIENT_ID, PWD_CLIENT_SECRET)
    .WithCustomStorage(LStorage).Build;
  // Another request stores its tokens right after this one
  LStorage.AfterSave :=
    procedure(ATokens: TIAM4DTokens)
    var
      LOther: TIAM4DTokens;
    begin
      LOther := ATokens;
      LOther.AccessToken := 'at-of-another-request';
      LStorage.SaveTokens(LOther);
    end;
  LToken := LClient.AuthenticateClient;
  LStorage.AfterSave := nil;
  Check('AuthenticateClient: the token it obtained', LToken.StartsWith('at-client_credentials-'), LToken);
  LClient := nil;
end;

/// <summary>
/// The stored tokens cannot be read: GetAccessToken raises the error of the storage and clears
/// them, so the next call asks for a login
/// </summary>
procedure TestStorageUnreadableAtGetAccessToken;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LRaised: Boolean;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LStorage.FailLoads := True;
  LRaised := False;
  try
    LClient.GetAccessToken;
  except
    on ETestStorage do
      LRaised := True;
  end;
  LStorage.FailLoads := False;
  Check('unreadable storage, GetAccessToken: the error of the storage', LRaised);
  Check('unreadable storage, GetAccessToken: the tokens are cleared', not LStorage.HasTokens);
  Check('unreadable storage, GetAccessToken: the next call asks for a login',
    RaisesClass(
      procedure
      begin
        LClient.GetAccessToken;
      end, EIAM4DRefreshTokenExpiredException));
  LClient := nil;
end;

/// <summary>
/// A valid access token is returned without checking the refresh token: a storage that cannot
/// check it neither fails GetAccessToken nor loses the session
/// </summary>
procedure TestAccessTokenWithoutRefreshCheck;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LToken: string;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LStorage.FailRefreshValidity := True;
  try
    LToken := '';
    try
      LToken := LClient.GetAccessToken;
    except
      on E: Exception do
        LToken := E.ClassName + ': ' + E.Message;
    end;
    Check('refresh token not checkable, access token valid: GetAccessToken returns it',
      LToken.StartsWith('at-'), LToken);
    Check('refresh token not checkable, access token valid: the session stays', LStorage.HasTokens);
  finally
    LStorage.FailRefreshValidity := False;
  end;
  LClient := nil;
end;

/// <summary>
/// refresh_expires_in 0 or absent (Keycloak: an offline token): the refresh token has no local
/// expiry, in the token record, in its stored form, in the default storage and in the client
/// </summary>
procedure TestRefreshTokenWithoutExpiry;
var
  LTokens, LAgain: TIAM4DTokens;
  LJSON: TJSONObject;
  LAES: IIAM4DTokenStorage;
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LFirst, LToken, LKept: string;
  LSeconds: Double;

  function Parse(const AText: string): TIAM4DTokens;
  var
    LObject: TJSONObject;
  begin
    LObject := TJSONObject.ParseJSONValue(AText) as TJSONObject;
    try
      Result := TIAM4DTokens.FromJSONObject(LObject);
    finally
      LObject.Free;
    end;
  end;

begin
  Check('IAM4D_NO_TOKEN_EXPIRY is 9999-01-01', SameDateTime(IAM4D_NO_TOKEN_EXPIRY, EncodeDate(9999, 1, 1)),
    DateToISO8601(IAM4D_NO_TOKEN_EXPIRY, True));
  LTokens := Parse('{"access_token":"a","refresh_token":"r","expires_in":300,"refresh_expires_in":1800}');
  LSeconds := (LTokens.RefreshTokenExpiry - TDateTime.NowUTC) * SecsPerDay;
  Check('refresh_expires_in 1800: expiry in 1800 s', (LSeconds > 1790) and (LSeconds < 1810),
    DateToISO8601(LTokens.RefreshTokenExpiry, True));
  // Nothing to renew the session with: it ends with the access token
  LTokens := Parse('{"access_token":"a","expires_in":300}');
  Check('no refresh token: expiry of the access token',
    SameDateTime(LTokens.RefreshTokenExpiry, LTokens.AccessTokenExpiry) and (LTokens.AccessTokenExpiry > 0),
    DateToISO8601(LTokens.RefreshTokenExpiry, True));
  LTokens := Parse('{"access_token":"a","refresh_token":"r","expires_in":300}');
  Check('refresh_expires_in absent: no local expiry', SameDateTime(LTokens.RefreshTokenExpiry, IAM4D_NO_TOKEN_EXPIRY),
    DateToISO8601(LTokens.RefreshTokenExpiry, True));
  LTokens := Parse('{"access_token":"a","refresh_token":"r","expires_in":300,"refresh_expires_in":0}');
  Check('refresh_expires_in 0: no local expiry', SameDateTime(LTokens.RefreshTokenExpiry, IAM4D_NO_TOKEN_EXPIRY),
    DateToISO8601(LTokens.RefreshTokenExpiry, True));

  // Stored form: the same value comes back, it is not computed again
  LJSON := TIAM4DTokens.ToJSONObject(LTokens);
  try
    LAgain := TIAM4DTokens.FromJSONObject(LJSON);
  finally
    LJSON.Free;
  end;
  Check('stored form: no local expiry kept', SameDateTime(LAgain.RefreshTokenExpiry, IAM4D_NO_TOKEN_EXPIRY),
    DateToISO8601(LAgain.RefreshTokenExpiry, True));

  // Default storage, with an expiry buffer of ten years
  LAES := TIAM4DAESMemoryTokenStorageRawKey32.Create(TIAM4DCryptoUtils.GenerateSecureRandomBytes(32),
    TEncoding.UTF8.GetBytes('test'), 10 * 365 * SecsPerDay);
  LAES.SaveTokens(LTokens);
  Check('AES storage: refresh token valid', LAES.IsRefreshTokenValid);
  Check('AES storage: no local expiry kept', SameDateTime(LAES.LoadTokens.RefreshTokenExpiry, IAM4D_NO_TOKEN_EXPIRY));
  LAES := nil;

  // Client: login, refresh and logout with an offline token
  GIdP.Reset(tmOfflineToken);
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Build;
  LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('login: stored without a local expiry',
    SameDateTime(LStorage.LoadTokens.RefreshTokenExpiry, IAM4D_NO_TOKEN_EXPIRY),
    DateToISO8601(LStorage.LoadTokens.RefreshTokenExpiry, True));
  Check('login: authenticated', LClient.IsAuthenticated);
  // The test storage has no expiry buffer: the access token is reported expired
  LStorage.AccessExpired := True;
  try
    LToken := LClient.GetAccessToken;
  finally
    LStorage.AccessExpired := False;
  end;
  Check('refresh with the offline token', LToken.StartsWith('at-refresh_token-') and
    (ParamValue(GIdP.LastToken, 'refresh_token') = 'rt-' + LFirst.Substring(3)), LToken);
  Check('refresh: the new refresh token has no local expiry either',
    SameDateTime(LStorage.LoadTokens.RefreshTokenExpiry, IAM4D_NO_TOKEN_EXPIRY));

  // Refresh answered without refresh_token: the kept one keeps its (no) expiry
  LKept := LStorage.LoadTokens.RefreshToken;
  GIdP.SetBehavior(tmRefreshNoRotation);
  LStorage.AccessExpired := True;
  try
    LToken := LClient.GetAccessToken;
  finally
    LStorage.AccessExpired := False;
  end;
  Check('refresh without rotation: refresh token and no local expiry kept',
    (LStorage.LoadTokens.RefreshToken = LKept) and (LStorage.LoadTokens.AccessToken = LToken) and
    SameDateTime(LStorage.LoadTokens.RefreshTokenExpiry, IAM4D_NO_TOKEN_EXPIRY), LToken);
  Check('still authenticated', LClient.IsAuthenticated);

  LClient.Logout;
  Check('logout: the offline session is ended with its refresh token', (GIdP.LogoutCount = 1) and
    (ParamValue(GIdP.LastLogout, 'refresh_token') = LKept), GIdP.LogoutRefreshTokens);
  LClient := nil;
end;

/// <summary>
/// GenerateLogoutURL: a client not configured says so (not that the discovery document lacks the
/// endpoint), and an invalid redirect is refused before the tokens are read
/// </summary>
procedure TestLogoutURLErrors;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LMessage: string;
  LClass: TClass;
begin
  LClient := TIAM4DKeycloakClient.Create;
  LMessage := '';
  try
    LClient.GenerateLogoutURL;
  except
    on E: Exception do
      LMessage := E.Message;
  end;
  Check('logout URL of a client not configured: "not configured"', LMessage.Contains('not configured'), LMessage);
  LClient := nil;

  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LStorage.FailLoads := True;
  LClass := nil;
  try
    LClient.GenerateLogoutURL('javascript:alert(1)');
  except
    on E: Exception do
    begin
      LClass := E.ClassType;
      LMessage := E.Message;
    end;
  end;
  LStorage.FailLoads := False;
  Check('logout URL, invalid redirect and unreadable storage: the redirect is refused',
    LClass = EIAM4DInvalidConfigurationException, LMessage);
  LClient := nil;
end;

/// <summary>
/// GetAccessToken waits for a refresh in progress with the setup of configuration A; meanwhile the
/// client is configured again (B) and B logs in. The waiting call must not refresh the tokens of B
/// with the setup of A (token endpoint and credentials of A)
/// </summary>
procedure TestRefreshOvertakenByConfigure;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LWaitingError: string;
  LFirst, LWaiting: TThread;
  LCountAfterLogin: Integer;
  LWaitingRead: TEvent;
begin
  GIdP.Reset(tmShortLived);
  LStorage := TTestTokenStorage.Create;
  // Stale at once, as with the expiry buffer of the default storage: each call refreshes
  LStorage.AccessExpired := True;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithCustomStorage(LStorage).Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LWaitingRead := TEvent.Create(nil, True, False, '');
  GIdP.SetRefreshDelay(SLOW_TOKEN_MS);
  GIdP.TokenRequested.ResetEvent;
  LWaitingError := '';
  // Holds the refresh lock while its refresh waits for the answer
  LFirst := TThread.CreateAnonymousThread(
    procedure
    begin
      try
        LClient.GetAccessToken;
      except
        // Its tokens are not stored after the new configuration: not what is checked here
      end;
    end);
  LFirst.FreeOnTerminate := False;
  LWaiting := TThread.CreateAnonymousThread(
    procedure
    begin
      try
        LClient.GetAccessToken;
      except
        on E: Exception do
          LWaitingError := E.ClassName + ': ' + E.Message;
      end;
    end);
  LWaiting.FreeOnTerminate := False;
  LFirst.Start;
  try
    Check('refresh overtaken by a configuration: first refresh sent',
      GIdP.TokenRequested.WaitFor(WAIT_MS) = wrSignaled);
    // Reads the setup of A, then the storage (the signal), then waits for the refresh lock
    LStorage.OnRead :=
      procedure
      begin
        if TThread.Current.ThreadID = LWaiting.ThreadID then
          LWaitingRead.SetEvent;
      end;
    LWaiting.Start;
    Check('refresh overtaken by a configuration: the waiting call read the setup of A',
      LWaitingRead.WaitFor(WAIT_MS) = wrSignaled);
    LStorage.OnRead := nil;
    (LClient as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
      CLIENT_ID).WithCustomStorage(LStorage).Config);
    // Tokens of B, stale at once (tmShortLived): a refresh would send their refresh token
    LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    LCountAfterLogin := GIdP.TokenCount;
  finally
    LStorage.OnRead := nil;
    LFirst.WaitFor;
    LFirst.Free;
    LWaiting.WaitFor;
    LWaiting.Free;
    LWaitingRead.Free;
  end;
  GIdP.SetRefreshDelay(0);
  Check('refresh overtaken by a configuration: the tokens of B are not refreshed with the setup of A',
    GIdP.TokenCount = LCountAfterLogin, Format('%d token requests after the login of B',
    [GIdP.TokenCount - LCountAfterLogin]));
  Check('refresh overtaken by a configuration: the waiting call fails', LWaitingError.Contains('configured again'),
    'error: ' + LWaitingError);
  Check('refresh overtaken by a configuration: the session of B stays', LClient.IsAuthenticated or
    LClient.GetAccessToken.StartsWith('at-'));
  LClient := nil;
end;

// The stored tokens cannot be read (a corrupted entry): Logout and RevokeTokens raise, and clear them
procedure TestStorageUnreadableAtLogout;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LRaised: Boolean;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LStorage.FailLoads := True;
  LRaised := False;
  try
    LClient.Logout;
  except
    on ETestStorage do
      LRaised := True;
  end;
  Check('unreadable storage, Logout: the error of the storage', LRaised);
  Check('unreadable storage, Logout: the tokens are cleared', not LStorage.HasTokens);

  LStorage.FailLoads := False;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LStorage.FailLoads := True;
  LRaised := False;
  try
    LClient.RevokeTokens;
  except
    on ETestStorage do
      LRaised := True;
  end;
  Check('unreadable storage, RevokeTokens: the error of the storage', LRaised);
  Check('unreadable storage, RevokeTokens: the tokens are cleared', not LStorage.HasTokens);

  LStorage.FailLoads := False;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LStorage.FailHasTokens := True;
  LRaised := False;
  try
    LClient.RevokeTokens;
  except
    on ETestStorage do
      LRaised := True;
  end;
  LStorage.FailHasTokens := False;
  Check('storage that cannot tell whether it has tokens, RevokeTokens: the error of the storage', LRaised);
  Check('storage that cannot tell whether it has tokens, RevokeTokens: the tokens are cleared',
    not LStorage.HasTokens);
  LClient := nil;
end;

// Logout without refresh token (RP-Initiated Logout as a form POST, nothing in the URL): the
// id_token_hint of the session being ended, also when another login stores its tokens while the
// logout runs
procedure TestLogoutHintOfItsSession;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LTokens, LOther: TIAM4DTokens;
  LRaised: Boolean;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithExternalCallback(EXTERNAL_CALLBACK)
    .WithUserLoadMode(ulmTokenOnly)
    .WithCustomStorage(LStorage)
    .Build;
  LTokens := Default(TIAM4DTokens);
  LTokens.AccessToken := 'at-ended';
  LTokens.IDToken := 'id-of-the-ended-session';
  LTokens.AccessTokenExpiry := TDateTime.NowUTC + 1 / 24;
  LStorage.SaveTokens(LTokens);
  LOther := LTokens;
  LOther.AccessToken := 'at-other';
  LOther.IDToken := 'id-of-another-login';
  // Right after the logout loaded the session, another login takes its place: a later read would
  // see it
  LStorage.AfterLoad :=
    procedure
    begin
      LStorage.AfterLoad := nil;
      LStorage.SaveTokens(LOther);
    end;
  try
    LClient.Logout;
  finally
    LStorage.AfterLoad := nil;
  end;
  Check('logout without refresh token: requested once', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  CheckEquals('logout without refresh token: POST', 'POST', GIdP.LastLogoutMethod);
  CheckEquals('logout without refresh token: nothing in the URL query', '', GIdP.LastLogoutQuery);
  CheckEquals('logout without refresh token: id_token_hint of the session being ended (form)',
    'id-of-the-ended-session', ParamValue(GIdP.LastLogout, 'id_token_hint'));
  CheckEquals('logout without refresh token: client_id (form)', CLIENT_ID, ParamValue(GIdP.LastLogout, 'client_id'));

  // Without an id_token either: Keycloak would only ask the user to confirm, the session would stay
  LTokens.IDToken := '';
  LStorage.SaveTokens(LTokens);
  LRaised := False;
  try
    LClient.Logout;
  except
    on E: EIAM4DException do
      LRaised := True;
  end;
  Check('logout without refresh token nor id_token: EIAM4DException', LRaised);
  Check('logout without refresh token nor id_token: no request', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  Check('logout without refresh token nor id_token: the local tokens are cleared', not LStorage.HasTokens);
  LClient := nil;
end;

type
  // Sets ADestroyed when freed: the client that holds it, alone, has been destroyed
  TDestroySignalStorage = class(TTestTokenStorage)
  private
    FDestroyed: TEvent;
  public
    constructor Create(ADestroyed: TEvent);
    destructor Destroy; override;
  end;

  // The only reference of the test to the client, released by the handler of its login
  IClientHolder = interface
    ['{6B0F3C1E-7D41-4B7A-9A52-2E8F0D3C9B11}']
    function GetClient: IIAM4DClient;
    procedure SetClient(const AValue: IIAM4DClient);
    property Client: IIAM4DClient read GetClient write SetClient;
  end;

  TClientHolder = class(TInterfacedObject, IClientHolder)
  private
    FLock: TCriticalSection;
    FClient: IIAM4DClient;
  public
    constructor Create;
    destructor Destroy; override;
    function GetClient: IIAM4DClient;
    procedure SetClient(const AValue: IIAM4DClient);
  end;

constructor TDestroySignalStorage.Create(ADestroyed: TEvent);
begin
  inherited Create;
  FDestroyed := ADestroyed;
end;

destructor TDestroySignalStorage.Destroy;
begin
  FDestroyed.SetEvent;
  inherited;
end;

constructor TClientHolder.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
end;

destructor TClientHolder.Destroy;
begin
  FLock.Free;
  inherited;
end;

function TClientHolder.GetClient: IIAM4DClient;
begin
  FLock.Acquire;
  try
    Result := FClient;
  finally
    FLock.Release;
  end;
end;

procedure TClientHolder.SetClient(const AValue: IIAM4DClient);
var
  LReleased: IIAM4DClient;
begin
  FLock.Acquire;
  try
    LReleased := FClient;
    FClient := AValue;
  finally
    FLock.Release;
  end;
  // Outside the lock: the last reference destroys the client here
  LReleased := nil;
end;

// Helpers with out parameters: the interface temporaries of a call chain live until the end of the
// routine that holds them, here not the test, so the holder keeps the only reference to the client
procedure NewSignalledClient(ADestroyed: TEvent; const AHolder: IClientHolder);
var
  LStorage: IIAM4DTokenStorage;
begin
  LStorage := TDestroySignalStorage.Create(ADestroyed);
  AHolder.Client := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly)
    .WithCustomStorage(LStorage)
    .Build;
end;

procedure TakeClient(const AHolder: IClientHolder; out AClient: IIAM4DClient);
begin
  AClient := AHolder.Client;
end;

// The browser follows the login as soon as the flow starts: OnSuccess may run inside Run, and
// only the holder may hold the client then. ADestroyedInSuccess: destroyed inside OnSuccess
procedure StartLoginReleasingClient(const AHolder: IClientHolder; const AProbe: ILoginProbe;
  ADestroyed, ADestroyedInSuccess: TEvent; out AOperation: IAsyncOperation<string>);
var
  LClient: IIAM4DClient;
  LPromise: IAsyncPromise<string>;
begin
  TakeClient(AHolder, LClient);
  LPromise := LClient.StartAuthorizationFlowAsync
    .OnSuccess(
      procedure(const AToken: string)
      begin
        AProbe.HandleSuccess(AToken);
        // The last reference: the client is destroyed on this thread, inside the handler
        AHolder.Client := nil;
        if ADestroyed.WaitFor(0) = wrSignaled then
          ADestroyedInSuccess.SetEvent;
      end)
    .OnError(
      procedure(const AException: Exception)
      begin
        AProbe.HandleError(AException);
      end)
    .OnFinally(
      procedure
      begin
        AProbe.HandleFinally;
      end)
    .DispatchMode(TAsyncCallbackDispatchMode.dmInline);
  LClient := nil;
  AOperation := LPromise.Run;
end;

/// <summary>
/// N1: the last reference to the client released in OnSuccess of its login, on the thread of the
/// handler. The tokens are stored and the code exchange has left the client: no hang, OnFinally
/// runs, the client is destroyed there and nothing leaks (run_checked)
/// </summary>
procedure TestClientReleasedInOnSuccess;
var
  LDestroyed, LDestroyedInSuccess: TEvent;
  LHolder: IClientHolder;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LDone, LSignalled: Boolean;
begin
  GIdP.Reset;
  GBrowser.Reset(bmFollow);
  LDone := False;
  LSignalled := False;
  LDestroyed := TEvent.Create(nil, True, False, '');
  LDestroyedInSuccess := TEvent.Create(nil, True, False, '');
  try
    LHolder := TClientHolder.Create;
    NewSignalledClient(LDestroyed, LHolder);
    LProbe := TLoginProbe.Create;
    StartLoginReleasingClient(LHolder, LProbe, LDestroyed, LDestroyedInSuccess, LOp);
    LDone := LProbe.WaitDone;
    Check('client released in OnSuccess: the login completes', LDone);
    // Set by OnSuccess right after the release: the client was destroyed there, not later
    Check('client released in OnSuccess: destroyed inside OnSuccess', LDestroyedInSuccess.WaitFor(0) = wrSignaled);
    GBrowser.WaitIdle;
    Check('client released in OnSuccess: OnSuccess and OnFinally once', (LProbe.Successes = 1) and
      (LProbe.Errors = 0) and (LProbe.Finallies = 1), LProbe.Outcome);
    Check('client released in OnSuccess: the holder is empty', LHolder.Client = nil);
    LSignalled := LDestroyed.WaitFor(WAIT_MS) = wrSignaled;
    Check('client released in OnSuccess: client destroyed', LSignalled);
    Check('client released in OnSuccess: operation completed', LOp.State = TAsyncOperationState.Completed);
    LOp := nil;
  finally
    // A client still alive, or an OnSuccess still to come, would use a freed event: both kept (a leak
    // the run reports) in that case
    if LDone and LSignalled then
      LDestroyed.Free;
    if LDone then
      LDestroyedInSuccess.Free;
  end;
end;

// The stored tokens cannot be read (a corrupted entry): a new login saves its tokens over them
procedure TestStorageUnreadableAtLogin;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LHTTP: THTTPClient;
  LLocation, LBase, LError, LMessage, LDescription, LToken: string;
  LParams: TParams;
  LClass: TClass;
  LStored: TIAM4DTokens;
begin
  // External callback (code exchange): the previous session is not read at all
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithExternalCallback(EXTERNAL_CALLBACK)
    .WithUserLoadMode(ulmTokenOnly)
    .WithCustomStorage(LStorage)
    .Build;
  // A session with a valid refresh token, as far as the storage tells without reading the entry
  LStored := Default(TIAM4DTokens);
  LStored.AccessToken := 'at-corrupted';
  LStored.RefreshToken := 'rt-corrupted';
  LStored.RefreshTokenExpiry := TDateTime.NowUTC + 1 / 24;
  LStorage.SaveTokens(LStored);
  LStorage.FailLoads := True;
  LClient.InitializeAuthorizationFlow;
  LHTTP := THTTPClient.Create;
  try
    LHTTP.HandleRedirects := False;
    LLocation := LHTTP.Get(LClient.GenerateAuthURL).HeaderValue['Location'];
  finally
    LHTTP.Free;
  end;
  Check('unreadable storage, external: callback URL parses', ParseURL(LLocation, LBase, LParams, LError), LError);
  LToken := '';
  LClass := RaisedClass(
    procedure
    begin
      LToken := LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state'));
    end, LMessage, LDescription);
  LStorage.FailLoads := False;
  Check('unreadable storage, external: the login succeeds', LClass = nil, LMessage);
  CheckEquals('unreadable storage, external: its tokens stored', LToken, LStorage.LoadTokens.AccessToken);
  Check('unreadable storage, external: no session ended', GIdP.LogoutCount = 0, IntToStr(GIdP.LogoutCount));
  LClient := nil;

  // Password: the session it replaces cannot be read, so it cannot be ended; the login counts
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly)
    .WithCustomStorage(LStorage)
    .Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LStorage.FailLoads := True;
  LToken := '';
  LClass := RaisedClass(
    procedure
    begin
      LToken := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end, LMessage, LDescription);
  LStorage.FailLoads := False;
  Check('unreadable storage, password: the login succeeds', LClass = nil, LMessage);
  CheckEquals('unreadable storage, password: its tokens stored', LToken, LStorage.LoadTokens.AccessToken);
  Check('unreadable storage, password: no session ended', GIdP.LogoutCount = 0, IntToStr(GIdP.LogoutCount));
  LClient := nil;
end;

// Two password logins at once: each ends the session it overwrote, so none stays open on the server
procedure TestConcurrentPasswordLoginsEndReplaced;
const
  // How long the first save waits for the second login to read the stored session; with the read
  // inside the lock of the save it cannot, and the wait runs out
  SECOND_READ_MS = 2000;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LFirst, LA, LB, LBError, LEnded: string;
  LBRead: TEvent;
  LBThread: TThread;
  LBThreadID: TThreadID;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly)
    .WithCustomStorage(LStorage)
    .Build;
  LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LBRead := TEvent.Create(nil, True, False, '');
  LBThread := nil;
  LBThreadID := 0;
  try
    LStorage.OnRead :=
      procedure
      begin
        if (LBThreadID <> 0) and (TThread.Current.ThreadID = LBThreadID) then
          LBRead.SetEvent;
      end;
    // The save of login A starts login B, and lets it read the storage before A stores its tokens
    LStorage.BeforeSave :=
      procedure(ATokens: TIAM4DTokens)
      begin
        if Assigned(LBThread) then
          Exit;
        LBThread := TThread.CreateAnonymousThread(
          procedure
          begin
            try
              LB := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
            except
              on E: Exception do
                LBError := E.ClassName + ': ' + E.Message;
            end;
          end);
        LBThread.FreeOnTerminate := False;
        LBThreadID := LBThread.ThreadID;
        LBThread.Start;
        LBRead.WaitFor(SECOND_READ_MS);
      end;
    LA := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    if Assigned(LBThread) then
      LBThread.WaitFor;
  finally
    LStorage.BeforeSave := nil;
    LStorage.OnRead := nil;
    LBThread.Free;
    LBRead.Free;
  end;
  Check('logins at once: the second login succeeds', LBError.IsEmpty and LB.StartsWith('at-password-'), LBError);
  Check('logins at once: the second login is stored last', LClient.GetAccessToken = LB, LClient.GetAccessToken);
  LEnded := GIdP.LogoutRefreshTokens;
  Check('logins at once: two sessions ended', GIdP.LogoutCount = 2, LEnded);
  Check('logins at once: the first session is ended', LEnded.Contains('rt-' + LFirst.Substring(3) + ' '), LEnded);
  Check('logins at once: the session of the login overwritten is ended',
    LEnded.Contains('rt-' + LA.Substring(3) + ' '), LEnded);
  LClient := nil;
end;

procedure TestSessionEndedAfterNewLogin;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LLogins: Integer;
  LMessage, LDescription: string;
  LClass: TClass;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly)
    .WithCustomStorage(LStorage)
    .Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  // UserInfo refuses the token, then the refreshed one. A new login is saved right after the refresh
  // has stored its tokens, before UserInfo refuses them: the session that is over is the old one
  GIdP.SetUserInfo(uiUnauthorized, '');
  LLogins := 0;
  LStorage.AfterSave :=
    procedure(ATokens: TIAM4DTokens)
    begin
      if ATokens.AccessToken.StartsWith('at-refresh_token-') and (LLogins = 0) then
      begin
        Inc(LLogins);
        LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
      end;
    end;
  try
    LClass := RaisedClass(
      procedure
      begin
        LClient.GetUserInfo;
      end, LMessage, LDescription);
  finally
    // The storage of the client holds the client through this procedure
    LStorage.AfterSave := nil;
  end;
  Check('login after the refresh: done', LLogins = 1, IntToStr(LLogins));
  Check('login after the refresh: UserInfo refused twice', GIdP.UserInfoCount = 2, IntToStr(GIdP.UserInfoCount));
  Check('login after the refresh: the call fails, EIAM4DSessionEndedException',
    LClass = EIAM4DSessionEndedException, LMessage);
  Check('login after the refresh: the new login is kept', LClient.IsAuthenticated);
  Check('login after the refresh: its access token', LClient.GetAccessToken.StartsWith('at-password-'),
    LStorage.LoadTokens.AccessToken);
  LClient := nil;
end;

procedure TestStorageFailsAtLogin;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LHTTP: THTTPClient;
  LLocation, LBase, LError, LMessage, LDescription, LFirst, LEnded: string;
  LParams: TParams;
  LClass: TClass;
  LStored: TIAM4DTokens;
begin
  // External callback: the tokens of the login cannot be stored, the session they opened is ended
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LStorage.FailSaves := True;
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithExternalCallback(EXTERNAL_CALLBACK)
    .WithCustomStorage(LStorage)
    .Build;
  LClient.InitializeAuthorizationFlow;
  LHTTP := THTTPClient.Create;
  try
    LHTTP.HandleRedirects := False;
    LLocation := LHTTP.Get(LClient.GenerateAuthURL).HeaderValue['Location'];
  finally
    LHTTP.Free;
  end;
  Check('external: callback URL parses', ParseURL(LLocation, LBase, LParams, LError), LError);
  LClass := RaisedClass(
    procedure
    begin
      LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state'));
    end, LMessage, LDescription);
  Check('external, tokens not stored: the error of the storage', LClass = ETestStorage, LMessage);
  Check('external, tokens not stored: no session, no user', not LClient.IsAuthenticated and (LClient.GetUser = nil));
  Check('external, tokens not stored: the new session is ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  LClient := nil;

  // Password: the same, and the previous session stays (stored and open)
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithCustomStorage(LStorage)
    .Build;
  LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LStorage.FailSaves := True;
  LClass := RaisedClass(
    procedure
    begin
      LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end, LMessage, LDescription);
  LStorage.FailSaves := False;
  LEnded := ParamValue(GIdP.LastLogout, 'refresh_token');
  Check('password, tokens not stored: the error of the storage', LClass = ETestStorage, LMessage);
  Check('password, tokens not stored: one session ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  Check('password, tokens not stored: the new one, not the previous', LEnded.StartsWith('rt-password-') and
    (LEnded <> 'rt-' + LFirst.Substring(3)), LEnded);
  CheckEquals('password, tokens not stored: tokens of the previous session', LFirst, LClient.GetAccessToken);
  // A login that stores its tokens ends the previous session, after it has stored them
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('password, tokens stored: the previous session is ended', GIdP.LogoutCount = 2, IntToStr(GIdP.LogoutCount));
  CheckEquals('password, tokens stored: refresh token of the previous session', 'rt-' + LFirst.Substring(3),
    ParamValue(GIdP.LastLogout, 'refresh_token'));
  LClient := nil;

  // A storage with the tokens of a previous run: cleared when the client is created, no session
  LStorage := TTestTokenStorage.Create;
  LStored := Default(TIAM4DTokens);
  LStored.AccessToken := 'at-previous-run';
  LStored.RefreshToken := 'rt-previous-run';
  LStored.AccessTokenExpiry := TDateTime.NowUTC + 1;
  LStored.RefreshTokenExpiry := TDateTime.NowUTC + 1;
  LStorage.SaveTokens(LStored);
  LClient := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithCustomStorage(LStorage)
    .Build;
  Check('storage of a previous run: cleared, no session and no user', not LStorage.HasTokens and
    not LClient.IsAuthenticated and (LClient.GetUser = nil));
  LClient := nil;
end;

type
  ETestConstruction = class(Exception);

  // Raises before the client creates anything: Destroy runs on an object without locks or pool
  TUnbuiltClient = class(TIAM4DKeycloakClient)
  public
    constructor Create;
  end;

  // Encrypt raises ETestStorage while FailEncrypt is set; the rest goes to the wrapped provider
  TFailingCryptoProvider = class(TInterfacedObject, IIAM4DStorageCryptoProvider)
  private
    FInner: IIAM4DStorageCryptoProvider;
  public
    FailEncrypt: Boolean;
    constructor Create(const AInner: IIAM4DStorageCryptoProvider);
    function Encrypt(const APlaintext, AAAD: TBytes): TBytes;
    function Decrypt(const ACiphertext, AAAD: TBytes): TBytes;
    function GetProviderName: string;
    function GetAlgorithm: string;
  end;

constructor TUnbuiltClient.Create;
begin
  raise ETestConstruction.Create('Test client: not built');
end;

constructor TFailingCryptoProvider.Create(const AInner: IIAM4DStorageCryptoProvider);
begin
  inherited Create;
  FInner := AInner;
end;

function TFailingCryptoProvider.Encrypt(const APlaintext, AAAD: TBytes): TBytes;
begin
  if FailEncrypt then
    raise ETestStorage.Create('Test crypto provider: encryption refused');
  Result := FInner.Encrypt(APlaintext, AAAD);
end;

function TFailingCryptoProvider.Decrypt(const ACiphertext, AAAD: TBytes): TBytes;
begin
  Result := FInner.Decrypt(ACiphertext, AAAD);
end;

function TFailingCryptoProvider.GetProviderName: string;
begin
  Result := FInner.GetProviderName;
end;

function TFailingCryptoProvider.GetAlgorithm: string;
begin
  Result := FInner.GetAlgorithm;
end;

/// <summary>A constructor that raises: its error arrives, not an access violation of Destroy</summary>
procedure TestConstructorFailure;
var
  LStorage: TTestTokenStorage;
  LMessage, LDescription: string;
  LClass: TClass;
begin
  LClass := RaisedClass(
    procedure
    begin
      TUnbuiltClient.Create;
    end, LMessage, LDescription);
  Check('constructor, nothing built: its error', LClass = ETestConstruction, LMessage);

  // The storage refuses the clear that ends the constructor: everything else is built
  LStorage := TTestTokenStorage.Create;
  LStorage.FailClears := True;
  LClass := RaisedClass(
    procedure
    begin
      TIAM4DKeycloakClient.Create(cbmLocalServer, LStorage);
    end, LMessage, LDescription);
  Check('constructor, storage refusing the first clear: the error of the storage', LClass = ETestStorage, LMessage);
end;

/// <summary>
/// The AES storage refuses a save (its crypto provider fails): the previous session stays whole,
/// tokens, user and IsAuthenticated, and the session of the tokens not stored is ended
/// </summary>
procedure TestFailedSaveKeepsSession;
var
  LCrypto: TFailingCryptoProvider;
  LClient: IIAM4DClient;
  LUser: IIAM4DUser;
  LFirst, LMessage, LDescription, LEnded: string;
  LClass: TClass;
begin
  GIdP.Reset;
  LCrypto := TFailingCryptoProvider.Create(
    TIAM4DStorageCryptoProviderFactory.CreateProvider(TIAM4DCryptoUtils.GenerateSecureRandomBytes(32)));
  LClient := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly)
    .WithCustomStorage(TIAM4DAESMemoryTokenStorageRawKey32.Create(LCrypto, TEncoding.UTF8.GetBytes('test')))
    .Build;
  LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LUser := LClient.GetUser;
  LCrypto.FailEncrypt := True;
  LClass := RaisedClass(
    procedure
    begin
      LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end, LMessage, LDescription);
  LCrypto.FailEncrypt := False;
  LEnded := ParamValue(GIdP.LastLogout, 'refresh_token');
  Check('failed save: EIAM4DStorageException', LClass = EIAM4DStorageException, LMessage);
  Check('failed save: still authenticated', LClient.IsAuthenticated);
  CheckEquals('failed save: tokens of the previous session', LFirst, LClient.GetAccessToken);
  Check('failed save: user of the previous session', (LUser <> nil) and (LClient.GetUser = LUser));
  Check('failed save: only the session not stored is ended', (GIdP.LogoutCount = 1) and
    LEnded.StartsWith('rt-password-') and (LEnded <> 'rt-' + LFirst.Substring(3)), GIdP.LogoutRefreshTokens);
  LUser := nil;
  LClient := nil;
end;

/// <summary>Password client (user from the id_token) on a new AStorage, logged in</summary>
function LoggedInStorageClient(out AStorage: TTestTokenStorage): IIAM4DClient;
begin
  AStorage := TTestTokenStorage.Create;
  Result := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(AStorage).Build;
  Result.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
end;

/// <summary>
/// The refreshed id_token has the identity of the session but is refused for its signature or its
/// times (keys in cache, clock): the new access and refresh tokens are stored with the id_token of
/// the login, the error is raised, the session stays
/// </summary>
procedure TestRefreshedIDTokenRefusedLocally;
type
  TCase = record
    Name: string;
    Fault: TIDTokenFault;
    MessagePart: string;
  end;
const
  // azp of another client and an at_hash that does not bind the id_token to its access token
  // drop the session (TestIDTokenRefresh)
  CASES: array[0..3] of TCase = (
    (Name: 'altered signature'; Fault: ifBadSignature; MessagePart: 'signature verification failed'),
    (Name: 'unknown kid'; Fault: ifUnknownKid; MessagePart: 'kid "unknown-kid"'),
    (Name: 'expired'; Fault: ifExpired; MessagePart: 'Token expired'),
    (Name: 'iat in the future'; Fault: ifIatInFuture; MessagePart: 'iat claim is in the future'));
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LCase: TCase;
  LLoginIDToken, LMessage, LToken: string;
  LStored: TIAM4DTokens;
  LRefused: Boolean;
  LCount: Integer;
begin
  for LCase in CASES do
  begin
    GIdP.Reset;
    LClient := LoggedInStorageClient(LStorage);
    LLoginIDToken := LStorage.LoadTokens.IDToken;
    GIdP.SetIDTokenFault(LCase.Fault);
    LStorage.AccessExpired := True;
    try
      LRefused := IDTokenRefused(
        procedure
        begin
          LClient.GetAccessToken;
        end, LCase.MessagePart, LMessage);
    finally
      LStorage.AccessExpired := False;
      GIdP.SetIDTokenFault(ifNone);
    end;
    Check(LCase.Name + ': the error of the id_token', LRefused, LMessage);
    LStored := LStorage.LoadTokens;
    Check(LCase.Name + ': the new access and refresh tokens are stored',
      LStored.AccessToken.StartsWith('at-refresh_token-') and LStored.RefreshToken.StartsWith('rt-refresh_token-'),
      LStored.AccessToken + ' ' + LStored.RefreshToken);
    Check(LCase.Name + ': with the id_token of the login', LStored.IDToken = LLoginIDToken);
    Check(LCase.Name + ': session and user stay', LClient.IsAuthenticated and (LClient.GetUser <> nil));
    Check(LCase.Name + ': no session ended', GIdP.LogoutCount = 0, GIdP.LogoutRefreshTokens);
    LCount := GIdP.TokenCount;
    LToken := LClient.GetAccessToken;
    Check(LCase.Name + ': the next call returns the stored token, no refresh',
      (LToken = LStored.AccessToken) and (GIdP.TokenCount = LCount), LToken);
    LClient := nil;
  end;
end;

/// <summary>
/// The refreshed id_token has a kid the cache does not know and the JWKS cannot be fetched (the
/// identity provider answers 503): keys not reachable are not an error of the refresh. The new access
/// and refresh tokens are stored with the id_token of the login, no error, the session stays
/// </summary>
procedure TestRefreshedIDTokenKeysUnavailable;
const
  // Timeouts of this test only: a shared JWKS provider of its own
  CONNECTION_TIMEOUT_MS = 10007;
  RESPONSE_TIMEOUT_MS = 15007;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LProvider: IIAM4DJWKSProvider;
  LLoginIDToken, LMessage, LDescription, LToken: string;
  LStored: TIAM4DTokens;
  LProviders, LJWKS: Integer;
  LClass: TClass;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithStrictSSL
    .WithConnectionTimeout(CONNECTION_TIMEOUT_MS)
    .WithResponseTimeout(RESPONSE_TIMEOUT_MS)
    .WithUserLoadMode(ulmTokenOnly)
    .WithCustomStorage(LStorage)
    .Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LLoginIDToken := LStorage.LoadTokens.IDToken;
  // The provider of the client: an unknown kid reaches the JWKS at once, not after 30 seconds
  LProviders := TIAM4DSharedJWKSProviders.Count;
  LProvider := TIAM4DSharedJWKSProviders.Acquire(
    TIAM4DHTTPClientConfig.Create(CONNECTION_TIMEOUT_MS, RESPONSE_TIMEOUT_MS, svmStrict), '', '');
  if not Check('keys unavailable: the shared provider of the client', (LProvider <> nil) and
    (TIAM4DSharedJWKSProviders.Count = LProviders), IntToStr(TIAM4DSharedJWKSProviders.Count - LProviders)) then
    Exit;
  (LProvider as TIAM4DJWKSProvider).SetMinRefreshIntervalSeconds(0);
  LJWKS := GIdP.JWKSCount;
  GIdP.SetIDTokenFault(ifUnknownKid);
  GIdP.SetJWKSStatus(503);
  LStorage.AccessExpired := True;
  try
    LClass := RaisedClass(
      procedure
      begin
        LClient.GetAccessToken;
      end, LMessage, LDescription);
  finally
    LStorage.AccessExpired := False;
    GIdP.SetJWKSStatus(0);
    GIdP.SetIDTokenFault(ifNone);
    (LProvider as TIAM4DJWKSProvider).SetMinRefreshIntervalSeconds(30);
  end;
  Check('keys unavailable: no error', LClass = nil, LMessage);
  Check('keys unavailable: the JWKS was asked for', GIdP.JWKSCount > LJWKS, IntToStr(GIdP.JWKSCount - LJWKS));
  LStored := LStorage.LoadTokens;
  Check('keys unavailable: the new access and refresh tokens are stored',
    LStored.AccessToken.StartsWith('at-refresh_token-') and LStored.RefreshToken.StartsWith('rt-refresh_token-'),
    LStored.AccessToken + ' ' + LStored.RefreshToken);
  Check('keys unavailable: with the id_token of the login', LStored.IDToken = LLoginIDToken);
  Check('keys unavailable: session and user stay', LClient.IsAuthenticated and (LClient.GetUser <> nil));
  Check('keys unavailable: no session ended', GIdP.LogoutCount = 0, GIdP.LogoutRefreshTokens);
  LToken := LClient.GetAccessToken;
  CheckEquals('keys unavailable: the next call returns the stored token', LStored.AccessToken, LToken);
  LProvider := nil;
  LClient := nil;
end;

/// <summary>
/// The tokens of a refresh, or of an invalidated access token, cannot be stored: the stored ones
/// are no longer usable (rotated refresh token, refused access token). The session is cleared here
/// and ended on the server with the refresh token just issued
/// </summary>
procedure TestRefreshNotStoredEndsSession;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LClass: TClass;
  LMessage, LDescription, LToken: string;
begin
  GIdP.Reset;
  LClient := LoggedInStorageClient(LStorage);
  LStorage.FailSaves := True;
  LStorage.AccessExpired := True;
  try
    LClass := RaisedClass(
      procedure
      begin
        LClient.GetAccessToken;
      end, LMessage, LDescription);
  finally
    LStorage.FailSaves := False;
    LStorage.AccessExpired := False;
  end;
  Check('refresh not stored: the error of the storage', LClass = ETestStorage, LMessage);
  Check('refresh not stored: no session, no user', not LClient.IsAuthenticated and (LClient.GetUser = nil) and
    not LStorage.HasTokens);
  Check('refresh not stored: its session is ended with the refresh token just issued', (GIdP.LogoutCount = 1) and
    ParamValue(GIdP.LastLogout, 'refresh_token').StartsWith('rt-refresh_token-'), GIdP.LogoutRefreshTokens);
  Check('refresh not stored: the next call asks for a login', RaisesClass(
    procedure
    begin
      LClient.GetAccessToken;
    end, EIAM4DRefreshTokenExpiredException));
  LClient := nil;

  GIdP.Reset;
  LClient := LoggedInStorageClient(LStorage);
  LToken := LClient.GetAccessToken;
  LStorage.FailSaves := True;
  try
    LClass := RaisedClass(
      procedure
      begin
        LClient.InvalidateAccessToken(LToken);
      end, LMessage, LDescription);
  finally
    LStorage.FailSaves := False;
  end;
  Check('invalidation not stored: the error of the storage', LClass = ETestStorage, LMessage);
  Check('invalidation not stored: no session, no user', not LClient.IsAuthenticated and
    (LClient.GetUser = nil) and not LStorage.HasTokens);
  Check('invalidation not stored: its session is ended', (GIdP.LogoutCount = 1) and
    (ParamValue(GIdP.LastLogout, 'refresh_token') = 'rt-' + LToken.Substring(3)), GIdP.LogoutRefreshTokens);
  LClient := nil;
end;

/// <summary>
/// The stored tokens cannot be read: whatever reads them, the session ends in the client too (no
/// tokens, no user), for any storage
/// </summary>
procedure TestFailedLoadEndsSession;
type
  TCase = record
    Name: string;
    Call: TProc<IIAM4DClient, string>;
  end;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LCases: TArray<TCase>;
  LCase: TCase;
  LClass: TClass;
  LMessage, LDescription, LToken: string;

  function NewCase(const AName: string; const ACall: TProc<IIAM4DClient, string>): TCase;
  begin
    Result.Name := AName;
    Result.Call := ACall;
  end;

begin
  LCases := [
    NewCase('GetIDTokenClaims',
      procedure(AClient: IIAM4DClient; AToken: string)
      begin
        AClient.GetIDTokenClaims;
      end),
    NewCase('GetGrantedScopes',
      procedure(AClient: IIAM4DClient; AToken: string)
      begin
        AClient.GetGrantedScopes;
      end),
    NewCase('GenerateLogoutURL',
      procedure(AClient: IIAM4DClient; AToken: string)
      begin
        AClient.GenerateLogoutURL;
      end),
    NewCase('InvalidateAccessToken',
      procedure(AClient: IIAM4DClient; AToken: string)
      begin
        AClient.InvalidateAccessToken(AToken);
      end),
    NewCase('LoadUser',
      procedure(AClient: IIAM4DClient; AToken: string)
      begin
        AClient.LoadUser;
      end)];
  for LCase in LCases do
  begin
    GIdP.Reset;
    LClient := LoggedInStorageClient(LStorage);
    LToken := LClient.GetAccessToken;
    Check(LCase.Name + ', unreadable storage: a user before', LClient.GetUser <> nil);
    LStorage.FailLoads := True;
    try
      LClass := RaisedClass(
        procedure
        begin
          LCase.Call(LClient, LToken);
        end, LMessage, LDescription);
    finally
      LStorage.FailLoads := False;
    end;
    Check(LCase.Name + ', unreadable storage: the error of the storage', LClass = ETestStorage, LMessage);
    Check(LCase.Name + ', unreadable storage: no session, no user', not LClient.IsAuthenticated and
      (LClient.GetUser = nil) and not LStorage.HasTokens);
    LClient := nil;
  end;
  // LCase is captured: its method, a closure of this routine too, would keep the frame alive
  LCase := Default(TCase);
  LCases := nil;
end;

/// <summary>
/// A refresh answered after the client was configured again: its tokens are not stored, and their
/// session (with rotation, only its new refresh token ends it) is ended on the server
/// </summary>
procedure TestRefreshOvertakenByConfigureEndsSession;
var
  LClient: IIAM4DClient;
  LError: string;
  LThread: TThread;
begin
  GIdP.Reset(tmShortLived);
  LClient := NewPasswordClient;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetRefreshDelay(SLOW_TOKEN_MS);
  GIdP.TokenRequested.ResetEvent;
  LError := '';
  LThread := TThread.CreateAnonymousThread(
    procedure
    begin
      try
        LClient.GetAccessToken;
      except
        on E: Exception do
          LError := E.ClassName + ': ' + E.Message;
      end;
    end);
  LThread.FreeOnTerminate := False;
  LThread.Start;
  try
    Check('refresh overtaken by Configure: refresh sent', GIdP.TokenRequested.WaitFor(WAIT_MS) = wrSignaled);
    (LClient as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
      CLIENT_ID).Config);
  finally
    LThread.WaitFor;
    LThread.Free;
  end;
  GIdP.SetRefreshDelay(0);
  Check('refresh overtaken by Configure: configured again', LError.Contains('configured again'), 'error: ' + LError);
  Check('refresh overtaken by Configure: its session is ended with the refresh token just issued',
    (GIdP.LogoutCount = 1) and ParamValue(GIdP.LastLogout, 'refresh_token').StartsWith('rt-refresh_token-'),
    GIdP.LogoutRefreshTokens);
  LClient := nil;
end;

/// <summary>Authorization Code client (local server) on a new AStorage, logged in; nil if the login failed</summary>
function LoggedInCodeStorageClient(out AStorage: TTestTokenStorage): IIAM4DClient;
begin
  AStorage := TTestTokenStorage.Create;
  Result := TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithCustomStorage(AStorage).Build;
  if not LocalLogin(Result) then
    Result := nil;
end;

/// <summary>
/// The tokens of a refresh, or of an invalidated access token, cannot be stored and the storage
/// refuses to clear the old ones too: those still stored are the session being ended, not another
/// login with its sid, and it is ended on the server
/// </summary>
procedure TestNotStoredNorClearedEndsSession;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LToken: string;
  LInvalidate, LCaseInvalidate: Boolean;
begin
  for LInvalidate in [False, True] do
  begin
    // The closure below captures a variable of its own, not the loop variable
    LCaseInvalidate := LInvalidate;
    GIdP.Reset;
    LClient := LoggedInCodeStorageClient(LStorage);
    if not Check(IfThen(LInvalidate, 'invalidation', 'refresh') + ', clear refused: login', LClient <> nil) then
      Continue;
    LToken := LClient.GetAccessToken;
    if not LInvalidate then
      LStorage.AccessExpired := True;
    LStorage.FailSaves := True;
    LStorage.FailClears := True;
    try
      Check(IfThen(LInvalidate, 'invalidation', 'refresh') + ', clear refused: the error of the storage', RaisesClass(
        procedure
        begin
          if LCaseInvalidate then
            LClient.InvalidateAccessToken(LToken)
          else
            LClient.GetAccessToken;
        end, ETestStorage));
    finally
      LStorage.FailSaves := False;
      LStorage.FailClears := False;
      LStorage.AccessExpired := False;
    end;
    Check(IfThen(LInvalidate, 'invalidation', 'refresh') + ', clear refused: its session is ended',
      (GIdP.LogoutCount = 1) and ParamValue(GIdP.LastLogout, 'refresh_token').StartsWith(
      IfThen(LInvalidate, 'rt-code-', 'rt-refresh_token-')), GIdP.LogoutRefreshTokens);
    LClient := nil;
  end;
end;

/// <summary>
/// A refresh answered with another identity whose clear the storage refuses: the error of the
/// id_token is the one raised, not the one of the storage, and the session of the refresh is ended
/// on the server
/// </summary>
procedure TestRefreshOtherIdentityClearRefused;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LMessage, LStorageError: string;
  LClass: TClass;
begin
  GIdP.Reset;
  LClient := LoggedInCodeStorageClient(LStorage);
  if not Check('other identity, clear refused: login', LClient <> nil) then
    Exit;
  GIdP.SetIDTokenFault(ifOtherSubject);
  LStorage.AccessExpired := True;
  LStorage.FailClears := True;
  LClass := nil;
  LMessage := '';
  LStorageError := '';
  try
    try
      LClient.GetAccessToken;
    except
      on E: Exception do
      begin
        LClass := E.ClassType;
        LMessage := E.Message;
        if (E is EIAM4DException) and
          EIAM4DException(E).Context.ContainsKey(IAM4D_CONTEXT_TOKEN_STORAGE_ERROR) then
          LStorageError := EIAM4DException(E).Context[IAM4D_CONTEXT_TOKEN_STORAGE_ERROR];
      end;
    end;
  finally
    LStorage.FailClears := False;
    LStorage.AccessExpired := False;
    GIdP.SetIDTokenFault(ifNone);
  end;
  Check('other identity, clear refused: the error of the id_token',
    (LClass = EIAM4DSecurityValidationException) and LMessage.Contains('subject (sub)'), LMessage);
  Check('other identity, clear refused: the error of the storage in its context',
    LStorageError.Contains('ETestStorage') and LStorageError.Contains('clear refused'), LStorageError);
  Check('other identity, clear refused: the tokens are still stored', LStorage.HasTokens);
  Check('other identity, clear refused: not authenticated', not LClient.IsAuthenticated);
  Check('other identity, clear refused: the session of the refresh is ended',
    (GIdP.LogoutCount = 1) and ParamValue(GIdP.LastLogout, 'refresh_token').StartsWith('rt-refresh_token-'),
    GIdP.LogoutRefreshTokens);
  Check('other identity, clear refused: no user', LClient.GetUser = nil);
  LClient := nil;
end;

type
  // Calls that drop the session (TestDroppedSessionNeverReturns)
  TDropPath = (dpLoad, dpIsAuthenticated, dpRefreshSave, dpInvalidate, dpRefreshRefused, dpLogout, dpRevoke);

const
  DROP_PATH_NAMES: array[TDropPath] of string = ('load not readable', 'IsAuthenticated not readable',
    'refresh not saved', 'invalidation not saved', 'refresh refused', 'logout', 'revocation');

/// <summary>
/// A session dropped while the storage refuses the clear never comes back from the storage, on
/// every path that drops it: its tokens are still stored, but IsAuthenticated is False,
/// GetAccessToken asks for a login and there is no user. A login stores a session again; a clear
/// that succeeds lets the client read the storage again
/// </summary>
procedure TestDroppedSessionNeverReturns;
var
  LPath: TDropPath;
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LToken, LName: string;
  LKept: TIAM4DTokens;
begin
  for LPath := Low(TDropPath) to High(TDropPath) do
  begin
    LName := 'dropped session, clear refused (' + DROP_PATH_NAMES[LPath] + ')';
    GIdP.Reset;
    LStorage := TTestTokenStorage.Create;
    LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
      .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Build;
    LToken := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    Check(LName + ': a user after the login', LClient.GetUser <> nil);
    LStorage.FailClears := True;
    try
      case LPath of
        dpLoad:
          LStorage.FailLoads := True;
        dpIsAuthenticated:
          LStorage.FailHasTokens := True;
        dpRefreshSave:
          begin
            LStorage.AccessExpired := True;
            LStorage.FailSaves := True;
          end;
        dpInvalidate:
          LStorage.FailSaves := True;
        dpRefreshRefused:
          begin
            LStorage.AccessExpired := True;
            GIdP.SetBehavior(tmRefreshRefused);
          end;
      end;
      try
        case LPath of
          dpLoad, dpRefreshSave, dpRefreshRefused:
            LClient.GetAccessToken;
          dpIsAuthenticated:
            Check(LName + ': IsAuthenticated False', not LClient.IsAuthenticated);
          dpInvalidate:
            LClient.InvalidateAccessToken(LToken);
          dpLogout:
            LClient.Logout;
          dpRevoke:
            LClient.RevokeTokens;
        end;
      except
        // The error of each path is checked by the test of that path
      end;
    finally
      LStorage.FailClears := False;
      LStorage.FailLoads := False;
      LStorage.FailHasTokens := False;
      LStorage.FailSaves := False;
      LStorage.AccessExpired := False;
      GIdP.SetBehavior(tmTokens);
    end;
    Check(LName + ': its tokens are still stored', LStorage.HasTokens);
    Check(LName + ': not authenticated', not LClient.IsAuthenticated);
    Check(LName + ': GetAccessToken asks for a login', RaisesClass(
      procedure
      begin
        LClient.GetAccessToken;
      end, EIAM4DRefreshTokenExpiredException));
    Check(LName + ': no user', LClient.GetUser = nil);

    // A login is a new session, stored over the dropped one
    LToken := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    Check(LName + ': a new login is authenticated', LClient.IsAuthenticated);
    Check(LName + ': a new login, its access token', LClient.GetAccessToken = LToken, LToken);
    LClient := nil;
  end;

  // A clear that succeeds: the storage is read again, tokens put there afterwards count
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LKept := LStorage.LoadTokens;
  LStorage.FailClears := True;
  try
    try
      LClient.Logout;
    except
      // The error of the storage
    end;
  finally
    LStorage.FailClears := False;
  end;
  Check('dropped session, clear refused then done: not authenticated', not LClient.IsAuthenticated);
  try
    LClient.Logout;
  except
    on E: Exception do
      Check('dropped session, clear refused then done: Logout without error', False, E.ClassName + ': ' + E.Message);
  end;
  Check('dropped session, clear refused then done: storage cleared', not LStorage.HasTokens);
  LStorage.SaveTokens(LKept);
  Check('dropped session, clear refused then done: the storage is read again', LClient.IsAuthenticated);
  LClient := nil;
end;

type
  // sid of the two logins of TestFailedLoginKeepsSessionOfSameSid
  TSidCase = (
    // Same browser: Keycloak gives both the same SSO session
    scSame,
    scOther,
    // The failed login has no sid
    scNewWithout,
    // The stored login has no sid
    scStoredWithout);

  // How the second login of TestFailedLoginKeepsSessionOfSameSid fails
  TLoginFailure = (lfIDTokenRefused, lfUserNotLoaded, lfNotStored);

/// <summary>
/// An Authorization Code login that fails ends its session on the server only when its sid is not
/// the one of the session stored (Keycloak: a second login in the same browser shares the SSO
/// session, ending it would end the stored one). A sid missing in either: not ended. No stored
/// session: ended, with or without sid
/// </summary>
procedure TestFailedLoginKeepsSessionOfSameSid;
const
  SID_NAMES: array[TSidCase] of string = ('same sid', 'other sid', 'failed login without sid',
    'stored login without sid');
  FAILURE_NAMES: array[TLoginFailure] of string = ('id_token refused', 'user not loaded', 'tokens not stored');
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LSid: TSidCase;
  LFailure: TLoginFailure;
  LName, LFirst, LEnded: string;
  LFailed: Boolean;
begin
  for LFailure := Low(TLoginFailure) to High(TLoginFailure) do
    for LSid := Low(TSidCase) to High(TSidCase) do
    begin
      LName := FAILURE_NAMES[LFailure] + ', ' + SID_NAMES[LSid] + ': ';
      GIdP.Reset;
      case LSid of
        scSame, scNewWithout:
          GIdP.SetSessionID('browser-1');
        scStoredWithout:
          GIdP.SetSessionID(NO_SID);
      end;
      LStorage := TTestTokenStorage.Create;
      LClient := TIAM4DClientConfigBuilder.New.ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
        .WithCustomStorage(LStorage).Build;
      if not Check(LName + 'first login', LocalLogin(LClient)) then
        Continue;
      LFirst := LClient.GetAccessToken;
      case LSid of
        scNewWithout:
          GIdP.SetSessionID(NO_SID);
        scStoredWithout:
          GIdP.SetSessionID('');
      end;
      case LFailure of
        lfIDTokenRefused:
          GIdP.SetIDTokenFault(ifBadSignature);
        lfUserNotLoaded:
          GIdP.SetUserInfo(uiOtherSubject, USERINFO_CLAIMS);
        lfNotStored:
          LStorage.FailSaves := True;
      end;
      try
        LFailed := not LocalLogin(LClient);
      finally
        LStorage.FailSaves := False;
        GIdP.SetIDTokenFault(ifNone);
        GIdP.SetUserInfo(uiOK, USERINFO_CLAIMS);
      end;
      LEnded := GIdP.LogoutRefreshTokens;
      Check(LName + 'second login fails', LFailed);
      CheckEquals(LName + 'the stored session stays', LFirst, LClient.GetAccessToken);
      if LSid = scOther then
        Check(LName + 'the session of the failed login is ended', (GIdP.LogoutCount = 1) and
          LEnded.StartsWith('rt-code-') and not LEnded.Contains('rt-' + LFirst.Substring(3) + ' '), LEnded)
      else
        Check(LName + 'no session ended', GIdP.LogoutCount = 0, LEnded);
      LClient := nil;
    end;

  // No stored session: the failed login is ended, also without sid
  for LSid in [scOther, scNewWithout] do
  begin
    LName := 'no stored session, ' + SID_NAMES[LSid] + ': ';
    GIdP.Reset;
    if LSid = scNewWithout then
      GIdP.SetSessionID(NO_SID);
    LClient := NewLocalClient;
    GIdP.SetIDTokenFault(ifBadSignature);
    try
      Check(LName + 'login fails', not LocalLogin(LClient));
    finally
      GIdP.SetIDTokenFault(ifNone);
    end;
    Check(LName + 'its session is ended', (GIdP.LogoutCount = 1) and
      ParamValue(GIdP.LastLogout, 'refresh_token').StartsWith('rt-code-'), GIdP.LogoutRefreshTokens);
    LClient := nil;
  end;

  // Password grant: no browser, sessions never shared. The failed login is ended whatever the sid,
  // and so is the session a login replaces
  for LSid in [scSame, scNewWithout] do
  begin
    LName := 'password, ' + SID_NAMES[LSid] + ': ';
    GIdP.Reset;
    GIdP.SetSessionID(IfThen(LSid = scSame, 'browser-1', NO_SID));
    LStorage := TTestTokenStorage.Create;
    LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
      .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Build;
    LFirst := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    LStorage.FailSaves := True;
    try
      Check(LName + 'failed login', RaisesClass(
        procedure
        begin
          LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
        end, ETestStorage));
    finally
      LStorage.FailSaves := False;
    end;
    CheckEquals(LName + 'the stored session stays', LFirst, LClient.GetAccessToken);
    Check(LName + 'the failed login is ended', (GIdP.LogoutCount = 1) and
      ParamValue(GIdP.LastLogout, 'refresh_token').StartsWith('rt-password-'), GIdP.LogoutRefreshTokens);
    LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    Check(LName + 'the session replaced is ended', (GIdP.LogoutCount = 2) and
      (ParamValue(GIdP.LastLogout, 'refresh_token') = 'rt-' + LFirst.Substring(3)), GIdP.LogoutRefreshTokens);
    LClient := nil;
  end;
end;

/// <summary>
/// A refresh whose id_token has another identity, answered after a login: the session of the
/// refresh is ended only when its sid (the one of the session refreshed) is not the one of the login
/// </summary>
procedure TestRefreshOfOtherIdentityAfterLogin;
var
  LClient: IIAM4DClient;
  LSameSid: Boolean;
  LName, LSecond, LError, LEnded: string;
  LThread: TThread;
begin
  for LSameSid in [False, True] do
  begin
    LName := IfThen(LSameSid, 'same sid: ', 'other sid: ');
    GIdP.Reset(tmShortLived);
    if LSameSid then
      GIdP.SetSessionID('browser-1');
    // User from the id_token: the login of the other subject reads no UserInfo of user-1
    LClient := NewUserClient(TIAM4DUserOptions.Default.WithLoadMode(ulmTokenOnly));
    if not Check(LName + 'first login', LocalLogin(LClient)) then
      Continue;
    GIdP.SetRefreshDelay(SLOW_TOKEN_MS);
    GIdP.TokenRequested.ResetEvent;
    LError := '';
    LThread := TThread.CreateAnonymousThread(
      procedure
      begin
        try
          LClient.GetAccessToken;
        except
          on E: Exception do
            LError := E.ClassName + ': ' + E.Message;
        end;
      end);
    LThread.FreeOnTerminate := False;
    LThread.Start;
    try
      Check(LName + 'refresh request sent', GIdP.TokenRequested.WaitFor(WAIT_MS) = wrSignaled);
      // The answer of the refresh, written after this login, has another subject
      GIdP.SetIDTokenFault(ifOtherSubject);
      GIdP.SetBehavior(tmTokens);
      Check(LName + 'second login', LocalLogin(LClient));
      LSecond := LClient.GetAccessToken;
      LThread.WaitFor;
    finally
      LThread.Free;
      GIdP.SetIDTokenFault(ifNone);
      GIdP.SetRefreshDelay(0);
    end;
    LEnded := GIdP.LogoutRefreshTokens;
    Check(LName + 'the refresh is refused', LError.Contains('subject (sub)'), LError);
    CheckEquals(LName + 'the login stays', LSecond, LClient.GetAccessToken);
    if LSameSid then
      Check(LName + 'no session ended', GIdP.LogoutCount = 0, LEnded)
    else
      Check(LName + 'the session of the refresh is ended with the refresh token just issued',
        LEnded.Contains('rt-refresh_token-'), LEnded);
    LClient := nil;
  end;
end;

/// <summary>
/// The session ends in the client while its refresh waits for the answer (a read of the storage
/// fails): the refreshed tokens are not stored, and with no session stored theirs is ended
/// </summary>
procedure TestRefreshAfterSessionDroppedEndsIt;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LError: string;
  LThread: TThread;
begin
  GIdP.Reset;
  LClient := LoggedInCodeStorageClient(LStorage);
  if not Check('session dropped during a refresh: login', LClient <> nil) then
    Exit;
  GIdP.SetRefreshDelay(SLOW_TOKEN_MS);
  GIdP.TokenRequested.ResetEvent;
  LStorage.AccessExpired := True;
  LError := '';
  LThread := TThread.CreateAnonymousThread(
    procedure
    begin
      try
        LClient.GetAccessToken;
      except
        on E: Exception do
          LError := E.ClassName + ': ' + E.Message;
      end;
    end);
  LThread.FreeOnTerminate := False;
  LThread.Start;
  try
    Check('session dropped during a refresh: refresh sent', GIdP.TokenRequested.WaitFor(WAIT_MS) = wrSignaled);
    LStorage.FailLoads := True;
    try
      LClient.GetIDTokenClaims;
    except
      // The error of the storage: the session ends
    end;
    LStorage.FailLoads := False;
    LThread.WaitFor;
  finally
    LThread.Free;
    LStorage.AccessExpired := False;
    GIdP.SetRefreshDelay(0);
  end;
  Check('session dropped during a refresh: the call says the session changed', LError.Contains('session changed'),
    LError);
  Check('session dropped during a refresh: no session', not LClient.IsAuthenticated and not LStorage.HasTokens);
  Check('session dropped during a refresh: its session is ended with the refresh token just issued',
    (GIdP.LogoutCount = 1) and ParamValue(GIdP.LastLogout, 'refresh_token').StartsWith('rt-refresh_token-'),
    GIdP.LogoutRefreshTokens);
  LClient := nil;
end;

/// <summary>
/// IsAuthenticated with a storage that cannot tell whether it has tokens, or whether they are valid:
/// False, no error, and the session ends in the client
/// </summary>
procedure TestIsAuthenticatedStorageFails;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LResult: Boolean;
  LError: string;
  LHasTokens: Boolean;
begin
  for LHasTokens in [True, False] do
  begin
    GIdP.Reset;
    LClient := LoggedInStorageClient(LStorage);
    if LHasTokens then
      LStorage.FailHasTokens := True
    else
      LStorage.FailRefreshValidity := True;
    LResult := True;
    LError := '';
    try
      try
        LResult := LClient.IsAuthenticated;
      except
        on E: Exception do
          LError := E.ClassName + ': ' + E.Message;
      end;
    finally
      LStorage.FailHasTokens := False;
      LStorage.FailRefreshValidity := False;
    end;
    Check(IfThen(LHasTokens, 'HasTokens', 'IsRefreshTokenValid') + ' raises: IsAuthenticated False, no error',
      not LResult and LError.IsEmpty, LError);
    Check(IfThen(LHasTokens, 'HasTokens', 'IsRefreshTokenValid') + ' raises: no session, no user',
      not LStorage.HasTokens and (LClient.GetUser = nil));
    LClient := nil;
  end;
end;

/// <summary>
/// A storage that calls the client from its reads, on the same thread: the locks of the client are
/// re-entrant, so nothing blocks (token lock alone, and token lock under the refresh lock). Not
/// supported (IIAM4DTokenStorage): this pins down that it does not deadlock
/// </summary>
procedure TestStorageCallsClientOnSameThread;
type
  TOuter = (oIsAuthenticated, oGetAccessToken, oRefresh);
const
  OUTER_NAMES: array[TOuter] of string = ('IsAuthenticated', 'GetAccessToken', 'GetAccessToken with a refresh');
var
  LOuter: TOuter;
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LInside, LCallToken, LInnerAuth, LInnerUser: Boolean;
  LCalls: Integer;
  LInnerToken, LInnerError, LOuterError, LOuterResult: string;
  LName: string;
begin
  for LOuter := Low(TOuter) to High(TOuter) do
  begin
    LName := 'storage calls the client on its thread, inside ' + OUTER_NAMES[LOuter];
    GIdP.Reset;
    LClient := LoggedInStorageClient(LStorage);
    LInside := False;
    LCalls := 0;
    LInnerAuth := False;
    LInnerUser := False;
    LInnerToken := '';
    LInnerError := '';
    LOuterError := '';
    LOuterResult := '';
    // Inside a refresh GetAccessToken would refresh again: not what is checked here
    LCallToken := LOuter <> oRefresh;
    LStorage.AccessExpired := LOuter = oRefresh;
    LStorage.OnRead :=
      procedure
      begin
        // One level: the calls below read the storage too
        if LInside then
          Exit;
        LInside := True;
        try
          try
            Inc(LCalls);
            LInnerAuth := LClient.IsAuthenticated;
            LInnerUser := LClient.GetUser <> nil;
            if LCallToken then
              LInnerToken := LClient.GetAccessToken;
          except
            on E: Exception do
              LInnerError := E.ClassName + ': ' + E.Message;
          end;
        finally
          LInside := False;
        end;
      end;
    try
      try
        case LOuter of
          oIsAuthenticated:
            LOuterResult := BoolToStr(LClient.IsAuthenticated, True);
          oGetAccessToken, oRefresh:
            LOuterResult := LClient.GetAccessToken;
        end;
      except
        on E: Exception do
          LOuterError := E.ClassName + ': ' + E.Message;
      end;
    finally
      // The closure holds the client, which holds the storage
      LStorage.OnRead := nil;
      LStorage.AccessExpired := False;
    end;
    Check(LName + ': no deadlock, the inner calls ran without error', (LCalls > 0) and LInnerError.IsEmpty,
      Format('%d calls; %s', [LCalls, LInnerError]));
    Check(LName + ': the inner calls see the session', LInnerAuth and LInnerUser and
      ((not LCallToken) or LInnerToken.StartsWith('at-')), 'token: ' + LInnerToken);
    Check(LName + ': the outer call completes', LOuterError.IsEmpty and
      ((LOuterResult = BoolToStr(True, True)) or LOuterResult.StartsWith('at-')), LOuterError + LOuterResult);
    LClient := nil;
  end;
end;

/// <summary>
/// A storage that calls Configure from SaveTokens, on the same thread: no deadlock, but the tokens being
/// saved survive the new configuration (the check of the login came before it). Not supported and
/// documented (IIAM4DTokenStorage): this pins down the behaviour the documentation describes
/// </summary>
procedure TestStorageConfiguresDuringSave;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LConfig: TIAM4DClientConfig;
  LConfigured: Boolean;
  LConfigureError, LLoginError, LToken: string;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LConfig := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Config;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmTokenOnly).WithCustomStorage(LStorage).Build;
  LConfigured := False;
  LConfigureError := '';
  LLoginError := '';
  LToken := '';
  LStorage.BeforeSave :=
    procedure(ATokens: TIAM4DTokens)
    begin
      if LConfigured then
        Exit;
      LConfigured := True;
      try
        (LClient as TIAM4DKeycloakClient).Configure(LConfig);
      except
        on E: Exception do
          LConfigureError := E.ClassName + ': ' + E.Message;
      end;
    end;
  try
    try
      LToken := LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    except
      on E: Exception do
        LLoginError := E.ClassName + ': ' + E.Message;
    end;
  finally
    LStorage.BeforeSave := nil;
  end;
  Check('Configure from SaveTokens: no deadlock, configuration and login complete', LConfigured and
    LConfigureError.IsEmpty and LLoginError.IsEmpty, LConfigureError + LLoginError);
  Check('Configure from SaveTokens: the tokens of the login survive the new configuration (documented)',
    LClient.IsAuthenticated and (LToken <> '') and (LClient.GetAccessToken = LToken));
  // The client keeps working: a login of the new configuration
  Check('Configure from SaveTokens: a later login works', LClient.AuthenticatePassword(PWD_USER,
    PWD_PASSWORD).StartsWith('at-'));
  LClient := nil;
end;

/// <summary>
/// GetUserInfo overtaken by a login of another person: the subject of the answer is checked against
/// the id_token stored with the access token sent, not against the one stored when the answer arrives
/// </summary>
procedure TestUserInfoOvertakenByLogin;
var
  LClient: IIAM4DClient;
  LOp: IAsyncOperation<TIAM4DUserInfo>;
  LInfo: TIAM4DUserInfo;
  LMessage, LDescription: string;
  LClass: TClass;
begin
  GIdP.Reset;
  LClient := NewPasswordUserClient(ulmTokenOnly);
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetUserInfo(uiSlowOnce, USERINFO_CLAIMS);
  LOp := LClient.GetUserInfoAsync.Run;
  Check('UserInfo overtaken: request reached', GIdP.UserInfoRequested.WaitFor(WAIT_MS) = wrSignaled);
  // Another person logs in while the answer for the first one is on its way
  GIdP.SetIDTokenFault(ifOtherSubject);
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  GIdP.SetIDTokenFault(ifNone);
  LInfo := Default(TIAM4DUserInfo);
  LClass := RaisedClass(
    procedure
    begin
      LInfo := LOp.WaitForResult(WAIT_MS);
    end, LMessage, LDescription);
  Check('UserInfo overtaken: no subject error', LClass = nil, LMessage);
  CheckEquals('UserInfo overtaken: the answer of the session asked', SUBJECT, LInfo.Sub);
  CheckEquals('UserInfo overtaken: the new login is the session', 'user-2', LClient.GetIDTokenClaims.Subject);
  LOp := nil;
  LClient := nil;
end;

/// <summary>
/// LoadUser overtaken by a login of another person right after it read its id_token: it says the
/// session changed, not that UserInfo answered for another subject
/// </summary>
procedure TestLoadUserOvertakenAfterItsRead;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LUser: IIAM4DUser;
  LArmed: Boolean;
  LMessage, LDescription: string;
  LClass: TClass;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmAlwaysUserInfo)
    .WithCustomStorage(LStorage)
    .Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  // From now on the identity provider knows another person: id_token and UserInfo of user-2
  GIdP.SetIDTokenFault(ifOtherSubject);
  GIdP.SetUserInfo(uiOtherSubject, USERINFO_CLAIMS);
  LArmed := True;
  // That person logs in right after LoadUser has read the id_token of the first one
  LStorage.AfterLoad :=
    procedure
    begin
      if not LArmed then
        Exit;
      LArmed := False;
      LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end;
  try
    LClass := RaisedClass(
      procedure
      begin
        LClient.LoadUser;
      end, LMessage, LDescription);
  finally
    // The storage of the client holds the client through this procedure
    LStorage.AfterLoad := nil;
  end;
  LUser := LClient.GetUser;
  Check('LoadUser overtaken after its read: the login was made', not LArmed);
  Check('LoadUser overtaken after its read: EIAM4DException', LClass = EIAM4DException, LMessage);
  Check('LoadUser overtaken after its read: says the session changed', LMessage.Contains('The session changed'),
    LMessage);
  Check('LoadUser overtaken after its read: the user of the new login is kept',
    (LUser <> nil) and (LUser.Sub = 'user-2'));
  LUser := nil;
  LClient := nil;
end;

/// <summary>
/// LoadUser whose UserInfo request renews the expired access token: the refresh stores a newer
/// id_token of the same session, and the user is built from it (its roles), not from the id_token
/// read before the request
/// </summary>
procedure TestLoadUserAfterRefreshDuringUserInfo;
var
  LStorage: TTestTokenStorage;
  LClient: IIAM4DClient;
  LUser: IIAM4DUser;
  LCount: Integer;
  LMessage, LDescription: string;
  LClass: TClass;
begin
  GIdP.Reset;
  LStorage := TTestTokenStorage.Create;
  LClient := TIAM4DClientConfigBuilder.New
    .ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithUserLoadMode(ulmAlwaysUserInfo)
    .WithCustomStorage(LStorage)
    .Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('refresh during LoadUser: the user of the login has no role', not LClient.GetUser.HasRole('refreshed'));
  // The id_token of the refresh has a role the one of the login has not
  GIdP.SetDirectGrantClaims('openid', ',"realm_access":{"roles":["refreshed"]}');
  LCount := GIdP.TokenCount;
  LStorage.AccessExpired := True;
  try
    LUser := nil;
    LClass := RaisedClass(
      procedure
      begin
        LUser := LClient.LoadUser;
      end, LMessage, LDescription);
  finally
    LStorage.AccessExpired := False;
  end;
  Check('refresh during LoadUser: no error', LClass = nil, LMessage);
  Check('refresh during LoadUser: the token was renewed', GIdP.TokenCount = LCount + 1,
    IntToStr(GIdP.TokenCount - LCount));
  Check('refresh during LoadUser: the user of the refreshed id_token', (LUser <> nil) and LUser.HasRole('refreshed'));
  Check('refresh during LoadUser: it is the user of the session', LClient.GetUser = LUser);

  // The id_token comes with the access token sent: the storage is not read again after UserInfo,
  // a read that fails there would end the session
  GIdP.SetDirectGrantClaims('openid', ',"realm_access":{"roles":["refreshed-again"]}');
  LStorage.AfterSave :=
    procedure(ATokens: TIAM4DTokens)
    begin
      LStorage.FailLoads := True;
    end;
  LStorage.AccessExpired := True;
  try
    LUser := nil;
    LClass := RaisedClass(
      procedure
      begin
        LUser := LClient.LoadUser;
      end, LMessage, LDescription);
  finally
    // The storage of the client holds the client through this procedure
    LStorage.AfterSave := nil;
    LStorage.FailLoads := False;
    LStorage.AccessExpired := False;
  end;
  Check('refresh during LoadUser, storage not readable after it: no error', LClass = nil, LMessage);
  Check('refresh during LoadUser, storage not readable after it: the user of the refreshed id_token',
    (LUser <> nil) and LUser.HasRole('refreshed-again'));
  Check('refresh during LoadUser, storage not readable after it: the session stays',
    LClient.IsAuthenticated and (LClient.GetUser = LUser));
  LUser := nil;
  LClient := nil;
end;

/// <summary>
/// CompleteAuthorizationFlow belongs to the external callback: with the local server and the app
/// redirect it is refused, and the login waiting for its callback still completes
/// </summary>
procedure TestCompleteRefusedOutsideExternal;
var
  LClient: IIAM4DClient;
  LProbe: ILoginProbe;
  LOp: IAsyncOperation<string>;
  LHTTP: THTTPClient;
  LBase, LError, LState, LMessage, LDescription: string;
  LParams: TParams;
  LClass: TClass;
begin
  GIdP.Reset;
  // The browser opens and the user stays on the login page
  GBrowser.Reset(bmIgnore);
  LClient := NewLocalClient;
  LProbe := TLoginProbe.Create;
  LOp := StartLogin(LClient, LProbe);
  Check('local server: authorization URL parses', ParseURL(GBrowser.LastURL, LBase, LParams, LError), LError);
  LState := ParamValue(LParams, 'state');
  LClass := RaisedClass(
    procedure
    begin
      LClient.CompleteAuthorizationFlow('code-of-the-callback', LState);
    end, LMessage, LDescription);
  Check('local server: CompleteAuthorizationFlow refused', (LClass = EIAM4DException) and
    LMessage.Contains('cbmExternal'), LMessage);
  Check('local server: no token request', GIdP.TokenCount = 0, IntToStr(GIdP.TokenCount));
  Check('local server: the login still waits', (LProbe.Finallies = 0) and not LClient.IsAuthenticated,
    LProbe.Outcome);
  // The user logs in: the redirect reaches the callback server, which completes the flow
  LHTTP := THTTPClient.Create;
  try
    LHTTP.ConnectionTimeout := 5000;
    LHTTP.ResponseTimeout := 10000;
    LHTTP.Get(GBrowser.LastURL);
  finally
    LHTTP.Free;
  end;
  Check('local server: the callback completes the login', LProbe.WaitDone and (LProbe.Successes = 1),
    LProbe.Outcome);
  Check('local server: one token request', GIdP.TokenCount = 1, IntToStr(GIdP.TokenCount));
  LOp := nil;
  LClient := nil;

  LClient := NewAppClient;
  LClass := RaisedClass(
    procedure
    begin
      LClient.CompleteAuthorizationFlow('code-of-the-callback', StringOfChar('0', 32));
    end, LMessage, LDescription);
  Check('app redirect: CompleteAuthorizationFlow refused', (LClass = EIAM4DException) and
    LMessage.Contains('cbmExternal'), LMessage);
  LClient := nil;
end;

/// <summary>
/// InitializeAuthorizationFlow called while CompleteAuthorizationFlow exchanges the code of the
/// previous flow: the completion took its own context and leaves the new one in place
/// </summary>
procedure TestExternalFlowStartedDuringCompletion;
var
  LClient: IIAM4DClient;
  LOp: IAsyncOperation<string>;
  LBase, LError, LCode, LState, LFirst, LSecond, LMessage, LDescription: string;
  LParams: TParams;
  LClass: TClass;
begin
  GIdP.Reset(tmTokens, amCode, SLOW_TOKEN_MS);
  LClient := NewExternalClient;
  LClient.InitializeAuthorizationFlow;
  Check('first flow: callback URL parses',
    ParseURL(FetchRedirect(LClient.GenerateAuthURL), LBase, LParams, LError), LError);
  LCode := ParamValue(LParams, 'code');
  LOp := LClient.CompleteAuthorizationFlowAsync(LCode, ParamValue(LParams, 'state')).Run;
  Check('first flow: token endpoint reached', GIdP.TokenRequested.WaitFor(WAIT_MS) = wrSignaled);
  // The next login starts while the code of the first one is being exchanged
  LClient.InitializeAuthorizationFlow;
  Check('second flow: callback URL parses',
    ParseURL(FetchRedirect(LClient.GenerateAuthURL), LBase, LParams, LError), LError);
  LFirst := '';
  LClass := RaisedClass(
    procedure
    begin
      LFirst := LOp.WaitForResult(WAIT_MS);
    end, LMessage, LDescription);
  Check('first flow: completed', LClass = nil, LMessage);
  CheckEquals('first flow: its tokens', 'at-' + LCode, LFirst);
  LCode := ParamValue(LParams, 'code');
  LState := ParamValue(LParams, 'state');
  LSecond := '';
  LClass := RaisedClass(
    procedure
    begin
      LSecond := LClient.CompleteAuthorizationFlow(LCode, LState);
    end, LMessage, LDescription);
  Check('second flow: its context was left in place', LClass = nil, LMessage);
  CheckEquals('second flow: its tokens', 'at-' + LCode, LSecond);
  LOp := nil;
  LClient := nil;
end;

/// <summary>A valid context of round AIndex, flow AFlow (its state tells them apart)</summary>
function ContextOf(AIndex, AFlow: Integer): TIAM4DOAuthContext;
begin
  Result.Clear;
  Result.State := Format('%.24x%.8x', [AIndex, AFlow]);
  Result.Nonce := 'nonce';
  Result.PKCEVerifier := 'verifier';
  Result.PKCEChallenge := 'challenge';
  Result.RedirectURI := 'https://app.example.com/callback';
end;

/// <summary>
/// TakeContext of a completing flow races with the context of a new flow set at the same moment
/// (InitializeAuthorizationFlow) and with a max_age update (GenerateAuthURL): the take clears only
/// its own context, and an update never brings back a context already taken
/// </summary>
procedure TestExternalContextTakeRaces;
const
  ROUNDS = 20000;
var
  LHandler: TIAM4DExternalCallbackHandler;
  LHandlerRef: IIAM4DCallbackHandler;
  LRound, LDone: Integer;
  LThread: TThread;
  LIndex, LLostNew, LRevived: Integer;
  LUpdate: TIAM4DOAuthContext;
begin
  LHandler := TIAM4DExternalCallbackHandler.Create('https://app.example.com/callback');
  LHandlerRef := LHandler;
  LRound := 0;
  LDone := 0;
  // Takes the context of flow 1 of each round as soon as the round starts
  LThread := TThread.CreateAnonymousThread(
    procedure
    var
      I: Integer;
    begin
      for I := 1 to ROUNDS do
      begin
        while TInterlocked.CompareExchange(LRound, 0, 0) <> I do
          TThread.Yield;
        LHandler.TakeContext(ContextOf(I, 1).State);
        TInterlocked.Exchange(LDone, I);
      end;
    end);
  LThread.FreeOnTerminate := False;
  LThread.Start;
  try
    // Flow 1 starts; its callback arrives while flow 2 starts
    LLostNew := 0;
    for LIndex := 1 to ROUNDS do
    begin
      LHandler.SetOAuthContext(ContextOf(LIndex, 1));
      TInterlocked.Exchange(LRound, LIndex);
      LHandler.SetOAuthContext(ContextOf(LIndex, 2));
      while TInterlocked.CompareExchange(LDone, 0, 0) <> LIndex do
        TThread.Yield;
      if LHandler.GetOAuthContext.State <> ContextOf(LIndex, 2).State then
        Inc(LLostNew);
    end;
    LThread.WaitFor;
  finally
    LThread.Free;
  end;
  Check('take during a new flow: the context of the new flow is never cleared', LLostNew = 0,
    Format('%d of %d lost', [LLostNew, ROUNDS]));

  // An update of the flow taken meanwhile is refused
  LHandler.SetOAuthContext(ContextOf(1, 1));
  LUpdate := LHandler.TakeContext(ContextOf(1, 1).State);
  LUpdate.MaxAge := 60;
  LRevived := 0;
  if LHandler.ReplaceOAuthContext(ContextOf(1, 1).State, LUpdate) or LHandler.GetOAuthContext.IsValid then
    Inc(LRevived);
  Check('update after the take: the context is not brought back', LRevived = 0);
  LHandler.SetOAuthContext(ContextOf(2, 1));
  LUpdate := LHandler.GetOAuthContext;
  LUpdate.MaxAge := 60;
  Check('update of the current flow: applied', LHandler.ReplaceOAuthContext(ContextOf(2, 1).State, LUpdate) and
    (LHandler.GetOAuthContext.MaxAge = 60));
  Check('update with the state of another flow: refused',
    not LHandler.ReplaceOAuthContext(ContextOf(3, 1).State, ContextOf(3, 1)) and
    (LHandler.GetOAuthContext.State = ContextOf(2, 1).State));
  LHandlerRef := nil;
end;

procedure TestUserReauthenticationAndExternal;
var
  LClient: IIAM4DClient;
  LFirst: IIAM4DUser;
  LHTTP: THTTPClient;
  LLocation, LBase, LError, LMessage, LDescription: string;
  LParams: TParams;
  LClass: TClass;

  function ExternalCallback: TParams;
  var
    LResponse: IHTTPResponse;
  begin
    LClient.InitializeAuthorizationFlow;
    LHTTP := THTTPClient.Create;
    try
      LHTTP.HandleRedirects := False;
      LResponse := LHTTP.Get(LClient.GenerateAuthURL);
      LLocation := LResponse.HeaderValue['Location'];
    finally
      LHTTP.Free;
    end;
    Result := nil;
    ParseURL(LLocation, LBase, Result, LError);
  end;

begin
  // Re-authentication (prompt=login): the user is loaded again, also when the person changes
  GIdP.Reset;
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithPrompt(IAM4D_PROMPT_LOGIN)
    .Build;
  Check('re-authentication: first login', UserLogin(LClient).Successes = 1);
  LFirst := LClient.GetUser;
  GIdP.SetUserInfo(uiOK, ',"preferred_username":"luigi.verdi"');
  Check('re-authentication: second login', UserLogin(LClient).Successes = 1);
  CheckEquals('re-authentication: prompt=login sent', IAM4D_PROMPT_LOGIN, ParamValue(GIdP.LastAuth, 'prompt'));
  Check('re-authentication: user loaded again', (LClient.GetUser <> nil) and (LClient.GetUser <> LFirst) and
    (GIdP.UserInfoCount = 2), IntToStr(GIdP.UserInfoCount));
  CheckEquals('re-authentication: data of the new login', '"luigi.verdi"', OptionalText(LClient.GetUser.Username));
  LFirst := nil;

  // External callback (web application)
  GIdP.Reset;
  LClient := NewExternalClient;
  LParams := ExternalCallback;
  LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state'));
  Check('external: user loaded', (LClient.GetUser <> nil) and (GIdP.UserInfoCount = 1), IntToStr(GIdP.UserInfoCount));

  GIdP.Reset;
  GIdP.SetUserInfo(uiUnauthorized, '');
  LClient := NewExternalClient;
  LParams := ExternalCallback;
  LClass := RaisedClass(
    procedure
    begin
      LClient.CompleteAuthorizationFlow(ParamValue(LParams, 'code'), ParamValue(LParams, 'state'));
    end, LMessage, LDescription);
  Check('external, UserInfo 401: EIAM4DSessionEndedException', LClass = EIAM4DSessionEndedException, LMessage);
  Check('external, UserInfo 401: nothing stored', not LClient.IsAuthenticated and (LClient.GetUser = nil));
  Check('external, UserInfo 401: new session ended', GIdP.LogoutCount = 1, IntToStr(GIdP.LogoutCount));
  LClient := nil;
end;

// ---------------------------------------------------------------------------
// User of an access token received from a client (TIAM4DUserInfoClient)
// ---------------------------------------------------------------------------

const
  // Opaque access token: no data of the person, a claim of the session mapped to the token only
  ACCESS_TOKEN_CLAIMS = ',"identity_provider":"spid","realm_access":{"roles":["medico"]}';
  // UserInfo of a realm whose username is the fiscal code (SPID)
  FISCAL_USERINFO = ',"fiscalNumber":"' + SAMPLE_FISCAL_CODE + '","given_name":"Mario","family_name":"Rossi",' +
    '"email":"mario.rossi@example.com"';

type
  TUserInfoError = record
    ErrorClass: TClass;
    Message: string;
    Code: TIAM4DErrorCode;
    Status: Integer;
    // Context['error']
    Error: string;
    RetryAfter: Integer;
  end;

function UserInfoErrorOf(const AProc: TProc): TUserInfoError;
begin
  Result := Default(TUserInfoError);
  try
    AProc();
  except
    on E: Exception do
    begin
      Result.ErrorClass := E.ClassType;
      Result.Message := E.Message;
      if E is EIAM4DException then
      begin
        Result.Code := EIAM4DException(E).ErrorCode;
        if EIAM4DException(E).Context.ContainsKey('error') then
          Result.Error := EIAM4DException(E).Context['error'];
      end;
      if E is EIAM4DHTTPClientErrorException then
        Result.Status := EIAM4DHTTPClientErrorException(E).StatusCode;
      if E is EIAM4DHTTPServerErrorException then
      begin
        Result.Status := EIAM4DHTTPServerErrorException(E).StatusCode;
        Result.RetryAfter := EIAM4DHTTPServerErrorException(E).RetryAfterSeconds;
      end;
    end;
  end;
end;

/// <summary>Validator of a server: access tokens of CLIENT_ID (azp), typ Bearer, aud not checked</summary>
function NewAccessValidator(const AIssuer: string = ''): IIAM4DJWTValidator;
var
  LValidator: TIAM4DJWTValidator;
  LIssuer: string;
begin
  LIssuer := AIssuer;
  if LIssuer = '' then
    LIssuer := GIdP.RealmURL;
  LValidator := TIAM4DJWTValidator.Create(LIssuer, '', TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict));
  Result := LValidator;
  LValidator.SetAudienceValidationEnabled(False);
  LValidator.SetExpectedAzp(CLIENT_ID);
  LValidator.SetExpectedTokenType('Bearer');
  LValidator.SetTokenCacheEnabled(False);
end;

function NewUserInfoClient(const AValidator: IIAM4DJWTValidator; const AEndpoint: string = ''): IIAM4DUserInfoClient;
begin
  Result := TIAM4DUserInfoClient.Create(AValidator, TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), nil,
    AEndpoint);
end;

function FiscalOptions(AMode: TIAM4DUserLoadMode = ulmAlwaysUserInfo): TIAM4DUserOptions;
begin
  Result := TIAM4DUserOptions.Default.WithLoadMode(AMode).WithClaim(upUsername, 'fiscalNumber');
end;

function UserInfoGetUserError(const AClient: IIAM4DUserInfoClient; const AToken: string): TUserInfoError;
var
  LClient: IIAM4DUserInfoClient;
  LToken: string;
begin
  LClient := AClient;
  LToken := AToken;
  Result := UserInfoErrorOf(
    procedure
    begin
      LClient.GetUser(LToken, FiscalOptions);
    end);
end;

type
  // Reports when it is freed
  TTrackedSSLValidator = class(TIAM4DSSLCertificateValidator)
  public
    destructor Destroy; override;
  end;

var
  GTrackedSSLValidatorFreed: Boolean;

destructor TTrackedSSLValidator.Destroy;
begin
  GTrackedSSLValidatorFreed := True;
  inherited;
end;

// The claim through an out parameter: a hidden temporary of the caller would hold it until the caller ends
procedure ClaimSSLMode(const AValidator: IIAM4DSSLCertificateValidator; AMode: TIAM4DSSLValidationMode;
  out AClaim: IInterface);
begin
  AClaim := (AValidator as TIAM4DSSLCertificateValidator).ClaimValidationMode(AMode);
end;

procedure TestSSLModeClaim;
var
  LSSLValidator, LOtherValidator: IIAM4DSSLCertificateValidator;
  LClaim, LOtherClaim, LForeignClaim, LNotClaim: IInterface;
  LError: TUserInfoError;
begin
  GTrackedSSLValidatorFreed := False;
  LSSLValidator := TTrackedSSLValidator.Create;
  LOtherValidator := TIAM4DSSLCertificateValidator.Create;
  ClaimSSLMode(LSSLValidator, svmStrict, LClaim);
  ClaimSSLMode(LSSLValidator, svmStrict, LOtherClaim);
  ClaimSSLMode(LOtherValidator, svmAllowSelfSigned, LForeignClaim);
  LNotClaim := TInterfacedObject.Create;

  // Changing the mode needs a claim of this validator, and no other claim
  LError := UserInfoErrorOf(
    procedure
    begin
      (LSSLValidator as TIAM4DSSLCertificateValidator).ChangeClaimedValidationMode(LClaim, svmAllowSelfSigned);
    end);
  Check('ChangeClaimedValidationMode, another claim live: refused, mode unchanged',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LSSLValidator.GetValidationMode = svmStrict),
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LSSLValidator as TIAM4DSSLCertificateValidator).ChangeClaimedValidationMode(nil, svmAllowSelfSigned);
    end);
  Check('ChangeClaimedValidationMode without a claim: refused, mode unchanged',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LSSLValidator.GetValidationMode = svmStrict),
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LSSLValidator as TIAM4DSSLCertificateValidator).ChangeClaimedValidationMode(LForeignClaim, svmAllowSelfSigned);
    end);
  Check('ChangeClaimedValidationMode with a claim of another validator: refused, mode unchanged',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LSSLValidator.GetValidationMode = svmStrict),
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LSSLValidator as TIAM4DSSLCertificateValidator).ChangeClaimedValidationMode(LNotClaim, svmAllowSelfSigned);
    end);
  Check('ChangeClaimedValidationMode with an object that is not a claim: refused',
    LError.ErrorClass = EIAM4DInvalidConfigurationException, LError.Message);

  // A released claim ends once: the other one still holds the mode
  LOtherClaim := nil;
  LError := UserInfoErrorOf(
    procedure
    begin
      LSSLValidator.SetValidationMode(svmAllowSelfSigned);
    end);
  Check('one of two claims released: SetValidationMode to another mode still refused',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LSSLValidator.GetValidationMode = svmStrict),
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LSSLValidator as TIAM4DSSLCertificateValidator).ChangeClaimedValidationMode(LClaim, svmAllowSelfSigned);
    end);
  Check('the only claim live: ChangeClaimedValidationMode changes the mode',
    (LError.ErrorClass = nil) and (LSSLValidator.GetValidationMode = svmAllowSelfSigned), LError.Message);

  // The claim keeps its validator alive: released last, it ends on a live validator
  LSSLValidator := nil;
  Check('validator released, its claim live: not freed', not GTrackedSSLValidatorFreed);
  LClaim := nil;
  Check('its claim released: validator freed', GTrackedSSLValidatorFreed);
  LForeignClaim := nil;
  LError := UserInfoErrorOf(
    procedure
    begin
      LOtherValidator.SetValidationMode(svmStrict);
    end);
  Check('all claims released: SetValidationMode accepted',
    (LError.ErrorClass = nil) and (LOtherValidator.GetValidationMode = svmStrict), LError.Message);
end;

type
  // A validator of your own, not a TIAM4DSSLCertificateValidator: records the mode and the pins
  TOwnSSLValidator = class(TInterfacedObject, IIAM4DSSLCertificateValidator)
  private
    FMode: TIAM4DSSLValidationMode;
    FModeSets: Integer;
    FPins: TArray<string>;
  public
    procedure SetValidationMode(AMode: TIAM4DSSLValidationMode);
    function GetValidationMode: TIAM4DSSLValidationMode;
    procedure AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
    procedure ClearPinnedPublicKeys;
    function HasPinnedPublicKeys: Boolean;
    function ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
  end;

procedure TOwnSSLValidator.SetValidationMode(AMode: TIAM4DSSLValidationMode);
begin
  FMode := AMode;
  Inc(FModeSets);
end;

function TOwnSSLValidator.GetValidationMode: TIAM4DSSLValidationMode;
begin
  Result := FMode;
end;

procedure TOwnSSLValidator.AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
begin
  FPins := FPins + APublicKeyHashes;
end;

procedure TOwnSSLValidator.ClearPinnedPublicKeys;
begin
  FPins := nil;
end;

function TOwnSSLValidator.HasPinnedPublicKeys: Boolean;
begin
  Result := Length(FPins) > 0;
end;

function TOwnSSLValidator.ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
begin
  Result := ASystemAccepted;
end;

// WithSSLValidator: the client checks its requests with the validator given, sets its mode, and
// fetches discovery document and keys itself
procedure TestGivenSSLValidator;
var
  LValidator: IIAM4DSSLCertificateValidator;
  LOwn: TOwnSSLValidator;
  LOwnRef: IIAM4DSSLCertificateValidator;
  LClient, LFirst, LSecond: IIAM4DClient;
  LHolder: IIAM4DJWKSProvider;
  LError: TUserInfoError;
  LDiscovery, LJWKS: Integer;
begin
  GIdP.Reset;
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithSSLValidator(nil);
    end);
  Check('WithSSLValidator(nil): EArgumentNilException', LError.ErrorClass = EArgumentNilException, LError.Message);

  // Discovery document and keys of the realm in the caches of the process, for this SSL mode
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithAllowSelfSignedSSL.Build;
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LClient := nil;

  LValidator := TIAM4DSSLCertificateValidator.Create;
  LDiscovery := GIdP.DiscoveryCount;
  LJWKS := GIdP.JWKSCount;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithAllowSelfSignedSSL
    .WithSSLValidator(LValidator).Build;
  Check('validator given: SSLValidator of the client', (LClient as TIAM4DKeycloakClient).SSLValidator = LValidator);
  Check('validator given: mode of the configuration', LValidator.GetValidationMode = svmAllowSelfSigned);
  Check('validator given: own discovery request, not the cache', GIdP.DiscoveryCount = LDiscovery + 1,
    IntToStr(GIdP.DiscoveryCount - LDiscovery));
  CheckEquals('validator given: password login', 'at-password-',
    LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD).Substring(0, 12));
  Check('validator given: own JWKS request, not the shared provider', GIdP.JWKSCount = LJWKS + 1,
    IntToStr(GIdP.JWKSCount - LJWKS));
  LError := UserInfoErrorOf(
    procedure
    begin
      LValidator.SetValidationMode(svmStrict);
    end);
  Check('validator given: its mode held by the client',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LValidator.GetValidationMode = svmAllowSelfSigned),
    LError.Message);

  // Shared with a JWKS provider of the same mode; a client of another mode is refused
  LHolder := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmAllowSelfSigned), LValidator);
  LClient := nil;
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithStrictSSL
        .WithSSLValidator(LValidator).Build;
    end);
  Check('validator held in another mode: Build raises EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LValidator.GetValidationMode = svmAllowSelfSigned),
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithAllowSelfSignedSSL
        .WithSSLValidator(LValidator).Build.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end);
  Check('validator held in the same mode: shared, login', LError.ErrorClass = nil, LError.Message);
  LHolder := nil;

  // Held from the first configuration, in its mode: two clients created on one validator and
  // configured afterwards in the same mode do not refuse each other
  LValidator := TIAM4DSSLCertificateValidator.Create;
  LFirst := TIAM4DKeycloakClient.Create(cbmLocalServer, nil, LValidator);
  LSecond := TIAM4DKeycloakClient.Create(cbmLocalServer, nil, LValidator);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LFirst as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
        CLIENT_ID).WithAllowSelfSignedSSL.Config);
      (LSecond as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
        CLIENT_ID).WithAllowSelfSignedSSL.Config);
    end);
  Check('two clients created on one validator, configured in the same mode: both configured',
    (LError.ErrorClass = nil) and (LValidator.GetValidationMode = svmAllowSelfSigned), LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LFirst as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
        CLIENT_ID).WithStrictSSL.Config);
    end);
  Check('two clients configured on one validator: another mode for one refused',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and
    (LValidator.GetValidationMode = svmAllowSelfSigned), LError.Message);
  LSecond := nil;
  LFirst := nil;

  // A configuration that fails (unknown realm) leaves the client not configured, holding no mode
  LValidator := TIAM4DSSLCertificateValidator.Create;
  LFirst := TIAM4DKeycloakClient.Create(cbmLocalServer, nil, LValidator);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LFirst as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL,
        'unknown-realm', CLIENT_ID).WithAllowSelfSignedSSL.Config);
    end);
  Check('first configuration failed (unknown realm)', LError.ErrorClass = EIAM4DDiscoveryFailedException,
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), LValidator).Free;
    end);
  Check('first configuration failed: the validator is not held, a component of another mode accepted',
    LError.ErrorClass = nil, LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LFirst as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
        CLIENT_ID).WithAllowSelfSignedSSL.Config);
    end);
  Check('configured after a failed configuration: accepted', LError.ErrorClass = nil, LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LFirst as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL,
        'unknown-realm', CLIENT_ID).WithStrictSSL.Config);
    end);
  Check('configuration failed after one accepted', LError.ErrorClass = EIAM4DDiscoveryFailedException,
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmAllowSelfSigned), LValidator).Free;
    end);
  Check('configuration failed after one accepted: the validator is no longer held', LError.ErrorClass = nil,
    LError.Message);
  LFirst := nil;

  // Not held before the first configuration: a component holding another mode meanwhile makes it
  // fail, and the client stays not configured until a configuration is accepted
  LValidator := TIAM4DSSLCertificateValidator.Create;
  LFirst := TIAM4DKeycloakClient.Create(cbmLocalServer, nil, LValidator);
  LHolder := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), LValidator);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LFirst as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
        CLIENT_ID).WithAllowSelfSignedSSL.Config);
    end);
  Check('client not configured, validator held in another mode: its first configuration refused',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LValidator.GetValidationMode = svmStrict),
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      LFirst.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end);
  Check('first configuration refused: the client is not configured', LError.ErrorClass <> nil);
  LHolder := nil;
  LError := UserInfoErrorOf(
    procedure
    begin
      (LFirst as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
        CLIENT_ID).WithAllowSelfSignedSSL.Config);
      LFirst.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end);
  Check('validator released by the other component: configured, login', (LError.ErrorClass = nil) and
    (LValidator.GetValidationMode = svmAllowSelfSigned), LError.Message);
  LFirst := nil;

  // An implementation of your own: its mode set at each configuration, the pins added to it
  LOwn := TOwnSSLValidator.Create;
  LOwnRef := LOwn;
  LError := UserInfoErrorOf(
    procedure
    begin
      LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithAllowSelfSignedSSL
        .WithPinnedPublicKeys([StringOfChar('a', 64)]).WithSSLValidator(LOwnRef).Build;
    end);
  Check('validator of your own: Build', LError.ErrorClass = nil, LError.Message);
  Check('validator of your own: mode of the configuration set', (LOwn.FModeSets > 0) and
    (LOwn.FMode = svmAllowSelfSigned));
  Check('validator of your own: pins of the builder added', (Length(LOwn.FPins) = 1) and
    (LOwn.FPins[0] = StringOfChar('a', 64)));
  if Assigned(LClient) then
  begin
    CheckEquals('validator of your own: password login', 'at-password-',
      LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD).Substring(0, 12));
    (LClient as TIAM4DKeycloakClient).Configure(
      TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithStrictSSL.Config);
    Check('validator of your own: a new configuration sets its mode', LOwn.FMode = svmStrict);
  end;
  LClient := nil;
  LOwnRef := nil;
  LValidator := nil;
end;

// Pins added to a validator shared with other components reach the HTTP clients the Keycloak client
// already built: a client is reused only while the pins are the same (PinsVersion), since a connection
// it keeps open was checked against the pins of its time. The pool of the client and the generation
// of CreateHTTPClientOf (pool of the Admin API). Not on Linux, where AddPinnedPublicKeys raises, nor
// on Android, where a strict client always calls the validator (IsCallbackNeeded)
procedure TestSharedValidatorPinsReachHTTPClients;
{$IF not (DEFINED(LINUX) or DEFINED(ANDROID))}
const
  PIN = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  OTHER_PIN = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  MARK_HEADER = 'X-IAM4D-Test-Mark';
var
  LValidator: IIAM4DSSLCertificateValidator;
  LHTTP: TIAM4DKeycloakHTTP;
  LSetup: TIAM4DKeycloakSetup;
  LProbe: TFunc<THTTPClient, Boolean>;
  LMark, LSeenMark: string;
  LOwn: THTTPClient;
  LOwnValidator: TOwnSSLValidator;
  LOwnRef: IIAM4DSSLCertificateValidator;
  LCalls: Boolean;
  LClient: IIAM4DClient;
  LGeneration: Integer;
begin
  // The pool of the client
  LValidator := TIAM4DSSLCertificateValidator.Create;
  LHTTP := TIAM4DKeycloakHTTP.Create(LValidator);
  try
    LSetup := Default(TIAM4DKeycloakSetup);
    LSetup.Config := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithStrictSSL.Config;
    LSetup.Generation := 1;
    LHTTP.DiscardHTTPClients(LSetup.Config, LSetup.Generation);
    // Marks the client it runs on and reads the mark left there: a new client has none
    LProbe :=
      function(AHTTP: THTTPClient): Boolean
      begin
        LSeenMark := AHTTP.CustomHeaders[MARK_HEADER];
        AHTTP.CustomHeaders[MARK_HEADER] := LMark;
        Result := Assigned(AHTTP.OnValidateServerCertificate);
      end;
    LMark := 'first';
    LCalls := LHTTP.ExecuteCallHTTP<Boolean>(LSetup, LProbe);
    Check('pool, strict without pins: the validator is not called', not LCalls);
    // As a second client built on it with WithPinnedPublicKeys does
    LValidator.AddPinnedPublicKeys([PIN]);
    LMark := 'second';
    LCalls := LHTTP.ExecuteCallHTTP<Boolean>(LSetup, LProbe);
    // The pooled client may keep a connection open that was not checked against the pins
    Check('pool, pins added to the validator afterwards: a new client, not the pooled one', LSeenMark = '',
      LSeenMark);
    Check('pool, pins added to the validator afterwards: it calls the validator', LCalls);
    LMark := 'third';
    LCalls := LHTTP.ExecuteCallHTTP<Boolean>(LSetup, LProbe);
    Check('pool, pins unchanged: the client that calls the validator reused', (LSeenMark = 'second') and LCalls,
      LSeenMark);
    // Replaced, not only added: the connection was checked against the previous pin
    LValidator.ClearPinnedPublicKeys;
    LValidator.AddPinnedPublicKeys([OTHER_PIN]);
    LMark := 'fourth';
    LCalls := LHTTP.ExecuteCallHTTP<Boolean>(LSetup, LProbe);
    Check('pool, pins replaced: a new client, not the pooled one', (LSeenMark = '') and LCalls, LSeenMark);
    // Changed while a request runs: its client does not go back to the pool
    LMark := 'fifth';
    LHTTP.ExecuteCallHTTP<Boolean>(LSetup,
      function(AHTTP: THTTPClient): Boolean
      begin
        Result := LProbe(AHTTP);
        LValidator.AddPinnedPublicKeys([PIN]);
      end);
    LMark := 'sixth';
    LHTTP.ExecuteCallHTTP<Boolean>(LSetup, LProbe);
    Check('pool, pins changed during a request: its client not pooled again', LSeenMark = '', LSeenMark);
  finally
    // LProbe is captured by the closure above: the frame would hold itself
    LProbe := nil;
    LHTTP.Free;
  end;

  // The clients of CreateHTTPClientOf
  LValidator := TIAM4DSSLCertificateValidator.Create;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithStrictSSL
    .WithSSLValidator(LValidator).Build;
  LOwn := (LClient as TIAM4DKeycloakClient).CreateHTTPClientOf(LGeneration);
  try
    Check('CreateHTTPClientOf, strict without pins: the validator is not called',
      not Assigned(LOwn.OnValidateServerCertificate));
    Check('pins unchanged: same generation', (LClient as TIAM4DKeycloakClient).HTTPClientGeneration = LGeneration);
  finally
    LOwn.Free;
  end;
  LValidator.AddPinnedPublicKeys([PIN]);
  Check('pins added by another component: new generation',
    (LClient as TIAM4DKeycloakClient).HTTPClientGeneration <> LGeneration);
  LOwn := (LClient as TIAM4DKeycloakClient).CreateHTTPClientOf(LGeneration);
  try
    Check('pins: a client of the new generation calls the validator', Assigned(LOwn.OnValidateServerCertificate));
  finally
    LOwn.Free;
  end;
  LValidator.ClearPinnedPublicKeys;
  LValidator.AddPinnedPublicKeys([OTHER_PIN]);
  Check('pins replaced by another component: new generation',
    (LClient as TIAM4DKeycloakClient).HTTPClientGeneration <> LGeneration);
  // The Admin API pool compares it: its clients have the timeouts and SSL mode of the configuration
  LGeneration := (LClient as TIAM4DKeycloakClient).HTTPClientGeneration;
  (LClient as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
    CLIENT_ID).WithStrictSSL.Config);
  Check('client configured again: new generation',
    (LClient as TIAM4DKeycloakClient).HTTPClientGeneration <> LGeneration);
  LGeneration := (LClient as TIAM4DKeycloakClient).HTTPClientGeneration;
  Check('pins unchanged again: same generation', (LClient as TIAM4DKeycloakClient).HTTPClientGeneration = LGeneration);
  Check('validator of the library: its HTTP clients may be reused', (LClient as TIAM4DKeycloakClient).ReusesHTTPClients);
  // Through the client: one new generation, not one for the discard and one for the change it sees later
  LClient.AddPinnedPublicKeys([PIN]);
  Check('pins added through the client: one new generation',
    (LClient as TIAM4DKeycloakClient).HTTPClientGeneration = LGeneration + 1,
    IntToStr((LClient as TIAM4DKeycloakClient).HTTPClientGeneration - LGeneration));
  LClient := nil;
  LValidator := nil;

  // A validator of your own with pins: their changes cannot be seen, no HTTP client is reused
  LOwnValidator := TOwnSSLValidator.Create;
  LOwnRef := LOwnValidator;
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithStrictSSL
    .WithPinnedPublicKeys([PIN]).WithSSLValidator(LOwnRef).Build;
  Check('validator of your own with pins: its HTTP clients are not reused',
    not (LClient as TIAM4DKeycloakClient).ReusesHTTPClients);
  LGeneration := (LClient as TIAM4DKeycloakClient).HTTPClientGeneration;
  Check('validator of your own with pins: the generation does not grow at each call',
    (LClient as TIAM4DKeycloakClient).HTTPClientGeneration = LGeneration);
  LClient := nil;
  LHTTP := TIAM4DKeycloakHTTP.Create(LOwnRef);
  try
    LSetup := Default(TIAM4DKeycloakSetup);
    LSetup.Config := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).WithStrictSSL.Config;
    LSetup.Generation := 1;
    LHTTP.DiscardHTTPClients(LSetup.Config, LSetup.Generation);
    LSeenMark := 'none yet';
    LHTTP.ExecuteCallHTTP<Boolean>(LSetup,
      function(AHTTP: THTTPClient): Boolean
      begin
        AHTTP.CustomHeaders[MARK_HEADER] := 'own';
        Result := True;
      end);
    LHTTP.ExecuteCallHTTP<Boolean>(LSetup,
      function(AHTTP: THTTPClient): Boolean
      begin
        LSeenMark := AHTTP.CustomHeaders[MARK_HEADER];
        Result := True;
      end);
    Check('validator of your own with pins: pool, a new client at each request', LSeenMark = '', LSeenMark);
  finally
    LHTTP.Free;
  end;
  LOwnRef := nil;
end;
{$ELSE}
begin
end;
{$IFEND}

// The pool of TIAM4DUserInfoClient (test hooks): a client is reused only while the pins of the
// validator given are the same; with a validator of your own that has pins, never. Not on Linux
// (AddPinnedPublicKeys raises) nor on Android (a strict client always calls the validator)
procedure TestUserInfoPoolPins;
{$IF not (DEFINED(LINUX) or DEFINED(ANDROID))}
const
  PIN = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  OTHER_PIN = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  MARK_HEADER = 'X-IAM4D-Test-Mark';
var
  LValidator, LOwnRef: IIAM4DSSLCertificateValidator;
  LClientRef: IIAM4DUserInfoClient;
  LClient: TIAM4DUserInfoClient;
  LCalls: Boolean;
  LSeen: string;

  // Borrows a client as a request does and marks it; the mark it had: '' for a new client.
  // AChange runs while it is borrowed
  function Borrow(const AMark: string; out ACalls: Boolean; const AChange: TProc = nil): string;
  var
    LHTTP: THTTPClient;
    LGeneration: Integer;
  begin
    LHTTP := LClient.TestAcquireHTTPClient(LGeneration);
    Result := LHTTP.CustomHeaders[MARK_HEADER];
    LHTTP.CustomHeaders[MARK_HEADER] := AMark;
    ACalls := Assigned(LHTTP.OnValidateServerCertificate);
    if Assigned(AChange) then
      AChange();
    LClient.TestReleaseHTTPClient(LHTTP, LGeneration);
  end;

begin
  LValidator := TIAM4DSSLCertificateValidator.Create;
  LClient := TIAM4DUserInfoClient.Create(GIdP.RealmURL, TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict),
    LValidator);
  LClientRef := LClient;
  LSeen := Borrow('first', LCalls);
  Check('UserInfo pool, strict without pins: a new client that does not call the validator',
    (LSeen = '') and not LCalls, LSeen);
  LSeen := Borrow('second', LCalls);
  Check('UserInfo pool, pins unchanged: the client reused', LSeen = 'first', LSeen);
  LValidator.AddPinnedPublicKeys([PIN]);
  LSeen := Borrow('third', LCalls);
  Check('UserInfo pool, pins added: a new client that calls the validator', (LSeen = '') and LCalls, LSeen);
  LSeen := Borrow('fourth', LCalls);
  Check('UserInfo pool, pins unchanged: the client reused', LSeen = 'third', LSeen);
  LValidator.ClearPinnedPublicKeys;
  LValidator.AddPinnedPublicKeys([OTHER_PIN]);
  LSeen := Borrow('fifth', LCalls);
  Check('UserInfo pool, pins replaced: a new client', (LSeen = '') and LCalls, LSeen);
  Borrow('sixth', LCalls,
    procedure
    begin
      LValidator.AddPinnedPublicKeys([PIN]);
    end);
  LSeen := Borrow('seventh', LCalls);
  Check('UserInfo pool, pins changed during a request: its client not pooled again', LSeen = '', LSeen);
  LClientRef := nil;
  LValidator := nil;

  LOwnRef := TOwnSSLValidator.Create;
  LOwnRef.AddPinnedPublicKeys([PIN]);
  LClient := TIAM4DUserInfoClient.Create(GIdP.RealmURL, TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict),
    LOwnRef);
  LClientRef := LClient;
  Borrow('own', LCalls);
  LSeen := Borrow('own again', LCalls);
  Check('UserInfo pool, validator of your own with pins: a new client at each request', LSeen = '', LSeen);
  LClientRef := nil;
  LOwnRef := nil;
end;
{$ELSE}
begin
end;
{$IFEND}

procedure TestUserInfoClientUser;
var
  LValidator: IIAM4DJWTValidator;
  LSSLValidator: IIAM4DSSLCertificateValidator;
  LJWKS: IIAM4DJWKSProvider;
  LKeycloak: IIAM4DClient;
  LKeycloakSSL: IIAM4DSSLCertificateValidator;
  LClient: IIAM4DUserInfoClient;
  LUser: IIAM4DUser;
  LToken, LText: string;
  LDiscoveries, LCalls: Integer;
  LClaims: TJSONObject;
{$IFNDEF LINUX}
  // Pinned keys, Windows only (see below)
  LJWKSFetches, LConfigured, LWaited, LAnswered: Integer;
  LConfigureThread: TThread;
  LPinsDuringConfigure, LOverlapped: Boolean;
  LConfigureError: string;
{$ENDIF}
  LError: TUserInfoError;
begin
  GIdP.Reset;
  GIdP.SetUserInfo(uiOK, FISCAL_USERINFO);
  LValidator := NewAccessValidator;
  LClient := NewUserInfoClient(LValidator);
  LToken := GIdP.MakeAccessToken(CLIENT_ID, 'Bearer', ACCESS_TOKEN_CLAIMS);

  LUser := LClient.GetUser(LToken, FiscalOptions);
  if Check('200: user', Assigned(LUser)) then
  begin
    Check('200: one UserInfo call', GIdP.UserInfoCount = 1, IntToStr(GIdP.UserInfoCount));
    CheckEquals('200: bearer of the token received', 'Bearer ' + LToken, GIdP.LastUserInfoAuthorization);
    Check('200: source usUserInfo', LUser.Source = usUserInfo);
    CheckEquals('200: sub of the token', SUBJECT, LUser.Sub);
    CheckEquals('200: issuer of the token', GIdP.RealmURL, LUser.Issuer);
    CheckEquals('200: username on the mapped claim', '"' + SAMPLE_FISCAL_CODE + '"', OptionalText(LUser.Username));
    Check('200: the mapped claim is not an attribute', not LUser.HasAttribute('fiscalNumber'));
    CheckEquals('200: given name from UserInfo', '"Mario"', OptionalText(LUser.GivenName));
    CheckEquals('200: email from UserInfo', '"mario.rossi@example.com"', OptionalText(LUser.Email));
    CheckEquals('claim only in the token: kept', 'spid', LUser.Attributes['identity_provider']);
    Check('roles of the token', LUser.HasRole('medico'));
    Check('claims of the token: typ and iat', (LUser.GetClaim('typ').ValueOrDefault = 'Bearer') and
      LUser.GetClaim('iat').HasValue);
  end;

  // No cache: every call reads UserInfo; the endpoint is discovered once
  LDiscoveries := GIdP.DiscoveryCount;
  LUser := LClient.GetUser(LToken, FiscalOptions);
  Check('second call: UserInfo again', GIdP.UserInfoCount = 2, IntToStr(GIdP.UserInfoCount));
  Check('second call: no new discovery', GIdP.DiscoveryCount = LDiscoveries, IntToStr(GIdP.DiscoveryCount));

  // A claim of UserInfo replaces the one of the token
  GIdP.SetUserInfo(uiOK, FISCAL_USERINFO + ',"identity_provider":"cie"');
  LUser := LClient.GetUser(LToken, FiscalOptions);
  CheckEquals('claim in token and UserInfo: UserInfo wins', 'cie', LUser.Attributes['identity_provider']);
  LUser := LClient.GetUser(GIdP.MakeAccessToken(CLIENT_ID, 'Bearer', ''), FiscalOptions);
  CheckEquals('claim only in UserInfo', 'cie', LUser.Attributes['identity_provider']);
  GIdP.SetUserInfo(uiOK, FISCAL_USERINFO);

  // The token alone
  LCalls := GIdP.UserInfoCount;
  LUser := LClient.GetUser(LToken, FiscalOptions(ulmTokenOnly));
  Check('ulmTokenOnly: no UserInfo call', GIdP.UserInfoCount = LCalls, IntToStr(GIdP.UserInfoCount));
  Check('ulmTokenOnly: source usAccessToken', LUser.Source = usAccessToken);
  Check('ulmTokenOnly: opaque token, no username', not LUser.Username.HasValue);
  CheckEquals('ulmTokenOnly: claim of the token', 'spid', LUser.Attributes['identity_provider']);

  LUser := LClient.GetUser(LToken, FiscalOptions(ulmAuto));
  Check('ulmAuto, opaque token: UserInfo', (GIdP.UserInfoCount = LCalls + 1) and (LUser.Source = usUserInfo),
    IntToStr(GIdP.UserInfoCount));
  LUser := LClient.GetUser(GIdP.MakeAccessToken(CLIENT_ID, 'Bearer', FISCAL_USERINFO), FiscalOptions(ulmAuto));
  Check('ulmAuto, token with the data: no UserInfo', (GIdP.UserInfoCount = LCalls + 1) and
    (LUser.Source = usAccessToken), IntToStr(GIdP.UserInfoCount));
  CheckEquals('ulmAuto, token with the data: username', '"' + SAMPLE_FISCAL_CODE + '"', OptionalText(LUser.Username));

  // FetchClaims: the raw answer
  LClaims := LClient.FetchClaims(LToken, SUBJECT);
  try
    CheckEquals('FetchClaims: raw UserInfo', SAMPLE_FISCAL_CODE, LClaims.GetValue<string>('fiscalNumber', ''));
    Check('FetchClaims: no claim of the token', not Assigned(LClaims.GetValue('identity_provider')));
  finally
    LClaims.Free;
  end;

  // Endpoint given: no discovery of the client
  LDiscoveries := GIdP.DiscoveryCount;
  LClient := NewUserInfoClient(LValidator, GIdP.RealmURL + '/protocol/openid-connect/userinfo');
  LUser := LClient.GetUser(LToken, FiscalOptions);
  Check('endpoint given: user', Assigned(LUser) and LUser.Username.HasValue);
  Check('endpoint given: no discovery', GIdP.DiscoveryCount = LDiscoveries, IntToStr(GIdP.DiscoveryCount));

  LText := LUser.ClaimsJSON;
  Check('ClaimsJSON has the merged claims', LText.Contains(SAMPLE_FISCAL_CODE) and LText.Contains('identity_provider'));

  // Issuer only (the token validated by the caller, as the DMVC provider): FetchClaims, no GetUser
  LClient := TIAM4DUserInfoClient.Create(GIdP.RealmURL + '/', TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict));
  LClaims := LClient.FetchClaims(LToken, SUBJECT);
  try
    CheckEquals('issuer only: FetchClaims (issuer with a trailing slash)', SAMPLE_FISCAL_CODE,
      LClaims.GetValue<string>('fiscalNumber', ''));
  finally
    LClaims.Free;
  end;
  LError := UserInfoErrorOf(
    procedure
    begin
      LClient.GetUser(LToken, FiscalOptions);
    end);
  Check('issuer only: GetUser needs a validator', LError.ErrorClass = EIAM4DInvalidConfigurationException,
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create(' ', TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict)).Free;
    end);
  Check('no issuer and no endpoint: EIAM4DInvalidConfigurationException',
    LError.ErrorClass = EIAM4DInvalidConfigurationException, LError.Message);

  // An endpoint given: the token of an https issuer does not travel in clear text
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create('https://idp.example.com/realms/test',
        TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), nil, 'http://idp.internal:8080/userinfo').Free;
    end);
  Check('https issuer, http endpoint: EIAM4DInvalidConfigurationException',
    LError.ErrorClass = EIAM4DInvalidConfigurationException, LError.Message);
  Check('https issuer, http endpoint: the message names the endpoint',
    LError.Message.Contains('http://idp.internal:8080/userinfo'), LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create('https://idp.example.com/realms/test',
        TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), nil, 'http://127.0.0.1:8080/userinfo').Free;
      TIAM4DUserInfoClient.Create('https://idp.example.com/realms/test',
        TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), nil, 'https://idp.internal/userinfo').Free;
      TIAM4DUserInfoClient.Create('http://idp.internal:8080/realms/test',
        TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), nil, 'http://idp.internal:8080/userinfo').Free;
    end);
  Check('https issuer with a loopback or https endpoint, http issuer: accepted', LError.ErrorClass = nil,
    LError.Message);
  // Development and test: the opt-in of the caller
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create('https://idp.example.com/realms/test',
        TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), nil, 'http://idp.internal:8080/userinfo', True).Free;
    end);
  Check('https issuer, http endpoint, AAllowInsecureHTTP: accepted', LError.ErrorClass = nil, LError.Message);
  // No issuer (a caller that validates the tokens itself): its scheme is unknown, the endpoint is https
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create('', TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), nil,
        'http://idp.internal:8080/userinfo').Free;
    end);
  Check('no issuer, http endpoint: EIAM4DInvalidConfigurationException',
    LError.ErrorClass = EIAM4DInvalidConfigurationException, LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create('', TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), nil,
        'http://idp.internal:8080/userinfo', True).Free;
      TIAM4DUserInfoClient.Create('', TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), nil,
        'http://127.0.0.1:8080/userinfo').Free;
    end);
  Check('no issuer, http endpoint with AAllowInsecureHTTP or to the loopback: accepted', LError.ErrorClass = nil,
    LError.Message);

  // A certificate validator of the caller is shared: it takes the mode of the HTTP configuration
  LSSLValidator := TIAM4DSSLCertificateValidator.Create;
  LSSLValidator.SetValidationMode(svmAllowSelfSigned);
  LClient := TIAM4DUserInfoClient.Create(GIdP.RealmURL, TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict),
    LSSLValidator);
  Check('certificate validator given: mode of the HTTP configuration',
    LSSLValidator.GetValidationMode = svmStrict);
  LClaims := LClient.FetchClaims(LToken, SUBJECT);
  try
    CheckEquals('certificate validator given: FetchClaims', SAMPLE_FISCAL_CODE,
      LClaims.GetValue<string>('fiscalNumber', ''));
  finally
    LClaims.Free;
  end;

  // The mode is held while the client lives: a client of another mode on the same validator would
  // change it under this one, and is refused; one of the same mode shares it
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create(GIdP.RealmURL, TIAM4DHTTPClientConfig.Create(5000, 5000, svmAllowSelfSigned),
        LSSLValidator).Free;
    end);
  Check('certificate validator shared, another mode: EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and LError.Message.Contains('SSLValidationMode'),
    LError.Message);
  Check('certificate validator shared, another mode: the mode in use unchanged',
    LSSLValidator.GetValidationMode = svmStrict);
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create(GIdP.RealmURL, TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict),
        LSSLValidator).Free;
    end);
  Check('certificate validator shared, same mode: accepted', LError.ErrorClass = nil, LError.Message);
  // SetValidationMode of its creator would change it under the client too
  LError := UserInfoErrorOf(
    procedure
    begin
      LSSLValidator.SetValidationMode(svmAllowSelfSigned);
    end);
  Check('certificate validator held: SetValidationMode to another mode, EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LSSLValidator.GetValidationMode = svmStrict),
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      LSSLValidator.SetValidationMode(svmStrict);
    end);
  Check('certificate validator held: SetValidationMode to the same mode accepted', LError.ErrorClass = nil,
    LError.Message);
  // Released with the client: another mode is accepted
  LClient := nil;
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create(GIdP.RealmURL, TIAM4DHTTPClientConfig.Create(5000, 5000, svmAllowSelfSigned),
        LSSLValidator).Free;
    end);
  Check('certificate validator released with the client: another mode accepted', (LError.ErrorClass = nil) and
    (LSSLValidator.GetValidationMode = svmAllowSelfSigned), LError.Message);

  // A JWKS provider holds the mode too, in either order
  LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), LSSLValidator);
  Check('certificate validator of a JWKS provider: its mode', LSSLValidator.GetValidationMode = svmStrict);
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create(GIdP.RealmURL, TIAM4DHTTPClientConfig.Create(5000, 5000, svmAllowSelfSigned),
        LSSLValidator).Free;
    end);
  Check('certificate validator held by a JWKS provider, client of another mode: EIAM4DInvalidConfigurationException',
    LError.ErrorClass = EIAM4DInvalidConfigurationException, LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmAllowSelfSigned), LSSLValidator).Free;
    end);
  Check('certificate validator held by a JWKS provider, provider of another mode: EIAM4DInvalidConfigurationException',
    LError.ErrorClass = EIAM4DInvalidConfigurationException, LError.Message);
  Check('certificate validator held by a JWKS provider: the mode in use unchanged',
    LSSLValidator.GetValidationMode = svmStrict);
  // SetSSLValidationMode of the provider: refused while another component holds the mode
  LClient := TIAM4DUserInfoClient.Create(GIdP.RealmURL, TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict),
    LSSLValidator);
  LError := UserInfoErrorOf(
    procedure
    begin
      LJWKS.SetSSLValidationMode(svmAllowSelfSigned);
    end);
  Check('SetSSLValidationMode of a JWKS provider, mode held by a client: EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LSSLValidator.GetValidationMode = svmStrict),
    LError.Message);
  LClient := nil;
  LError := UserInfoErrorOf(
    procedure
    begin
      LJWKS.SetSSLValidationMode(svmAllowSelfSigned);
    end);
  Check('SetSSLValidationMode of a JWKS provider holding the mode alone: changed', (LError.ErrorClass = nil) and
    (LSSLValidator.GetValidationMode = svmAllowSelfSigned), LError.Message);
  LJWKS := nil;
  // AHoldSSLMode False: the caller holds the mode, the provider neither sets nor holds it. Its
  // callback follows the HTTP configuration: a validator in another mode is refused
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), LSSLValidator, False).Free;
    end);
  Check('JWKS provider, AHoldSSLMode False, validator in another mode: EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and
    (LSSLValidator.GetValidationMode = svmAllowSelfSigned), LError.Message);
  LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmAllowSelfSigned), LSSLValidator,
    False);
  LError := UserInfoErrorOf(
    procedure
    begin
      LSSLValidator.SetValidationMode(svmStrict);
    end);
  Check('JWKS provider, AHoldSSLMode False: mode not held', (LError.ErrorClass = nil) and
    (LSSLValidator.GetValidationMode = svmStrict), LError.Message);
  LJWKS := nil;

  // The Keycloak client holds the mode of its validator: a component of another mode is refused
  LKeycloak := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID).Build;
  LKeycloakSSL := (LKeycloak as TIAM4DKeycloakClient).SSLValidator;
  LError := UserInfoErrorOf(
    procedure
    begin
      TIAM4DUserInfoClient.Create(GIdP.RealmURL, TIAM4DHTTPClientConfig.Create(5000, 5000, svmAllowSelfSigned),
        LKeycloakSSL).Free;
    end);
  Check('validator of a Keycloak client, component of another mode: EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LKeycloakSSL.GetValidationMode = svmStrict),
    LError.Message);
  // Held by the client itself: SetValidationMode is refused, and the message says the mode is held
  LError := UserInfoErrorOf(
    procedure
    begin
      LKeycloakSSL.SetValidationMode(svmAllowSelfSigned);
    end);
  Check('validator of a Keycloak client, SetValidationMode to another mode: refused, mode held',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and
    LError.Message.Contains('svmAllowSelfSigned refused') and LError.Message.Contains('held in svmStrict'),
    LError.Message);
  // A component of the same mode shares it, and a configuration of the client in another mode would
  // change it under that component: refused, the current configuration is kept
  LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), LKeycloakSSL);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LKeycloak as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL,
        REALM, CLIENT_ID).WithAllowSelfSignedSSL.Config);
    end);
  Check('Keycloak client configured in another mode, validator shared: EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LKeycloakSSL.GetValidationMode = svmStrict),
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      LKeycloak.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end);
  Check('Keycloak client configured in another mode, validator shared: the configuration kept (login)',
    LError.ErrorClass = nil, LError.Message);
  // The provider keeps its mode and can set it again
  LError := UserInfoErrorOf(
    procedure
    begin
      LJWKS.SetSSLValidationMode(svmStrict);
    end);
  Check('Keycloak client configured in another mode, validator shared: SetSSLValidationMode of the provider',
    LError.ErrorClass = nil, LError.Message);
  // Released with the provider: the new configuration is accepted
  LJWKS := nil;
  (LKeycloak as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
    CLIENT_ID).WithAllowSelfSignedSSL.Config);
  Check('Keycloak client configured in another mode, validator released: the mode of the new configuration',
    LKeycloakSSL.GetValidationMode = svmAllowSelfSigned);
{$IFNDEF LINUX}
  // With pins the id_token validator has a JWKS provider of its own on the validator of the client
  LKeycloak := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithPinnedPublicKeys([StringOfChar('a', 64)]).Build;
  LKeycloakSSL := (LKeycloak as TIAM4DKeycloakClient).SSLValidator;
  LKeycloak.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LJWKSFetches := GIdP.JWKSCount;
  LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmStrict), LKeycloakSSL);
  LError := UserInfoErrorOf(
    procedure
    begin
      (LKeycloak as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL,
        REALM, CLIENT_ID).WithAllowSelfSignedSSL.Config);
    end);
  Check('pinned keys, configuration in another mode refused: EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and (LKeycloakSSL.GetValidationMode = svmStrict),
    LError.Message);
  // Nothing of the client changed: the id_token validator keeps its provider and the keys it fetched
  LError := UserInfoErrorOf(
    procedure
    begin
      LKeycloak.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end);
  Check('pinned keys, configuration in another mode refused: id_token validated, keys not fetched again',
    (LError.ErrorClass = nil) and (GIdP.JWKSCount = LJWKSFetches), Format('%s, %d JWKS requests',
    [LError.Message, GIdP.JWKSCount - LJWKSFetches]));
  // The provider of the id_token validator, alive during the configuration, does not hold the mode
  LJWKS := nil;
  LError := UserInfoErrorOf(
    procedure
    begin
      (LKeycloak as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL,
        REALM, CLIENT_ID).WithAllowSelfSignedSSL.Config);
    end);
  Check('pinned keys, configuration in another mode: accepted', (LError.ErrorClass = nil) and
    (LKeycloakSSL.GetValidationMode = svmAllowSelfSigned), LError.Message);
  // A pin change during a configuration on another thread waits for it: the id_token validator it
  // creates again is the one of the new configuration, in its mode
  LConfigured := 0;
  LConfigureError := '';
  LDiscoveries := GIdP.DiscoveryCount;
  LAnswered := GIdP.DiscoveryAnsweredCount;
  GIdP.SetDiscoveryDelay(SLOW_DISCOVERY_MS);
  LConfigureThread := TThread.CreateAnonymousThread(
    procedure
    begin
      try
        try
          (LKeycloak as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL,
            REALM, CLIENT_ID).Config);
        except
          on E: Exception do
            LConfigureError := E.ClassName + ': ' + E.Message;
        end;
      finally
        TInterlocked.Exchange(LConfigured, 1);
      end;
    end);
  LConfigureThread.FreeOnTerminate := False;
  LConfigureThread.Start;
  try
    // The configuration has changed the mode and is waiting for the discovery
    LWaited := 0;
    while (GIdP.DiscoveryCount = LDiscoveries) and (LWaited < 5000) do
    begin
      Sleep(10);
      Inc(LWaited, 10);
    end;
    // The pin change really starts while the configuration waits for the discovery
    LOverlapped := (GIdP.DiscoveryCount <> LDiscoveries) and (TInterlocked.CompareExchange(LConfigured, 0, 0) = 0);
    LError := UserInfoErrorOf(
      procedure
      begin
        LKeycloak.AddPinnedPublicKeys([StringOfChar('b', 64)]);
      end);
    // The pin change waited for the configuration: its discovery was answered before it returned.
    // (The flag of the thread is set only after Configure returns, possibly after the pin change)
    LPinsDuringConfigure := GIdP.DiscoveryAnsweredCount > LAnswered;
  finally
    LConfigureThread.WaitFor;
    LConfigureThread.Free;
    GIdP.SetDiscoveryDelay(0);
  end;
  Check('pinned keys added during a configuration: started while it waited for the discovery', LOverlapped);
  Check('pinned keys added during a configuration: the configuration completed', LConfigureError.IsEmpty,
    LConfigureError);
  Check('pinned keys added during a configuration: after it, no error', (LError.ErrorClass = nil) and
    LPinsDuringConfigure and (LKeycloakSSL.GetValidationMode = svmStrict), LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      LKeycloak.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end);
  Check('pinned keys added during a configuration: id_token validated', LError.ErrorClass = nil, LError.Message);
{$ENDIF}
  LKeycloakSSL := nil;
  LKeycloak := nil;
  LSSLValidator := nil;
  LUser := nil;
  LClient := nil;
  LValidator := nil;
end;

/// <summary>
/// A configured client whose new configuration fails at the discovery: the credentials of the new
/// configuration never go to the endpoints of the previous one. With pinned keys (Windows): the
/// discovery skips the cache, nothing else empties the previous endpoints
/// </summary>
procedure TestFailedReconfiguration;
var
  LClient: IIAM4DClient;
  LTokens: Integer;
  LError: TUserInfoError;
begin
  GIdP.Reset;
{$IFDEF LINUX}
  LClient := NewPasswordClient;
{$ELSE}
  LClient := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID)
    .WithPinnedPublicKeys([StringOfChar('a', 64)]).Build;
{$ENDIF}
  LTokens := GIdP.TokenCount;
  LError := UserInfoErrorOf(
    procedure
    begin
      (LClient as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, 'missing',
        'another-client').Config);
    end);
  Check('reconfigured to an unknown realm: refused', LError.ErrorClass = EIAM4DDiscoveryFailedException,
    LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
    end);
  Check('after the failed configuration: login refused', LError.ErrorClass <> nil, 'login succeeded');
  Check('after the failed configuration: no request to the token endpoint of the previous one',
    GIdP.TokenCount = LTokens, IntToStr(GIdP.TokenCount - LTokens) + ' requests; ' + LError.Message);
  LClient := nil;
end;

/// <summary>
/// A password login whose token response arrives after a new configuration: its id_token is not
/// validated with the validator of the new one (issuer and audience of another configuration), the
/// login fails and stores nothing
/// </summary>
procedure TestConfigureDuringLogin;
const
  TOKEN_DELAY_MS = 600;
var
  LClient: IIAM4DClient;
  LTokens, LWaited: Integer;
  LLoginError: string;
  LThread: TThread;
begin
  GIdP.Reset;
  LClient := NewPasswordClient;
  GIdP.SetBehavior(tmTokens, TOKEN_DELAY_MS);
  LTokens := GIdP.TokenCount;
  LLoginError := '';
  LThread := TThread.CreateAnonymousThread(
    procedure
    begin
      try
        LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
      except
        on E: Exception do
          LLoginError := E.ClassName + ': ' + E.Message;
      end;
    end);
  LThread.FreeOnTerminate := False;
  LThread.Start;
  try
    // The token request is on its way: configured again before the answer
    LWaited := 0;
    while (GIdP.TokenCount = LTokens) and (LWaited < 5000) do
    begin
      Sleep(10);
      Inc(LWaited, 10);
    end;
    (LClient as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM,
      CLIENT_ID).Config);
  finally
    LThread.WaitFor;
    LThread.Free;
  end;
  GIdP.SetBehavior(tmTokens);
  Check('login overtaken by a configuration: refused', LLoginError.Contains('configured again'),
    'error: ' + LLoginError);
  Check('login overtaken by a configuration: nothing stored', not LClient.IsAuthenticated);
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('login overtaken by a configuration: the next login works', LClient.IsAuthenticated);
  LClient := nil;
end;

/// <summary>
/// A password login whose user loads (UserInfo) while the client is configured again: its id_token
/// was already validated, but its tokens are not stored over the new configuration
/// </summary>
procedure CheckConfigureDuringUserLoad(AOtherSSLMode: Boolean);
var
  LClient: IIAM4DClient;
  LLoginError: string;
  LThread: TThread;
  LBuilder: IIAM4DClientConfigBuilder;
begin
  GIdP.Reset;
  LClient := NewPasswordClient;
  GIdP.SetUserInfo(uiSlowOnce, USERINFO_CLAIMS);
  LLoginError := '';
  LThread := TThread.CreateAnonymousThread(
    procedure
    begin
      try
        LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
      except
        on E: Exception do
          LLoginError := E.ClassName + ': ' + E.Message;
      end;
    end);
  LThread.FreeOnTerminate := False;
  LThread.Start;
  try
    Check('user load overtaken by a configuration: UserInfo reached',
      GIdP.UserInfoRequested.WaitFor(WAIT_MS) = wrSignaled);
    LBuilder := TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL, REALM, CLIENT_ID);
    if AOtherSSLMode then
      LBuilder.WithAllowSelfSignedSSL;
    (LClient as TIAM4DKeycloakClient).Configure(LBuilder.Config);
  finally
    LThread.WaitFor;
    LThread.Free;
  end;
  GIdP.SetUserInfo(uiOK, USERINFO_CLAIMS);
  Check('user load overtaken by a configuration: login refused, its tokens not stored',
    LLoginError.Contains('its tokens are not stored'), 'error: ' + LLoginError);
  Check('user load overtaken by a configuration: nothing stored', not LClient.IsAuthenticated);
  // Its session is ended through an HTTP client of its own configuration, which checks certificates
  // in its own SSL mode also when the new configuration has another one
  Check('user load overtaken by a configuration: its session is ended', GIdP.LogoutCount = 1,
    IntToStr(GIdP.LogoutCount) + ' logout requests');
  LClient := nil;
end;

procedure TestConfigureDuringUserLoad;
begin
  CheckConfigureDuringUserLoad(False);
  CheckConfigureDuringUserLoad(True);
end;

/// <summary>
/// Configure again and again while another thread logs in and reads the discovered values: every
/// call ends with its result or an EIAM4DException (never an access violation), and the client
/// works afterwards. The configurations are built at each round: their strings are not shared
/// </summary>
procedure TestConfigureDuringRequests;
const
  DURATION_MS = 1500;
var
  LClient: IIAM4DClient;
  LStop, LConfigures: Integer;
  LUnexpected: string;
  LLogins, LRefused: Integer;
  LThread: TThread;
  LStart: Cardinal;
  LIssuer: string;
begin
  GIdP.Reset;
  LClient := NewPasswordClient;
  LStop := 0;
  LConfigures := 0;
  LUnexpected := '';
  LThread := TThread.CreateAnonymousThread(
    procedure
    begin
      while TInterlocked.CompareExchange(LStop, 0, 0) = 0 do
        try
          (LClient as TIAM4DKeycloakClient).Configure(TIAM4DClientConfigBuilder.New.ForPassword(GIdP.BaseURL + '/',
            Format('%s', [REALM]), Format('%s', [CLIENT_ID])).WithScopes([Format('profile-%d', [LConfigures])]).Config);
          Inc(LConfigures);
          Sleep(2);
        except
          on E: Exception do
            if not (E is EIAM4DException) then
            begin
              LUnexpected := 'Configure: ' + E.ClassName + ': ' + E.Message;
              Exit;
            end;
        end;
    end);
  LThread.FreeOnTerminate := False;
  LThread.Start;
  try
    LLogins := 0;
    LRefused := 0;
    LStart := TThread.GetTickCount;
    while (TThread.GetTickCount - LStart < DURATION_MS) and LUnexpected.IsEmpty do
      try
        LIssuer := LClient.Issuer;
        if not (LIssuer.IsEmpty or LIssuer.EndsWith('/realms/' + REALM)) then
          LUnexpected := 'Issuer: ' + LIssuer;
        LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
        Inc(LLogins);
      except
        on E: EIAM4DException do
          Inc(LRefused);
        on E: Exception do
          LUnexpected := 'Login: ' + E.ClassName + ': ' + E.Message;
      end;
  finally
    TInterlocked.Exchange(LStop, 1);
    LThread.WaitFor;
    LThread.Free;
  end;
  Check('configure during requests: only results or EIAM4DException', LUnexpected.IsEmpty, LUnexpected);
  Check('configure during requests: both ran', (LConfigures > 10) and (LLogins + LRefused > 10),
    Format('%d configurations, %d logins, %d refused', [LConfigures, LLogins, LRefused]));
  LClient.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  Check('configure during requests: the client works afterwards', LClient.IsAuthenticated);
  LClient := nil;
end;

procedure TestUserInfoClientErrors;
var
  LValidator: IIAM4DJWTValidator;
  LClient: IIAM4DUserInfoClient;
  LSession: IIAM4DClient;
  LSessionUser: IIAM4DUser;
  LToken, LBad: string;
  LError: TUserInfoError;
  LCalls, LTokens, LDiscoveries, LIndex: Integer;
  LStart, LElapsed: UInt64;

  function ErrorOfGetUser(const AToken: string): TUserInfoError;
  begin
    Result := UserInfoGetUserError(LClient, AToken);
  end;

  procedure CheckClean(const AName: string; const AError: TUserInfoError);
  begin
    Check(AName + ': no token, no data of the person in the message', not AError.Message.Contains(LToken) and
      not AError.Message.Contains(SAMPLE_FISCAL_CODE) and not AError.Message.Contains('Mario') and
      not AError.Message.Contains('user-2'), AError.Message);
  end;

begin
  GIdP.Reset;
  GIdP.SetUserInfo(uiOK, FISCAL_USERINFO);
  LValidator := NewAccessValidator;
  LClient := NewUserInfoClient(LValidator);
  LToken := GIdP.MakeAccessToken(CLIENT_ID, 'Bearer', ACCESS_TOKEN_CLAIMS);

  // A session of this process on the same realm: the 401 of another token leaves it alone
  LSession := NewPasswordUserClient(ulmAlwaysUserInfo);
  LSession.AuthenticatePassword(PWD_USER, PWD_PASSWORD);
  LSessionUser := LSession.GetUser;
  Check('session of the process: logged in', LSession.IsAuthenticated and Assigned(LSessionUser));
  LTokens := GIdP.TokenCount;

  GIdP.SetUserInfo(uiUnauthorized, FISCAL_USERINFO);
  LCalls := GIdP.UserInfoCount;
  LError := ErrorOfGetUser(LToken);
  Check('401: EIAM4DSessionEndedException', LError.ErrorClass = EIAM4DSessionEndedException, LError.Message);
  Check('401: ecSessionEnded', LError.Code = ecSessionEnded);
  CheckEquals('401: error of WWW-Authenticate', 'invalid_token', LError.Error);
  Check('401: one call, no retry', GIdP.UserInfoCount = LCalls + 1, IntToStr(GIdP.UserInfoCount));
  CheckClean('401', LError);
  Check('401: the session of the process is kept', LSession.IsAuthenticated and (LSession.GetUser = LSessionUser));
  Check('401: no refresh, no logout', (GIdP.TokenCount = LTokens) and (GIdP.LogoutCount = 0),
    Format('token %d, logout %d', [GIdP.TokenCount, GIdP.LogoutCount]));
  LSession.Logout;
  LSessionUser := nil;
  LSession := nil;

  GIdP.SetUserInfo(uiForbidden, FISCAL_USERINFO);
  LError := ErrorOfGetUser(LToken);
  Check('403: EIAM4DHTTPClientErrorException 403', (LError.ErrorClass = EIAM4DHTTPClientErrorException) and
    (LError.Status = 403), LError.Message);
  CheckEquals('403: insufficient_scope in the context', 'insufficient_scope', LError.Error);

  GIdP.SetUserInfo(uiServerError, FISCAL_USERINFO);
  LCalls := GIdP.UserInfoCount;
  LError := ErrorOfGetUser(LToken);
  Check('500: EIAM4DHTTPServerErrorException 500', (LError.ErrorClass = EIAM4DHTTPServerErrorException) and
    (LError.Status = 500), LError.Message);
  // On the request of a caller the answer is not delayed by a second attempt
  Check('500: one call, no second attempt', GIdP.UserInfoCount = LCalls + 1, IntToStr(GIdP.UserInfoCount));
  CheckClean('500 (fiscal code in the body)', LError);

  GIdP.SetUserInfo(uiTooManyRequests, FISCAL_USERINFO);
  LError := ErrorOfGetUser(LToken);
  Check('429: EIAM4DHTTPServerErrorException 429', (LError.ErrorClass = EIAM4DHTTPServerErrorException) and
    (LError.Status = 429), LError.Message);
  Check('429: Retry-After', LError.RetryAfter = 7, IntToStr(LError.RetryAfter));

  GIdP.SetUserInfo(uiOtherSubject, FISCAL_USERINFO);
  LError := ErrorOfGetUser(LToken);
  Check('other sub: EIAM4DSecurityValidationException, ecTokenInvalid',
    (LError.ErrorClass = EIAM4DSecurityValidationException) and (LError.Code = ecTokenInvalid), LError.Message);
  CheckClean('other sub', LError);
  LError := UserInfoErrorOf(
    procedure
    begin
      LClient.FetchClaims(LToken, SUBJECT).Free;
    end);
  Check('other sub: FetchClaims refuses it too', LError.ErrorClass = EIAM4DSecurityValidationException, LError.Message);

  GIdP.SetUserInfo(uiNonAuthoritative, FISCAL_USERINFO);
  LError := ErrorOfGetUser(LToken);
  CheckEquals('203: status only', 'User info failed: unexpected status 203', LError.Message);

  GIdP.SetUserInfo(uiSignedJWT, FISCAL_USERINFO);
  LError := ErrorOfGetUser(LToken);
  Check('application/jwt: EIAM4DException naming the cause', (LError.ErrorClass = EIAM4DException) and
    LError.Message.Contains('application/jwt'), LError.Message);
  CheckClean('application/jwt', LError);

  GIdP.SetUserInfo(uiRedirect, FISCAL_USERINFO);
  LCalls := GIdP.UserInfoCount;
  LError := ErrorOfGetUser(LToken);
  Check('302: EIAM4DException, not followed', (LError.ErrorClass = EIAM4DException) and
    LError.Message.Contains('not followed') and LError.Message.Contains('elsewhere.example'), LError.Message);
  Check('302: one request', GIdP.UserInfoCount = LCalls + 1, IntToStr(GIdP.UserInfoCount));

  // Tokens the validator refuses: no request to UserInfo
  GIdP.SetUserInfo(uiOK, FISCAL_USERINFO);
  LCalls := GIdP.UserInfoCount;
  LError := ErrorOfGetUser(GIdP.MakeAccessToken('other-client', 'Bearer', ''));
  Check('token of another client: refused', LError.ErrorClass = EIAM4DSecurityValidationException, LError.Message);
  LError := ErrorOfGetUser(GIdP.MakeAccessToken(CLIENT_ID, 'ID', ''));
  Check('id_token instead of an access token: refused', LError.ErrorClass = EIAM4DSecurityValidationException,
    LError.Message);
  LError := ErrorOfGetUser(GIdP.MakeAccessToken(CLIENT_ID, 'Bearer', '', True));
  Check('expired token: refused', LError.ErrorClass = EIAM4DSecurityValidationException, LError.Message);
  // One character in the middle of the signature changed: still canonical base64url
  LBad := LToken;
  LIndex := LBad.LastIndexOf('.') + (LBad.Length - LBad.LastIndexOf('.')) div 2 + 1;
  if LBad[LIndex] = 'A' then
    LBad[LIndex] := 'B'
  else
    LBad[LIndex] := 'A';
  LError := ErrorOfGetUser(LBad);
  Check('bad signature: refused', Assigned(LError.ErrorClass) and
    LError.ErrorClass.InheritsFrom(EIAM4DSecurityValidationException), LError.Message);
  Check('refused tokens: no UserInfo call', GIdP.UserInfoCount = LCalls, IntToStr(GIdP.UserInfoCount));

  // Valid but without sub: no identity to check UserInfo against, refused before any request
  LError := ErrorOfGetUser(GIdP.MakeAccessToken(CLIENT_ID, 'Bearer', ACCESS_TOKEN_CLAIMS, False, False));
  Check('token without sub: EIAM4DSecurityValidationException, ecTokenInvalid',
    (LError.ErrorClass = EIAM4DSecurityValidationException) and (LError.Code = ecTokenInvalid), LError.Message);
  Check('token without sub: no UserInfo call', GIdP.UserInfoCount = LCalls, IntToStr(GIdP.UserInfoCount));

  // Arguments
  LError := ErrorOfGetUser('  ');
  Check('empty token: EArgumentException', LError.ErrorClass = EArgumentException, LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      LClient.FetchClaims('', SUBJECT).Free;
    end);
  Check('FetchClaims, empty token: EArgumentException', LError.ErrorClass = EArgumentException, LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      LClient.FetchClaims(LToken, '').Free;
    end);
  Check('FetchClaims, empty subject: EArgumentException', LError.ErrorClass = EArgumentException, LError.Message);
  LError := UserInfoErrorOf(
    procedure
    begin
      NewUserInfoClient(nil);
    end);
  Check('no validator: EArgumentException', LError.ErrorClass = EArgumentException, LError.Message);
  LError := UserInfoErrorOf(
    procedure
    var
      LNoIssuer: IIAM4DJWTValidator;
    begin
      // Through a variable: an object passed to a const interface parameter is never released
      LNoIssuer := TIAM4DJWTValidator.Create('', '', svmStrict);
      NewUserInfoClient(LNoIssuer);
    end);
  Check('validator without issuer and no endpoint: EIAM4DInvalidConfigurationException',
    LError.ErrorClass = EIAM4DInvalidConfigurationException, LError.Message);
  Check('arguments: no UserInfo call', GIdP.UserInfoCount = LCalls, IntToStr(GIdP.UserInfoCount));

  // Discovery document of another issuer (the keys of the validator are known already)
  GIdP.SetDiscoveryIssuer(GIdP.BaseURL + '/realms/other');
  // A configuration error of the identity provider: no retry fixes it, and it stays one while the
  // discovery is not repeated
  LClient := NewUserInfoClient(LValidator);
  LError := ErrorOfGetUser(LToken);
  Check('discovery of another issuer: EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and LError.Message.Contains('another issuer'),
    LError.Message);
  LDiscoveries := GIdP.DiscoveryCount;
  LError := ErrorOfGetUser(LToken);
  Check('discovery of another issuer: not repeated at once, still a configuration error',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and LError.Message.Contains('another issuer') and
    (GIdP.DiscoveryCount = LDiscoveries), LError.Message);
  GIdP.SetDiscoveryIssuer('');
  GIdP.SetDiscoveryWithoutUserInfo(True);
  LClient := NewUserInfoClient(LValidator);
  LError := ErrorOfGetUser(LToken);
  Check('discovery without userinfo_endpoint: EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and LError.Message.Contains('no userinfo_endpoint'),
    LError.Message);
  GIdP.SetDiscoveryWithoutUserInfo(False);
  // An issuer on the loopback whose discovery points beyond it in plain HTTP: the token would cross
  // the network in clear text
  GIdP.SetDiscoveryEndpointBase('http://iam4d-lan.invalid/realms/' + REALM);
  LClient := NewUserInfoClient(LValidator);
  LError := ErrorOfGetUser(LToken);
  Check('discovered userinfo_endpoint in plain HTTP beyond the loopback: EIAM4DInvalidConfigurationException',
    (LError.ErrorClass = EIAM4DInvalidConfigurationException) and LError.Message.Contains('plain HTTP') and
    LError.Message.Contains('iam4d-lan.invalid'), LError.Message);
  GIdP.SetDiscoveryEndpointBase('');
  // The identity provider unavailable: a transient failure
  GIdP.SetDiscoveryStatus(503);
  LClient := NewUserInfoClient(LValidator);
  LError := ErrorOfGetUser(LToken);
  Check('discovery 503: EIAM4DException', LError.ErrorClass = EIAM4DException, LError.Message);
  LDiscoveries := GIdP.DiscoveryCount;
  LError := ErrorOfGetUser(LToken);
  Check('failed discovery: not repeated at once (503, retry after)', (LError.ErrorClass = EIAM4DHTTPServerErrorException)
    and (LError.Status = 503) and (LError.RetryAfter > 0) and (GIdP.DiscoveryCount = LDiscoveries), LError.Message);
  Check('failed discovery: no UserInfo call', GIdP.UserInfoCount = LCalls, IntToStr(GIdP.UserInfoCount));
  // 503 with Retry-After: the discovery runs under the lock every FetchClaims takes, so it does not
  // wait for it (within the 5 s ResponseTimeout it did wait the 2 s): one request, failed at once
  GIdP.SetDiscoveryRetryAfter('2');
  LClient := NewUserInfoClient(LValidator);
  LDiscoveries := GIdP.DiscoveryCount;
  LStart := TThread.GetTickCount64;
  LError := ErrorOfGetUser(LToken);
  LElapsed := TThread.GetTickCount64 - LStart;
  Check(Format('discovery 503 with Retry-After: 2: EIAM4DException at once (%d ms)', [LElapsed]),
    (LError.ErrorClass = EIAM4DException) and (LElapsed < 1500), LError.Message);
  Check('discovery 503 with Retry-After: 2: one request', GIdP.DiscoveryCount = LDiscoveries + 1,
    IntToStr(GIdP.DiscoveryCount - LDiscoveries));
  GIdP.SetDiscoveryRetryAfter('');

  // A discovery that fails slowly (an identity provider that times out): the wait starts when it
  // fails, so the calls queued behind it are refused at once instead of repeating it one by one
  GIdP.SetDiscoveryDelay(SLOW_DISCOVERY_MS);
  LClient := NewUserInfoClient(LValidator);
  LError := ErrorOfGetUser(LToken);
  Check('slow failed discovery: EIAM4DException', LError.ErrorClass = EIAM4DException, LError.Message);
  LDiscoveries := GIdP.DiscoveryCount;
  LError := ErrorOfGetUser(LToken);
  Check('slow failed discovery: not repeated, the whole wait is left (Retry-After 10)',
    (LError.ErrorClass = EIAM4DHTTPServerErrorException) and (LError.Status = 503) and (LError.RetryAfter = 10) and
    (GIdP.DiscoveryCount = LDiscoveries), Format('%s, Retry-After %d', [LError.Message, LError.RetryAfter]));
  GIdP.SetDiscoveryDelay(0);
  GIdP.SetDiscoveryStatus(0);
  LClient := nil;
  LValidator := nil;
end;

procedure TestUserInfoClientConcurrency;
const
  THREADS = 8;
  CALLS = 5;
var
  LClient: IIAM4DUserInfoClient;
  LToken: string;
  LThreads: array[0..THREADS - 1] of TThread;
  LIndex, LFailures, LWrong: Integer;
begin
  GIdP.Reset;
  GIdP.SetUserInfo(uiOK, FISCAL_USERINFO);
  LClient := NewUserInfoClient(NewAccessValidator);
  LToken := GIdP.MakeAccessToken(CLIENT_ID, 'Bearer', ACCESS_TOKEN_CLAIMS);
  LFailures := 0;
  LWrong := 0;
  for LIndex := 0 to THREADS - 1 do
  begin
    LThreads[LIndex] := TThread.CreateAnonymousThread(
      procedure
      var
        LCall: Integer;
        LUser: IIAM4DUser;
      begin
        for LCall := 1 to CALLS do
          try
            LUser := LClient.GetUser(LToken, FiscalOptions);
            if LUser.Username.ValueOrDefault <> SAMPLE_FISCAL_CODE then
              TInterlocked.Increment(LWrong);
          except
            TInterlocked.Increment(LFailures);
          end;
      end);
    LThreads[LIndex].FreeOnTerminate := False;
  end;
  for LIndex := 0 to THREADS - 1 do
    LThreads[LIndex].Start;
  for LIndex := 0 to THREADS - 1 do
  begin
    LThreads[LIndex].WaitFor;
    LThreads[LIndex].Free;
  end;
  Check('parallel: no failure', LFailures = 0, IntToStr(LFailures));
  Check('parallel: every user right', LWrong = 0, IntToStr(LWrong));
  Check('parallel: one UserInfo call each', GIdP.UserInfoCount = THREADS * CALLS, IntToStr(GIdP.UserInfoCount));
  LClient := nil;
end;

// A certificate the shared validator of TIAM4DHTTPClientFactory accepts (svmAllowSelfSigned)
function SelfSignedCertificate: TCertificate;
begin
  Result := Default(TCertificate);
  Result.Subject := 'CN=idp.example.com';
  Result.Start := TDateTime.NowUTC - 1;
  Result.Expiry := TDateTime.NowUTC + 1;
end;

var
  // Certificate handler of a client of TIAM4DHTTPClientFactory in svmAllowSelfSigned, taken before the
  // end: THTTPClient itself cannot be used once System.Net.HttpClient is finalized
  GSelfSignedHandler: TValidateCertificateEvent;

// Verdict of GSelfSignedHandler, as a request of that client would get it
function SelfSignedClientAccepts: Boolean;
begin
  Result := True;
  GSelfSignedHandler(nil, nil, SelfSignedCertificate, Result);
end;

// Calls into the units with globals (JWKS, app redirect, OpenURLHandler, discovery cache, HTTP client
// factory, validator): run in a loop by threads alive while the units are finalized, and after
procedure UseLibraryGlobals;
var
  LEndpoints: TIAM4DWellKnownEndpoints;
  LHandler: IIAM4DCallbackHandler;
begin
  TIAM4DSharedJWKSProviders.Acquire(TIAM4DHTTPClientConfig.Create(10000, 15000, svmStrict), '', '');
  TIAM4DSharedJWKSProviders.Count;
  try
    TIAM4DJWKSProvider.GetInstance;
  except
    // After the finalization of the unit: the singleton is gone
    on EIAM4DSecurityValidationException do;
  end;

  TIAM4DAppRedirect.IsWaiting;
  TIAM4DAppRedirect.HandleURL('com.example.app:/late?code=c&state=s');
  LHandler := TIAM4DAppRedirectCallbackHandler.Create('com.example.app:/late');
  try
    LHandler.Start;
  except
    // Refused after the finalization; the OAuth context is missing before it
    on EIAM4DException do;
  end;
  LHandler.Stop;
  LHandler := nil;

  TIAM4DPlatformUtils.OpenURLHandler := nil;
  TIAM4DPlatformUtils.OpenURLHandler;

  LEndpoints := Default(TIAM4DWellKnownEndpoints);
  TIAM4DDiscoveryCache.Put('https://late.example.com/realms/late|0', LEndpoints);
  TIAM4DDiscoveryCache.TryGet('https://late.example.com/realms/late|0', LEndpoints);
  TIAM4DDiscoveryCache.Count;

  SelfSignedClientAccepts;

  TIAM4DUserManagementValidator.ValidateUsername('late.user');
  TIAM4DUserManagementValidator.ValidateEmail('late.user@example.com');
end;

// What a thread that outlives the units of the library finds: run in the finalization of
// LateFinalizationU, after theirs
procedure RegisterLateChecks;
var
  LClient: THTTPClient;
begin
  LClient := TIAM4DHTTPClientFactory.CreateHTTPClient(TIAM4DHTTPClientConfig.Create(10000, 15000, svmAllowSelfSigned));
  try
    GSelfSignedHandler := LClient.OnValidateServerCertificate;
  finally
    LClient.Free;
  end;
  Check('HTTP client factory: a self-signed client accepts a valid certificate', SelfSignedClientAccepts, '');
  TLateFinalization.StartWorkers('threads inside the units of the library during their finalization ' +
    'raise nothing', 4, UseLibraryGlobals);

  TLateFinalization.Run('Library globals after the finalization of their units',
    procedure
    var
      LHandler: IIAM4DCallbackHandler;
      LContext: TIAM4DOAuthContext;
      LRefused: Boolean;
      LEndpoints: TIAM4DWellKnownEndpoints;
    begin
      TLateFinalization.Check(
        TIAM4DSharedJWKSProviders.Acquire(TIAM4DHTTPClientConfig.Create(10000, 15000, svmStrict),
          'https://idp.example.com/realms/test', 'https://idp.example.com/realms/test/certs') = nil,
        'shared JWKS providers: Acquire returns nil, as when disabled');
      TIAM4DSharedJWKSProviders.Enabled := True;
      TIAM4DSharedJWKSProviders.Clear;
      TLateFinalization.Check((TIAM4DSharedJWKSProviders.Count = 0) and not TIAM4DSharedJWKSProviders.Enabled,
        'shared JWKS providers: Count 0, Enabled False, the setters raise nothing');

      TLateFinalization.Check(not TIAM4DAppRedirect.IsWaiting and
        not TIAM4DAppRedirect.HandleURL('com.example.app:/oauth2redirect?code=c&state=s'),
        'app redirect: no handler waiting, a redirect is not taken');
      LHandler := TIAM4DAppRedirectCallbackHandler.Create('com.example.app:/oauth2redirect');
      LContext.State := 'state';
      LContext.Nonce := 'nonce';
      LContext.PKCEVerifier := 'verifier';
      LContext.PKCEChallenge := 'challenge';
      LContext.RedirectURI := 'com.example.app:/oauth2redirect';
      LHandler.SetOAuthContext(LContext);
      LRefused := False;
      try
        LHandler.Start;
      except
        on E: EIAM4DCallbackHandlerException do
          LRefused := E.Message.Contains('finalized');
      end;
      LHandler.Stop;
      TLateFinalization.Check(LRefused and not LHandler.IsListening,
        'app redirect: Start of a handler is refused, Stop raises nothing');
      LHandler := nil;

      TIAM4DPlatformUtils.OpenURLHandler :=
        function(const AURL: string): Boolean
        begin
          Result := True;
        end;
      TLateFinalization.Check(not Assigned(TIAM4DPlatformUtils.OpenURLHandler),
        'OpenURLHandler: a handler set now is not kept');
      TLateFinalization.Check(not TIAM4DPlatformUtils.ReplaceOpenURLHandler(nil,
        function(const AURL: string): Boolean
        begin
          Result := True;
        end) and not Assigned(TIAM4DPlatformUtils.OpenURLHandler),
        'ReplaceOpenURLHandler: False, nothing kept');

      LRefused := False;
      try
        TIAM4DJWKSProvider.GetInstance;
      except
        on EIAM4DSecurityValidationException do
          LRefused := True;
      end;
      TIAM4DJWKSProvider.ReleaseInstance;
      TLateFinalization.Check(LRefused, 'JWKS singleton: GetInstance refused, ReleaseInstance raises nothing');

      LEndpoints := Default(TIAM4DWellKnownEndpoints);
      LEndpoints.TokenEndpoint := 'https://idp.example.com/token';
      TIAM4DDiscoveryCache.Enabled := True;
      TIAM4DDiscoveryCache.TimeToLiveSeconds := 60;
      TIAM4DDiscoveryCache.Put('https://idp.example.com/realms/test|0', LEndpoints);
      TIAM4DDiscoveryCache.Clear;
      TLateFinalization.Check(not TIAM4DDiscoveryCache.TryGet('https://idp.example.com/realms/test|0', LEndpoints) and
        (TIAM4DDiscoveryCache.Count = 0) and not TIAM4DDiscoveryCache.Enabled and
        (TIAM4DDiscoveryCache.TimeToLiveSeconds = TIAM4DDiscoveryCache.DEFAULT_TIME_TO_LIVE_SECONDS),
        'discovery cache: disabled, nothing stored, the setters raise nothing');

      TLateFinalization.Check(not SelfSignedClientAccepts,
        'HTTP client factory: a self-signed client refuses every certificate');

      TIAM4DUserManagementValidator.ValidateUsername('valid.user');
      TIAM4DUserManagementValidator.ValidateEmail('valid.user@example.com');
      LRefused := False;
      try
        TIAM4DUserManagementValidator.ValidateUsername('not valid!');
      except
        on EIAM4DInvalidUserDataException do
          LRefused := True;
      end;
      TLateFinalization.Check(LRefused, 'validator: still validates usernames and emails');
    end);
end;

type
  // Seen released through GKeptMarkerFreed
  TKeptMarker = class(TInterfacedObject)
  public
    destructor Destroy; override;
  end;

  TWeakJWKSProvider = class
  public
    [Weak] Ref: IIAM4DJWKSProvider;
  end;

var
  GKeptMarkerFreed: Integer;

destructor TKeptMarker.Destroy;
begin
  TInterlocked.Exchange(GKeptMarkerFreed, 1);
  inherited;
end;

function HandlerHolding(AMarker: IInterface): TIAM4DOpenURLHandler;
begin
  Result :=
    function(const AURL: string): Boolean
    begin
      Result := AMarker <> nil;
    end;
end;

// --gate-kept (IAM4D_TEST_HOOKS): every gate of the library fails to close at the finalization, as
// with a thread that never leaves. The managed globals must then stay allocated, not released by the
// RTL: an OpenURL handler holding an object, the JWKS singleton, the shared certificate validator and
// the regular expressions of the user validator. Kept on purpose: no leak report
procedure RunGateKept;
var
  LWeak: TWeakJWKSProvider;
begin
  Writeln('Unit gates that do not close (IAM4D_TEST_HOOKS)');
  ReportMemoryLeaksOnShutdown := False;
  TIAM4DUnitGate.TestCloseFails := True;
  TIAM4DPlatformUtils.OpenURLHandler := HandlerHolding(TKeptMarker.Create);
  LWeak := TWeakJWKSProvider.Create;
  LWeak.Ref := TIAM4DJWKSProvider.GetInstance;
  TIAM4DUserManagementValidator.ValidateEmail('kept.user@example.com');

  TLateFinalization.Run('Managed globals when the gate of their unit does not close',
    procedure
    begin
      TLateFinalization.Check(TInterlocked.CompareExchange(GKeptMarkerFreed, 0, 0) = 0,
        'OpenURLHandler and the object it holds are not released');
      TLateFinalization.Check(LWeak.Ref <> nil, 'JWKS singleton not released');
      TLateFinalization.Check(TIAM4DUnitGate.KeptCount = 5, Format('Keep called for the 5 managed ' +
        'globals: OpenURLHandler, shared validator, JWKS singleton, 2 regular expressions (%d)',
        [TIAM4DUnitGate.KeptCount]));
      LWeak.Free;
    end);
end;

procedure RunTest(const AName: string; const ATest: TProc);
begin
  Writeln(AName);
  Flush(Output);
  GCurrentTest := AName;
  GDeadline := TThread.GetTickCount64 + TEST_DEADLINE_MS;
  try
    ATest();
  except
    on E: Exception do
    begin
      Inc(GFailed);
      Writeln('  FAIL  unexpected ', E.ClassName, ': ', E.Message);
    end;
  end;
  GBrowser.WaitIdle;
  GDeadline := 0;
end;

begin
  ReportMemoryLeaksOnShutdown := True;
  IsMultiThread := True;

  if ParamStr(1) = '--gate-kept' then
  begin
    RunGateKept;
    Exit;
  end;

  // First of all: no test may open the real browser
  GBrowser := TFakeBrowser.Create;
  StartWatchdog;
  TIAM4DPlatformUtils.OpenURLHandler := GBrowser.Open;
  try
    try
      GIdP := TFakeIdP.Create;
    except
      on E: Exception do
      begin
        Writeln('Cannot start the fake identity provider: ', E.Message);
        ExitCode := 99;
        Exit;
      end;
    end;
    try
      Writeln('Fake identity provider on ', GIdP.BaseURL);
      RunTest('OpenURL handler', TestOpenURLHandler);
      RunTest('ReplaceOpenURLHandler', TestReplaceOpenURLHandler);
      RunTest('Login with PKCE, state and nonce', TestLoginPKCE);
      RunTest('kc_idp_hint in the login', TestIdpHintLogin);
      RunTest('kc_idp_hint in GenerateAuthURL', TestIdpHintGenerateAuthURL);
      RunTest('Authorization URL encoding', TestEncoding);
      RunTest('External callback (web application)', TestExternalCallback);
      RunTest('Fake token endpoint: PKCE, redirect_uri, one-time code', TestFakeTokenEndpoint);
      RunTest('Login errors', TestLoginErrors);
      RunTest('Discovery failure', TestDiscoveryFailure);
      RunTest('Error response of the authorization server', TestErrorResponse);
      RunTest('Texts of the callback pages', TestCallbackPages);
      RunTest('Error response that also has a code', TestErrorResponseWithCode);
      RunTest('Forged callbacks are ignored', TestForgedErrors);
      RunTest('Repeated callback: one code exchange', TestRepeatedCallback);
      RunTest('Browser cannot be opened', TestBrowserRefused);
      RunTest('Cancel while waiting for the browser', TestCancelWhileWaiting);
      RunTest('CancelAuthorizationFlow while waiting for the browser', TestCancelAuthorizationFlow);
      RunTest('Time limit of the app: expires while waiting for the browser', TestAppTimeoutWhileWaiting);
      RunTest('Time limit of the app: login completes first', TestAppTimeoutNotReached);
      RunTest('Client released while waiting for the browser', TestDestroyWhileWaiting);
      RunTest('A second login cancels the first one', TestSecondLoginCancelsFirst);
      RunTest('Cancel while the code is being exchanged', TestCancelDuringExchange);
      RunTest('Client released while the code is being exchanged', TestDestroyDuringExchange);
      RunTest('Cancel after the login completed', TestCancelAfterCompletion);
      RunTest('Cancel while the callback server accepts a connection', TestStopWhileAccepting);
      RunTest('Cancel with an idle connection open', TestStopWithOpenConnection);
      RunTest('Callback server: read timeout of the connections', TestIdleConnectionTimeout);
      RunTest('App redirect: URI validation and builder', TestAppRedirectValidation);
      RunTest('App redirect: URL parser for scheme:/path', TestAppRedirectParser);
      RunTest('App redirect: login with PKCE', TestAppRedirectLogin);
      RunTest('App redirect: concurrent deliveries', TestAppRedirectConcurrent);
      RunTest('App redirect: error response', TestAppRedirectAccessDenied);
      RunTest('App redirect: forged redirects are ignored', TestAppRedirectForged);
      RunTest('App redirect: cancel, release, second login', TestAppRedirectCancel);
      RunTest('App redirect: no login waiting', TestAppRedirectNoLogin);
      RunTest('App redirect: two clients, same URI', TestAppRedirectTwoClients);
      RunTest('Password grant', TestPasswordGrant);
      RunTest('Password grant errors', TestPasswordGrantErrors);
      RunTest('Password grant: refresh and logout', TestPasswordRefreshAndLogout);
      RunTest('Logout after an authorization code login', TestAuthCodeLogout);
      RunTest('prompt, max_age and login_hint', TestAuthRequestOptions);
      RunTest('Options of one login (acr_values, prompt, max_age, ui_locales, parameters)', TestPerLoginOptions);
      RunTest('Authorized HTTP client (bearer, retry after 401, redirects)', TestAuthorizedHTTPClient);
      RunTest('Token revocation (RFC 7009) and logout URL', TestRevokeAndLogoutURL);
      RunTest('id_token claims and granted scopes of the session', TestSessionClaims);
      RunTest('auth_time of the id_token with max_age', TestAuthTime);
      RunTest('id_token validation in the login', TestIDTokenLogin);
      RunTest('id_token keys from the jwks_uri', TestIDTokenKeys);
      RunTest('id_token validation: external callback and password grant', TestIDTokenExternalAndPassword);
      RunTest('id_token validation on refresh', TestIDTokenRefresh);
      RunTest('Fixed callback port', TestCallbackPort);
      RunTest('Loopback IP redirect host', TestLoopbackRedirectHost);
      RunTest('Local callback server on its own', TestCallbackServerDirect);
      RunTest('App activation on the callback', TestAppActivation);
      RunTest('kc_action and kc_action_status', TestKeycloakAction);
      RunTest('Builder with the password grant', TestBuilderPassword);
      RunTest('Refresh errors: refused, server error, timeout', TestRefreshErrors);
      RunTest('Logout errors and refresh token within the expiry buffer', TestLogoutErrors);
      RunTest('Configured scopes after a logout', TestScopesAfterLogout);
      RunTest('Password login on a client with a session', TestPasswordLoginAgain);
      RunTest('Refresh token shorter than twice the expiry buffer', TestShortRefreshToken);
      RunTest('Builder: no state from a previous configuration', TestBuilderNoInheritedState);
      RunTest('Discovery cache', TestDiscoveryCache);
      RunTest('Failed reconfiguration', TestFailedReconfiguration);
      RunTest('Configure during requests', TestConfigureDuringRequests);
      RunTest('Configure during a login', TestConfigureDuringLogin);
      RunTest('Configure during the user load of a login', TestConfigureDuringUserLoad);
      RunTest('Configure while a GetAccessToken waits for a refresh', TestRefreshOvertakenByConfigure);
      RunTest('Configure while a refresh runs: its unstored result', TestUnstoredRefreshAfterConfigure);
      RunTest('Certificate pinning', TestCertificatePinning);
      RunTest('Certificate callback keeps the mode of its client', TestCallbackKeepsClientMode);
      RunTest('Certificate callback with a validator of the caller in another mode', TestCustomValidatorOtherMode);
      RunTest('HTTP calls of a client in parallel', TestHTTPClientConcurrency);
      RunTest('Client released while an async operation runs', TestReleaseDuringAsync);
      RunTest('SecureZeroStrings', TestSecureZeroStrings);
      RunTest('Redirects of the back-channel not followed', TestRedirectNotFollowed);
      RunTest('Plain HTTP to a host other than the loopback', TestInsecureHTTP);
      RunTest('Discovered endpoints in plain HTTP', TestInsecureDiscoveredEndpoints);
      RunTest('iss of the authorization response (RFC 9207)', TestIssParameter);
      RunTest('Refresh answered after a new login', TestRefreshDuringLogin);
      RunTest('User: load modes', TestUserLoadModes);
      RunTest('User: standard claims and custom attributes', TestUserStandardAndCustomClaims);
      RunTest('User: fiscal code as a custom attribute', TestUserFiscalCodeAttribute);
      RunTest('User: claim map', TestUserClaimMap);
      RunTest('User: UserInfo errors at the login', TestUserInfoErrorsAtLogin);
      RunTest('User: refresh, LoadUser, logout, new login', TestUserLifecycle);
      RunTest('User: login cancelled while its user loads', TestCancelDuringUserLoad);
      RunTest('User: LoadUser overtaken by a new login', TestLoadUserOvertakenByLogin);
      RunTest('User: session refused by UserInfo after a new login', TestSessionEndedAfterNewLogin);
      RunTest('Login whose tokens cannot be stored', TestStorageFailsAtLogin);
      RunTest('Constructor that raises', TestConstructorFailure);
      RunTest('Save refused by the AES storage keeps the previous session', TestFailedSaveKeepsSession);
      RunTest('Refreshed id_token refused for signature or times: tokens kept', TestRefreshedIDTokenRefusedLocally);
      RunTest('Refreshed id_token, keys not reachable: tokens kept, no error', TestRefreshedIDTokenKeysUnavailable);
      RunTest('Refresh or invalidation not stored: session ended', TestRefreshNotStoredEndsSession);
      RunTest('Unreadable storage: the session ends in the client', TestFailedLoadEndsSession);
      RunTest('Refresh overtaken by Configure: its session ended', TestRefreshOvertakenByConfigureEndsSession);
      RunTest('Failed login: its session ended only with another sid', TestFailedLoginKeepsSessionOfSameSid);
      RunTest('Refresh of another identity after a login: ended only with another sid',
        TestRefreshOfOtherIdentityAfterLogin);
      RunTest('Session dropped during a refresh: the refreshed session ended', TestRefreshAfterSessionDroppedEndsIt);
      RunTest('Refresh or invalidation neither stored nor cleared: session ended', TestNotStoredNorClearedEndsSession);
      RunTest('Refresh of another identity, clear refused: error of the id_token, session ended',
        TestRefreshOtherIdentityClearRefused);
      RunTest('Session dropped, clear refused: it never comes back from the storage', TestDroppedSessionNeverReturns);
      RunTest('IsAuthenticated with a storage that raises: False, session ended', TestIsAuthenticatedStorageFails);
      RunTest('Storage calls the client on its thread: re-entrant locks, no deadlock', TestStorageCallsClientOnSameThread);
      RunTest('Storage calls Configure from SaveTokens: no deadlock, tokens survive (documented)',
        TestStorageConfiguresDuringSave);
      RunTest('GetUserInfo overtaken by a login of another person', TestUserInfoOvertakenByLogin);
      RunTest('User: LoadUser overtaken by a login right after its read', TestLoadUserOvertakenAfterItsRead);
      RunTest('User: LoadUser with a refresh during its UserInfo request', TestLoadUserAfterRefreshDuringUserInfo);
      RunTest('CompleteAuthorizationFlow refused outside the external callback', TestCompleteRefusedOutsideExternal);
      RunTest('External callback: a flow initialized while the previous one completes',
        TestExternalFlowStartedDuringCompletion);
      RunTest('External callback: the take of a context races with a new flow and an update',
        TestExternalContextTakeRaces);
      RunTest('Password logins at once: each ends the session it overwrote', TestConcurrentPasswordLoginsEndReplaced);
      RunTest('Login over stored tokens that cannot be read', TestStorageUnreadableAtLogin);
      RunTest('Logout and revocation of stored tokens that cannot be read', TestStorageUnreadableAtLogout);
      RunTest('Logout keeps a login stored meanwhile and the callback server of a newer one',
        TestLogoutKeepsCallbackOfNewLogin);
      RunTest('Logout keeps a login in progress',
        procedure
        begin
          TestSessionEndKeepsLoginInProgress(False);
        end);
      RunTest('RevokeTokens keeps a login in progress',
        procedure
        begin
          TestSessionEndKeepsLoginInProgress(True);
        end);
      RunTest('Logins started at the same time start one at a time', TestFlowStartsOneAtATime);
      RunTest('A login started while the server of the previous one stops', TestNewLoginWhileServerStops);
      RunTest('A failed callback does not stop the server of a newer flow', TestFailedCallbackKeepsNewFlowListening);
      RunTest('A login replacing one with main thread handlers does not wait for the main thread',
        TestReplacedFlowWithMainThreadHandlers);
      RunTest('A configuration while the browser opens does not wait for it', TestFlowEndedWhileBrowserOpensByConfigure);
      RunTest('CancelAuthorizationFlow while the browser opens does not wait for it', TestFlowEndedWhileBrowserOpensByCancel);
      RunTest('Session reads take the tokens and their validity in one lock', TestTokenReadsInOneLock);
      RunTest('AuthenticateClient returns the token it obtained', TestAuthenticateClientReturnsItsToken);
      RunTest('IsAuthenticated does not load the tokens', TestIsAuthenticatedDoesNotLoadTokens);
      RunTest('GetAccessToken with stored tokens that cannot be read', TestStorageUnreadableAtGetAccessToken);
      RunTest('Errors of the logout URL', TestLogoutURLErrors);
      RunTest('Valid access token returned without checking the refresh token', TestAccessTokenWithoutRefreshCheck);
      RunTest('Refresh token without a local expiry (refresh_expires_in 0 or absent)', TestRefreshTokenWithoutExpiry);
      RunTest('Client released in OnSuccess of its login', TestClientReleasedInOnSuccess);
      RunTest('Logout without refresh token: form POST with the id_token of the session being ended',
        TestLogoutHintOfItsSession);
      RunTest('User: re-authentication and external callback', TestUserReauthenticationAndExternal);
      RunTest('User of an access token received from a client', TestUserInfoClientUser);
      RunTest('SSL mode claim: ended only by its holder', TestSSLModeClaim);
      RunTest('Builder: SSL validator given', TestGivenSSLValidator);
      RunTest('Pins added to a shared validator reach the HTTP clients built', TestSharedValidatorPinsReachHTTPClients);
      RunTest('User of an access token: HTTP clients reused only under the same pins', TestUserInfoPoolPins);
      RunTest('User of an access token: errors, refused tokens, arguments', TestUserInfoClientErrors);
      RunTest('User of an access token: calls in parallel', TestUserInfoClientConcurrency);
      // Let pool threads release their closures before the leak report
      Sleep(500);
    finally
      GIdP.Free;
      GIdP := nil;
    end;
  finally
    // Refuses every URL from now on: still no real browser
    TIAM4DPlatformUtils.OpenURLHandler :=
      function(const AURL: string): Boolean
      begin
        Result := False;
      end;
    GBrowser.Free;
    StopWatchdog;
  end;
  RegisterLateChecks;

  Writeln;
  Writeln(Format('Passed: %d  Failed: %d', [GPassed, GFailed]));
  ExitCode := GFailed;
end.
