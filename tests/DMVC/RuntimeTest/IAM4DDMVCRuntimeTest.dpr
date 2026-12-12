program IAM4DDMVCRuntimeTest;

{ Runtime test of the IAMClient4D DMVCFramework integration.

  Starts a real DMVC server on the loopback interface with a fake JWT validator (no identity
  provider needed) and checks over HTTP the controllers (OPTIONS included, client roles),
  [IAM4DPublic], Require* helpers, RFC 6750 challenges, the Issuer required by the
  configuration, the IAM4DJWTEndpointFilter / IAM4DJWTBundle Minimal API filters, AllowAnonymous,
  logging of rejected tokens and the Swagger 2.0 / OpenAPI 3 security injection. A small fake
  identity provider (Indy, port + 100) serves a JWKS for the JWKS_URL check, the key of the
  tokens signed by the test (real validator: rejected iss, aud, exp, alg, signature, kid, typ,
  azp), a UserInfo endpoint (Context.IAMUser and its cache) and answers 500 otherwise (identity
  provider down -> 503).

  Modes : middleware - controllers protected by the deprecated TIAM4DJWTMiddleware, Minimal API
                       groups by IAM4DJWTEndpointFilter and IAM4DJWTBundle (public group open)
          bundle     - AEngine.Use(IAM4DJWTBundle(...)) for controllers and every Minimal API route

  Usage : IAM4DDMVCRuntimeTest [indy|webbroker|httpsys] [port] [middleware|bundle]
          httpsys is Windows only and may need a "netsh http add urlacl" reservation.
          Builds for Win32, Win64 and Linux64.
  Exit  : number of failed checks (0 = all passed, 99 = startup error). }

{$APPTYPE CONSOLE}

{$WARN SYMBOL_DEPRECATED OFF} // TIAM4DJWTMiddleware is deprecated: still checked here

uses
  LateFinalizationU in '..\..\LateFinalizationU.pas',
  System.SysUtils,
  System.StrUtils,
  System.Classes,
  System.SyncObjs,
  System.NetEncoding,
  System.JSON,
  System.Generics.Collections,
  System.Generics.Defaults,
  System.Hash,
  System.DateUtils,
  System.Net.HttpClient,
  System.Net.URLClient,
  Web.WebReq,
  IdContext,
  IdCustomHTTPServer,
  IdHTTPServer,
  LoggerPro,
  MVCFramework,
  MVCFramework.Commons,
  MVCFramework.Logger,
  MVCFramework.Server.Intf,
  MVCFramework.Server.Factory,
  MVCFramework.MinimalAPI,
  MVCFramework.Swagger.Commons,
  MVCFramework.Filters.Swagger,
  Swag.Common.Types,
  IAMClient4D.Common.Security,
  IAMClient4D.Core,
  IAMClient4D.Security.Core,
  IAMClient4D.Security.JWT,
  IAMClient4D.Security.JWT.JWKS,
  IAMClient4D.DMVC.Common,
  IAMClient4D.DMVC.Middleware,
  IAMClient4D.DMVC.Filters,
  IAMClient4D.DMVC.Helpers,
  IAMClient4D.DMVC.DTO,
  IAMClient4D.DMVC.ClaimsTransformation,
  IAMClient4D.Exceptions,
  IAMClient4D.User,
  IAMClient4D.DMVC.User,
  IAMClient4D.DMVC.User.Internal,
  JWTTestVectorsU in '..\..\JWT\JWTTestVectorsU.pas',
  RuntimeTestValidatorU in 'RuntimeTestValidatorU.pas',
  RuntimeTestControllerU in 'RuntimeTestControllerU.pas',
  TestRSASignerU in '..\..\KeycloakClient\TestRSASignerU.pas';

type
  /// <summary>Expected WWW-Authenticate header.</summary>
  TChallenge = (
    chIgnore,             // not checked
    chNone,               // no header
    chCredentialsMissing, // Bearer realm="...", no error (RFC 6750 3.1)
    chInvalidToken,       // error="invalid_token" with error_description
    chInsufficientScope); // error="insufficient_scope"

  /// <summary>Log items written by DMVC and IAMClient4D (kept alive by the logger callback).</summary>
  ILogCapture = interface
    ['{5C0B7A3E-2F4D-4E61-9B8A-7D3C1E0F6A42}']
    procedure Add(ALevel: TLogType; const AMessage: string);
    /// <summary>Find looks only at the items added from now on</summary>
    procedure Mark;
    function Find(const AMarker: string; out ALevel: TLogType; out AMessage: string): Boolean;
  end;

  // The username of a token that has none (e.g. a machine-to-machine token), given by the application
  TServiceNameTransformer = class(TInterfacedObject, IIAM4DClaimsTransformer)
  public
    procedure Transform(AContext: TWebContext; const AClaims: TJSONObject; AUser: TMVCUser);
  end;

  TLogCapture = class(TInterfacedObject, ILogCapture)
  private
    FLock: TCriticalSection;
    FItems: TList<TPair<TLogType, string>>;
    FMark: Integer;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Add(ALevel: TLogType; const AMessage: string);
    procedure Mark;
    function Find(const AMarker: string; out ALevel: TLogType; out AMessage: string): Boolean;
  end;

  /// <summary>Fake identity provider: JWKS at /custom/certs, 500 for anything else.</summary>
  TFakeIdP = class
  private
    FServer: TIdHTTPServer;
    procedure CommandGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo;
      AResponseInfo: TIdHTTPResponseInfo);
    // Bearer is not a scheme Indy knows: without this every /userinfo request gets its own 401
    procedure ParseAuthentication(AContext: TIdContext; const AAuthType, AAuthData: string;
      var VUsername, VPassword: string; var VHandled: Boolean);
    procedure HandleUserInfo(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
  public
    constructor Create(APort: Integer);
    destructor Destroy; override;
  end;

var
  GHost: string = '127.0.0.1';
  GPort: Integer = 18765;
  GPassed: Integer = 0;
  GFailed: Integer = 0;
  GLogCapture: ILogCapture;
  GBundleMode: Boolean = False;  // third parameter "bundle"
  GWebBroker: Boolean = False;   // first parameter "webbroker": one engine per web module
  GLastContentType: string;      // Content-Type of the last DoRequest
  GLastBody: string;             // body of the last DoRequest
  GLastWWWAuthenticate: string;  // WWW-Authenticate of the last DoRequest
  GLastRetryAfter: string;       // Retry-After of the last DoRequest

  // Claims transformers, shared by every engine (WebBroker may create more than one web module)
  GReplaceLoads: Integer = 0;
  GMergeLoads: Integer = 0;
  GShortLoads: Integer = 0;
  GReplaceTransformer: IIAM4DClaimsTransformer;
  GReplaceTransformerObj: TIAM4DRolesClaimsTransformer; // for Invalidate, kept alive by GReplaceTransformer
  GMergeTransformer: IIAM4DClaimsTransformer;
  GShortTransformer: IIAM4DClaimsTransformer;
  GFailTransformer: IIAM4DClaimsTransformer;

  // Fake UserInfo endpoint: answer (UI_*), calls (interlocked) and the last Authorization received
  GUserInfoMode: Integer = 0;
  GUserInfoCalls: Integer = 0;
  GLastUserInfoAuthorization: string;
  // Discovery documents served for the signed realm (interlocked)
  GSignedDiscoveryCalls: Integer = 0;
  // Authenticators of the /min/user groups, shared by every engine (their UserInfo cache too)
  GUserAutoAuthenticator: IIAM4DJWTAuthenticator;
  GUserAlwaysAuthenticator: IIAM4DJWTAuthenticator;
  // SubjectClaimName oid: the Sub of the user is not the sub of the token
  GUserOidAuthenticator: IIAM4DJWTAuthenticator;
  // Same configuration, as the authenticators of two web modules: one UserInfo cache
  GUserSharedAAuthenticator: IIAM4DJWTAuthenticator;
  GUserSharedBAuthenticator: IIAM4DJWTAuthenticator;
  // The cache of the two above, with another HTTP timeout
  GUserSharedCAuthenticator: IIAM4DJWTAuthenticator;
  // UI_OK_INVALIDATING: invalidated while the UserInfo answer is on its way
  GInvalidatedProvider: IIAM4DUserProvider;
  // Discoveries of the realm without userinfo_endpoint
  GNoUserInfoDiscoveryCalls: Integer;
  // That realm: one authenticator for every web module, so its discoveries are counted once
  GNoUserInfoAuthenticator: IIAM4DJWTAuthenticator;
  // Requests that reached /me of a user cache group, before reading Context.IAMUser
  GMeArrivals: Integer;
  // UI_OK_HELD
  GUserInfoHeld: TEvent;
  GUserInfoRelease: TEvent;

const
  ROLES_DOWN_MARKER = 'IAM4D-ROLES-DOWN';
  // Answers of the fake UserInfo endpoint
  UI_OK = 0;
  UI_UNAUTHORIZED = 1; // 401 invalid_token: session ended
  UI_UNAVAILABLE = 2;  // 503 with Retry-After 7
  UI_OTHER_SUB = 3;    // 200 for another subject
  UI_FORBIDDEN = 4;    // 403 insufficient_scope
  UI_RATE_LIMITED = 5; // 429 with Retry-After 5
  UI_NOT_FOUND = 6;    // 404 (a wrong endpoint)
  UI_NON_AUTHORITATIVE = 7; // 203 (a proxy) with the claims in the body
  UI_OK_INVALIDATING = 8;   // 200, GInvalidatedProvider invalidated before the answer
  UI_NO_USERNAME = 9;       // 200 without preferred_username (a mapper missing in the realm)
  UI_OK_HELD = 10;          // 200, once GUserInfoRelease is set (GUserInfoHeld tells a call is waiting)
  UI_UNAVAILABLE_HELD = 11;  // as UI_UNAVAILABLE, once GUserInfoRelease is set
  UI_UNAUTHORIZED_HELD = 12; // as UI_UNAUTHORIZED, once GUserInfoRelease is set
  UI_NOT_FOUND_HELD = 13;    // as UI_NOT_FOUND, once GUserInfoRelease is set
  UI_UNAVAILABLE_HELD_ONCE = 14; // as UI_UNAVAILABLE_HELD for one call, then UI_OK
  UI_UNAVAILABLE_LONG = 15;      // 503 with a Retry-After past MaxInt
  // Held modes: the longest a call is held, and how long the test lets the other requests arrive
  HELD_USERINFO_MAX_MS = 10000;
  HELD_USERINFO_SETTLE_MS = 500;
  // Value only the UserInfo body holds: never in an error answer
  UI_FISCAL_CODE = 'RSSMRA80A01H501U';
  // Tokens signed by the test (TestRSASignerU), checked by the real validator
  SIGNED_KID = 'signed-key';
  SIGNED_AZP = 'signed-client';

var
  GSigner: TTestRSASigner;
  GSignLock: TCriticalSection;

function IdPBase: string;
begin
  Result := Format('http://127.0.0.1:%d', [GPort + 100]);
end;

function IdPDownIssuer: string;
begin
  Result := IdPBase + '/realms/iam4d-down';
end;

// Discovery answering 503 with Retry-After: 5
function IdPBusyIssuer: string;
begin
  Result := IdPBase + '/realms/iam4d-busy';
end;

function B64(const S: string): string;
begin
  Result := TNetEncoding.Base64URL.EncodeBytesToString(TEncoding.UTF8.GetBytes(S));
end;

function B64NoPad(const ABytes: TBytes): string;
begin
  Result := TNetEncoding.Base64URL.EncodeBytesToString(ABytes).Replace('=', '').Replace(#13, '').Replace(#10, '');
end;

function SignedIssuer: string;
begin
  Result := IdPBase + '/realms/signed';
end;

function SignedJWKS: string;
begin
  Result := Format('{"keys":[{"kty":"RSA","kid":"%s","use":"sig","alg":"RS256","n":"%s","e":"%s"}]}',
    [SIGNED_KID, B64NoPad(GSigner.Modulus), B64NoPad(GSigner.Exponent)]);
end;

type
  /// <summary>What is wrong with a token signed by the test</summary>
  TSignedFault = (sfNone, sfOtherIssuer, sfOtherAudience, sfExpired, sfNotYetValid, sfAlgNone, sfBadSignature,
    sfUnknownKid, sfTypID, sfOtherAzp, sfMultiAudWithAzp, sfMultiAudNoAzp, sfHS256,
    // Header typ: RFC 9068 access token, its media type form, another type
    sfAtJwt, sfAppAtJwt, sfDPoPJwt);

/// <summary>Keycloak-like access token, RS256 with the key of the fake JWKS, except AFault</summary>
function SignedToken(AFault: TSignedFault): string;
var
  LNow, LIat, LExp, LNbf: Int64;
  LIss, LAud, LAzp, LTyp, LHeader, LInput, LNbfClaim: string;
  LSignature: TBytes;
begin
  LNow := DateTimeToUnix(TDateTime.NowUTC);
  LIat := LNow - 10;
  LExp := LNow + 300;
  LNbf := 0;
  LIss := SignedIssuer;
  LAud := '"' + RuntimeTestValidatorU.TEST_AUDIENCE + '"';
  LAzp := ',"azp":"' + SIGNED_AZP + '"';
  LTyp := 'Bearer';
  LHeader := Format('{"alg":"RS256","typ":"JWT","kid":"%s"}', [SIGNED_KID]);
  case AFault of
    sfOtherIssuer: LIss := IdPBase + '/realms/other';
    sfOtherAudience: LAud := '"other-api"';
    sfExpired:
      begin
        // Beyond the default clock skew
        LIat := LNow - 3600;
        LExp := LNow - 1800;
      end;
    sfNotYetValid: LNbf := LNow + 3600;
    sfAlgNone: LHeader := '{"alg":"none","typ":"JWT"}';
    sfUnknownKid: LHeader := '{"alg":"RS256","typ":"JWT","kid":"unknown-kid"}';
    sfTypID: LTyp := 'ID';
    sfOtherAzp: LAzp := ',"azp":"other-client"';
    sfMultiAudWithAzp: LAud := '["' + RuntimeTestValidatorU.TEST_AUDIENCE + '","account"]';
    sfMultiAudNoAzp:
      begin
        LAud := '["' + RuntimeTestValidatorU.TEST_AUDIENCE + '","account"]';
        LAzp := '';
      end;
    sfHS256: LHeader := Format('{"alg":"HS256","typ":"JWT","kid":"%s"}', [SIGNED_KID]);
    sfAtJwt: LHeader := Format('{"alg":"RS256","typ":"at+jwt","kid":"%s"}', [SIGNED_KID]);
    sfAppAtJwt: LHeader := Format('{"alg":"RS256","typ":"application/at+jwt","kid":"%s"}', [SIGNED_KID]);
    sfDPoPJwt: LHeader := Format('{"alg":"RS256","typ":"dpop+jwt","kid":"%s"}', [SIGNED_KID]);
  end;
  LNbfClaim := '';
  if LNbf <> 0 then
    LNbfClaim := Format(',"nbf":%d', [LNbf]);
  LInput := B64NoPad(TEncoding.UTF8.GetBytes(LHeader)) + '.' + B64NoPad(TEncoding.UTF8.GetBytes(Format(
    '{"iss":"%s","aud":%s%s,"sub":"signed-user","typ":"%s","iat":%d,"exp":%d%s,' +
    '"realm_access":{"roles":["admin"]},"scope":"openid read"}',
    [LIss, LAud, LAzp, LTyp, LIat, LExp, LNbfClaim])));
  case AFault of
    sfAlgNone:
      Exit(LInput + '.');
    sfHS256:
      // Algorithm confusion: HMAC keyed with the public modulus, which anyone can read in the JWKS
      Exit(LInput + '.' + B64NoPad(THashSHA2.GetHMACAsBytes(TEncoding.UTF8.GetBytes(LInput), GSigner.Modulus)));
  end;
  GSignLock.Enter;
  try
    LSignature := GSigner.SignSHA256(THashSHA2.GetHashBytes(LInput));
  finally
    GSignLock.Leave;
  end;
  if AFault = sfBadSignature then
    LSignature[Length(LSignature) div 2] := LSignature[Length(LSignature) div 2] xor $01;
  Result := LInput + '.' + B64NoPad(LSignature);
end;

// Well-formed RS256 token with a fake signature: reaches the key lookup
function UnsignedToken(const AIssuer: string): string;
begin
  Result := B64('{"alg":"RS256","typ":"JWT","kid":"down-key"}') + '.' +
    B64(Format('{"iss":"%s","aud":"%s","sub":"u-1","exp":4070908800}', [AIssuer, RuntimeTestValidatorU.TEST_AUDIENCE])) + '.' +
    B64('not a signature');
end;

{ TServiceNameTransformer }

procedure TServiceNameTransformer.Transform(AContext: TWebContext; const AClaims: TJSONObject; AUser: TMVCUser);
begin
  if AUser.UserName.IsEmpty then
    AUser.UserName := 'service-' + AClaims.GetValue<string>('sub', '');
end;

{ TLogCapture }

constructor TLogCapture.Create;
begin
  inherited Create;
  FLock := TCriticalSection.Create;
  FItems := TList<TPair<TLogType, string>>.Create;
end;

destructor TLogCapture.Destroy;
begin
  FItems.Free;
  FLock.Free;
  inherited;
end;

procedure TLogCapture.Add(ALevel: TLogType; const AMessage: string);
begin
  FLock.Enter;
  try
    FItems.Add(TPair<TLogType, string>.Create(ALevel, AMessage));
  finally
    FLock.Leave;
  end;
end;

procedure TLogCapture.Mark;
begin
  FLock.Enter;
  try
    FMark := FItems.Count;
  finally
    FLock.Leave;
  end;
end;

function TLogCapture.Find(const AMarker: string; out ALevel: TLogType; out AMessage: string): Boolean;
var
  I: Integer;
begin
  FLock.Enter;
  try
    for I := FMark to FItems.Count - 1 do
      if FItems[I].Value.Contains(AMarker) then
      begin
        ALevel := FItems[I].Key;
        AMessage := FItems[I].Value;
        Exit(True);
      end;
  finally
    FLock.Leave;
  end;
  Result := False;
end;

{ TFakeIdP }

constructor TFakeIdP.Create(APort: Integer);
begin
  inherited Create;
  FServer := TIdHTTPServer.Create(nil);
  FServer.Bindings.Clear;
  with FServer.Bindings.Add do
  begin
    IP := '127.0.0.1';
    Port := APort;
  end;
  FServer.OnCommandGet := CommandGet;
  FServer.OnParseAuthentication := ParseAuthentication;
  FServer.Active := True;
end;

destructor TFakeIdP.Destroy;
begin
  if Assigned(FServer) then
    FServer.Active := False;
  FServer.Free;
  inherited;
end;

procedure TFakeIdP.CommandGet(AContext: TIdContext; ARequestInfo: TIdHTTPRequestInfo;
  AResponseInfo: TIdHTTPResponseInfo);
begin
  AResponseInfo.ContentType := 'application/json';
  AResponseInfo.CharSet := 'utf-8';
  if ARequestInfo.Document = '/custom/certs' then
  begin
    AResponseInfo.ResponseNo := 200;
    AResponseInfo.ContentText := '{"keys":[' + JWK_1 + ']}';
  end
  else if ARequestInfo.Document = '/signed/certs' then
  begin
    AResponseInfo.ResponseNo := 200;
    AResponseInfo.ContentText := SignedJWKS;
  end
  else if (ARequestInfo.Document = '/userinfo') or (ARequestInfo.Document = '/realms/signed/userinfo') then
    HandleUserInfo(ARequestInfo, AResponseInfo)
  else if ARequestInfo.Document = '/realms/signed/.well-known/openid-configuration' then
  begin
    // Discovery of the userinfo_endpoint (the JWKS of the realm is configured explicitly)
    TInterlocked.Increment(GSignedDiscoveryCalls);
    AResponseInfo.ResponseNo := 200;
    AResponseInfo.ContentText := Format('{"issuer":"%s","userinfo_endpoint":"%s/userinfo"}',
      [SignedIssuer, SignedIssuer]);
  end
  else if ARequestInfo.Document = '/realms/iam4d-busy/.well-known/openid-configuration' then
  begin
    AResponseInfo.ResponseNo := 503;
    AResponseInfo.CustomHeaders.Values['Retry-After'] := '5';
    AResponseInfo.ContentText := '{"error":"busy"}';
  end
  else if ARequestInfo.Document = '/realms/nouserinfo/.well-known/openid-configuration' then
  begin
    // An identity provider configured without UserInfo
    TInterlocked.Increment(GNoUserInfoDiscoveryCalls);
    AResponseInfo.ResponseNo := 200;
    AResponseInfo.ContentText := Format('{"issuer":"%s/realms/nouserinfo"}', [IdPBase]);
  end
  else
  begin
    AResponseInfo.ResponseNo := 500;
    AResponseInfo.ContentText := '{"error":"down"}';
  end;
end;

procedure TFakeIdP.ParseAuthentication(AContext: TIdContext; const AAuthType, AAuthData: string;
  var VUsername, VPassword: string; var VHandled: Boolean);
begin
  VHandled := True;
end;

procedure TFakeIdP.HandleUserInfo(ARequestInfo: TIdHTTPRequestInfo; AResponseInfo: TIdHTTPResponseInfo);
var
  LSub: string;
  LMode: Integer;
begin
  TInterlocked.Increment(GUserInfoCalls);
  GLastUserInfoAuthorization := ARequestInfo.RawHeaders.Values['Authorization'];
  if GLastUserInfoAuthorization.StartsWith('Bearer good') then
    LSub := 'u-123'
  else if GLastUserInfoAuthorization.StartsWith('Bearer ey') then
    LSub := 'signed-user' // SignedToken
  else
    LSub := 'unknown';
  LMode := TInterlocked.CompareExchange(GUserInfoMode, 0, 0);
  // Held modes: the call waits for GUserInfoRelease, then answers as the plain mode
  if (LMode = UI_OK_HELD) or (LMode = UI_UNAVAILABLE_HELD) or (LMode = UI_UNAUTHORIZED_HELD) or
    (LMode = UI_NOT_FOUND_HELD) or (LMode = UI_UNAVAILABLE_HELD_ONCE) then
  begin
    GUserInfoHeld.SetEvent;
    GUserInfoRelease.WaitFor(HELD_USERINFO_MAX_MS);
  end;
  case LMode of
    UI_UNAUTHORIZED, UI_UNAUTHORIZED_HELD:
      begin
        AResponseInfo.ResponseNo := 401;
        AResponseInfo.CustomHeaders.Values['WWW-Authenticate'] :=
          'Bearer realm="iamclient4d", error="invalid_token", error_description="Token verification failed"';
        AResponseInfo.ContentText := '{"error":"invalid_token"}';
      end;
    UI_UNAVAILABLE, UI_UNAVAILABLE_HELD, UI_UNAVAILABLE_HELD_ONCE:
      begin
        TInterlocked.CompareExchange(GUserInfoMode, UI_OK, UI_UNAVAILABLE_HELD_ONCE);
        AResponseInfo.ResponseNo := 503;
        AResponseInfo.CustomHeaders.Values['Retry-After'] := '7';
        // A body with personal data: it must never reach the caller
        AResponseInfo.ContentText := '{"error":"down","fiscal_code":"' + UI_FISCAL_CODE + '"}';
      end;
    UI_UNAVAILABLE_LONG:
      begin
        AResponseInfo.ResponseNo := 503;
        AResponseInfo.CustomHeaders.Values['Retry-After'] := '99999999999';
        AResponseInfo.ContentText := '{"error":"down"}';
      end;
    UI_FORBIDDEN:
      begin
        AResponseInfo.ResponseNo := 403;
        AResponseInfo.CustomHeaders.Values['WWW-Authenticate'] := 'Bearer error="insufficient_scope"';
        AResponseInfo.ContentText := '{"error":"insufficient_scope"}';
      end;
    UI_RATE_LIMITED:
      begin
        AResponseInfo.ResponseNo := 429;
        AResponseInfo.CustomHeaders.Values['Retry-After'] := '5';
        AResponseInfo.ContentText := '{"error":"too_many_requests"}';
      end;
    UI_NOT_FOUND, UI_NOT_FOUND_HELD:
      begin
        AResponseInfo.ResponseNo := 404;
        AResponseInfo.ContentText := '{"error":"not_found"}';
      end;
    UI_NON_AUTHORITATIVE:
      begin
        AResponseInfo.ResponseNo := 203;
        AResponseInfo.ContentText := '{"sub":"' + LSub + '","fiscal_code":"' + UI_FISCAL_CODE + '"}';
      end;
    UI_NO_USERNAME:
      begin
        AResponseInfo.ResponseNo := 200;
        AResponseInfo.ContentText := '{"sub":"' + LSub + '","given_name":"Mario","fiscal_code":"' + UI_FISCAL_CODE + '"}';
      end;
  else
    if TInterlocked.CompareExchange(GUserInfoMode, 0, 0) = UI_OK_INVALIDATING then
      GInvalidatedProvider.Invalidate(RuntimeTestValidatorU.TEST_ISSUER, LSub);
    if TInterlocked.CompareExchange(GUserInfoMode, 0, 0) = UI_OTHER_SUB then
      LSub := 'someone-else';
    AResponseInfo.ResponseNo := 200;
    if GLastUserInfoAuthorization = 'Bearer ' + TEST_OTHER_CLIENT_TOKEN then
      // Another client, without the mapper of the fiscal code
      AResponseInfo.ContentText := '{"sub":"' + LSub + '","preferred_username":"mario.ui","given_name":"Mario"}'
    else
      AResponseInfo.ContentText := '{"sub":"' + LSub + '","preferred_username":"mario.ui","given_name":"Mario",' +
        '"family_name":"Rossi","email":"mario@ui.example","locale":"it-IT","fiscal_code":"' + UI_FISCAL_CODE +
        '","department":"R&D"}';
  end;
end;

procedure SetUserInfo(AMode: Integer);
begin
  TInterlocked.Exchange(GUserInfoMode, AMode);
end;

function UserInfoCalls: Integer;
begin
  Result := TInterlocked.CompareExchange(GUserInfoCalls, 0, 0);
end;

{ Logger }

procedure InstallLogCapture;
var
  LCapture: ILogCapture;
begin
  LCapture := TLogCapture.Create;
  GLogCapture := LCapture;
  // File logs as before, plus every item in memory
  SetDefaultLogger(CreateLogBuilderWithDefaultConfiguration
    .WriteToCallback
      .WithCallback(
        procedure(const aLogItem: TLogItem; const aFormattedMessage: string)
        begin
          LCapture.Add(aLogItem.LogType, aLogItem.LogMessage);
        end)
      .Done
    .Build);
end;

// LoggerPro writes asynchronously
function WaitForLog(const AMarker: string; out ALevel: TLogType; out AMessage: string): Boolean;
var
  LWaited: Integer;
begin
  LWaited := 0;
  repeat
    Result := GLogCapture.Find(AMarker, ALevel, AMessage);
    if Result or (LWaited >= 5000) then
      Exit;
    Sleep(20);
    Inc(LWaited, 20);
  until False;
end;

{ Claims transformers }

procedure CreateClaimsTransformers;
begin
  // Application roles of u-123 only, cached; blanks and duplicates dropped, another case is
  // another role (Keycloak role names are case-sensitive).
  // The u-123 of TEST_OTHER_ISSUER is another user, with another role
  GReplaceTransformerObj := TIAM4DRolesClaimsTransformer.Create(
    function(const ASubject: string; const AClaims: TJSONObject): TArray<string>
    var
      LIssuer: string;
    begin
      TInterlocked.Increment(GReplaceLoads);
      if not AClaims.TryGetValue<string>('iss', LIssuer) then
        LIssuer := '';
      if (ASubject = 'u-123') and (LIssuer = TEST_OTHER_ISSUER) then
        Result := ['other-iss-role']
      else if ASubject = 'u-123' then
        Result := ['db-editor', ' db-viewer ', '', 'db-editor', 'DB-EDITOR']
      else
        Result := [];
    end, rmReplace, 300);
  GReplaceTransformer := GReplaceTransformerObj;

  // Token roles + application roles, no cache; the roles of TEST_ROLES_DOWN_SUBJECT cannot be loaded
  GMergeTransformer := TIAM4DRolesClaimsTransformer.Create(
    function(const ASubject: string; const AClaims: TJSONObject): TArray<string>
    begin
      if ASubject = TEST_ROLES_DOWN_SUBJECT then
        raise Exception.Create('roles database unreachable for the controllers');
      TInterlocked.Increment(GMergeLoads);
      Result := ['db-auditor', 'ADMIN'];
    end, rmMerge, 0);

  // One second cache
  GShortTransformer := TIAM4DRolesClaimsTransformer.Create(
    function(const ASubject: string; const AClaims: TJSONObject): TArray<string>
    begin
      TInterlocked.Increment(GShortLoads);
      Result := ['db-short'];
    end, rmReplace, 1);

  // Roles database down
  GFailTransformer := TIAM4DRolesClaimsTransformer.Create(
    function(const ASubject: string; const AClaims: TJSONObject): TArray<string>
    begin
      raise Exception.Create('roles database unreachable ' + ROLES_DOWN_MARKER);
    end, rmReplace, 300);
end;

function UserInfoEndpoint: string;
begin
  Result := IdPBase + '/userinfo';
end;

procedure CreateUserAuthenticators;
var
  LConfig: TIAM4DJWTMiddlewareConfig;
begin
  LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, RuntimeTestValidatorU.TEST_AUDIENCE, '');
  LConfig.User.LoadMode := ulmAuto;
  LConfig.User.UserInfoEndpoint := UserInfoEndpoint;
  GUserAutoAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
  // No cache: a call each time a request reads Context.IAMUser
  LConfig.User.LoadMode := ulmAlwaysUserInfo;
  LConfig.User.CacheTTLSeconds := 0;
  GUserAlwaysAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);

  // The cache keyed by the Sub of the user (object-42), not by the sub of the token (u-123)
  LConfig.SubjectClaimName := 'oid';
  LConfig.User.CacheTTLSeconds := 60;
  GUserOidAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);

  // A TTL of their own: a cache not shared with the other authenticators of the test
  LConfig.SubjectClaimName := 'sub';
  LConfig.User.CacheTTLSeconds := 120;
  GUserSharedAAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
  GUserSharedBAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
  LConfig.HTTPReceiveTimeoutMs := LConfig.HTTPReceiveTimeoutMs + 1000;
  GUserSharedCAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
  GInvalidatedProvider := (GUserSharedAAuthenticator as TIAM4DJWTAuthenticator).UserProvider;

  // A discovery document without userinfo_endpoint: a configuration error
  LConfig := TIAM4DJWTMiddlewareConfig.Create(IdPBase + '/realms/nouserinfo', RuntimeTestValidatorU.TEST_AUDIENCE, '');
  LConfig.User.LoadMode := ulmAlwaysUserInfo;
  GNoUserInfoAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
end;

procedure ReleaseClaimsTransformers;
begin
  GUserAutoAuthenticator := nil;
  GUserAlwaysAuthenticator := nil;
  GUserOidAuthenticator := nil;
  GInvalidatedProvider := nil;
  GUserSharedAAuthenticator := nil;
  GUserSharedBAuthenticator := nil;
  GUserSharedCAuthenticator := nil;
  GNoUserInfoAuthenticator := nil;
  GReplaceTransformerObj := nil;
  GReplaceTransformer := nil;
  GMergeTransformer := nil;
  GShortTransformer := nil;
  GFailTransformer := nil;
end;

function RolesReport(Ctx: TWebContext): string;
begin
  Result := 'editor=' + BoolToStr(Ctx.LoggedUser.Roles.Contains('db-editor'), True) +
    ' viewer=' + BoolToStr(Ctx.LoggedUser.Roles.Contains('db-viewer'), True) +
    ' auditor=' + BoolToStr(Ctx.LoggedUser.Roles.Contains('db-auditor'), True) +
    ' admin=' + BoolToStr(Ctx.LoggedUser.Roles.Contains('admin'), True) +
    ' short=' + BoolToStr(Ctx.LoggedUser.Roles.Contains('db-short'), True) +
    ' otherIss=' + BoolToStr(Ctx.LoggedUser.Roles.Contains('other-iss-role'), True) +
    ' count=' + IntToStr(Ctx.LoggedUser.Roles.Count) +
    ' tokenRealmAdmin=' + BoolToStr(Ctx.Keycloak.RealmAccess.HasRole('admin'), True) + ' ';
end;

procedure MapRolesGroup(AEngine: TMVCEngine; const APrefix: string; const ABaseConfig: TIAM4DJWTMiddlewareConfig;
  const ATransformer: IIAM4DClaimsTransformer);
var
  LConfig: TIAM4DJWTMiddlewareConfig;
  LGroup: TMVCRouteGroup<TObject>;
begin
  LConfig := ABaseConfig;
  LConfig.ClaimsTransformer := ATransformer;
  LGroup := AEngine.Prefix(APrefix).Use(IAM4DJWTEndpointFilter(TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig)));
  LGroup.MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'roles ' + RolesReport(Ctx));
      end);
  LGroup.MapGet<TWebContext>('/editor',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.RequireAnyRole(['db-editor']);
        Result := Status(200, 'editor ok');
      end);
  LGroup.MapGet<TWebContext>('/anyadmin',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.RequireAnyRole(['admin']);
        Result := Status(200, 'anyadmin ok');
      end);
  LGroup.MapGet<TWebContext>('/realmadmin',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.RequireRealmRole('admin');
        Result := Status(200, 'realmadmin ok');
      end);
end;

// The custom claim helpers on claims of every JSON type (TEST_ODD_CLAIMS_TOKEN)
procedure MapClaimReaders(AGroup: TMVCRouteGroup<TObject>);
begin
  AGroup.MapGet<TWebContext>('/claimreaders',
      function(Ctx: TWebContext): IMVCResponse
      var
        LText: string;
      begin
        Result := Status(200, 'readers arr=' + Ctx.GetCustomClaim('arr', 'none') +
          ' nul=' + Ctx.GetCustomClaim('nul', 'none') +
          ' nulFound=' + BoolToStr(Ctx.TryGetCustomClaim('nul', LText), True) +
          ' dotted=' + Ctx.GetCustomClaim('a.b', 'none') +
          ' dec=' + IntToStr(Ctx.GetCustomClaimAsInteger('dec', -1)) +
          ' istr=' + IntToStr(Ctx.GetCustomClaimAsInteger('istr', -1)) +
          ' bigint=' + IntToStr(Ctx.GetCustomClaimAsInteger('bigint', -1)) +
          ' when=' + IntToStr(DateTimeToUnix(Ctx.GetCustomClaimAsDateTime('when'), True)) +
          ' born=' + IntToStr(DateTimeToUnix(Ctx.GetCustomClaimAsDateTime('born'), True)) +
          ' expSet=' + BoolToStr(Ctx.JWT.ExpirationTime > 0, True) + ' ');
      end);
end;

{ Engine }

procedure UseSwagger(AEngine: TMVCEngine);
var
  LInfo: TMVCSwaggerInfo;
begin
  LInfo.Title := 'IAMClient4D DMVC runtime test';
  LInfo.Version := 'v1';
  AEngine.Use(SwaggerHTTPFilter(AEngine, LInfo, '/swagger2.json',
    JWT_DEFAULT_DESCRIPTION, [], '', '', '', [psHTTP], ssvSwagger2));
  AEngine.Use(SwaggerHTTPFilter(AEngine, LInfo, '/openapi3.json',
    JWT_DEFAULT_DESCRIPTION, [], '', '', '', [psHTTP], ssvOpenAPI3));
  // An inner filter that fails on a document path: DMVC 3.5 answers it inside the filter chain
  AEngine.Use(
    procedure(const AContext: TWebContext; const ANext: TMVCHTTPFilterNext)
    begin
      if AContext.Request.PathInfo = '/broken/openapi3.json' then
        raise EMVCException.Create(HTTP_STATUS.ServiceUnavailable, 'document generator down');
      ANext();
    end);
end;

function TestConfig: TIAM4DJWTMiddlewareConfig;
begin
  Result := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, RuntimeTestValidatorU.TEST_AUDIENCE, '');
  // The checks read the warning of every rejected token
  Result.RejectedTokenWarningIntervalSec := 0;
  // Context.IAMUser from the access token (default); a token without the username reads this endpoint
  Result.User.UserInfoEndpoint := UserInfoEndpoint;
end;

// /me, /invalidate (Issuer and Sub of Context.IAMUser), /clear and /count of a group
procedure MapUserCacheRoutes(AGroup: TMVCRouteGroup<TObject>);
begin
  AGroup.MapGet<TWebContext>('/me',
      function(Ctx: TWebContext): IMVCResponse
      begin
        TInterlocked.Increment(GMeArrivals);
        Result := Status(200, 'me ' + IAMUserReport(Ctx.IAMUser));
      end);
  AGroup.MapGet<TWebContext>('/invalidate',
      function(Ctx: TWebContext): IMVCResponse
      var
        LUser: IIAM4DUser;
      begin
        LUser := Ctx.IAMUser;
        Ctx.IAMUserProvider.Invalidate(LUser.Issuer, LUser.Sub);
        Result := Status(200, 'invalidated count=' + IntToStr(Ctx.IAMUserProvider.CacheCount) + ' ');
      end);
  AGroup.MapGet<TWebContext>('/invalidatesub',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.IAMUserProvider.Invalidate(Ctx.IAMUser.Sub);
        Result := Status(200, 'invalidated count=' + IntToStr(Ctx.IAMUserProvider.CacheCount) + ' ');
      end);
  AGroup.MapGet<TWebContext>('/clear',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.IAMUserProvider.Clear;
        Result := Status(200, 'cleared');
      end);
  // Context.IAMUser not read: no load
  AGroup.MapGet<TWebContext>('/count',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'count=' + IntToStr(Ctx.IAMUserProvider.CacheCount) + ' ');
      end);
end;

// Context.IAMUser of the Minimal API groups: Auto with cache, AlwaysUserInfo without
procedure MapUserGroups(AEngine: TMVCEngine);
var
  LAuto, LAlways, LNoEndpoint, LFallback: TMVCRouteGroup<TObject>;
  LConfig: TIAM4DJWTMiddlewareConfig;
begin
  // A protected route always has a username: disabled in the claim map, every request is refused
  LConfig := TestConfig;
  LConfig.User.ClaimMap := TIAM4DUserClaimMap.Default.WithUsername('');
  AEngine.Prefix('/min/user/nousername')
    .Use(IAM4DJWTEndpointFilter(TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig)))
    .MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'nousername user=' + Ctx.LoggedUser.UserName + ' ');
      end);
  // No Issuer and no UserInfoEndpoint: the token alone
  LConfig := TIAM4DJWTMiddlewareConfig.Create('', RuntimeTestValidatorU.TEST_AUDIENCE, '');
  LNoEndpoint := AEngine.Prefix('/min/user/noendpoint')
    .Use(IAM4DJWTEndpointFilter(TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig)));
  LNoEndpoint.MapGet<TWebContext>('/me',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'noendpoint me ' + IAMUserReport(Ctx.IAMUser));
      end);
  // A discovery document without userinfo_endpoint: a configuration error
  AEngine.Prefix('/min/user/nouserinfo')
    .Use(IAM4DJWTEndpointFilter(GNoUserInfoAuthenticator))
    .MapGet<TWebContext>('/me',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'nouserinfo me ' + IAMUserReport(Ctx.IAMUser));
      end);
  // ... or the option takes the subject (then azp) of a token without it, with no UserInfo call
  LConfig := TestConfig;
  LConfig.User.UsernameFallbackToSubject := True;
  LFallback := AEngine.Prefix('/min/user/fallback')
    .Use(IAM4DJWTEndpointFilter(TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig)));
  LFallback.MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'fallback user=' + Ctx.LoggedUser.UserName + ' ');
      end);
  LFallback.MapGet<TWebContext>('/me',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'fallback me ' + IAMUserReport(Ctx.IAMUser) + 'logged=' + Ctx.LoggedUser.UserName + ' ');
      end);
  // ... unless the application gives one, in a claims transformer
  LConfig := TestConfig;
  LConfig.ClaimsTransformer := TServiceNameTransformer.Create;
  AEngine.Prefix('/min/user/servicename')
    .Use(IAM4DJWTEndpointFilter(TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig)))
    .MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'servicename user=' + Ctx.LoggedUser.UserName + ' ');
      end);

  MapUserCacheRoutes(AEngine.Prefix('/min/user/oid').Use(IAM4DJWTEndpointFilter(GUserOidAuthenticator)));
  MapUserCacheRoutes(AEngine.Prefix('/min/user/shareda').Use(IAM4DJWTEndpointFilter(GUserSharedAAuthenticator)));
  MapUserCacheRoutes(AEngine.Prefix('/min/user/sharedb').Use(IAM4DJWTEndpointFilter(GUserSharedBAuthenticator)));
  MapUserCacheRoutes(AEngine.Prefix('/min/user/sharedc').Use(IAM4DJWTEndpointFilter(GUserSharedCAuthenticator)));
  LAuto := AEngine.Prefix('/min/user/auto').Use(IAM4DJWTEndpointFilter(GUserAutoAuthenticator));
  LAuto.MapGet<TWebContext>('/me',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'me ' + IAMUserReport(Ctx.IAMUser));
      end);
  LAuto.MapGet<TWebContext>('/invalidate',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.IAMUserProvider.Invalidate(Ctx.LoggedUser.CustomData['iss'], Ctx.LoggedUser.CustomData['sub']);
        Result := Status(200, 'invalidated count=' + IntToStr(Ctx.IAMUserProvider.CacheCount) + ' ');
      end);

  LAlways := AEngine.Prefix('/min/user/always').Use(IAM4DJWTEndpointFilter(GUserAlwaysAuthenticator));
  LAlways.MapGet<TWebContext>('/me',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'me ' + IAMUserReport(Ctx.IAMUser));
      end);
  // Read twice: loaded once per request
  LAlways.MapGet<TWebContext>('/twice',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'first ' + IAMUserReport(Ctx.IAMUser) + 'second ' + IAMUserReport(Ctx.IAMUser));
      end);
end;

procedure ConfigureEngineMiddleware(AEngine: TMVCEngine);
var
  LConfig, LAnonConfig, LClaimsConfig, LDownConfig, LBusyConfig, LJWKSConfig,
    LNamespacedConfig: TIAM4DJWTMiddlewareConfig;
  LSignedConfig, LNoAudConfig: TIAM4DJWTMiddlewareConfig;
  LSigned: TMVCRouteGroup<TObject>;
  LIAM: TIAM4DJWTMiddleware;
  LAnonAuthenticator: IIAM4DJWTAuthenticator;
  LSecure: TMVCRouteGroup<TObject>;
begin
  UseSwagger(AEngine);

  // Classic middleware: registered before the first MapXxx
  LConfig := TestConfig;
  LIAM := TIAM4DJWTMiddleware.Create(TRuntimeTestValidator.Create, LConfig);
  // Adds db-auditor (and ADMIN, already a realm role) to the token roles
  LIAM.SetClaimsTransformer(GMergeTransformer);
  AEngine.AddMiddleware(LIAM);

  AEngine.AddController(TRuntimeTestController);
  AEngine.AddController(HiddenPublicControllerClass);
  MapUserGroups(AEngine);

  // Minimal API: protected group sharing the middleware authenticator
  LSecure := AEngine.Prefix('/min/secure').Use(IAM4DJWTEndpointFilter(LIAM.Authenticator));
  LSecure.MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'secure user=' + Ctx.JWT.PreferredUsername +
          ' logged=' + Ctx.LoggedUser.UserName);
      end);
  LSecure.MapGet<TWebContext>('/superadmin',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.RequireRealmRole('superadmin');
        Result := Status(200, 'superadmin ok');
      end);
  MapClaimReaders(LSecure);

  // Minimal API: group without filter (public)
  AEngine.Prefix('/min/open')
    .MapGet('/hello',
      function: IMVCResponse
      begin
        Result := Status(200, 'open ok');
      end);

  // Minimal API: AllowAnonymous group with its own authenticator
  LAnonConfig := LConfig;
  LAnonConfig.AllowAnonymous := True;
  LAnonAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LAnonConfig);
  AEngine.Prefix('/min/anon')
    .Use(IAM4DJWTEndpointFilter(LAnonAuthenticator))
    .MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'anon authenticated=' + BoolToStr(Ctx.IsAuthenticated, True));
      end);

  // Minimal API: roles and subject from configured claims; the bundle on a group
  // (its HTTP part goes on the engine, after SwaggerHTTPFilter)
  LClaimsConfig := LConfig;
  LClaimsConfig.RolesClaimName := 'app_roles';
  LClaimsConfig.SubjectClaimName := 'oid';
  AEngine.Prefix('/min/claims')
    .Use(IAM4DJWTBundle(TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LClaimsConfig)))
    .MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      var
        LSub: string;
      begin
        if not Ctx.LoggedUser.CustomData.TryGetValue('sub', LSub) then
          LSub := '';
        Result := Status(200, 'claims appEditor=' + BoolToStr(Ctx.LoggedUser.Roles.Contains('app-editor'), True) +
          ' legacy=' + BoolToStr(Ctx.LoggedUser.Roles.Contains('legacy-role'), True) +
          ' sub=' + LSub);
      end);

  // Namespaced claim names: keys, not JSON paths
  LNamespacedConfig := LConfig;
  LNamespacedConfig.SubjectClaimName := 'https://app.example.com/tenant';
  AEngine.Prefix('/min/nsclaims')
    .Use(IAM4DJWTBundle(TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LNamespacedConfig)))
    .MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      var
        LSub, LTenant: string;
      begin
        if not Ctx.LoggedUser.CustomData.TryGetValue('sub', LSub) then
          LSub := '';
        if not Ctx.TryGetCustomClaim('https://app.example.com/tenant', LTenant) then
          LTenant := 'missing';
        Result := Status(200, 'ns sub=' + LSub + ' tenant=' + LTenant +
          ' default=' + Ctx.GetCustomClaim('https://app.example.com/tenant', 'none') +
          ' level=' + IntToStr(Ctx.GetCustomClaimAsInteger('https://app.example.com/level', -1)) +
          ' absent=' + Ctx.GetCustomClaim('https://app.example.com/absent', 'none') + ' ');
      end);

  // Minimal API: real validator, identity provider answering 500
  LDownConfig := TIAM4DJWTMiddlewareConfig.Create(IdPDownIssuer, RuntimeTestValidatorU.TEST_AUDIENCE, '');
  AEngine.Prefix('/min/idpdown')
    .Use(IAM4DJWTEndpointFilter(LDownConfig))
    .MapGet('/hello',
      function: IMVCResponse
      begin
        Result := Status(200, 'idpdown ok');
      end);

  // Minimal API: real validator, identity provider answering 503 with Retry-After: 5
  LBusyConfig := TIAM4DJWTMiddlewareConfig.Create(IdPBusyIssuer, RuntimeTestValidatorU.TEST_AUDIENCE, '');
  AEngine.Prefix('/min/idpbusy')
    .Use(IAM4DJWTEndpointFilter(LBusyConfig))
    .MapGet('/hello',
      function: IMVCResponse
      begin
        Result := Status(200, 'idpbusy ok');
      end);

  // Minimal API: real validator, keys from JWKS_URL (the issuer host does not answer);
  // a second bundle on a sibling group
  LJWKSConfig := TIAM4DJWTMiddlewareConfig.Create(JWTTestVectorsU.TEST_ISSUER, JWTTestVectorsU.TEST_AUDIENCE,
    IdPBase + '/custom/certs');
  // The test vector has no username claim and its issuer no UserInfo: the application maps the
  // username to a claim of its choice (here sub), so no UserInfo call is needed
  LJWKSConfig.User.ClaimMap := TIAM4DUserClaimMap.Default.WithUsername('sub');
  AEngine.Prefix('/min/jwksurl')
    .Use(IAM4DJWTBundle(LJWKSConfig))
    .MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'jwksurl sub=' + Ctx.JWT.Subject + ' user=' + Ctx.LoggedUser.UserName);
      end);

  // Minimal API: real validator on tokens signed by the test. ExpectedAzp, typ Bearer (default)
  // and the audience must reach the validator: each rejection below depends on one of them
  LSignedConfig := TIAM4DJWTMiddlewareConfig.Create(SignedIssuer, RuntimeTestValidatorU.TEST_AUDIENCE,
    IdPBase + '/signed/certs');
  LSignedConfig.ExpectedAzp := SIGNED_AZP;
  LSignedConfig.RejectedTokenWarningIntervalSec := 0;
  // For /me below; the other routes do not read Context.IAMUser
  LSignedConfig.User.LoadMode := ulmAlwaysUserInfo;
  LSigned := AEngine.Prefix('/min/signed').Use(IAM4DJWTEndpointFilter(LSignedConfig));
  LSigned.MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.RequireRealmRole('admin');
        Ctx.RequireScope('read');
        Result := Status(200, 'signed sub=' + Ctx.JWT.Subject);
      end);
  // No UserInfoEndpoint in the configuration: discovered from the issuer
  LSigned.MapGet<TWebContext>('/me',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'signed me ' + IAMUserReport(Ctx.IAMUser));
      end);
  LSigned.MapGet<TWebContext>('/upperrealm',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.RequireRealmRole('ADMIN');
        Result := Status(200, 'upper realm role accepted');
      end);
  LSigned.MapGet<TWebContext>('/upperrole',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.RequireAnyRole(['ADMIN']);
        Result := Status(200, 'upper role accepted');
      end);
  LSigned.MapGet<TWebContext>('/upperscope',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.RequireScope('READ');
        Result := Status(200, 'upper scope accepted');
      end);
  // Same, audience validation off: a token for another API passes (the switch is forwarded)
  LNoAudConfig := LSignedConfig;
  LNoAudConfig.ExpectedAzp := '';
  LNoAudConfig.AudienceValidationEnabled := False;
  AEngine.Prefix('/min/signednoaud')
    .Use(IAM4DJWTEndpointFilter(LNoAudConfig))
    .MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'signednoaud sub=' + Ctx.JWT.Subject);
      end);

  // Minimal API: claims transformers through TIAM4DJWTMiddlewareConfig.ClaimsTransformer
  MapRolesGroup(AEngine, '/min/rolesdb', LConfig, GReplaceTransformer);
  MapRolesGroup(AEngine, '/min/rolesshort', LConfig, GShortTransformer);
  MapRolesGroup(AEngine, '/min/rolesdown', LConfig, GFailTransformer);
  MapRolesGroup(AEngine, '/min/rolesdownanon', LAnonConfig, GFailTransformer);
end;

procedure ConfigureEngineBundle(AEngine: TMVCEngine);
var
  LConfig: TIAM4DJWTMiddlewareConfig;
  LAuthenticator: IIAM4DJWTAuthenticator;
  LSecure: TMVCRouteGroup<TObject>;
begin
  LConfig := TestConfig;
  // Adds db-auditor (and ADMIN, already a realm role) to the token roles
  LConfig.ClaimsTransformer := GMergeTransformer;
  LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);

  // Before SwaggerHTTPFilter: its HTTP part completes the documents on the way out
  AEngine.Use(IAM4DJWTBundle(LAuthenticator));
  UseSwagger(AEngine);

  AEngine.AddController(TRuntimeTestController);
  AEngine.AddController(HiddenPublicControllerClass);
  MapUserGroups(AEngine);

  // Minimal API: no filter on the group, the engine-wide bundle checks it
  LSecure := AEngine.Prefix('/min/secure');
  LSecure.MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'secure user=' + Ctx.JWT.PreferredUsername +
          ' logged=' + Ctx.LoggedUser.UserName);
      end);
  LSecure.MapGet<TWebContext>('/superadmin',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Ctx.RequireRealmRole('superadmin');
        Result := Status(200, 'superadmin ok');
      end);
  MapClaimReaders(LSecure);

  // Minimal API: the engine-wide bundle plus a group filter on the same authenticator
  AEngine.Prefix('/min/shared')
    .Use(IAM4DJWTEndpointFilter(LAuthenticator))
    .MapGet<TWebContext>('/hello',
      function(Ctx: TWebContext): IMVCResponse
      begin
        Result := Status(200, 'shared user=' + Ctx.JWT.PreferredUsername);
      end);

  // Minimal API: group without filter, still under the engine-wide bundle
  AEngine.Prefix('/min/open')
    .MapGet('/hello',
      function: IMVCResponse
      begin
        Result := Status(200, 'open ok');
      end);
end;

procedure ConfigureEngine(AEngine: TMVCEngine);
begin
  if GBundleMode then
    ConfigureEngineBundle(AEngine)
  else
    ConfigureEngineMiddleware(AEngine);
end;

{ Checks }

procedure Report(const AName, AReason: string; const ABody: string = '');
begin
  if AReason.IsEmpty then
  begin
    Inc(GPassed);
    Writeln('  PASS  ', AName);
  end
  else
  begin
    Inc(GFailed);
    Writeln('  FAIL  ', AName);
    Writeln('        ', AReason.Trim);
    if not ABody.IsEmpty then
      Writeln('        body: ', Copy(ABody, 1, 300));
  end;
end;

procedure CheckTrue(ACondition: Boolean; const AName, ADetail: string);
begin
  if ACondition then
    Report(AName, '')
  else if ADetail.IsEmpty then
    // An empty reason is a pass for Report
    Report(AName, 'condition not met')
  else
    Report(AName, ADetail);
end;

function DoRequest(const AMethod, APath, AAuthorization: string;
  out ABody, AWWWAuthenticate, ARetryAfter: string): Integer;
var
  LClient: THTTPClient;
  LResponse: IHTTPResponse;
  LHeaders: TNetHeaders;
begin
  // CheckLog looks at what this request logs, not at an item of an earlier one
  if Assigned(GLogCapture) then
    GLogCapture.Mark;
  LClient := THTTPClient.Create;
  try
    if AAuthorization <> '' then
      LHeaders := [TNetHeader.Create('Authorization', AAuthorization)]
    else
      LHeaders := [];
    if AMethod = 'OPTIONS' then
      LResponse := LClient.Options(Format('http://%s:%d%s', [GHost, GPort, APath]), nil, LHeaders)
    else
      LResponse := LClient.Get(Format('http://%s:%d%s', [GHost, GPort, APath]), nil, LHeaders);
    ABody := LResponse.ContentAsString(TEncoding.UTF8);
    AWWWAuthenticate := LResponse.HeaderValue['WWW-Authenticate'];
    ARetryAfter := LResponse.HeaderValue['Retry-After'];
    GLastContentType := LResponse.HeaderValue['Content-Type'];
    GLastBody := ABody;
    GLastWWWAuthenticate := AWWWAuthenticate;
    GLastRetryAfter := ARetryAfter;
    Result := LResponse.StatusCode;
  finally
    LClient.Free;
  end;
end;

function ChallengeProblem(AChallenge: TChallenge; const AHeader, AMustContain: string): string;
var
  LOk: Boolean;
begin
  case AChallenge of
    chNone:
      LOk := AHeader.IsEmpty;
    chCredentialsMissing:
      LOk := AHeader.StartsWith('Bearer') and
        AHeader.Contains('realm="' + RuntimeTestValidatorU.TEST_AUDIENCE + '"') and not AHeader.Contains('error');
    chInvalidToken:
      LOk := AHeader.StartsWith('Bearer ') and AHeader.Contains('error="invalid_token"') and
        AHeader.Contains('error_description="');
    chInsufficientScope:
      LOk := AHeader.StartsWith('Bearer ') and AHeader.Contains('error="insufficient_scope"');
  else
    LOk := True;
  end;
  if LOk and (AMustContain <> '') then
    LOk := AHeader.Contains(AMustContain);
  if LOk then
    Result := ''
  else
    Result := Format(' WWW-Authenticate "%s";', [AHeader]);
end;

procedure CheckRequest(const AName, AMethod, APath, AAuthorization: string; AExpectedStatus: Integer;
  const AMustContain: array of string; AChallenge: TChallenge = chIgnore;
  const AChallengeMustContain: string = ''; AExpectRetryAfter: Boolean = False);
var
  LStatus, LRetryAfter: Integer;
  LBody, LWWWAuthenticate, LRetryAfterHeader, LFragment, LReason: string;
begin
  LReason := '';
  LBody := '';
  try
    LStatus := DoRequest(AMethod, APath, AAuthorization, LBody, LWWWAuthenticate, LRetryAfterHeader);
    if LStatus <> AExpectedStatus then
      LReason := Format('status %d, expected %d;', [LStatus, AExpectedStatus]);
    for LFragment in AMustContain do
      if not LBody.Contains(LFragment) then
        LReason := LReason + Format(' body without "%s";', [LFragment]);
    LReason := LReason + ChallengeProblem(AChallenge, LWWWAuthenticate, AChallengeMustContain);
    if AExpectRetryAfter and not (TryStrToInt(LRetryAfterHeader, LRetryAfter) and (LRetryAfter > 0)) then
      LReason := LReason + Format(' Retry-After "%s";', [LRetryAfterHeader]);
  except
    on E: Exception do
      LReason := E.ClassName + ': ' + E.Message;
  end;
  Report(AName, LReason, LBody);
end;

procedure Check(const AName, APath, AToken: string; AExpectedStatus: Integer;
  const AMustContain: array of string; AChallenge: TChallenge = chIgnore;
  const AMethod: string = 'GET');
var
  LAuthorization: string;
begin
  if AToken <> '' then
    LAuthorization := 'Bearer ' + AToken
  else
    LAuthorization := '';
  CheckRequest(AName, AMethod, APath, LAuthorization, AExpectedStatus, AMustContain, AChallenge);
end;

// The access policy (required roles, groups) is not in the last 403: neither body nor challenge
procedure CheckForbiddenGeneric(const AName: string; const ASecrets: array of string);
var
  LReason, LSecret: string;
begin
  LReason := '';
  if not GLastBody.Contains('Insufficient permissions') then
    LReason := 'body without "Insufficient permissions";';
  if not GLastWWWAuthenticate.Contains('error_description="Insufficient permissions"') then
    LReason := LReason + Format(' WWW-Authenticate "%s";', [GLastWWWAuthenticate]);
  for LSecret in ASecrets do
  begin
    if GLastBody.Contains(LSecret) then
      LReason := LReason + Format(' body names "%s";', [LSecret]);
    if GLastWWWAuthenticate.Contains(LSecret) then
      LReason := LReason + Format(' WWW-Authenticate names "%s";', [LSecret]);
  end;
  Report(AName, LReason, GLastBody);
end;

// The last answer is an IAMClient4D 401/503: application/json {"error","message","status"},
// not wrapped in "data" (as an IMVCResponse body would be)
procedure CheckAuthAnswer(const AName: string; AStatus: Integer; const AError: string);
var
  LReason, LFragment: string;
begin
  LReason := '';
  if not GLastContentType.StartsWith('application/json') then
    LReason := Format('Content-Type "%s";', [GLastContentType]);
  for LFragment in [Format('{"error":"%s"', [AError]), '"message":"', Format('"status":%d}', [AStatus])] do
    if not GLastBody.Contains(LFragment) then
      LReason := LReason + Format(' body without %s;', [LFragment]);
  if GLastBody.Contains('"data"') then
    LReason := LReason + ' body wrapped in "data";';
  Report(AName, LReason, GLastBody);
end;

procedure CheckLog(const AName, AMarker: string; AExpectedLevel: TLogType; AMaxLength: Integer = 0);
var
  LLevel: TLogType;
  LMessage, LReason: string;
  LChar: Char;
begin
  LReason := '';
  if not WaitForLog(AMarker, LLevel, LMessage) then
    LReason := Format('no log item with "%s"', [AMarker])
  else
  begin
    if LLevel <> AExpectedLevel then
      LReason := Format('level %d, expected %d;', [Ord(LLevel), Ord(AExpectedLevel)]);
    for LChar in LMessage do
      if (LChar < ' ') or (LChar = #127) then
      begin
        LReason := LReason + Format(' control character #%d in the message;', [Ord(LChar)]);
        Break;
      end;
    if (AMaxLength > 0) and (LMessage.Length > AMaxLength) then
      LReason := LReason + Format(' %d characters, at most %d expected;', [LMessage.Length, AMaxLength]);
  end;
  Report(AName, LReason, Copy(LMessage, 1, 300));
end;

procedure CheckConfig(const AName: string; const AConfigure: TProc; AMustRaise: Boolean);
var
  LReason: string;
begin
  LReason := '';
  try
    AConfigure();
    if AMustRaise then
      LReason := 'no exception';
  except
    on E: EIAM4DInvalidConfigurationException do
      if not AMustRaise then
        LReason := E.ClassName + ': ' + E.Message;
    on E: Exception do
      LReason := E.ClassName + ': ' + E.Message;
  end;
  Report(AName, LReason);
end;

function MakeComparerThread(AStart: TEvent; const AInstances: TArray<Pointer>; AIndex: Integer): TThread;
begin
  Result := TThread.CreateAnonymousThread(
    procedure
    var
      LComparer: IEqualityComparer<string>;
    begin
      AStart.WaitFor(INFINITE);
      LComparer := CaseInsensitiveComparer;
      AInstances[AIndex] := Pointer(LComparer);
    end);
  Result.FreeOnTerminate := False;
end;

procedure CheckComparerSingleton;
const
  THREADS = 32;
var
  LStart: TEvent;
  LThreads: TArray<TThread>;
  LInstances: TArray<Pointer>;
  LSame: Boolean;
  I: Integer;
begin
  LStart := TEvent.Create(nil, True, False, '');
  try
    SetLength(LInstances, THREADS);
    SetLength(LThreads, THREADS);
    for I := 0 to THREADS - 1 do
    begin
      LThreads[I] := MakeComparerThread(LStart, LInstances, I);
      LThreads[I].Start;
    end;
    LStart.SetEvent;
    for I := 0 to THREADS - 1 do
    begin
      LThreads[I].WaitFor;
      LThreads[I].Free;
    end;
  finally
    LStart.Free;
  end;
  LSame := LInstances[0] <> nil;
  for I := 1 to THREADS - 1 do
    LSame := LSame and (LInstances[I] = LInstances[0]);
  CheckTrue(LSame and (Pointer(CaseInsensitiveComparer) = LInstances[0]),
    'CaseInsensitiveComparer: one instance for 32 threads calling it together', 'different instances');
end;

procedure CheckExpectedAzp;
var
  LValidator: TIAM4DJWTValidator;
  LValidatorIntf: IIAM4DJWTValidator;
  LAuthenticator: IIAM4DJWTAuthenticator;
begin
  LValidator := TIAM4DJWTValidator.Create(RuntimeTestValidatorU.TEST_ISSUER, RuntimeTestValidatorU.TEST_AUDIENCE, svmStrict);
  LValidatorIntf := LValidator;
  LValidator.SetExpectedAzp('preset-client');
  LAuthenticator := TIAM4DJWTAuthenticator.Create(LValidatorIntf,
    TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, RuntimeTestValidatorU.TEST_AUDIENCE, ''));
  CheckTrue(LValidatorIntf.GetExpectedAzp = 'preset-client', 'custom validator keeps its azp when the config has none',
    'azp "' + LValidatorIntf.GetExpectedAzp + '"');
  LAuthenticator.SetExpectedAzp('web-client');
  CheckTrue(LValidatorIntf.GetExpectedAzp = 'web-client', 'SetExpectedAzp sets the validator azp',
    'azp "' + LValidatorIntf.GetExpectedAzp + '"');
  LAuthenticator.SetExpectedAzp('');
  CheckTrue(LValidatorIntf.GetExpectedAzp = '', 'SetExpectedAzp('''') clears the validator azp',
    'azp "' + LValidatorIntf.GetExpectedAzp + '"');
end;

procedure CheckConfigDefaults;
var
  LConfig: TIAM4DJWTMiddlewareConfig;
begin
  // A local filled field by field: Initialize gives the defaults of Create, not stack garbage
  LConfig.Issuer := RuntimeTestValidatorU.TEST_ISSUER;
  CheckTrue(not LConfig.AllowAnonymous and LConfig.AudienceValidationEnabled and LConfig.RequireAzpWhenMultipleAud and
    (LConfig.ClockSkewSeconds = 60) and (LConfig.TokenHeaderName = 'Authorization') and
    (LConfig.TokenPrefix = 'Bearer ') and (LConfig.SSLValidationMode = svmStrict) and
    (LConfig.ExpectedTokenType = 'Bearer') and (LConfig.HTTPConnectTimeoutMs = 10000) and
    (LConfig.HTTPReceiveTimeoutMs = 15000) and (LConfig.RejectedTokenWarningIntervalSec = 10),
    'config declared without Create has the secure defaults', 'AllowAnonymous=' + BoolToStr(LConfig.AllowAnonymous, True));
end;

type
  /// <summary>Validator recording the calls of the JWKS provider</summary>
  TRecordingSSLValidator = class(TInterfacedObject, IIAM4DSSLCertificateValidator)
  private
    FInner: IIAM4DSSLCertificateValidator;
    FModeSet: Boolean;
    FMode: TIAM4DSSLValidationMode;
    FOnSetMode: TProc;
  public
    constructor Create;
    procedure SetValidationMode(AMode: TIAM4DSSLValidationMode);
    function GetValidationMode: TIAM4DSSLValidationMode;
    procedure AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
    procedure ClearPinnedPublicKeys;
    function HasPinnedPublicKeys: Boolean;
    function ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
    property ModeSet: Boolean read FModeSet;
    property Mode: TIAM4DSSLValidationMode read FMode;
    // Called by SetValidationMode, as a validator that calls back into the provider
    property OnSetMode: TProc read FOnSetMode write FOnSetMode;
  end;

constructor TRecordingSSLValidator.Create;
begin
  inherited Create;
  FInner := TIAM4DSSLCertificateValidator.Create;
end;

procedure TRecordingSSLValidator.SetValidationMode(AMode: TIAM4DSSLValidationMode);
begin
  FModeSet := True;
  FMode := AMode;
  FInner.SetValidationMode(AMode);
  if Assigned(FOnSetMode) then
    FOnSetMode();
end;

function TRecordingSSLValidator.GetValidationMode: TIAM4DSSLValidationMode;
begin
  Result := FInner.GetValidationMode;
end;

procedure TRecordingSSLValidator.AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
begin
  FInner.AddPinnedPublicKeys(APublicKeyHashes);
end;

procedure TRecordingSSLValidator.ClearPinnedPublicKeys;
begin
  FInner.ClearPinnedPublicKeys;
end;

function TRecordingSSLValidator.HasPinnedPublicKeys: Boolean;
begin
  Result := FInner.HasPinnedPublicKeys;
end;

function TRecordingSSLValidator.ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
begin
  Result := FInner.ValidateCertificate(Certificate, ASystemAccepted);
end;

// One validator in two configurations of different SSLValidationMode: the second authenticator is
// refused before it changes the mode under the first (built-in validator: discovery, JWKS and
// UserInfo; custom validator: UserInfo)
procedure CheckSharedSSLValidator;
var
  LShared: IIAM4DSSLCertificateValidator;
  LFirst: IIAM4DJWTAuthenticator;
  LStrict, LSelfSigned: TIAM4DJWTMiddlewareConfig;
begin
  LShared := TIAM4DSSLCertificateValidator.Create;
  LStrict := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, RuntimeTestValidatorU.TEST_AUDIENCE, '');
  LStrict.SSLValidationMode := svmStrict;
  LStrict.SSLValidator := LShared;
  LSelfSigned := LStrict;
  LSelfSigned.SSLValidationMode := svmAllowSelfSigned;
  LFirst := TIAM4DJWTAuthenticator.Create(LStrict);
  CheckConfig('SSLValidator shared, same mode (web modules of one configuration) -> accepted',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LAuthenticator := TIAM4DJWTAuthenticator.Create(LStrict);
    end, False);
  CheckConfig('SSLValidator shared, another mode -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LAuthenticator := TIAM4DJWTAuthenticator.Create(LSelfSigned);
    end, True);
  CheckConfig('SSLValidator shared, another mode, custom validator -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LSelfSigned);
    end, True);
  CheckTrue(LShared.GetValidationMode = svmStrict, 'SSLValidator shared, another mode: the mode in use unchanged', '');
  // Released with the authenticator: another configuration may take it
  LFirst := nil;
  CheckConfig('SSLValidator released with the authenticator: another mode accepted',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LAuthenticator := TIAM4DJWTAuthenticator.Create(LSelfSigned);
    end, False);
  CheckTrue(LShared.GetValidationMode = svmAllowSelfSigned, 'SSLValidator released: the mode of the new one', '');

  // Custom validator without issuer and endpoint, so no UserInfo client: SSLValidator is not used, its
  // mode not held (it may be the validator of the JWKS provider of the custom validator, in its own mode).
  // LShared is still svmAllowSelfSigned, from the authenticator above
  LStrict.Issuer := '';
  LSelfSigned.Issuer := '';
  LFirst := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LStrict);
  CheckTrue(LShared.GetValidationMode = svmAllowSelfSigned, 'SSLValidator of a custom validator without UserInfo: not changed', '');
  CheckConfig('SSLValidator of a custom validator without UserInfo, another mode -> accepted',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LSelfSigned);
    end, False);
  LFirst := nil;
end;

procedure CheckCertificateSettings;
const
  PIN = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
var
  LRecorder: TRecordingSSLValidator;
  LRecorderIntf: IIAM4DSSLCertificateValidator;
  LJWKS: IIAM4DJWKSProvider;
  LError: string;
{$IFDEF LINUX}
  LConfig: TIAM4DJWTMiddlewareConfig;
  LAuthenticator: IIAM4DJWTAuthenticator;
  LRaised: Boolean;
{$ENDIF}
begin
  // Given validator: the JWKS provider uses it and sets its mode
  LRecorder := TRecordingSSLValidator.Create;
  LRecorderIntf := LRecorder;
  CheckConfig('SSLValidator accepted',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER,
        RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.SSLValidationMode := svmAllowSelfSigned;
      LConfig.SSLValidator := LRecorderIntf;
      LAuthenticator := TIAM4DJWTAuthenticator.Create(LConfig);
    end, False);
  CheckTrue(LRecorder.ModeSet and (LRecorder.Mode = svmAllowSelfSigned),
    'SSLValidator given to the JWKS provider, mode set from SSLValidationMode', 'mode set ' + BoolToStr(LRecorder.ModeSet, True));
  LRecorderIntf := nil;

  // The JWKS provider alone: it sets the mode of a validator of another implementation (not held)
  LRecorder := TRecordingSSLValidator.Create;
  LRecorderIntf := LRecorder;
  LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, svmAllowSelfSigned), LRecorderIntf);
  CheckTrue(LRecorder.ModeSet and (LRecorder.Mode = svmAllowSelfSigned),
    'JWKS provider: mode of a custom SSL validator set from its HTTP configuration',
    'mode set ' + BoolToStr(LRecorder.ModeSet, True));
  // A validator that calls back into the provider from SetValidationMode: no deadlock. The closure
  // holds LJWKS, which holds the validator: the cycle is broken also if the call raises, and the
  // error is a failed check, not the end of the run
  LRecorder.OnSetMode :=
    procedure
    begin
      LJWKS.ClearCache;
    end;
  LError := '';
  try
    try
      LJWKS.SetSSLValidationMode(svmStrict);
    except
      on E: Exception do
        LError := E.ClassName + ': ' + E.Message;
    end;
  finally
    LRecorder.OnSetMode := nil;
  end;
  CheckTrue(LError.IsEmpty and (LRecorder.Mode = svmStrict),
    'JWKS provider: SetSSLValidationMode reaches a custom SSL validator', LError);
  LJWKS := nil;
  LRecorderIntf := nil;

  // AHoldSSLMode False: the caller holds the mode, the provider does not set it
  LRecorder := TRecordingSSLValidator.Create;
  LRecorderIntf := LRecorder;
  LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(5000, 5000, LRecorderIntf.GetValidationMode),
    LRecorderIntf, False);
  CheckTrue(not LRecorder.ModeSet, 'JWKS provider, AHoldSSLMode False: mode of the SSL validator not set',
    'SetValidationMode called');
  LJWKS := nil;
  LRecorderIntf := nil;

  CheckConfig('PinnedPublicKeys and SSLValidator together -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER,
        RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.PinnedPublicKeys := [PIN];
      LConfig.SSLValidator := TIAM4DSSLCertificateValidator.Create;
      LAuthenticator := TIAM4DJWTAuthenticator.Create(LConfig);
    end, True);
{$IFDEF LINUX}
  // libcurl does not call back for a certificate the system accepted: the pin would not be checked
  LRaised := False;
  LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER,
    RuntimeTestValidatorU.TEST_AUDIENCE, '');
  LConfig.PinnedPublicKeys := [PIN];
  try
    LAuthenticator := TIAM4DJWTAuthenticator.Create(LConfig);
  except
    on ENotSupportedException do
      LRaised := True;
  end;
  CheckTrue(LRaised, 'Linux: PinnedPublicKeys -> ENotSupportedException', '');
{$ELSE}
  CheckConfig('PinnedPublicKeys accepted',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER,
        RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.PinnedPublicKeys := [PIN.ToUpper];
      LAuthenticator := TIAM4DJWTAuthenticator.Create(LConfig);
    end, False);
  CheckConfig('PinnedPublicKeys not 64 hex characters -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER,
        RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.PinnedPublicKeys := ['sha256/abc'];
      LAuthenticator := TIAM4DJWTAuthenticator.Create(LConfig);
    end, True);
{$ENDIF}
end;

procedure CheckAudienceRequired;
begin
  // Built-in validator: an empty audience is a configuration error, not a validation turned off
  CheckConfig('built-in validator, empty Audience -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LAuthenticator := TIAM4DJWTAuthenticator.Create(
        TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, '', ''));
    end, True);
  CheckConfig('built-in validator, blank Audience -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LAuthenticator := TIAM4DJWTAuthenticator.Create(
        TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, '  ', ''));
    end, True);
  CheckConfig('built-in validator, empty Audience, AudienceValidationEnabled False -> accepted',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, '', '');
      LConfig.AudienceValidationEnabled := False;
      LAuthenticator := TIAM4DJWTAuthenticator.Create(LConfig);
    end, False);
  CheckConfig('built-in validator: SetAudienceValidationEnabled(True) with empty Audience -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, '', '');
      LConfig.AudienceValidationEnabled := False;
      LAuthenticator := TIAM4DJWTAuthenticator.Create(LConfig);
      LAuthenticator.SetAudienceValidationEnabled(True);
    end, True);
  CheckConfig('TIAM4DJWTMiddleware, empty Audience -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LMiddleware: IMVCMiddleware;
    begin
      LMiddleware := TIAM4DJWTMiddleware.Create(RuntimeTestValidatorU.TEST_ISSUER, '', '');
    end, True);
  // A custom validator decides the audience itself: accepted, with a log line at startup
  CheckConfig('custom validator, empty Audience -> accepted',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create,
        TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, '', ''));
    end, False);
end;

procedure CheckRolesLoadOvertakenByInvalidate;
var
  LObj: TIAM4DRolesClaimsTransformer;
  LTransformer: IIAM4DClaimsTransformer;
  LUser: TMVCUser;
  LClaims: TJSONObject;
  LLoads: Integer;
  LInvalidateDuringLoad: Boolean;
begin
  // The roles changed while the loader was reading them: what it read may be the revoked roles,
  // and must not stay in the cache for the TTL
  LLoads := 0;
  LInvalidateDuringLoad := True;
  LObj := nil;
  LObj := TIAM4DRolesClaimsTransformer.Create(
    function(const ASubject: string; const AClaims: TJSONObject): TArray<string>
    begin
      Inc(LLoads);
      if LInvalidateDuringLoad then
        LObj.Invalidate(ASubject);
      Result := ['db-editor'];
    end, rmReplace, 300);
  LTransformer := LObj;
  LClaims := TJSONObject.Create;
  LUser := TMVCUser.Create;
  try
    LUser.CustomData := TMVCCustomData.Create;
    LUser.CustomData.Add('sub', 'u-gen');
    LUser.CustomData.Add('iss', RuntimeTestValidatorU.TEST_ISSUER);
    LTransformer.Transform(nil, LClaims, LUser);
    CheckTrue((LUser.Roles.Count = 1) and (LUser.Roles[0] = 'db-editor'), 'load overtaken by Invalidate: roles of the request applied',
      Format('%d roles', [LUser.Roles.Count]));
    CheckTrue(LObj.CacheCount = 0, 'load overtaken by Invalidate: nothing cached',
      Format('%d entries', [LObj.CacheCount]));
    LInvalidateDuringLoad := False;
    LTransformer.Transform(nil, LClaims, LUser);
    LTransformer.Transform(nil, LClaims, LUser);
    CheckTrue((LLoads = 2) and (LObj.CacheCount = 1), 'next load cached as usual',
      Format('%d loads, %d entries', [LLoads, LObj.CacheCount]));
  finally
    LUser.Free;
    LClaims.Free;
  end;
  LTransformer := nil;
end;

procedure CheckBundleRegisteredOnce;
var
  LEngine: TMVCEngine;
  LBundle: IMVCFilterBundle;
  LReason: string;
begin
  LReason := 'no exception';
  LBundle := IAM4DJWTBundle(TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, TestConfig));
  LEngine := TMVCEngine.Create(nil);
  try
    try
      LEngine.Use(LBundle);
      LEngine.Prefix('/twice').Use(LBundle);
    except
      on EMVCConfigException do
        LReason := '';
      on E: Exception do
        LReason := E.ClassName + ': ' + E.Message;
    end;
  finally
    LEngine.Free;
  end;
  Report('the same bundle on the engine and on a group -> EMVCConfigException', LReason);
end;

// Calls of the fake UserInfo endpoint since ABefore
procedure CheckUserInfoCalls(const AName: string; ABefore, AExpected: Integer);
begin
  CheckTrue(UserInfoCalls - ABefore = AExpected, AName,
    Format('%d UserInfo calls, expected %d', [UserInfoCalls - ABefore, AExpected]));
end;

// The last answer does not carry the body of the UserInfo response
procedure CheckNoUserInfoLeak(const AName: string);
begin
  CheckTrue(not GLastBody.Contains(UI_FISCAL_CODE) and not GLastWWWAuthenticate.Contains(UI_FISCAL_CODE),
    AName, 'the answer holds data of the UserInfo body');
end;

// Requests of the same new user that arrive together: one UserInfo call, the others wait for it
procedure CheckUserInfoSharedCall;
const
  REQUESTS = 6;
var
  LCalls, LHeldCalls: Integer;
  LAnswers: string;

  // The first request makes the call, which UserInfo holds (AMode, a held mode); the others arrive
  // while it is held, then it is released: the calls that reached UserInfo while it was held, and
  // the statuses of the answers
  // AOthersGroup: the route group of the requests after the first (of shareda)
  procedure RunTogether(const AName: string; AMode: Integer; out AHeldCalls: Integer; out AAnswers: string;
    const AOthersGroup: string = 'shareda');
  var
    LThreads: TArray<TThread>;
    LStatuses: TArray<Integer>;
    LStart, LArrivals, LWaited, I: Integer;

    function MakeRequest(AIndex: Integer): TThread;
    begin
      Result := TThread.CreateAnonymousThread(
        procedure
        var
          LClient: THTTPClient;
        begin
          LClient := THTTPClient.Create;
          try
            try
              LStatuses[AIndex] := LClient.Get(Format('http://%s:%d/min/user/%s/me',
                [GHost, GPort, IfThen(AIndex = 0, 'shareda', AOthersGroup)]), nil,
                [TNetHeader.Create('Authorization', 'Bearer ' + TEST_VALID_TOKEN)]).StatusCode;
            except
              LStatuses[AIndex] := -1;
            end;
          finally
            LClient.Free;
          end;
        end);
      Result.FreeOnTerminate := False;
    end;

  begin
    Check(AName + ': empty cache', '/min/user/shareda/clear', TEST_VALID_TOKEN, 200, ['cleared']);
    GUserInfoHeld.ResetEvent;
    GUserInfoRelease.ResetEvent;
    SetUserInfo(AMode);
    LStart := UserInfoCalls;
    LArrivals := TInterlocked.CompareExchange(GMeArrivals, 0, 0);
    SetLength(LStatuses, REQUESTS);
    SetLength(LThreads, REQUESTS);
    for I := 0 to REQUESTS - 1 do
      LThreads[I] := MakeRequest(I);
    try
      LThreads[0].Start;
      CheckTrue(GUserInfoHeld.WaitFor(HELD_USERINFO_MAX_MS) = wrSignaled, AName + ': UserInfo reached', '');
      for I := 1 to REQUESTS - 1 do
        LThreads[I].Start;
      // Every request in the action: a late one would find the call ended and make its own
      LWaited := 0;
      while (TInterlocked.CompareExchange(GMeArrivals, 0, 0) - LArrivals < REQUESTS) and
        (LWaited < HELD_USERINFO_MAX_MS) do
      begin
        Sleep(20);
        Inc(LWaited, 20);
      end;
      CheckTrue(TInterlocked.CompareExchange(GMeArrivals, 0, 0) - LArrivals = REQUESTS,
        AName + ': every request arrived while the call was held',
        IntToStr(TInterlocked.CompareExchange(GMeArrivals, 0, 0) - LArrivals));
      // The time for the other requests to reach UserInfo, if they were to call it
      LWaited := 0;
      while (UserInfoCalls - LStart < REQUESTS) and (LWaited < HELD_USERINFO_SETTLE_MS) do
      begin
        Sleep(20);
        Inc(LWaited, 20);
      end;
      AHeldCalls := UserInfoCalls - LStart;
    finally
      GUserInfoRelease.SetEvent;
      for I := 0 to REQUESTS - 1 do
      begin
        LThreads[I].WaitFor;
        LThreads[I].Free;
      end;
      SetUserInfo(UI_OK);
    end;
    AAnswers := '';
    for I := 0 to REQUESTS - 1 do
      AAnswers := AAnswers + IntToStr(LStatuses[I]) + ' ';
  end;

begin
  LCalls := UserInfoCalls;
  RunTogether('shared call', UI_OK_HELD, LHeldCalls, LAnswers);
  CheckTrue(LHeldCalls = 1, 'shared call: one UserInfo call while it is in progress', IntToStr(LHeldCalls));
  CheckTrue(LAnswers = '200 200 200 200 200 200 ', 'shared call: every request answered 200', LAnswers);
  CheckUserInfoCalls('shared call: one UserInfo call for all of them', LCalls, 1);

  // The identity provider failed: the others fail with it, no call of their own
  LCalls := UserInfoCalls;
  RunTogether('shared call, 503', UI_UNAVAILABLE_HELD, LHeldCalls, LAnswers);
  CheckTrue(LAnswers = '503 503 503 503 503 503 ', 'shared call, 503: every request answered 503', LAnswers);
  CheckUserInfoCalls('shared call, 503: one UserInfo call for all of them', LCalls, 1);
  // Same cache, other HTTP timeout: the failure of another configuration is not theirs, they call
  LCalls := UserInfoCalls;
  RunTogether('shared call, 503, another configuration', UI_UNAVAILABLE_HELD_ONCE, LHeldCalls, LAnswers, 'sharedc');
  CheckTrue(LHeldCalls = 1, 'shared call, 503, another configuration: one UserInfo call while it is in progress',
    IntToStr(LHeldCalls));
  CheckTrue(LAnswers = '503 200 200 200 200 200 ', 'shared call, 503, another configuration: the others answered 200',
    LAnswers);
  // After the 503 the others load again: the first to arrive calls, the ones arriving while it is in
  // progress share its success. From 1 to REQUESTS - 1 calls besides the failed one, as the timing goes
  LHeldCalls := UserInfoCalls - LCalls;
  CheckTrue((LHeldCalls >= 2) and (LHeldCalls <= REQUESTS),
    'shared call, 503, another configuration: then UserInfo called again, at most once per request',
    Format('%d UserInfo calls, expected 2 to %d', [LHeldCalls, REQUESTS]));
  // The token was refused: it says nothing of the tokens of the others, each makes its own call
  LCalls := UserInfoCalls;
  RunTogether('shared call, 401', UI_UNAUTHORIZED_HELD, LHeldCalls, LAnswers);
  CheckTrue(LHeldCalls = 1, 'shared call, 401: one UserInfo call while it is in progress', IntToStr(LHeldCalls));
  CheckTrue(LAnswers = '401 401 401 401 401 401 ', 'shared call, 401: every request answered 401', LAnswers);
  CheckUserInfoCalls('shared call, 401: then one UserInfo call per request', LCalls, REQUESTS);
  // Another 4xx answers 503 too, but it may be about the token: each makes its own call
  LCalls := UserInfoCalls;
  RunTogether('shared call, 404', UI_NOT_FOUND_HELD, LHeldCalls, LAnswers);
  CheckTrue(LHeldCalls = 1, 'shared call, 404: one UserInfo call while it is in progress', IntToStr(LHeldCalls));
  CheckTrue(LAnswers = '503 503 503 503 503 503 ', 'shared call, 404: every request answered 503', LAnswers);
  CheckUserInfoCalls('shared call, 404: then one UserInfo call per request', LCalls, REQUESTS);

  // After a failure nothing is left in progress: the next request makes a call
  Check('shared call, failure: empty cache', '/min/user/shareda/clear', TEST_VALID_TOKEN, 200, ['cleared']);
  SetUserInfo(UI_UNAVAILABLE);
  CheckRequest('shared call, failure: 503', 'GET', '/min/user/shareda/me', 'Bearer ' + TEST_VALID_TOKEN, 503, []);
  SetUserInfo(UI_OK);
  LCalls := UserInfoCalls;
  Check('shared call, failure: the next request loads', '/min/user/shareda/me', TEST_VALID_TOKEN, 200, ['sub=u-123 ']);
  CheckUserInfoCalls('shared call, failure: nothing left in progress', LCalls, 1);
end;

procedure RunUserChecks;
var
  LCalls, LStatus: Integer;
  LLevel: TLogType;
  LLogMessage, LBody, LWWWAuthenticate, LRetryAfter: string;
begin
  Writeln('Context.IAMUser');
  SetUserInfo(UI_OK);
  LCalls := UserInfoCalls;
  // Main authenticator: default token only, never the network
  Check('token only: user from the access token', '/api/ctrl/me', TEST_VALID_TOKEN, 200,
    ['sub=u-123 ', 'iss=' + RuntimeTestValidatorU.TEST_ISSUER + ' ', 'source=2 ', 'username=mario ',
     'email=mario@example.com ', 'given=- ', 'authTime=' + IntToStr(TEST_AUTH_TIME) + ' ']);
  // Roles of LoggedUser, after the claims transformer
  CheckTrue(GLastBody.Contains('admin') and GLastBody.Contains('api-reader') and GLastBody.Contains('db-auditor'),
    'token only: roles of LoggedUser (claims transformer included)', GLastBody);
  // Custom claims: dynamic attributes; protocol claims (azp, scope, realm_access) are not
  CheckTrue(GLastBody.Contains('oid:object-42;') and GLastBody.Contains('https://app.example.com/tenant:acme;') and
    GLastBody.Contains('https://app.example.com/level:7;') and GLastBody.Contains('groups:[\"/staff\"];') { JSON-escaped in the body } and
    not GLastBody.Contains('azp:') and not GLastBody.Contains('scope:') and not GLastBody.Contains('realm_access:'),
    'token only: custom claims as attributes, protocol claims left out', GLastBody);
  CheckTrue(GLastBody.Contains('logged=mario '), 'token only: LoggedUser.UserName is preferred_username', GLastBody);
  Check('no token: 401 (IAMUser not reached)', '/api/ctrl/me', '', 401, ['unauthorized'], chCredentialsMissing);
  Check('public action without token: IAMUser nil', '/api/ctrl/public', '', 200, ['public ok']);
  CheckUserInfoCalls('token only, token with the username: no UserInfo call', LCalls, 0);

  Writeln('LoggedUser.UserName: the username, never the e-mail or the subject');
  Check('public action, token without the username: no UserInfo call, UserName empty', '/api/ctrl/public',
    TEST_NO_PROFILE_TOKEN, 200, ['authenticated=True ', 'user= ', 'sub=u-123 ']);
  CheckUserInfoCalls('public action: no UserInfo call', LCalls, 0);

  // Nothing is cached yet for this token, and a failed call is not cached: each request below
  // of a protected action calls UserInfo
  Writeln('Token without the username: UserInfo that does not give the user');
  SetUserInfo(UI_UNAUTHORIZED);
  CheckRequest('session ended -> 401 invalid_token', 'GET', '/api/ctrl/protected',
    'Bearer ' + TEST_NO_PROFILE_TOKEN, 401, ['The session has ended'], chInvalidToken, 'The session has ended');
  CheckAuthAnswer('session ended: 401 answer is application/json', 401, 'unauthorized');
  CheckTrue(GLastUserInfoAuthorization = 'Bearer ' + TEST_NO_PROFILE_TOKEN, 'UserInfo called with the bearer of the request',
    GLastUserInfoAuthorization);
  // The token is validated offline: with its username it needs no UserInfo
  Check('session ended: a token with the username still passes', '/api/ctrl/protected', TEST_VALID_TOKEN, 200,
    ['protected user=mario']);
  CheckUserInfoCalls('session ended: one UserInfo call, none for the token with the username', LCalls, 1);

  SetUserInfo(UI_UNAVAILABLE);
  CheckRequest('identity provider down -> 503 with Retry-After', 'GET', '/api/ctrl/protected',
    'Bearer ' + TEST_NO_PROFILE_TOKEN, 503, ['temporarily_unavailable'], chNone, '', True);
  CheckAuthAnswer('identity provider down: 503 answer is application/json', 503, 'temporarily_unavailable');
  CheckNoUserInfoLeak('identity provider down: no UserInfo body in the answer');
  LStatus := DoRequest('GET', '/api/ctrl/protected', 'Bearer ' + TEST_NO_PROFILE_TOKEN, LBody, LWWWAuthenticate,
    LRetryAfter);
  CheckTrue((LStatus = 503) and (LRetryAfter = '7'), 'identity provider down: Retry-After of UserInfo',
    Format('%d, "%s"', [LStatus, LRetryAfter]));
  // The value of the server is capped: a client must not be told to come back in 68 years
  SetUserInfo(UI_UNAVAILABLE_LONG);
  LStatus := DoRequest('GET', '/api/ctrl/protected', 'Bearer ' + TEST_NO_PROFILE_TOKEN, LBody, LWWWAuthenticate,
    LRetryAfter);
  CheckTrue((LStatus = 503) and (LRetryAfter = IntToStr(IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS)),
    'UserInfo Retry-After past MaxInt -> 503 with Retry-After 30', Format('%d, "%s"', [LStatus, LRetryAfter]));

  SetUserInfo(UI_OTHER_SUB);
  CheckRequest('UserInfo of another subject -> 401', 'GET', '/api/ctrl/protected',
    'Bearer ' + TEST_NO_PROFILE_TOKEN, 401, ['unauthorized'], chInvalidToken);
  CheckNoUserInfoLeak('another subject: no UserInfo body in the answer');

  SetUserInfo(UI_FORBIDDEN);
  CheckRequest('UserInfo refuses the token -> 403 insufficient_scope', 'GET', '/api/ctrl/protected',
    'Bearer ' + TEST_NO_PROFILE_TOKEN, 403, ['forbidden'], chInsufficientScope);

  // Not a matter of the caller: rate limiting and the other 4xx are 503, never 403
  SetUserInfo(UI_RATE_LIMITED);
  CheckRequest('UserInfo 429 -> 503 with Retry-After', 'GET', '/api/ctrl/protected',
    'Bearer ' + TEST_NO_PROFILE_TOKEN, 503, ['temporarily_unavailable'], chNone, '', True);
  SetUserInfo(UI_NOT_FOUND);
  CheckRequest('UserInfo 404 -> 503 temporarily_unavailable', 'GET', '/api/ctrl/protected',
    'Bearer ' + TEST_NO_PROFILE_TOKEN, 503, ['temporarily_unavailable'], chNone);
  CheckLog('UserInfo 404: logged as error with its status', 'User info failed: 404', TLogType.Error);
  SetUserInfo(UI_NON_AUTHORITATIVE);
  CheckRequest('UserInfo 203 -> 503', 'GET', '/api/ctrl/protected',
    'Bearer ' + TEST_NO_PROFILE_TOKEN, 503, ['temporarily_unavailable'], chNone);
  CheckNoUserInfoLeak('UserInfo 203: no UserInfo body in the answer');
  CheckLog('UserInfo 203: logged with the status only', 'unexpected status 203', TLogType.Error);
  CheckTrue(not GLogCapture.Find(UI_FISCAL_CODE, LLevel, LLogMessage), 'UserInfo 203: no UserInfo body in the log',
    LLogMessage);
  Check('no token: 401 before any UserInfo call', '/api/ctrl/protected', '', 401, ['unauthorized'], chCredentialsMissing);
  CheckUserInfoCalls('nine failed calls, none cached', LCalls, 9);

  SetUserInfo(UI_OK);
  LCalls := UserInfoCalls;
  Check('token only, token without the username: username from UserInfo', '/api/ctrl/me', TEST_NO_PROFILE_TOKEN, 200,
    ['sub=u-123 ', 'source=1 ', 'username=mario.ui ', 'logged=mario.ui ', 'roles=user']);
  CheckUserInfoCalls('token without the username: one UserInfo call, also in ulmTokenOnly', LCalls, 1);
  Check('token without the username, again: from the cache', '/api/ctrl/protected', TEST_NO_PROFILE_TOKEN, 200,
    ['logged=mario.ui ']);
  CheckUserInfoCalls('token without the username, again: no UserInfo call', LCalls, 1);
  // The username is required on a protected route: a claim map that disables it refuses every token
  CheckRequest('username disabled in the claim map -> 403 insufficient_scope', 'GET', '/min/user/nousername/hello',
    'Bearer ' + TEST_PERSON_TOKEN, 403, [], chInsufficientScope);
  CheckUserInfoCalls('username disabled in the claim map: no UserInfo call', LCalls, 1);
  // The way of a token without a username (machine-to-machine): UserName set by a claims transformer
  Check('token without the username, UserName set by a claims transformer -> 200', '/min/user/servicename/hello',
    TEST_NO_PROFILE_TOKEN, 200, ['servicename user=service-u-123 ']);
  CheckUserInfoCalls('UserName set by a claims transformer: no UserInfo call', LCalls, 1);
  Check('token with the e-mail and without the username: UserName is not the e-mail', '/api/ctrl/protected',
    TEST_EMAIL_ONLY_TOKEN, 200, ['logged=mario.ui ']);

  // UsernameFallbackToSubject: the subject, then azp; IAMUser.Username stays absent
  LCalls := UserInfoCalls;
  Check('fallback option: token without the username -> UserName is sub: and the subject', '/min/user/fallback/me',
    TEST_NO_PROFILE_TOKEN, 200, ['logged=sub:u-123 ', 'username=- ', 'source=2 ', 'sub=u-123 ']);
  Check('fallback option: the username of the token wins', '/min/user/fallback/hello', TEST_VALID_TOKEN, 200,
    ['fallback user=mario ']);
  // Bundle mode: the engine-wide bundle (no fallback) answers the token without sub first
  if not GBundleMode then
    Check('fallback option: no sub and no username -> UserName is client: and the azp', '/min/user/fallback/hello',
      TEST_SERVICE_TOKEN, 200, ['fallback user=client:svc-client ']);
  CheckUserInfoCalls('fallback option: no UserInfo call', LCalls, 0);

  // No Issuer and no UserInfoEndpoint: the user from the token, nothing to call
  LCalls := UserInfoCalls;
  Check('no UserInfo endpoint known: the user from the token', '/min/user/noendpoint/me', TEST_VALID_TOKEN, 200,
    ['noendpoint me ', 'sub=u-123 ', 'source=2 ']);
  CheckUserInfoCalls('no UserInfo endpoint known: no UserInfo call', LCalls, 0);
  // The discovery has no userinfo_endpoint: no retry fixes it, 500 and not 503 with Retry-After
  LCalls := TInterlocked.CompareExchange(GNoUserInfoDiscoveryCalls, 0, 0);
  // Token without the username: the filter reads the user
  CheckRequest('discovery without userinfo_endpoint -> 500 server_error', 'GET', '/min/user/nouserinfo/me',
    'Bearer ' + TEST_NO_PROFILE_TOKEN, 500, ['server_error']);
  // Token with it: the action reads Context.IAMUser, before a new discovery
  CheckRequest('discovery without userinfo_endpoint, Context.IAMUser -> 500', 'GET', '/min/user/nouserinfo/me',
    'Bearer ' + TEST_VALID_TOKEN, 500, ['User information not available: server configuration']);
  CheckTrue(TInterlocked.CompareExchange(GNoUserInfoDiscoveryCalls, 0, 0) - LCalls = 1,
    'discovery without userinfo_endpoint: one discovery',
    IntToStr(TInterlocked.CompareExchange(GNoUserInfoDiscoveryCalls, 0, 0) - LCalls));

  Writeln('Context.IAMUser, Auto with cache');
  Check('reset the cache', '/min/user/auto/invalidate', TEST_NO_PROFILE_TOKEN, 200, ['invalidated count=0 ']);
  LCalls := UserInfoCalls;
  Check('Auto, token with username, given and family name: from the token', '/min/user/auto/me',
    TEST_PERSON_TOKEN, 200, ['source=2 ', 'username=mario ', 'given=Maria ', 'family=Bianchi ']);
  CheckUserInfoCalls('Auto, token with the required data: no UserInfo call', LCalls, 0);
  Check('Auto, token without data of the person: from UserInfo', '/min/user/auto/me', TEST_NO_PROFILE_TOKEN, 200,
    ['sub=u-123 ', 'source=1 ', 'given=Mario ', 'family=Rossi ', 'email=mario@ui.example ', 'locale=it-IT ',
     'roles=user ', 'fiscal_code:' + UI_FISCAL_CODE + ';']);
  CheckTrue(GLastUserInfoAuthorization = 'Bearer ' + TEST_NO_PROFILE_TOKEN, 'Auto: UserInfo called with the bearer of the request',
    GLastUserInfoAuthorization);
  Check('Auto, again: from the cache', '/min/user/auto/me', TEST_NO_PROFILE_TOKEN, 200, ['source=1 ', 'given=Mario ']);
  CheckUserInfoCalls('Auto: one UserInfo call within the TTL', LCalls, 1);
  SetUserInfo(UI_UNAUTHORIZED);
  Check('Auto, session ended at the identity provider: cache still used', '/min/user/auto/me', TEST_NO_PROFILE_TOKEN, 200,
    ['given=Mario ']);
  CheckUserInfoCalls('Auto, cached: no UserInfo call', LCalls, 1);
  Check('Invalidate drops the cached user', '/min/user/auto/invalidate', TEST_NO_PROFILE_TOKEN, 200,
    ['invalidated count=0 ']);
  SetUserInfo(UI_UNAVAILABLE);
  CheckRequest('Auto, not cached, identity provider down -> 503 with Retry-After', 'GET', '/min/user/auto/me',
    'Bearer ' + TEST_NO_PROFILE_TOKEN, 503, [], chNone, '', True);
  CheckNoUserInfoLeak('Auto, identity provider down: no UserInfo body in the answer');
  CheckUserInfoCalls('Auto, after Invalidate: UserInfo called again', LCalls, 2);
  SetUserInfo(UI_OK);
  // Username without given and family name: one call, UserInfo merged over the access token
  Check('Auto, token without given and family name: UserInfo merged over the token', '/min/user/auto/me',
    TEST_VALID_TOKEN, 200, ['source=1 ', 'username=mario.ui ', 'given=Mario ', 'family=Rossi ', 'oid:object-42;',
    'fiscal_code:' + UI_FISCAL_CODE + ';']);
  CheckUserInfoCalls('Auto, token without given and family name: one UserInfo call', LCalls, 3);

  Writeln('Context.IAMUser, AlwaysUserInfo without cache');
  LCalls := UserInfoCalls;
  Check('AlwaysUserInfo: from UserInfo even with data in the token', '/min/user/always/me', TEST_PERSON_TOKEN, 200,
    ['source=1 ', 'username=mario.ui ', 'given=Mario ', 'oid:object-42;']);
  Check('AlwaysUserInfo, TTL 0: called again', '/min/user/always/me', TEST_VALID_TOKEN, 200, ['source=1 ']);
  CheckUserInfoCalls('AlwaysUserInfo, TTL 0: one call per request', LCalls, 2);
  Check('IAMUser read twice in a request', '/min/user/always/twice', TEST_VALID_TOKEN, 200,
    ['first sub=u-123 ', 'second sub=u-123 ']);
  CheckUserInfoCalls('IAMUser read twice: loaded once per request', LCalls, 3);
  SetUserInfo(UI_OTHER_SUB);
  CheckRequest('AlwaysUserInfo, UserInfo of another subject -> 401', 'GET', '/min/user/always/me',
    'Bearer ' + TEST_VALID_TOKEN, 401, [], chInvalidToken);
  CheckNoUserInfoLeak('another subject: no UserInfo body in the answer');
  // A realm whose UserInfo has no username either (a mapper missing): 403, nothing of UserInfo sent
  SetUserInfo(UI_NO_USERNAME);
  CheckRequest('token and UserInfo without the username -> 403 insufficient_scope', 'GET', '/min/user/always/me',
    'Bearer ' + TEST_NO_PROFILE_TOKEN, 403, [], chInsufficientScope);
  CheckNoUserInfoLeak('username missing: no UserInfo body in the answer');
  CheckLog('username missing: warning with the claim name', 'claim "preferred_username"', TLogType.Warning);
  CheckRequest('token with the username, UserInfo without it -> 200 (UserName from the token)', 'GET',
    '/min/user/always/me', 'Bearer ' + TEST_PERSON_TOKEN, 200, ['username=mario ']);
  SetUserInfo(UI_OK);

  Writeln('Context.IAMUser, cache keyed by the Sub of the user (SubjectClaimName oid)');
  LCalls := UserInfoCalls;
  Check('oid: Sub of SubjectClaimName, from UserInfo', '/min/user/oid/me', TEST_VALID_TOKEN, 200,
    ['sub=object-42 ', 'source=1 ']);
  Check('oid: again, from the cache', '/min/user/oid/me', TEST_VALID_TOKEN, 200, ['sub=object-42 ']);
  CheckUserInfoCalls('oid: one UserInfo call within the TTL', LCalls, 1);
  Check('oid: Invalidate(IAMUser.Issuer, IAMUser.Sub) drops the entry', '/min/user/oid/invalidate', TEST_VALID_TOKEN, 200,
    ['invalidated count=0 ']);
  Check('oid: after Invalidate, from UserInfo', '/min/user/oid/me', TEST_VALID_TOKEN, 200, ['sub=object-42 ']);
  CheckUserInfoCalls('oid: UserInfo called again after Invalidate', LCalls, 2);
  // Same oid, no sub: the cached entry (read with sub u-123) is not used, and UserInfo is not called
  CheckRequest('oid: token without sub -> 401, UserInfo not called', 'GET', '/min/user/oid/me',
    'Bearer ' + TEST_NO_SUB_TOKEN, 401, [], chInvalidToken);
  CheckUserInfoCalls('oid: token without sub: no UserInfo call', LCalls, 2);

  Writeln('Context.IAMUser, one cache for the authenticators of the same configuration');
  Check('shared: empty cache', '/min/user/shareda/clear', TEST_VALID_TOKEN, 200, ['cleared']);
  LCalls := UserInfoCalls;
  Check('shared: first authenticator loads', '/min/user/shareda/me', TEST_VALID_TOKEN, 200, ['sub=u-123 ', 'source=1 ']);
  Check('shared: second authenticator served by the same cache', '/min/user/sharedb/me', TEST_VALID_TOKEN, 200,
    ['sub=u-123 ', 'source=1 ']);
  CheckUserInfoCalls('shared: one UserInfo call for both', LCalls, 1);
  Check('shared: Invalidate through the second authenticator', '/min/user/sharedb/invalidate', TEST_VALID_TOKEN, 200,
    ['invalidated count=0 ']);
  Check('shared: the first one sees the Invalidate', '/min/user/shareda/count', TEST_VALID_TOKEN, 200, ['count=0 ']);
  Check('shared: the first one loads again', '/min/user/shareda/me', TEST_VALID_TOKEN, 200, ['sub=u-123 ']);
  CheckUserInfoCalls('shared: UserInfo called again after Invalidate', LCalls, 2);
  CheckUserInfoSharedCall;

  // An Invalidate during the call: the answer, maybe stale, serves the request but is not cached
  Check('overtaken: empty cache', '/min/user/shareda/clear', TEST_VALID_TOKEN, 200, ['cleared']);
  SetUserInfo(UI_OK_INVALIDATING);
  LCalls := UserInfoCalls;
  Check('overtaken: the request gets its user', '/min/user/shareda/me', TEST_VALID_TOKEN, 200, ['sub=u-123 ', 'source=1 ']);
  Check('overtaken: nothing cached', '/min/user/shareda/count', TEST_VALID_TOKEN, 200, ['count=0 ']);
  SetUserInfo(UI_OK);
  Check('overtaken: the next request loads', '/min/user/shareda/me', TEST_VALID_TOKEN, 200, ['sub=u-123 ']);
  Check('overtaken: the next load is cached', '/min/user/shareda/me', TEST_VALID_TOKEN, 200, ['sub=u-123 ']);
  CheckUserInfoCalls('overtaken: two calls, the second load cached', LCalls, 2);

  // UserInfo answers with the claims of the client and scopes of the token: one entry for each
  Writeln('Context.IAMUser, cache per client and scopes');
  Check('variants: empty cache', '/min/user/shareda/clear', TEST_VALID_TOKEN, 200, ['cleared']);
  LCalls := UserInfoCalls;
  Check('variants: first client, from UserInfo', '/min/user/shareda/me', TEST_VALID_TOKEN, 200,
    ['sub=u-123 ', 'source=1 ', 'fiscal_code:' + UI_FISCAL_CODE + ';']);
  Check('variants: same user, another client', '/min/user/shareda/me', TEST_OTHER_CLIENT_TOKEN, 200,
    ['sub=u-123 ', 'source=1 ', 'given=Mario ']);
  CheckTrue(not GLastBody.Contains(UI_FISCAL_CODE), 'variants: another client never gets the claims read for the first',
    GLastBody);
  CheckUserInfoCalls('variants: one UserInfo call per client', LCalls, 2);
  Check('variants: same client, scopes in another order', '/min/user/shareda/me', TEST_REORDERED_SCOPES_TOKEN, 200,
    ['sub=u-123 ', 'fiscal_code:' + UI_FISCAL_CODE + ';']);
  CheckUserInfoCalls('variants: scope order and duplicates do not matter', LCalls, 2);
  Check('variants: two entries', '/min/user/shareda/count', TEST_VALID_TOKEN, 200, ['count=2 ']);
  Check('variants: Invalidate(Issuer, Sub) drops every client', '/min/user/shareda/invalidate', TEST_VALID_TOKEN, 200,
    ['invalidated count=0 ']);
  Check('variants: first client again', '/min/user/shareda/me', TEST_VALID_TOKEN, 200, ['sub=u-123 ']);
  Check('variants: other client again', '/min/user/shareda/me', TEST_OTHER_CLIENT_TOKEN, 200, ['sub=u-123 ']);
  CheckUserInfoCalls('variants: both loaded again after Invalidate', LCalls, 4);
  Check('variants: Invalidate(Sub) drops every client', '/min/user/shareda/invalidatesub', TEST_VALID_TOKEN, 200,
    ['invalidated count=0 ']);
end;

procedure RunChecks;
var
  LCalls: Integer;
  LLogLevel: TLogType;
  LLogMessage: string;
  LPayload: TJSONObject;
begin
  Writeln('Configuration');
  // First: nothing has called it yet
  CheckComparerSingleton;
  CheckConfig('empty Issuer -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LMiddleware: IMVCMiddleware;
    begin
      LMiddleware := TIAM4DJWTMiddleware.Create('', RuntimeTestValidatorU.TEST_AUDIENCE, '');
    end, True);
  CheckConfig('Issuer "/" -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LAuthenticator := TIAM4DJWTAuthenticator.Create(
        TIAM4DJWTMiddlewareConfig.Create('/', RuntimeTestValidatorU.TEST_AUDIENCE, ''));
    end, True);
  CheckConfig('custom validator without Issuer -> accepted',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create,
        TIAM4DJWTMiddlewareConfig.Create('', RuntimeTestValidatorU.TEST_AUDIENCE, ''));
    end, False);
  CheckExpectedAzp;
  CheckConfigDefaults;
  CheckCertificateSettings;
  CheckSharedSSLValidator;
  CheckAudienceRequired;
  CheckConfig('https Issuer, User.UserInfoEndpoint plain HTTP -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.User.UserInfoEndpoint := 'http://idp.internal:8080/userinfo';
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
    end, True);
  CheckConfig('https Issuer, User.UserInfoEndpoint plain HTTP, User.AllowInsecureHTTP -> accepted',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.User.UserInfoEndpoint := 'http://idp.internal:8080/userinfo';
      LConfig.User.AllowInsecureHTTP := True;
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
    end, False);
  // A custom validator needs no Issuer: the endpoint alone does not say the tokens may travel in clear
  CheckConfig('custom validator without Issuer, User.UserInfoEndpoint plain HTTP -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create('', RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.User.UserInfoEndpoint := 'http://idp.internal:8080/userinfo';
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
    end, True);
  CheckConfig('custom validator without Issuer, User.UserInfoEndpoint plain HTTP, User.AllowInsecureHTTP -> accepted',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create('', RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.User.UserInfoEndpoint := 'http://idp.internal:8080/userinfo';
      LConfig.User.AllowInsecureHTTP := True;
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
    end, False);
  CheckLog('User.AllowInsecureHTTP: warning at startup', 'User.AllowInsecureHTTP: the access tokens travel in clear text',
    TLogType.Warning);
  // With a custom validator svmAllowSelfSigned still reaches the UserInfo endpoint
  GLogCapture.Mark;
  CheckConfig('custom validator, svmAllowSelfSigned -> accepted',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.SSLValidationMode := svmAllowSelfSigned;
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
    end, False);
  CheckLog('custom validator, svmAllowSelfSigned: warning at startup', 'the UserInfo endpoint accepts any certificate',
    TLogType.Warning);
  // Issuer '/' and no endpoint: no UserInfo client (the issuer is trimmed of '/'), no warning
  GLogCapture.Mark;
  CheckConfig('custom validator, svmAllowSelfSigned, Issuer ''/'' -> accepted',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create('/', RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.SSLValidationMode := svmAllowSelfSigned;
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
    end, False);
  // LoggerPro writes asynchronously but in order: a warning of the constructor comes before this marker
  LogI('Runtime test: Issuer ''/'' configured');
  CheckTrue(WaitForLog('Runtime test: Issuer ''/'' configured', LLogLevel, LLogMessage) and
    not GLogCapture.Find('the UserInfo endpoint accepts any certificate', LLogLevel, LLogMessage),
    'custom validator, svmAllowSelfSigned, no UserInfo client: no warning', LLogMessage);
  CheckConfig('https Issuer, User.UserInfoEndpoint plain HTTP to the loopback -> accepted',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.User.UserInfoEndpoint := 'http://127.0.0.1:8080/userinfo';
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
    end, False);
  CheckConfig('no Issuer, no User.UserInfoEndpoint, User.LoadMode ulmAuto -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create('', RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.User.LoadMode := ulmAuto;
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
    end, True);
  CheckConfig('no Issuer, User.UserInfoEndpoint given, User.LoadMode ulmAuto -> accepted',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create('', RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.User.LoadMode := ulmAuto;
      LConfig.User.UserInfoEndpoint := UserInfoEndpoint;
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
    end, False);
  CheckConfig('empty TokenHeaderName -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LConfig: TIAM4DJWTMiddlewareConfig;
      LAuthenticator: IIAM4DJWTAuthenticator;
    begin
      LConfig := TIAM4DJWTMiddlewareConfig.Create(RuntimeTestValidatorU.TEST_ISSUER, RuntimeTestValidatorU.TEST_AUDIENCE, '');
      LConfig.TokenHeaderName := '';
      LAuthenticator := TIAM4DJWTAuthenticator.Create(TRuntimeTestValidator.Create, LConfig);
    end, True);
  CheckConfig('IAM4DJWTBundle without authenticator -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
      LBundle: IMVCFilterBundle;
    begin
      LAuthenticator := nil;
      LBundle := IAM4DJWTBundle(LAuthenticator);
    end, True);
  CheckConfig('IAM4DJWTEndpointFilter without authenticator -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LAuthenticator: IIAM4DJWTAuthenticator;
      LFilter: TMVCEndpointFilter;
    begin
      LAuthenticator := nil;
      LFilter := IAM4DJWTEndpointFilter(LAuthenticator);
    end, True);
  CheckBundleRegisteredOnce;

  if GBundleMode then
    Writeln('Controllers (IAM4DJWTBundle)')
  else
    Writeln('Controllers (TIAM4DJWTMiddleware)');
  Check('no token -> 401, challenge without error (RFC 6750 3.1)', '/api/ctrl/protected', '', 401, ['unauthorized'],
    chCredentialsMissing);
  CheckAuthAnswer('401 answer is application/json {error,message,status}', 401, 'unauthorized');
  Check('invalid token -> 401 invalid_token', '/api/ctrl/protected', 'bad', 401, ['unauthorized'], chInvalidToken);
  CheckAuthAnswer('invalid token: answer is application/json', 401, 'unauthorized');
  Check('[MVCProduces(text/plain)] action, no token -> 401 with challenge', '/api/ctrl/plain', '', 401, ['unauthorized'],
    chCredentialsMissing);
  CheckAuthAnswer('[MVCProduces(text/plain)] action: 401 answer is application/json, not text/plain', 401,
    'unauthorized');
  Check('[MVCProduces(text/plain)] action, valid token -> 200', '/api/ctrl/plain', TEST_VALID_TOKEN, 200, ['plain ok']);
  CheckTrue(GLastContentType.StartsWith('text/plain'), '[MVCProduces(text/plain)] action: 200 answer is text/plain',
    Format('Content-Type "%s"', [GLastContentType]));
  CheckRequest('Basic credentials -> 401, challenge without error', 'GET', '/api/ctrl/protected',
    'Basic dXNlcjpwYXNz', 401, ['unauthorized'], chCredentialsMissing);
  CheckRequest('lowercase "bearer" scheme -> 200', 'GET', '/api/ctrl/protected', 'bearer ' + TEST_VALID_TOKEN, 200,
    ['user=mario']);
  CheckRequest('uppercase "BEARER" scheme -> 200', 'GET', '/api/ctrl/protected', 'BEARER ' + TEST_VALID_TOKEN, 200,
    ['user=mario']);
  Check('valid token -> 200, claims and LoggedUser populated', '/api/ctrl/protected', TEST_VALID_TOKEN, 200,
    ['user=mario', 'logged=mario', 'admin=True', 'group=True'], chNone);
  Check('LoggedUser.Roles: client roles of the audience only', '/api/ctrl/protected', TEST_VALID_TOKEN, 200,
    ['apiRole=True', 'otherClientRole=False']);
  Check('CustomData sub: the sub claim by default', '/api/ctrl/protected', TEST_VALID_TOKEN, 200, [' sub=u-123 ']);
  Check('CustomData auth_time: ISO 8601 UTC', '/api/ctrl/protected', TEST_VALID_TOKEN, 200,
    ['authTime=2026-01-01T00:00:00.000Z']);
  Check('LoggedSince from iat (UTC)', '/api/ctrl/protected', TEST_VALID_TOKEN, 200, ['loggedSinceUtc=True']);
  Check('LoggedSince without iat: current UTC time', '/api/ctrl/protected', TEST_VALID_TOKEN_NO_IAT, 200,
    ['loggedSinceUtc=True']);
  Check('Context.Data: only the keys the library reads (no claims JSON or cache nobody reads)', '/api/ctrl/protected',
    TEST_VALID_TOKEN, 200, [' dataKeys=JWT_Auth_Status,JWT_Claims_JSON,JWT_Realm,JWT_Token,__IAM4D_AUTHENTICATED_BY__ ']);
  Check('[IAM4DPublic] action, no token -> 200', '/api/ctrl/public', '', 200, ['public ok authenticated=False']);
  // Overloads share the action name: one without the attribute keeps every overload protected
  Check('[IAM4DPublic] on one overload only: that overload, no token -> 401', '/api/ctrl/overload', '', 401,
    ['unauthorized'], chCredentialsMissing);
  Check('[IAM4DPublic] on one overload only: the other overload, no token -> 401', '/api/ctrl/overload/5', '', 401,
    ['unauthorized'], chCredentialsMissing);
  Check('[IAM4DPublic] on one overload only: valid token -> 200', '/api/ctrl/overload/5', TEST_VALID_TOKEN, 200,
    ['overload 5']);
  Check('[IAM4DPublic] on every overload: no token -> 200', '/api/ctrl/overloadpublic', '', 200,
    ['overloadpublic ok']);
  Check('[IAM4DPublic] on every overload: the other one, no token -> 200', '/api/ctrl/overloadpublic/7', '', 200,
    ['overloadpublic 7']);
  // Claim readers: names are keys, null is absent, any JSON type as text, NumericDate with a fraction
  Check('custom claim readers on every JSON type', '/min/secure/claimreaders', TEST_ODD_CLAIMS_TOKEN, 200,
    ['arr=[\"x\",\"y\"] ', 'nul=none ', 'nulFound=False ', 'dotted=flat ', 'dec=-1 ', 'istr=42 ', 'bigint=-1 ',
     'when=1700000000 ', 'born=-315619200 ', 'expSet=True ']);
  // scope and scp: a string or an array of strings, never the text of another type
  LPayload := TJSONObject.ParseJSONValue('{"scope":true,"scp":1}') as TJSONObject;
  try
    CheckTrue(Length(TIAM4DJWTClaims.ParseFromPayload(LPayload).Scopes) = 0,
      'Context.JWT: a scope claim that is not a string gives no scope', '');
  finally
    LPayload.Free;
  end;
  // Its attribute cannot be read: protected, never public by mistake, and the reason is logged
  Check('[IAM4DPublic] controller declared in the implementation section, no token -> 401', '/api/hidden/public',
    '', 401, ['unauthorized'], chCredentialsMissing);
  CheckLog('[IAM4DPublic] not readable: warning', 'not declared in the interface section', TLogType.Warning);
  Check('controller declared in the implementation section, valid token -> 200', '/api/hidden/public',
    TEST_VALID_TOKEN, 200, ['hidden public ok']);
  Check('[IAM4DPublic] action, invalid token -> 200 anonymous', '/api/ctrl/public', 'bad', 200,
    ['public ok authenticated=False']);
  Check('[IAM4DPublic] action, valid token -> claims available', '/api/ctrl/public', TEST_VALID_TOKEN, 200,
    ['public ok authenticated=True', ' user=mario ', ' sub=u-123 ']);
  // A valid token whose application roles cannot be loaded does not authenticate the request
  Check('claims transformer raising -> protected action 503', '/api/ctrl/protected', TEST_ROLES_DOWN_TOKEN, 503,
    ['temporarily_unavailable'], chNone);
  CheckAuthAnswer('claims transformer raising: 503 answer is application/json', 503, 'temporarily_unavailable');
  Check('claims transformer raising, [IAM4DPublic] action -> anonymous, LoggedUser and CustomData empty',
    '/api/ctrl/public', TEST_ROLES_DOWN_TOKEN, 200,
    ['authenticated=False', ' user= ', ' customData=0 ', ' sub= ']);
  Check('RequireAuthentication, no token -> 401 with challenge', '/api/ctrl/publicrequire', '', 401, [],
    chCredentialsMissing);
  Check('RequireAuthentication, invalid token -> 401 invalid_token', '/api/ctrl/publicrequire', 'bad', 401, [],
    chInvalidToken);
  Check('RequireRealmRole satisfied -> 200', '/api/ctrl/admin', TEST_VALID_TOKEN, 200, ['admin ok']);
  Check('RequireRealmRole not satisfied -> 403 insufficient_scope', '/api/ctrl/superadmin', TEST_VALID_TOKEN, 403, [],
    chInsufficientScope);
  CheckForbiddenGeneric('403: the required realm role is not sent to the client', ['superadmin"', 'realm role']);
  CheckLog('403: the required realm role is logged as a warning', 'realm role "superadmin"', TLogType.Warning);
  CheckRequest('RequireScope not satisfied -> 403 insufficient_scope with scope', 'GET', '/api/ctrl/scope',
    'Bearer ' + TEST_VALID_TOKEN, 403, [], chInsufficientScope, 'scope="write"');
  CheckForbiddenGeneric('403 RequireScope: generic message, the scope only in the scope attribute', ['required scope']);
  Check('Swagger-like path does not bypass authentication -> 401', '/api/ctrl/items/openapi.json', '', 401,
    ['unauthorized'], chCredentialsMissing);
  Check('Swagger-like path with valid token -> 200', '/api/ctrl/items/openapi.json', TEST_VALID_TOKEN, 200, ['item openapi.json']);
  Check('OPTIONS on an action for every verb, no token -> 401', '/api/ctrl/anyverb', '', 401, ['unauthorized'],
    chCredentialsMissing, 'OPTIONS');
  Check('OPTIONS on an action for every verb, valid token -> 200', '/api/ctrl/anyverb', TEST_VALID_TOKEN, 200, ['anyverb ok'],
    chIgnore, 'OPTIONS');
  Check('RequireAnyRole with a realm role -> 200', '/api/ctrl/anyrole', TEST_VALID_TOKEN, 200, ['anyrole ok']);
  Check('RequireAllRoles with realm and audience client roles -> 200', '/api/ctrl/allroles', TEST_VALID_TOKEN, 200, ['allroles ok']);
  Check('RequireAnyRole with an empty list -> 403 insufficient_scope', '/api/ctrl/anyroleempty',
    TEST_VALID_TOKEN, 403, [], chInsufficientScope);
  Check('RequireAllRoles with an empty list -> 403 insufficient_scope', '/api/ctrl/allrolesempty',
    TEST_VALID_TOKEN, 403, [], chInsufficientScope);
  Check('RequireAllRoles with an empty list, no token -> 401', '/api/ctrl/allrolesempty', '', 401, ['unauthorized'],
    chCredentialsMissing);
  Check('RequireAnyRole with a role of another client -> 403 insufficient_scope', '/api/ctrl/otherclientrole',
    TEST_VALID_TOKEN, 403, [], chInsufficientScope);
  CheckForbiddenGeneric('403 RequireAnyRole: the required roles are not sent to the client', ['other-admin']);
  CheckLog('403 RequireAnyRole: the required roles are logged', 'these roles: [other-admin]', TLogType.Warning);

  Check('validator accepting a token without claims -> 401 invalid_token', '/api/ctrl/protected', TEST_NO_CLAIMS_TOKEN,
    401, ['unauthorized'], chInvalidToken);
  Check('validator accepting a token without claims, [IAM4DPublic] action -> anonymous', '/api/ctrl/public',
    TEST_NO_CLAIMS_TOKEN, 200, ['authenticated=False', ' user= ']);
  CheckLog('validator without claims: warning', 'returned no claims', TLogType.Warning);
  // resource_access with values that are not objects: skipped, the other clients still read
  Check('resource_access with a non-object value -> 200, audience client roles kept', '/api/ctrl/protected',
    TEST_BAD_RESOURCE_TOKEN, 200, ['user=mario', 'apiRole=True', 'otherClientRole=False', 'group=True']);

  Writeln('Logging of rejected tokens');
  Check('reason with CR/LF -> 401', '/api/ctrl/protected', TEST_CRLF_TOKEN, 401, ['unauthorized'], chInvalidToken);
  CheckLog('rejected token: warning, control characters escaped', TEST_CRLF_MARKER, TLogType.Warning);
  Check('reason of 20000 characters -> 401', '/api/ctrl/protected', TEST_LONG_TOKEN, 401, ['unauthorized'], chInvalidToken);
  CheckLog('rejected token: warning, reason capped', TEST_LONG_MARKER, TLogType.Warning, 1024);

  if GBundleMode then
  begin
    Writeln('Minimal API (engine-wide IAM4DJWTBundle)');
    Check('group without filter, no token -> 401', '/min/secure/hello', '', 401, ['unauthorized'], chCredentialsMissing);
    CheckAuthAnswer('Minimal API 401 answer is application/json', 401, 'unauthorized');
    Check('group without filter, invalid token -> 401 invalid_token', '/min/secure/hello', 'bad', 401, ['unauthorized'],
      chInvalidToken);
    Check('group without filter, valid token -> 200', '/min/secure/hello', TEST_VALID_TOKEN, 200,
      ['user=mario', 'logged=mario']);
    Check('RequireRealmRole not satisfied -> 403 insufficient_scope', '/min/secure/superadmin', TEST_VALID_TOKEN, 403, [],
      chInsufficientScope);
    CheckForbiddenGeneric('Minimal API 403: the required realm role is not sent to the client', ['realm role']);
    LCalls := GValidateCalls;
    Check('bundle and group filter on the same authenticator -> 200', '/min/shared/hello', TEST_VALID_TOKEN, 200,
      ['shared user=mario']);
    CheckTrue(GValidateCalls - LCalls = 1, 'bundle and group filter sharing the authenticator validate once',
      Format('%d validations', [GValidateCalls - LCalls]));
    Check('engine-wide bundle checks every Minimal API route: group without filter, no token -> 401',
      '/min/open/hello', '', 401, ['unauthorized'], chCredentialsMissing);
    Check('[IAM4DPublic] controller action still public under the bundle', '/api/ctrl/public', '', 200,
      ['public ok authenticated=False']);
  end
  else
  begin
    Writeln('Minimal API (IAM4DJWTEndpointFilter and IAM4DJWTBundle on groups)');
    Check('no token -> 401, challenge without error', '/min/secure/hello', '', 401, ['unauthorized'], chCredentialsMissing);
    CheckAuthAnswer('group filter: 401 answer is application/json', 401, 'unauthorized');
    Check('invalid token -> 401 invalid_token', '/min/secure/hello', 'bad', 401, ['unauthorized'], chInvalidToken);
    LCalls := GValidateCalls;
    Check('valid token -> 200 (middleware and filter on the same request)', '/min/secure/hello', TEST_VALID_TOKEN, 200,
      ['user=mario', 'logged=mario']);
    CheckTrue(GValidateCalls - LCalls = 1, 'middleware and filter sharing the authenticator validate once',
      Format('%d validations', [GValidateCalls - LCalls]));
    Check('RequireRealmRole not satisfied -> 403 insufficient_scope', '/min/secure/superadmin', TEST_VALID_TOKEN, 403, [],
      chInsufficientScope);
    CheckForbiddenGeneric('Minimal API 403: the required realm role is not sent to the client', ['realm role']);
    Check('group without filter, no token -> 200', '/min/open/hello', '', 200, ['open ok']);
    Check('AllowAnonymous, no token -> 200 anonymous', '/min/anon/hello', '', 200, ['authenticated=False']);
    Check('AllowAnonymous, valid token -> 200 authenticated', '/min/anon/hello', TEST_VALID_TOKEN, 200, ['authenticated=True']);
    Check('AllowAnonymous, invalid token -> 401', '/min/anon/hello', 'bad', 401, ['Invalid or expired JWT token'],
      chInvalidToken);
    Check('bundle on a group, RolesClaimName: LoggedUser.Roles from the configured claim', '/min/claims/hello', TEST_VALID_TOKEN, 200,
      ['appEditor=True', 'legacy=False']);
    Check('SubjectClaimName: CustomData sub from the configured claim', '/min/claims/hello', TEST_VALID_TOKEN, 200,
      ['sub=object-42']);
    Check('namespaced claim names (https://app.example.com/...): SubjectClaimName and GetCustomClaim*',
      '/min/nsclaims/hello', TEST_VALID_TOKEN, 200,
      ['ns sub=acme ', 'tenant=acme ', 'default=acme ', 'level=7 ', 'absent=none ']);
    Check('bundle on a sibling group, JWKS_URL: keys fetched without discovery -> 200', '/min/jwksurl/hello', TOKEN_RS256, 200, ['jwksurl sub=user-1']);
    CheckTrue(GLastBody.Contains(' user=user-1'), 'User.ClaimMap username on another claim: LoggedUser.UserName from it',
      GLastBody);

    // Real validator, tokens signed by the test: the configuration reaches the validator
    Check('real validator: signed token -> 200', '/min/signed/hello', SignedToken(sfNone), 200, ['signed sub=signed-user']);
    SetUserInfo(UI_OK);
    LCalls := TInterlocked.CompareExchange(GSignedDiscoveryCalls, 0, 0);
    Check('userinfo_endpoint from the discovery of the issuer', '/min/signed/me', SignedToken(sfNone), 200,
      ['signed me sub=signed-user ', 'iss=' + SignedIssuer + ' ', 'source=1 ', 'given=Mario ']);
    Check('userinfo_endpoint discovered: second request', '/min/signed/me', SignedToken(sfNone), 200,
      ['signed me sub=signed-user ']);
    // WebBroker: each web module has its engine, filter and provider, so one discovery per module
    if not GWebBroker then
      CheckTrue(TInterlocked.CompareExchange(GSignedDiscoveryCalls, 0, 0) - LCalls <= 1,
        'userinfo_endpoint discovered once', Format('%d discoveries',
        [TInterlocked.CompareExchange(GSignedDiscoveryCalls, 0, 0) - LCalls]));
    Check('real validator: several audiences, azp the client -> 200', '/min/signed/hello',
      SignedToken(sfMultiAudWithAzp), 200, ['signed sub=signed-user']);
    Check('real validator: header typ at+jwt (RFC 9068) -> 200', '/min/signed/hello', SignedToken(sfAtJwt), 200,
      ['signed sub=signed-user']);
    Check('real validator: header typ application/at+jwt -> 200', '/min/signed/hello', SignedToken(sfAppAtJwt), 200,
      ['signed sub=signed-user']);
    Check('real validator: header typ dpop+jwt -> 401', '/min/signed/hello', SignedToken(sfDPoPJwt), 401, [],
      chInvalidToken);
    Check('real validator: other issuer -> 401', '/min/signed/hello', SignedToken(sfOtherIssuer), 401, [], chInvalidToken);
    Check('real validator: other audience -> 401', '/min/signed/hello', SignedToken(sfOtherAudience), 401, [], chInvalidToken);
    Check('real validator: expired -> 401', '/min/signed/hello', SignedToken(sfExpired), 401, [], chInvalidToken);
    Check('real validator: nbf in the future -> 401', '/min/signed/hello', SignedToken(sfNotYetValid), 401, [], chInvalidToken);
    Check('real validator: alg none -> 401', '/min/signed/hello', SignedToken(sfAlgNone), 401, [], chInvalidToken);
    Check('real validator: HS256 keyed with the public modulus -> 401', '/min/signed/hello', SignedToken(sfHS256), 401, [],
      chInvalidToken);
    Check('real validator: altered signature -> 401', '/min/signed/hello', SignedToken(sfBadSignature), 401, [],
      chInvalidToken);
    Check('real validator: unknown kid -> 401', '/min/signed/hello', SignedToken(sfUnknownKid), 401, [], chInvalidToken);
    Check('real validator: typ ID (ExpectedTokenType Bearer) -> 401', '/min/signed/hello', SignedToken(sfTypID), 401, [],
      chInvalidToken);
    Check('real validator: azp of another client (ExpectedAzp) -> 401', '/min/signed/hello', SignedToken(sfOtherAzp), 401,
      [], chInvalidToken);
    Check('real validator: several audiences without azp (RequireAzpWhenMultipleAud) -> 401', '/min/signed/hello',
      SignedToken(sfMultiAudNoAzp), 401, [], chInvalidToken);
    Check('real validator, AudienceValidationEnabled False: other audience -> 200', '/min/signednoaud/hello',
      SignedToken(sfOtherAudience), 200, ['signednoaud sub=signed-user']);
    Check('real validator, AudienceValidationEnabled False: other issuer still -> 401', '/min/signednoaud/hello',
      SignedToken(sfOtherIssuer), 401, [], chInvalidToken);
    // Case-sensitive, as Keycloak: the token has realm role "admin" and scope "read"
    Check('RequireRealmRole(''ADMIN'') with realm role admin -> 403', '/min/signed/upperrealm', SignedToken(sfNone), 403, [],
      chInsufficientScope);
    Check('RequireAnyRole([''ADMIN'']) with role admin -> 403', '/min/signed/upperrole', SignedToken(sfNone), 403, [],
      chInsufficientScope);
    Check('RequireScope(''READ'') with scope read -> 403', '/min/signed/upperscope', SignedToken(sfNone), 403, [],
      chInsufficientScope);

    Check('bundle on a group, no token -> 401', '/min/claims/hello', '', 401, ['unauthorized'], chCredentialsMissing);
  end;

  Writeln('Claims transformation (roles from the application)');
  CheckConfig('TIAM4DRolesClaimsTransformer without loader -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LTransformer: IIAM4DClaimsTransformer;
    begin
      LTransformer := TIAM4DRolesClaimsTransformer.Create(nil);
    end, True);
  CheckConfig('TIAM4DRolesClaimsTransformer with negative TTL -> EIAM4DInvalidConfigurationException',
    procedure
    var
      LTransformer: IIAM4DClaimsTransformer;
    begin
      LTransformer := TIAM4DRolesClaimsTransformer.Create(
        function(const ASubject: string; const AClaims: TJSONObject): TArray<string>
        begin
          Result := [];
        end, rmReplace, -1);
    end, True);
  CheckRolesLoadOvertakenByInvalidate;
  // Controllers (middleware: SetClaimsTransformer; bundle: Config.ClaimsTransformer), rmMerge, no cache
  LCalls := GMergeLoads;
  Check('controllers rmMerge: role of the application -> RequireAnyRole 200', '/api/ctrl/dbrole', TEST_VALID_TOKEN, 200,
    ['dbrole ok']);
  Check('controllers rmMerge: token roles kept', '/api/ctrl/protected', TEST_VALID_TOKEN, 200,
    ['admin=True', 'apiRole=True', 'otherClientRole=False']);
  CheckTrue(GMergeLoads - LCalls = 2, 'no cache (TTL 0): loader called on every request',
    Format('%d loads for 2 requests', [GMergeLoads - LCalls]));
  LCalls := GMergeLoads;
  Check('controllers rmMerge: invalid token -> 401', '/api/ctrl/dbrole', 'bad', 401, ['unauthorized'], chInvalidToken);
  Check('controllers rmMerge: no token -> 401', '/api/ctrl/dbrole', '', 401, ['unauthorized'], chCredentialsMissing);
  CheckTrue(GMergeLoads = LCalls, 'loader not called without a valid token',
    Format('%d loads', [GMergeLoads - LCalls]));
  if not GBundleMode then
  begin
    // Minimal API filter (Config.ClaimsTransformer, rmReplace, cache)
    GReplaceTransformerObj.Clear;
    LCalls := GReplaceLoads;
    Check('filter rmReplace: application roles, blanks and duplicates dropped, other case kept, token roles gone',
      '/min/rolesdb/hello', TEST_VALID_TOKEN, 200, ['editor=True', 'viewer=True', 'admin=False', 'auditor=False', 'count=3 ']);
    Check('filter rmReplace: the token is unchanged (Context.Keycloak)', '/min/rolesdb/hello', TEST_VALID_TOKEN, 200,
      ['tokenRealmAdmin=True']);
    Check('filter rmReplace: RequireAnyRole with an application role -> 200', '/min/rolesdb/editor', TEST_VALID_TOKEN, 200,
      ['editor ok']);
    Check('filter rmReplace: RequireAnyRole with a dropped token role -> 403', '/min/rolesdb/anyadmin', TEST_VALID_TOKEN,
      403, [], chInsufficientScope);
    Check('filter rmReplace: RequireRealmRole still reads the token -> 200', '/min/rolesdb/realmadmin', TEST_VALID_TOKEN,
      200, ['realmadmin ok']);
    CheckTrue(GReplaceLoads - LCalls = 1, 'cache: loader called once for 5 requests of the same subject',
      Format('%d loads', [GReplaceLoads - LCalls]));
    CheckTrue(GReplaceTransformerObj.CacheCount = 1, 'cache: one entry per subject',
      Format('%d entries', [GReplaceTransformerObj.CacheCount]));
    // Same sub from another issuer: another user, never the cached roles of the first one
    LCalls := GReplaceLoads;
    Check('cache: same sub from another issuer -> its own roles, not the cached ones', '/min/rolesdb/hello',
      TEST_OTHER_ISSUER_TOKEN, 200, ['otherIss=True', 'editor=False', 'count=1 ']);
    Check('cache: the first issuer still gets its roles', '/min/rolesdb/hello', TEST_VALID_TOKEN, 200,
      ['editor=True', 'otherIss=False']);
    CheckTrue(GReplaceLoads - LCalls = 1, 'cache: loaded once for the new issuer, first issuer still cached',
      Format('%d loads', [GReplaceLoads - LCalls]));
    CheckTrue(GReplaceTransformerObj.CacheCount = 2, 'cache: one entry per issuer and subject',
      Format('%d entries', [GReplaceTransformerObj.CacheCount]));
    GReplaceTransformerObj.Invalidate(TEST_OTHER_ISSUER, 'u-123');
    CheckTrue(GReplaceTransformerObj.CacheCount = 1, 'Invalidate(issuer, subject): only that user dropped',
      Format('%d entries', [GReplaceTransformerObj.CacheCount]));
    Check('cache: the other issuer reloaded once more', '/min/rolesdb/hello', TEST_OTHER_ISSUER_TOKEN, 200,
      ['otherIss=True']);
    CheckTrue(GReplaceTransformerObj.CacheCount = 2, 'cache: two entries again',
      Format('%d entries', [GReplaceTransformerObj.CacheCount]));
    GReplaceTransformerObj.Invalidate('u-123');
    CheckTrue(GReplaceTransformerObj.CacheCount = 0, 'Invalidate(subject): the subject dropped for every issuer',
      Format('%d entries', [GReplaceTransformerObj.CacheCount]));
    LCalls := GReplaceLoads;
    Check('after Invalidate(subject) -> 200', '/min/rolesdb/hello', TEST_VALID_TOKEN, 200, ['editor=True']);
    CheckTrue(GReplaceLoads - LCalls = 1, 'Invalidate(subject): roles loaded again',
      Format('%d loads', [GReplaceLoads - LCalls]));
    LCalls := GShortLoads;
    Check('TTL 1 second: first request', '/min/rolesshort/hello', TEST_VALID_TOKEN, 200, ['short=True']);
    Check('TTL 1 second: cached', '/min/rolesshort/hello', TEST_VALID_TOKEN, 200, ['short=True']);
    // Well past the TTL: a slow machine does not turn the expiry into a cache hit
    Sleep(1600);
    Check('TTL 1 second: expired', '/min/rolesshort/hello', TEST_VALID_TOKEN, 200, ['short=True']);
    CheckTrue(GShortLoads - LCalls = 2, 'TTL: roles loaded again after expiry',
      Format('%d loads for 3 requests', [GShortLoads - LCalls]));
    // Roles source down
    CheckRequest('loader raising -> 503 temporarily_unavailable, no challenge', 'GET', '/min/rolesdown/hello',
      'Bearer ' + TEST_VALID_TOKEN, 503, ['temporarily_unavailable'], chNone);
    CheckAuthAnswer('loader raising: 503 answer is application/json', 503, 'temporarily_unavailable');
    CheckLog('loader failure logged as error', ROLES_DOWN_MARKER, TLogType.Error);
    Check('loader raising, invalid token -> 401 (transformer not called)', '/min/rolesdown/hello', 'bad', 401,
      ['unauthorized'], chInvalidToken);
    Check('AllowAnonymous, loader raising, no token -> 200 anonymous', '/min/rolesdownanon/hello', '', 200, ['count=0 ']);
    Check('AllowAnonymous, loader raising, valid token -> 503 (not anonymous)', '/min/rolesdownanon/hello',
      TEST_VALID_TOKEN, 503, ['temporarily_unavailable']);

    Writeln('Identity provider unavailable');
    CheckRequest('JWKS discovery failing -> 503 with Retry-After', 'GET', '/min/idpdown/hello',
      'Bearer ' + UnsignedToken(IdPDownIssuer), 503, ['temporarily_unavailable'], chNone, '', True);
    // First failure: the next attempt after 1 second, not after the refresh interval
    CheckTrue(GLastRetryAfter = '1', 'identity provider down: Retry-After 1 (first backoff)', GLastRetryAfter);
    CheckAuthAnswer('identity provider down: 503 answer is application/json', 503, 'temporarily_unavailable');
    // Before the second request: its message (failure kept within the refresh interval) names the issuer anyway
    CheckLog('identity provider failure logged as error, issuer named', 'iam4d-down"', TLogType.Error);
    CheckRequest('before the next attempt -> 503 with Retry-After', 'GET', '/min/idpdown/hello',
      'Bearer ' + UnsignedToken(IdPDownIssuer), 503, ['temporarily_unavailable'], chNone, '', True);
    // The second left, or 2 after a second failure on a slow machine
    CheckTrue((GLastRetryAfter = '1') or (GLastRetryAfter = '2'),
      'before the next attempt: Retry-After of the backoff', GLastRetryAfter);
    // The Retry-After of the identity provider over the first backoff
    CheckRequest('discovery 503 with Retry-After: 5 -> 503 with Retry-After', 'GET', '/min/idpbusy/hello',
      'Bearer ' + UnsignedToken(IdPBusyIssuer), 503, ['temporarily_unavailable'], chNone, '', True);
    CheckTrue(GLastRetryAfter = '5', 'discovery 503 with Retry-After: 5: Retry-After 5', GLastRetryAfter);
  end;

  RunUserChecks;

  Writeln('Swagger / OpenAPI security injection');
  Check('Swagger 2.0: securityDefinitions.bearer + global requirement', '/swagger2.json', '', 200,
    ['"securityDefinitions"', '"bearer":{"type":"apiKey"', '"security":[{"bearer":[]}]']);
  Check('OpenAPI 3: components.securitySchemes.bearer + global requirement', '/openapi3.json', '', 200,
    ['"securitySchemes"', '"scheme":"bearer"', '"security":[{"bearer":[]}]']);
  // An error answer on a document path is not a document: no injection, no warning
  Check('document path, no route -> 404', '/missing/openapi3.json', '', 404, []);
  LogI('Runtime test: after the 404 on a document path');
  CheckTrue(WaitForLog('Runtime test: after the 404 on a document path', LLogLevel, LLogMessage) and
    not GLogCapture.Find('Swagger security injection skipped', LLogLevel, LLogMessage),
    'document path, 404: no injection warning', LLogMessage);
  Check('document path, inner filter raised -> 503', '/broken/openapi3.json', '', 503,
    ['document generator down']);
  LogI('Runtime test: after the 503 on a document path');
  CheckTrue(WaitForLog('Runtime test: after the 503 on a document path', LLogLevel, LLogMessage) and
    not GLogCapture.Find('Swagger security injection skipped', LLogLevel, LLogMessage),
    'document path, 503 of an inner filter: no injection warning', LLogMessage);
end;

// Token-only provider, as an authenticator of the user creates it
function NewLateProvider: IIAM4DUserProvider;
begin
  Result := TIAM4DUserProvider.Create(TIAM4DUserProviderConfig.Default, '',
    TIAM4DHTTPClientConfig.Create(10000, 15000, svmStrict), nil);
end;

// The registry of the user providers and their shared caches, from threads alive while
// IAMClient4D.DMVC.User.Internal is finalized, and after it (WebBroker frees its web modules later)
procedure RegisterLateChecks;
var
  LShared1, LShared2: IIAM4DUserProvider;
begin
  // Two providers of one cache, released only after the finalization
  LShared1 := NewLateProvider;
  LShared2 := NewLateProvider;
  TLateFinalization.StartWorkers('threads inside IAMClient4D.DMVC.User.Internal during its finalization raise nothing', 4,
    procedure
    var
      LMarker: string;
      LProvider: IIAM4DUserProvider;
    begin
      LMarker := 'late-' + IntToStr(TThread.Current.ThreadID);
      LProvider := NewLateProvider;
      IAM4DRegisterUserProvider(LMarker, LProvider);
      IAM4DFindUserProvider(LMarker);
      // Replaces it: the provider replaced is released
      IAM4DRegisterUserProvider(LMarker, NewLateProvider);
      IAM4DUnregisterUserProvider(LMarker);
    end);

  TLateFinalization.Run('IAMClient4D.DMVC.User.Internal after its finalization',
    procedure
    var
      LProvider: IIAM4DUserProvider;
    begin
      LProvider := NewLateProvider;
      IAM4DRegisterUserProvider('late', LProvider);
      TLateFinalization.Check(IAM4DFindUserProvider('late') = nil,
        'registry: a provider registered now is not found');
      IAM4DUnregisterUserProvider('late');
      LProvider := nil;
      TLateFinalization.Check(True, 'a provider created and released now raises nothing (cache of its own)');
      LShared1 := nil;
      LShared2 := nil;
      TLateFinalization.Check(True, 'the providers of a cache shared before the end release it once');
    end);
end;

var
  LHostType: string;
  LServer: IMVCServer;
  LEngine: TMVCEngine;
  LIdP: TFakeIdP;
begin
  ReportMemoryLeaksOnShutdown := True;
  IsMultiThread := True;
  UseConsoleLogger := False; // keep the console for check results; logs still go to files
  LEngine := nil;
  try
    LHostType := LowerCase(ParamStr(1));
    if LHostType = '' then
      LHostType := 'indy';
    if ParamStr(2) <> '' then
      GPort := StrToInt(ParamStr(2));
    if SameText(ParamStr(3), 'bundle') then
      GBundleMode := True
    else if (ParamStr(3) <> '') and not SameText(ParamStr(3), 'middleware') then
      raise EArgumentException.CreateFmt('Unknown mode "%s": use middleware or bundle', [ParamStr(3)]);

    InstallLogCapture;
    CreateClaimsTransformers;
    CreateUserAuthenticators;

    GWebBroker := LHostType = 'webbroker';
    if GWebBroker then
      LServer := TMVCServerFactory.CreateWebBroker(nil, ConfigureEngine)
{$IFDEF MSWINDOWS}
    else if LHostType = 'httpsys' then
    begin
      GHost := 'localhost';
      LEngine := TMVCEngine.Create(nil);
      ConfigureEngine(LEngine);
      LServer := TMVCServerFactory.CreateHttpSys(LEngine);
    end
{$ENDIF}
    else if LHostType = 'indy' then
    begin
      LEngine := TMVCEngine.Create(nil);
      ConfigureEngine(LEngine);
      LServer := TMVCServerFactory.CreateIndyDirect(LEngine);
    end
    else
      raise EArgumentException.CreateFmt('Unknown host "%s": use indy, webbroker or httpsys (Windows only)', [LHostType]);

    GSignLock := TCriticalSection.Create;
    GSigner := TTestRSASigner.Create(2048);
    GUserInfoHeld := TEvent.Create(nil, True, False, '');
    GUserInfoRelease := TEvent.Create(nil, True, False, '');
    LIdP := TFakeIdP.Create(GPort + 100);
    try
      LServer.Listen(GPort, GHost);
      try
        Writeln(Format('IAMClient4D DMVC runtime test - host %s, mode %s, DMVC %s, http://%s:%d',
          [LHostType, IfThen(GBundleMode, 'bundle', 'middleware'), DMVCFRAMEWORK_VERSION, GHost, GPort]));
        RunChecks;
      finally
        LServer.Stop;
      end;
    finally
      LIdP.Free;
    end;
    LServer := nil;
    FreeAndNil(GUserInfoHeld);
    FreeAndNil(GUserInfoRelease);
    FreeAndNil(GSigner);
    FreeAndNil(GSignLock);
    // Indy Direct and HTTP.sys servers do not own the engine
    LEngine.Free;

    // WebBroker web modules (engine, middleware, filters) are otherwise freed in the
    // finalization of Web.WebReq, after the DMVC units they depend on
    if LHostType = 'webbroker' then
      FreeWebModules;

    Writeln(Format('%d passed, %d failed', [GPassed, GFailed]));
    ExitCode := GFailed;
  except
    on E: Exception do
    begin
      Writeln(E.ClassName, ': ', E.Message);
      ExitCode := 99;
    end;
  end;
  ReleaseClaimsTransformers;
  GLogCapture := nil;
  RegisterLateChecks;
end.
