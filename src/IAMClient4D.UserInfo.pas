{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.UserInfo.pas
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

/// <summary>
/// The user of an access token received from a client (a server that validates the tokens
/// of its callers): the token validated offline, the data of the person from the UserInfo endpoint
/// called with that token. No session, no client secret, no DMVC.
/// </summary>
unit IAMClient4D.UserInfo;

interface

uses
  System.SysUtils,
  System.SyncObjs,
  System.JSON,
  System.Generics.Collections,
  System.Net.HttpClient,
  IAMClient4D.Core,
  IAMClient4D.Common.Security,
  IAMClient4D.Security.Core,
  IAMClient4D.Exceptions,
  IAMClient4D.User;

type
  /// <summary>
  /// Reads the user of an access token that is not of a session of this process.
  /// </summary>
  /// <remarks>
  /// Every call that needs UserInfo sends one request with the token as bearer: no cache, so it also
  /// tells whether the Keycloak session of the token is still open. Thread-safe: one instance can
  /// serve the tokens of many users in parallel.
  /// </remarks>
  IIAM4DUserInfoClient = interface
    ['{7C2E9A41-5B3D-4F86-A1E0-9D4B6C8F2E17}']
    /// <summary>
    /// Validates AAccessToken with the validator of the client, then builds its user as AOptions says:
    /// ulmTokenOnly, or ulmAuto with the data required in the token: from the token alone
    /// (usAccessToken), no request; otherwise the UserInfo response merged over the claims of the
    /// token (usUserInfo: identity, auth_time and roles stay the ones of the token).
    /// </summary>
    /// <exception cref="EArgumentException">Empty token</exception>
    /// <exception cref="EIAM4DSecurityValidationException">Token refused by the validator, without sub
    /// or iss, or UserInfo of another subject</exception>
    /// <exception cref="EIAM4DSessionEndedException">UserInfo 401: the token is not usable any more
    /// (session ended, token revoked or expired for Keycloak)</exception>
    /// <exception cref="EIAM4DHTTPClientErrorException">UserInfo 4xx other than 401 and 429 (403
    /// insufficient_scope: the token has no openid scope; Context['error'])</exception>
    /// <exception cref="EIAM4DHTTPServerErrorException">UserInfo 5xx or 429 (RetryAfterSeconds)</exception>
    /// <exception cref="EIAM4DInvalidConfigurationException">Client created without a validator; discovery
    /// document of another issuer, without userinfo_endpoint or with an http one for an https issuer
    /// (raised again until the discovery is repeated)</exception>
    /// <exception cref="EIAM4DException">Redirect, signed or encrypted response (application/jwt), discovery
    /// failed; network, timeout and certificate errors keep their exceptions</exception>
    function GetUser(const AAccessToken: string; const AOptions: TIAM4DUserOptions): IIAM4DUser;
    /// <summary>
    /// The UserInfo response for AAccessToken (a new object, owned by the caller), its sub checked
    /// against AExpectedSubject. The token is not validated here: validate it first.
    /// </summary>
    /// <exception cref="EArgumentException">Empty token or subject</exception>
    /// <exception cref="EIAM4DSecurityValidationException">UserInfo of another subject</exception>
    /// <exception cref="EIAM4DException">As GetUser</exception>
    function FetchClaims(const AAccessToken, AExpectedSubject: string): TJSONObject;
  end;

  /// <summary>
  /// IIAM4DUserInfoClient of one issuer.
  /// </summary>
  /// <remarks>
  /// Created with a JWT validator: GetUser and FetchClaims. The validator decides which tokens are
  /// accepted (issuer, signature, times, azp, typ): check the authorized party there, since UserInfo
  /// answers for a token of any client of the realm. Created with an issuer only: FetchClaims, for a
  /// caller that has validated the token already (the DMVC user provider).
  /// The UserInfo endpoint is AUserInfoEndpoint or, when empty, the userinfo_endpoint of the discovery
  /// document of the issuer, read at the first call that needs it (the issuer of the document must be
  /// that one; with an https issuer the endpoint must be https, and one given to the constructor
  /// https or http to the loopback: the token never travels in clear text). A failed discovery is retried after
  /// 10 seconds. The HTTP clients are kept for the next calls (connections reused, at most 8 idle).
  /// Redirects are not followed. Messages never hold the token, the claims or the body of a response.
  /// </remarks>
  TIAM4DUserInfoClient = class(TInterfacedObject, IIAM4DUserInfoClient)
  private
    FValidator: IIAM4DJWTValidator;
    FIssuer: string;
    FHTTPConfig: TIAM4DHTTPClientConfig;
    FSSLValidator: IIAM4DSSLCertificateValidator;
    FSSLHelper: TIAM4DHTTPClientSSLHelper;
    // Claim on the mode of FSSLValidator (TIAM4DSSLCertificateValidator.ClaimValidationModeOf); nil: not held
    FSSLModeClaim: IInterface;
    FEndpointLock: TCriticalSection;
    FEndpoint: string;
    FAllowInsecureHTTP: Boolean;
    // A failed discovery is not repeated before this time (TIAM4DPlatformUtils.MonotonicMilliseconds)
    FDiscoveryRetryAt: Int64;
    // Configuration error of the failed discovery, raised again until FDiscoveryRetryAt (owned)
    FDiscoveryConfigError: EIAM4DException;
    // Idle HTTP clients (connection reuse); each call borrows one. A change of the pins of
    // FSSLValidator bumps FPoolGeneration: a connection a client keeps open was checked against the
    // pins of its time, so the clients of a previous generation are not reused. Under FPoolLock
    FPool: TStack<THTTPClient>;
    FPoolGeneration: Integer;
    // PinsVersionOf FSSLValidator for the clients of FPoolGeneration (0 without a validator given)
    FPinsVersion: Int64;
    FPoolLock: TCriticalSection;
    procedure Init(const AIssuer: string; const AHTTPConfig: TIAM4DHTTPClientConfig;
      const ASSLValidator: IIAM4DSSLCertificateValidator; const AUserInfoEndpoint: string;
      AAllowInsecureHTTP: Boolean);
    function AcquireHTTPClient(out AGeneration: Integer): THTTPClient;
    /// <summary>
    /// Back to the pool when AReusable, AGeneration (of AcquireHTTPClient) is still the current one
    /// and there is room, otherwise freed
    /// </summary>
    procedure ReleaseHTTPClient(AClient: THTTPClient; AGeneration: Integer; AReusable: Boolean);
    // Under FPoolLock: pins changed since FPinsVersion bump the generation, the pooled clients go to
    // AStale (freed after the lock). AVersion read before the lock; an older one (read before a
    // change by a thread that took the lock late) is ignored. IAM4D_PINS_VERSION_UNKNOWN is a change
    // once: from then on no client is pooled
    procedure SyncPinsLocked(AVersion: Int64; var AStale: TArray<THTTPClient>);
    function CurrentPinsVersion: Int64;
    function ResolveEndpoint: string;
    function DiscoverEndpoint: string;
  public
{$IFDEF IAM4D_TEST_HOOKS}
    // Test hooks (IAM4D_TEST_HOOKS only): the pool of HTTP clients as the requests use it
    function TestAcquireHTTPClient(out AGeneration: Integer): THTTPClient;
    procedure TestReleaseHTTPClient(AClient: THTTPClient; AGeneration: Integer);
{$ENDIF}
    /// <param name="AValidator">Validator of the access tokens; its ExpectedIssuer is the issuer</param>
    /// <param name="ASSLValidator">nil: the validation of the platform and of AHTTPConfig. Given: shared
    /// with the caller (its pinned keys apply), its mode set to the one of AHTTPConfig and held while the
    /// client lives (TIAM4DSSLCertificateValidator.ClaimValidationMode): a component of another mode
    /// on the same validator is refused</param>
    /// <param name="AUserInfoEndpoint">'' = the userinfo_endpoint of the discovery document. Unless the
    /// issuer is plain HTTP to a host other than the loopback (an empty one counts as https): https, or
    /// http to the loopback</param>
    /// <param name="AAllowInsecureHTTP">Development and test only: with an issuer that is https or on the
    /// loopback, accepts an AUserInfoEndpoint in plain HTTP to another host (the access tokens travel in
    /// clear text); with an issuer on the loopback, a discovered one too. A discovered endpoint of an https
    /// issuer is https in any case</param>
    /// <exception cref="EArgumentException">AValidator nil</exception>
    /// <exception cref="EIAM4DInvalidConfigurationException">No issuer in the validator and no endpoint;
    /// issuer or endpoint not an http:// or https:// URL; plain HTTP endpoint (not the loopback) with an
    /// issuer that is https or on the loopback, without AAllowInsecureHTTP; ASSLValidator held in another
    /// SSLValidationMode</exception>
    constructor Create(const AValidator: IIAM4DJWTValidator; const AHTTPConfig: TIAM4DHTTPClientConfig;
      const ASSLValidator: IIAM4DSSLCertificateValidator = nil; const AUserInfoEndpoint: string = '';
      AAllowInsecureHTTP: Boolean = False); overload;
    /// <summary>
    /// Without validator: FetchClaims only (GetUser raises EIAM4DInvalidConfigurationException).
    /// ASSLValidator and AAllowInsecureHTTP as above
    /// </summary>
    /// <exception cref="EIAM4DInvalidConfigurationException">No issuer and no endpoint; issuer or endpoint
    /// not an http:// or https:// URL; plain HTTP endpoint (not the loopback) with an issuer that is https
    /// or on the loopback, without AAllowInsecureHTTP; ASSLValidator held in another
    /// SSLValidationMode</exception>
    constructor Create(const AIssuer: string; const AHTTPConfig: TIAM4DHTTPClientConfig;
      const ASSLValidator: IIAM4DSSLCertificateValidator = nil; const AUserInfoEndpoint: string = '';
      AAllowInsecureHTTP: Boolean = False); overload;
    destructor Destroy; override;
    function GetUser(const AAccessToken: string; const AOptions: TIAM4DUserOptions): IIAM4DUser;
    function FetchClaims(const AAccessToken, AExpectedSubject: string): TJSONObject;
  end;

implementation

uses
  System.Classes,
  System.Net.URLClient,
  IAMClient4D.Common.Constants,
  IAMClient4D.Common.JSONUtils,
  IAMClient4D.Common.PlatformUtils;

const
  // A failed discovery of the userinfo endpoint is retried after this many seconds
  DISCOVERY_RETRY_SECONDS = 10;
  // Idle HTTP clients kept for the next calls
  HTTP_CLIENT_POOL_SIZE = 8;

{ TIAM4DUserInfoClient }

constructor TIAM4DUserInfoClient.Create(const AValidator: IIAM4DJWTValidator;
  const AHTTPConfig: TIAM4DHTTPClientConfig; const ASSLValidator: IIAM4DSSLCertificateValidator;
  const AUserInfoEndpoint: string; AAllowInsecureHTTP: Boolean);
begin
  inherited Create;
  if not Assigned(AValidator) then
    raise EArgumentException.Create('TIAM4DUserInfoClient: the JWT validator is required');
  FValidator := AValidator;
  Init(AValidator.ExpectedIssuer, AHTTPConfig, ASSLValidator, AUserInfoEndpoint, AAllowInsecureHTTP);
end;

constructor TIAM4DUserInfoClient.Create(const AIssuer: string; const AHTTPConfig: TIAM4DHTTPClientConfig;
  const ASSLValidator: IIAM4DSSLCertificateValidator; const AUserInfoEndpoint: string;
  AAllowInsecureHTTP: Boolean);
begin
  inherited Create;
  Init(AIssuer, AHTTPConfig, ASSLValidator, AUserInfoEndpoint, AAllowInsecureHTTP);
end;

procedure TIAM4DUserInfoClient.Init(const AIssuer: string; const AHTTPConfig: TIAM4DHTTPClientConfig;
  const ASSLValidator: IIAM4DSSLCertificateValidator; const AUserInfoEndpoint: string;
  AAllowInsecureHTTP: Boolean);
begin
  FIssuer := AIssuer.Trim.TrimRight(['/']);
  FEndpoint := AUserInfoEndpoint.Trim;
  if FIssuer.IsEmpty and FEndpoint.IsEmpty then
    raise EIAM4DInvalidConfigurationException.Create(
      'TIAM4DUserInfoClient: no issuer and no userinfo endpoint');
  // No scheme, another scheme or a misspelled one (http:\\) would escape the checks on plain HTTP
  if (not FIssuer.IsEmpty) and not TIAM4DClientConfig.IsWellFormedHTTPURL(FIssuer) then
    raise EIAM4DInvalidConfigurationException.CreateFmt('TIAM4DUserInfoClient: the issuer %s is not an ' +
      'http:// or https:// URL with a host.', [FIssuer]);
  if (not FEndpoint.IsEmpty) and not TIAM4DClientConfig.IsWellFormedHTTPURL(FEndpoint) then
    raise EIAM4DInvalidConfigurationException.CreateFmt('TIAM4DUserInfoClient: the userinfo endpoint %s is ' +
      'not an http:// or https:// URL with a host.', [FEndpoint]);
  FAllowInsecureHTTP := AAllowInsecureHTTP;
  // As for a discovered endpoint: the bearer token does not travel in clear text, unless the issuer
  // itself is plain HTTP beyond the loopback. No issuer (endpoint only): its scheme is unknown, so HTTPS
  // is assumed
  if (not AAllowInsecureHTTP) and (not TIAM4DClientConfig.IsInsecureHTTPURL(FIssuer)) and
    TIAM4DClientConfig.IsInsecureHTTPURL(FEndpoint) then
    raise EIAM4DInvalidConfigurationException.CreateFmt('TIAM4DUserInfoClient: the userinfo endpoint %s is ' +
      'plain HTTP to a host other than the loopback, for the issuer "%s" (https or on the loopback): the ' +
      'access token would travel in clear text. Use https://, or AllowInsecureHTTP for a development or ' +
      'test environment.', [FEndpoint, FIssuer]);
  FHTTPConfig := AHTTPConfig;
  FSSLValidator := ASSLValidator;
  if Assigned(FSSLValidator) then
  begin
    FSSLModeClaim := TIAM4DSSLCertificateValidator.ClaimValidationModeOf(FSSLValidator,
      FHTTPConfig.SSLValidationMode);
    FSSLHelper := TIAM4DHTTPClientSSLHelper.Create(FSSLValidator);
  end;
  FEndpointLock := TCriticalSection.Create;
  FPoolLock := TCriticalSection.Create;
  FPool := TStack<THTTPClient>.Create;
  FPinsVersion := CurrentPinsVersion;
end;

destructor TIAM4DUserInfoClient.Destroy;
begin
  // A constructor that failed may have left any of them nil
  if Assigned(FPool) then
    while FPool.Count > 0 do
      FPool.Pop.Free;
  FPool.Free;
  FPoolLock.Free;
  FEndpointLock.Free;
  FSSLHelper.Free;
  FDiscoveryConfigError.Free;
  FSSLModeClaim := nil;
  inherited;
end;

function TIAM4DUserInfoClient.CurrentPinsVersion: Int64;
begin
  if Assigned(FSSLValidator) then
    Result := TIAM4DSSLCertificateValidator.PinsVersionOf(FSSLValidator)
  else
    // The factory's own validation, without pins
    Result := 0;
end;

procedure TIAM4DUserInfoClient.SyncPinsLocked(AVersion: Int64; var AStale: TArray<THTTPClient>);
var
  LChanged: Boolean;
begin
  if AVersion = IAM4D_PINS_VERSION_UNKNOWN then
    LChanged := FPinsVersion <> IAM4D_PINS_VERSION_UNKNOWN
  else
    // A TIAM4DSSLCertificateValidator only counts up
    LChanged := (FPinsVersion = IAM4D_PINS_VERSION_UNKNOWN) or (AVersion > FPinsVersion);
  if not LChanged then
    Exit;
  Inc(FPoolGeneration);
  FPinsVersion := AVersion;
  AStale := FPool.ToArray;
  FPool.Clear;
end;

{$IFDEF IAM4D_TEST_HOOKS}
function TIAM4DUserInfoClient.TestAcquireHTTPClient(out AGeneration: Integer): THTTPClient;
begin
  Result := AcquireHTTPClient(AGeneration);
end;

procedure TIAM4DUserInfoClient.TestReleaseHTTPClient(AClient: THTTPClient; AGeneration: Integer);
begin
  ReleaseHTTPClient(AClient, AGeneration, True);
end;
{$ENDIF}

function TIAM4DUserInfoClient.AcquireHTTPClient(out AGeneration: Integer): THTTPClient;
var
  LVersion: Int64;
  LStale: TArray<THTTPClient>;
  LClient: THTTPClient;
begin
  Result := nil;
  // Before the generation: pins changed during the request bump it, and the client is not pooled again
  LVersion := CurrentPinsVersion;
  FPoolLock.Enter;
  try
    // A pooled client was built and used under the pins of now
    SyncPinsLocked(LVersion, LStale);
    AGeneration := FPoolGeneration;
    if FPool.Count > 0 then
      Result := FPool.Pop;
  finally
    FPoolLock.Leave;
  end;
  for LClient in LStale do
    LClient.Free;
  if Assigned(Result) then
    Exit;
  Result := TIAM4DHTTPClientFactory.CreateHTTPClient(FHTTPConfig);
  // The validator given (pins): as for discovery and JWKS. Without a validator given the factory
  // decides (svmAllowSelfSigned has its own callback)
  if Assigned(FSSLHelper) then
    if TIAM4DHTTPClientSSLHelper.IsCallbackNeeded(FHTTPConfig.SSLValidationMode, FSSLValidator) then
      Result.OnValidateServerCertificate := FSSLHelper.HandlerFor(FHTTPConfig.SSLValidationMode)
    else
      Result.OnValidateServerCertificate := nil;
end;

procedure TIAM4DUserInfoClient.ReleaseHTTPClient(AClient: THTTPClient; AGeneration: Integer; AReusable: Boolean);
var
  LVersion: Int64;
  LStale: TArray<THTTPClient>;
  LClient: THTTPClient;
begin
  if AReusable then
  begin
    LVersion := CurrentPinsVersion;
    FPoolLock.Enter;
    try
      SyncPinsLocked(LVersion, LStale);
      // Pins whose changes cannot be seen: no client is kept
      if (AGeneration = FPoolGeneration) and (FPinsVersion <> IAM4D_PINS_VERSION_UNKNOWN) and
         (FPool.Count < HTTP_CLIENT_POOL_SIZE) then
      begin
        FPool.Push(AClient);
        AClient := nil;
      end;
    finally
      FPoolLock.Leave;
    end;
    for LClient in LStale do
      LClient.Free;
  end;
  AClient.Free;
end;

function TIAM4DUserInfoClient.DiscoverEndpoint: string;
var
  LClient: THTTPClient;
  LResponse: IHTTPResponse;
  LURL, LText: string;
  LStatus, LGeneration: Integer;
  LDocument: TJSONObject;
begin
  LURL := FIssuer + '/.well-known/openid-configuration';
  LClient := AcquireHTTPClient(LGeneration);
  try
    // Never waits for a Retry-After: it runs under FEndpointLock, which every FetchClaims takes. A
    // failure is not repeated for DISCOVERY_RETRY_SECONDS anyway
    LResponse := TIAM4DHTTPClientFactory.GetWithRetry(LClient, LURL, nil, 2, IAM4D_METADATA_MAX_RESPONSE_BYTES, 0);
    LStatus := LResponse.StatusCode;
    LText := LResponse.ContentAsString(TEncoding.UTF8);
    // Released before the client goes back to the pool, where another call may take it
    LResponse := nil;
  except
    // A cancelled or broken request: the client is not reused
    LResponse := nil;
    ReleaseHTTPClient(LClient, LGeneration, False);
    raise;
  end;
  ReleaseHTTPClient(LClient, LGeneration, True);
  if LStatus <> 200 then
    raise EIAM4DException.CreateFmt('OpenID discovery failed for issuer "%s": %d', [FIssuer, LStatus]);
  LDocument := TIAM4DJSONUtils.SafeParseJSONObject(LText, 'OpenID discovery response');
  try
    // OpenID Connect Discovery 1.0 4.3: the document of the issuer of the tokens
    if LDocument.GetValue<string>('issuer', '').Trim.TrimRight(['/']) <> FIssuer then
      raise EIAM4DInvalidConfigurationException.Create(Format(
        'OpenID discovery document of another issuer returned for "%s"', [FIssuer]));
    Result := LDocument.GetValue<string>(IAM4D_OIDC_METADATA_USERINFO_ENDPOINT, '').Trim;
  finally
    LDocument.Free;
  end;
  // Configuration errors of the identity provider: no retry fixes them
  if Result.IsEmpty then
    raise EIAM4DInvalidConfigurationException.Create(Format(
      'The discovery document of issuer "%s" has no userinfo_endpoint', [FIssuer]));
  if not TIAM4DClientConfig.IsWellFormedHTTPURL(Result) then
    raise EIAM4DInvalidConfigurationException.Create(Format(
      'The userinfo_endpoint of issuer "%s" is not an http:// or https:// URL: %s', [FIssuer, Result]));
  // The bearer token must not travel in clear text to an endpoint of an HTTPS issuer, nor beyond the
  // loopback for an issuer on the loopback without the opt-in
  if FIssuer.ToLower.StartsWith('https://') and not Result.ToLower.StartsWith('https://') then
    raise EIAM4DInvalidConfigurationException.Create(Format(
      'The userinfo_endpoint of issuer "%s" is not HTTPS', [FIssuer]));
  if (not FAllowInsecureHTTP) and (not TIAM4DClientConfig.IsInsecureHTTPURL(FIssuer)) and
    TIAM4DClientConfig.IsInsecureHTTPURL(Result) then
    raise EIAM4DInvalidConfigurationException.Create(Format(
      'The userinfo_endpoint of issuer "%s" is plain HTTP to a host other than the loopback: %s',
      [FIssuer, Result]));
end;

function TIAM4DUserInfoClient.ResolveEndpoint: string;
var
  LNow: Int64;
begin
  FEndpointLock.Enter;
  try
    if FEndpoint <> '' then
      Exit(FEndpoint);
    LNow := TIAM4DPlatformUtils.MonotonicMilliseconds;
    if (LNow < FDiscoveryRetryAt) and Assigned(FDiscoveryConfigError) then
      raise FDiscoveryConfigError.Clone;
    if LNow < FDiscoveryRetryAt then
      // Retry-After: what is left of the wait, rounded up
      raise EIAM4DHTTPServerErrorException.CreateFromResponse(503, '',
        'The userinfo endpoint is not known yet: the discovery failed',
        Integer((FDiscoveryRetryAt - LNow + 999) div 1000));
    // Under the lock: one discovery at a time, the others wait for its result
    try
      FEndpoint := DiscoverEndpoint;
    except
      on E: Exception do
      begin
        // From the failure, not from the start: a discovery that timed out lasted as long as the wait,
        // and every call queued behind it would repeat it
        FDiscoveryRetryAt := TIAM4DPlatformUtils.MonotonicMilliseconds + DISCOVERY_RETRY_SECONDS * 1000;
        // A configuration error stays one while the discovery is not repeated
        FreeAndNil(FDiscoveryConfigError);
        if E is EIAM4DInvalidConfigurationException then
          FDiscoveryConfigError := EIAM4DInvalidConfigurationException(E).Clone;
        raise;
      end;
    end;
    Result := FEndpoint;
  finally
    FEndpointLock.Leave;
  end;
end;

function TIAM4DUserInfoClient.FetchClaims(const AAccessToken, AExpectedSubject: string): TJSONObject;
var
  LEndpoint, LText, LChallenge, LRetryAfterText, LLocation, LContentType: string;
  LClient: THTTPClient;
  LResponse: IHTTPResponse;
  LHeaders: TNetHeaders;
  LStatus, LGeneration: Integer;
begin
  if AAccessToken.Trim.IsEmpty then
    raise EArgumentException.Create('FetchClaims: the access token is empty');
  if AExpectedSubject.Trim.IsEmpty then
    raise EArgumentException.Create('FetchClaims: the expected subject is empty');

  LEndpoint := ResolveEndpoint;
  SetLength(LHeaders, 1);
  LHeaders[0].Name := IAM4D_HTTP_HEADER_AUTHORIZATION;
  LHeaders[0].Value := IAM4D_HTTP_HEADER_AUTHORIZATION_BEARER + AAccessToken.Trim;
  // Borrowed: a THTTPClient serves one request at a time
  LClient := AcquireHTTPClient(LGeneration);
  try
    LResponse := TIAM4DHTTPClientFactory.Execute(LClient, 'GET', LEndpoint, nil, LHeaders,
      IAM4D_PROTOCOL_MAX_RESPONSE_BYTES);
    LStatus := LResponse.StatusCode;
    LChallenge := LResponse.HeaderValue['WWW-Authenticate'];
    LRetryAfterText := LResponse.HeaderValue['Retry-After'];
    LLocation := LResponse.HeaderValue['Location'];
    LContentType := LResponse.HeaderValue['Content-Type'];
    if LStatus = 200 then
      LText := LResponse.ContentAsString(TEncoding.UTF8);
    // Released before the client goes back to the pool, where another call may take it
    LResponse := nil;
  except
    // A cancelled or broken request: the client is not reused
    LResponse := nil;
    ReleaseHTTPClient(LClient, LGeneration, False);
    raise;
  end;
  ReleaseHTTPClient(LClient, LGeneration, True);

  // Never the body in the error: it may hold the data of the person
  if LStatus <> 200 then
    TIAM4DUserInfoResponse.RaiseError(LStatus, LChallenge, LRetryAfterText, LLocation);
  TIAM4DUserInfoResponse.CheckContentType(LContentType);

  Result := TIAM4DJSONUtils.SafeParseJSONObject(LText, 'UserInfo response');
  try
    // OpenID Connect Core 5.3.2: the sub of the UserInfo response is the one of the token
    if Result.GetValue<string>('sub', '') <> AExpectedSubject then
      raise EIAM4DSecurityValidationException.Create(
        'UserInfo response rejected: its subject (sub) is not the one of the token.', ecTokenInvalid);
  except
    Result.Free;
    raise;
  end;
end;

function TIAM4DUserInfoClient.GetUser(const AAccessToken: string; const AOptions: TIAM4DUserOptions): IIAM4DUser;
var
  LToken, LSubject: string;
  LClaims, LUserInfo, LMerged: TJSONObject;
begin
  LToken := AAccessToken.Trim;
  if LToken.IsEmpty then
    raise EArgumentException.Create('GetUser: the access token is empty');
  if not Assigned(FValidator) then
    raise EIAM4DInvalidConfigurationException.Create(
      'TIAM4DUserInfoClient.GetUser needs a JWT validator: create the client with one');

  LClaims := nil;
  try
    if not FValidator.ValidateToken(LToken, LClaims) then
      raise EIAM4DSecurityValidationException.Create('The access token is not valid.', ecTokenInvalid);
    if not Assigned(LClaims) then
      raise EIAM4DSecurityValidationException.Create('The access token has no claims.', ecTokenInvalid);
    // Before any request: no identity, no user (as FromClaims)
    LSubject := TIAM4DUserFactory.ReadString(LClaims, 'sub').ValueOrDefault;
    if LSubject.Trim.IsEmpty then
      raise EIAM4DSecurityValidationException.Create('The token has no subject (sub): the user cannot be identified',
        ecTokenInvalid);

    if AOptions.UseToken(LClaims) then
      Exit(TIAM4DUserFactory.FromClaims(LClaims, LClaims, AOptions.ClaimMap, usAccessToken));

    LUserInfo := FetchClaims(LToken, LSubject);
    try
      LMerged := TIAM4DUserFactory.MergeClaims(LClaims, LUserInfo);
      try
        Result := TIAM4DUserFactory.FromClaims(LMerged, LClaims, AOptions.ClaimMap, usUserInfo);
      finally
        LMerged.Free;
      end;
    finally
      LUserInfo.Free;
    end;
  finally
    LClaims.Free;
  end;
end;

end.
