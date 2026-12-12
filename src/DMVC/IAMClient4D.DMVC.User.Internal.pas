{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.DMVC.User.pas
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
/// The providers of Context.IAMUser (access token or UserInfo, cached per issuer, subject, client
/// and scopes) and the routines the IAMClient4D DMVC units share around them. Not part of the
/// public API: use TIAM4DJWTMiddlewareConfig.User, Context.IAMUser and Context.IAMUserProvider.
/// </summary>
unit IAMClient4D.DMVC.User.Internal;

interface

uses
  System.SysUtils,
  System.Generics.Collections,
  MVCFramework,
  IAMClient4D.Core,
  IAMClient4D.Common.Security,
  IAMClient4D.User,
  IAMClient4D.UserInfo,
  IAMClient4D.DMVC.Internal,
  IAMClient4D.DMVC.User;

type
  /// <summary>UserInfo response cached for an issuer, the Sub of the user, a client and its scopes</summary>
  TIAM4DCachedUserInfo = record
    // sub of the token it was read with: SubjectClaimName may name another claim
    TokenSubject: string;
    JSON: string;
  end;

  TIAM4DUserProvider = class(TInterfacedObject, IIAM4DUserProvider)
  private
    type
      // A UserInfo call in progress for a cache entry
      // The providers that share a cache may differ in timeouts and TLS settings: a failure is
      // shared only with the waiters of the same client configuration (AClientKey)
      IPendingLoad = interface
        /// <summary>
        /// Raises a copy of the failure of the call when it is of the identity provider and the call
        /// had the same client configuration
        /// </summary>
        procedure WaitForEnd(const AClientKey: string);
        /// <summary>AFailure: nil, or the exception that ended the call (not kept)</summary>
        procedure Ended(const AFailure: Exception; const AClientKey: string);
      end;

      // A UserInfo cache and the number of providers that use it: the last one frees it
      TSharedCache = class
      private
        // Calls in progress per cache key (under its monitor)
        FLoads: TDictionary<string, IPendingLoad>;
      public
        Key: string;
        Users: Integer;
        Cache: TIAM4DSubjectCache<TIAM4DCachedUserInfo>;
        constructor Create(ATTLSeconds, AMaxEntries: Integer);
        destructor Destroy; override;
        /// <summary>
        /// The call in progress for AKey. ALeader: there was none, the caller makes it and ends it
        /// with EndLoad; otherwise the caller waits for its end, then reads the cache
        /// </summary>
        function BeginLoad(const AKey: string; out ALeader: Boolean): IPendingLoad;
        procedure EndLoad(const AKey: string; const ALoad: IPendingLoad; const AFailure: Exception;
          const AClientKey: string);
      end;
  private
    FOptions: TIAM4DUserOptions;
    FSharedCache: TSharedCache;
    // UserInfo response per issuer, Sub of the user, client and scopes (FSharedCache.Cache)
    FCache: TIAM4DSubjectCache<TIAM4DCachedUserInfo>;
    // UserInfo endpoint (discovery, HTTP clients); nil without Issuer and UserInfoEndpoint
    FUserInfo: IIAM4DUserInfoClient;
    // Username claim of the map: a token without it reads UserInfo in every LoadMode, unless
    // FUsernameFallback (LoggedUser.UserName is then the prefixed subject)
    FUsernameClaim: TIAM4DClaimRef;
    FUsernameFallback: Boolean;
    // Timeouts, validation mode and certificate validator (by identity: its pins) of FUserInfo
    FClientKey: string;
    class function AcquireCache(const AKey: string; ATTLSeconds, AMaxEntries: Integer): TSharedCache; static;
    class procedure ReleaseCache(ACache: TSharedCache); static;
    /// <summary>UserInfo response as JSON text, its sub checked against ATokenSubject</summary>
    function FetchUserInfo(const AToken, ATokenSubject: string): string;
  public
    /// <param name="ASSLValidator">nil: the validation of the platform and of AHTTPConfig</param>
    constructor Create(const AConfig: TIAM4DUserProviderConfig; const AIssuer: string;
      const AHTTPConfig: TIAM4DHTTPClientConfig; const ASSLValidator: IIAM4DSSLCertificateValidator);
    destructor Destroy; override;
    function GetUser(AContext: TWebContext): IIAM4DUser;
    procedure Invalidate(const AIssuer, ASubject: string); overload;
    procedure Invalidate(const ASubject: string); overload;
    procedure Clear;
    function CacheCount: Integer;
  end;

/// <summary>
/// HTTP answer to a failed load of the user: 401 invalid_token (session ended, UserInfo of another
/// subject), 403 insufficient_scope (UserInfo answered 403, e.g. no openid scope), 503
/// temporarily_unavailable (identity provider not reachable or rate limiting, another 4xx of
/// UserInfo, ARetryAfter seconds when known, at most IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS) or 500 server_error (EIAM4DInvalidConfigurationException:
/// a configuration that no retry fixes).
/// AMessage is generic: never the data of the person nor the answer of the identity provider.
/// </summary>
function IAM4DUserLoadErrorStatus(const E: Exception; out AError, AMessage: string;
  out ARetryAfter: Integer): Integer;

/// <summary>
/// The user of the request (nil when not authenticated): the provider of the authenticator that
/// processed it or, for a custom authenticator, the access token with the default claim map.
/// </summary>
/// <exception cref="EIAM4DException">As IIAM4DUserProvider.GetUser</exception>
function IAM4DRequestUser(AContext: TWebContext): IIAM4DUser;

/// <summary>Writes the answer of IAM4DUserLoadErrorStatus (JSON body as the authentication errors)</summary>
procedure IAM4DWriteUserLoadError(AContext: TWebContext; const E: Exception);

/// <summary>
/// LoggedUser.UserName of an authenticated request whose token has no username (claim AUsernameClaim
/// of User.ClaimMap): read from the user of the request (UserInfo, then its cache). True when the
/// username is known or the request is not authenticated; otherwise writes the answer and returns
/// False: 401/503/500 as IAM4DWriteUserLoadError, 403 insufficient_scope when UserInfo has no username
/// either (a mapper of the client is missing). With UsernameFallbackToSubject the authenticator has
/// set the prefixed subject already: nothing to do here.
/// </summary>
function IAM4DEnsureUserName(AContext: TWebContext; const AUsernameClaim: string): Boolean;

/// <summary>Provider of the authenticator that processed the request (CONTEXT_KEY_AUTHENTICATED_BY)</summary>
function IAM4DFindUserProvider(const AMarker: string): IIAM4DUserProvider;
procedure IAM4DRegisterUserProvider(const AMarker: string; const AProvider: IIAM4DUserProvider);
procedure IAM4DUnregisterUserProvider(const AMarker: string);

implementation

uses
  System.Math,
  System.SyncObjs,
  System.JSON,
  System.Generics.Defaults,
  IAMClient4D.Exceptions,
  MVCFramework.Commons,
  MVCFramework.Logger,
  IAMClient4D.Common.UnitGate,
  IAMClient4D.DMVC.Common;

var
  // Also guards GCaches
  GProvidersLock: TCriticalSection;
  GProviders: TDictionary<string, IIAM4DUserProvider>;
  // UserInfo caches per configuration (not owned: a cache still in use outlives the finalization)
  GCaches: TDictionary<string, TIAM4DUserProvider.TSharedCache>;
  // Custom authenticators: token only, default map, never the network
  GDefaultProvider: IIAM4DUserProvider;
  // Gate of the four globals above, open from the initialization to the finalization. WebBroker may
  // free its web modules (and their authenticators) after it, and a request may still be served
  GGate: TIAM4DUnitGate;

// Strings of a claim that is a space-separated string or an array of strings
procedure AddScopes(const AClaims: TJSONObject; const AName: string; AScopes: TList<string>);
var
  LValue, LItem: TJSONValue;
  LScope: string;
begin
  LValue := AClaims.GetValue(AName);
  if LValue is TJSONString then
  begin
    for LScope in TJSONString(LValue).Value.Split([' '], TStringSplitOptions.ExcludeEmpty) do
      AScopes.Add(LScope);
  end
  else if LValue is TJSONArray then
    for LItem in TJSONArray(LValue) do
      if (LItem is TJSONString) and not TJSONString(LItem).Value.Trim.IsEmpty then
        AScopes.Add(TJSONString(LItem).Value.Trim);
end;

// azp + #1 + the scopes of the token (scope, or scp of Entra ID without it), sorted, no duplicates:
// what the UserInfo response depends on besides the user
function UserInfoVariant(const AClaims: TJSONObject): string;
var
  LScopes: TList<string>;
  LUnique: TArray<string>;
  I: Integer;
begin
  LScopes := TList<string>.Create;
  try
    AddScopes(AClaims, 'scope', LScopes);
    if LScopes.Count = 0 then
      AddScopes(AClaims, 'scp', LScopes);
    LScopes.Sort(TStringComparer.Ordinal);
    LUnique := nil;
    for I := 0 to LScopes.Count - 1 do
      if (I = 0) or (LScopes[I] <> LScopes[I - 1]) then
        LUnique := LUnique + [LScopes[I].Replace(#1, '')];
  finally
    LScopes.Free;
  end;
  Result := TIAM4DUserFactory.ReadString(AClaims, 'azp').ValueOrDefault.Replace(#1, '') + #1 +
    string.Join(' ', LUnique);
end;

// Token only, default map, never the network
function NewDefaultProvider: IIAM4DUserProvider;
begin
  Result := TIAM4DUserProvider.Create(TIAM4DUserProviderConfig.Default, '',
    TIAM4DHTTPClientConfig.Create(10000, 15000, svmStrict), nil);
end;

function IAM4DRequestUser(AContext: TWebContext): IIAM4DUser;
var
  LProvider: IIAM4DUserProvider;
begin
  LProvider := IAM4DFindUserProvider(AContext.Data[CONTEXT_KEY_AUTHENTICATED_BY]);
  if not Assigned(LProvider) and GGate.Enter then
  try
    LProvider := GDefaultProvider;
  finally
    GGate.Leave;
  end;
  // After the finalization (a request still served): one of its own, the user of the token alone
  if not Assigned(LProvider) then
    LProvider := NewDefaultProvider;
  Result := LProvider.GetUser(AContext);
end;

// 401 or 403 with the bearer challenge, 503 with Retry-After, 500; JSON body as the authentication errors
procedure WriteUserAnswer(AContext: TWebContext; AStatus: Integer; const AError, AMessage: string;
  ARetryAfter: Integer);
var
  LBodyError: string;
  LBody: TJSONObject;
begin
  if AStatus >= 500 then
  begin
    if ARetryAfter > 0 then
      AContext.Response.SetCustomHeader('Retry-After', IntToStr(ARetryAfter));
    LBodyError := AError;
  end
  else
  begin
    AContext.Response.SetCustomHeader('WWW-Authenticate',
      BearerChallenge(AContext.Data[CONTEXT_KEY_REALM], AError, AMessage));
    if AStatus = 401 then
      LBodyError := 'unauthorized'
    else
      LBodyError := 'forbidden';
  end;
  LBody := TJSONObject.Create;
  try
    LBody.AddPair('error', LBodyError);
    LBody.AddPair('message', AMessage);
    LBody.AddPair('status', TJSONNumber.Create(AStatus));
    AContext.Response.StatusCode := AStatus;
    AContext.Response.ContentType := TMVCMediaType.APPLICATION_JSON;
    AContext.Response.Content := LBody.ToJSON;
  finally
    LBody.Free;
  end;
end;

procedure IAM4DWriteUserLoadError(AContext: TWebContext; const E: Exception);
var
  LStatus, LRetryAfter: Integer;
  LError, LMessage: string;
begin
  LStatus := IAM4DUserLoadErrorStatus(E, LError, LMessage, LRetryAfter);
  if LStatus >= 500 then
    LogE('User information unavailable [' + E.ClassName + ']: ' + SanitizeLogText(E.Message))
  else
    LogD('User information refused [' + E.ClassName + ']: ' + SanitizeLogText(E.Message));
  WriteUserAnswer(AContext, LStatus, LError, LMessage, LRetryAfter);
end;

function IAM4DEnsureUserName(AContext: TWebContext; const AUsernameClaim: string): Boolean;
var
  LUser: IIAM4DUser;
begin
  Result := True;
  if (AContext.Data[CONTEXT_KEY_AUTH_STATUS] <> AUTH_STATUS_AUTHENTICATED) or
    not AContext.LoggedUser.UserName.IsEmpty then
    Exit;
  try
    LUser := IAM4DRequestUser(AContext);
  except
    on E: Exception do
    begin
      IAM4DWriteUserLoadError(AContext, E);
      Exit(False);
    end;
  end;
  if Assigned(LUser) and LUser.Username.HasValue then
  begin
    AContext.LoggedUser.UserName := LUser.Username.Value;
    Exit;
  end;
  // A configuration matter of the realm, not of the caller: the claim name only, no data of the person
  LogW('The username (claim "' + SanitizeLogText(AUsernameClaim) + '") is neither in the access token ' +
    'nor in UserInfo: add a mapper of the claim to UserInfo in the identity provider');
  WriteUserAnswer(AContext, 403, 'insufficient_scope', 'The token does not give access to the username', 0);
  Result := False;
end;

function IAM4DFindUserProvider(const AMarker: string): IIAM4DUserProvider;
begin
  Result := nil;
  if not GGate.Enter then
    Exit;
  try
    GProvidersLock.Enter;
    try
      if not GProviders.TryGetValue(AMarker, Result) then
        Result := nil;
    finally
      GProvidersLock.Leave;
    end;
  finally
    GGate.Leave;
  end;
end;

procedure IAM4DRegisterUserProvider(const AMarker: string; const AProvider: IIAM4DUserProvider);
var
  LReplaced: IIAM4DUserProvider; // released after the gate: its destructor releases its cache
begin
  if not GGate.Enter then
    Exit;
  try
    GProvidersLock.Enter;
    try
      GProviders.TryGetValue(AMarker, LReplaced);
      GProviders.AddOrSetValue(AMarker, AProvider);
    finally
      GProvidersLock.Leave;
    end;
  finally
    GGate.Leave;
  end;
end;

procedure IAM4DUnregisterUserProvider(const AMarker: string);
var
  LRemoved: IIAM4DUserProvider; // released after the gate
begin
  // After the finalization: the registry is gone already
  if not GGate.Enter then
    Exit;
  try
    GProvidersLock.Enter;
    try
      if GProviders.TryGetValue(AMarker, LRemoved) then
        GProviders.Remove(AMarker);
    finally
      GProvidersLock.Leave;
    end;
  finally
    GGate.Leave;
  end;
end;

function IAM4DUserLoadErrorStatus(const E: Exception; out AError, AMessage: string;
  out ARetryAfter: Integer): Integer;
begin
  ARetryAfter := 0;
  // No usable UserInfo endpoint (e.g. a discovery document without it): neither temporary nor a
  // matter of the caller
  if E is EIAM4DInvalidConfigurationException then
  begin
    AError := 'server_error';
    AMessage := 'User information not available: server configuration';
    Exit(500);
  end;
  if E is EIAM4DSessionEndedException then
  begin
    AError := 'invalid_token';
    AMessage := 'The session has ended';
    Exit(401);
  end;
  if E is EIAM4DSecurityValidationException then
  begin
    AError := 'invalid_token';
    AMessage := 'The user of the token could not be verified';
    Exit(401);
  end;
  // The token is refused for this resource (RFC 6750 3.1); another 4xx (rate limiting, wrong
  // endpoint) is not a matter of the caller
  if (E is EIAM4DHTTPClientErrorException) and (EIAM4DHTTPClientErrorException(E).StatusCode = 403) then
  begin
    AError := 'insufficient_scope';
    AMessage := 'The token does not allow reading the user';
    Exit(403);
  end;
  if E is EIAM4DHTTPServerErrorException then
    // A value of the server, up to MaxInt (TryParseRetryAfter)
    ARetryAfter := Min(EIAM4DHTTPServerErrorException(E).RetryAfterSeconds, IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS);
  AError := 'temporarily_unavailable';
  AMessage := 'User information temporarily unavailable';
  Result := 503;
end;

{ TIAM4DUserProvider }

constructor TIAM4DUserProvider.Create(const AConfig: TIAM4DUserProviderConfig; const AIssuer: string;
  const AHTTPConfig: TIAM4DHTTPClientConfig; const ASSLValidator: IIAM4DSSLCertificateValidator);
var
  LIssuer: string;
begin
  inherited Create;
  if AConfig.CacheTTLSeconds < 0 then
    raise EIAM4DInvalidConfigurationException.Create('TIAM4DUserProviderConfig.CacheTTLSeconds must be 0 or greater.');
  if AConfig.MaxCacheEntries < 1 then
    raise EIAM4DInvalidConfigurationException.Create('TIAM4DUserProviderConfig.MaxCacheEntries must be 1 or greater.');
  FOptions := AConfig.Options;
  FUsernameClaim := AConfig.ClaimMap[upUsername];
  FUsernameFallback := AConfig.UsernameFallbackToSubject;
  LIssuer := AIssuer.Trim.TrimRight(['/']);
  // A load mode that calls UserInfo, and no way to find its endpoint: every request would fail
  if (AConfig.LoadMode <> ulmTokenOnly) and LIssuer.IsEmpty and AConfig.UserInfoEndpoint.Trim.IsEmpty then
    raise EIAM4DInvalidConfigurationException.Create('TIAM4DUserProviderConfig.LoadMode calls the UserInfo ' +
      'endpoint: it needs the Issuer or UserInfoEndpoint.');
  // Without either the provider still serves the token alone; a UserInfo call raises
  if not (LIssuer.IsEmpty and AConfig.UserInfoEndpoint.Trim.IsEmpty) then
    FUserInfo := TIAM4DUserInfoClient.Create(LIssuer, AHTTPConfig, ASSLValidator, AConfig.UserInfoEndpoint,
      AConfig.AllowInsecureHTTP);
  FClientKey := string.Join(#0, [IntToStr(AHTTPConfig.ConnectionTimeout), IntToStr(AHTTPConfig.ResponseTimeout),
    IntToStr(Ord(AHTTPConfig.SSLValidationMode)), IntToHex(NativeUInt(Pointer(ASSLValidator)), SizeOf(Pointer) * 2)]);
  FSharedCache := AcquireCache(string.Join(#0, [LIssuer, AConfig.UserInfoEndpoint.Trim,
    IntToStr(AConfig.CacheTTLSeconds), IntToStr(AConfig.MaxCacheEntries)]),
    AConfig.CacheTTLSeconds, AConfig.MaxCacheEntries);
  FCache := FSharedCache.Cache;
end;

destructor TIAM4DUserProvider.Destroy;
begin
  if Assigned(FSharedCache) then
    ReleaseCache(FSharedCache);
  FUserInfo := nil;
  inherited;
end;

type
  TPendingLoad = class(TInterfacedObject, TIAM4DUserProvider.IPendingLoad)
  private
    FEnded: TEvent;
    // Failure of the identity provider shared with the waiters, and the client configuration of the
    // call; set before FEnded
    FFailure: EIAM4DException;
    FFailureClientKey: string;
  public
    constructor Create;
    destructor Destroy; override;
    procedure WaitForEnd(const AClientKey: string);
    procedure Ended(const AFailure: Exception; const AClientKey: string);
  end;

constructor TPendingLoad.Create;
begin
  inherited Create;
  FEnded := TEvent.Create(nil, True, False, '');
end;

destructor TPendingLoad.Destroy;
begin
  FFailure.Free;
  FEnded.Free;
  inherited;
end;

procedure TPendingLoad.WaitForEnd(const AClientKey: string);
begin
  // Ends with the call it waits for, which the timeouts of its HTTP client bound
  FEnded.WaitFor(INFINITE);
  // The identity provider failed (5xx, 429, network, timeout, certificate, configuration): another
  // call with the same settings now would wait as long and fail the same way
  if Assigned(FFailure) and (FFailureClientKey = AClientKey) then
    raise FFailure.Clone;
end;

procedure TPendingLoad.Ended(const AFailure: Exception; const AClientKey: string);
begin
  try
    FFailureClientKey := AClientKey;
    // Failures of the identity provider or of the configuration only. Anything else (401, 403,
    // another 4xx, another subject, an unexpected answer) may be about the token of the call
    if (AFailure is EIAM4DHTTPServerErrorException) or (AFailure is EIAM4DNetworkTimeoutException) or
      (AFailure is EIAM4DNetworkUnreachableException) or (AFailure is EIAM4DSSLCertificateException) or
      (AFailure is EIAM4DInvalidConfigurationException) then
      FFailure := EIAM4DException(AFailure).Clone;
  finally
    FEnded.SetEvent;
  end;
end;

constructor TIAM4DUserProvider.TSharedCache.Create(ATTLSeconds, AMaxEntries: Integer);
begin
  inherited Create;
  Cache := TIAM4DSubjectCache<TIAM4DCachedUserInfo>.Create(ATTLSeconds, AMaxEntries);
  FLoads := TDictionary<string, IPendingLoad>.Create;
end;

destructor TIAM4DUserProvider.TSharedCache.Destroy;
begin
  FLoads.Free;
  Cache.Free;
  inherited;
end;

function TIAM4DUserProvider.TSharedCache.BeginLoad(const AKey: string; out ALeader: Boolean): IPendingLoad;
begin
  TMonitor.Enter(FLoads);
  try
    ALeader := not FLoads.TryGetValue(AKey, Result);
    if ALeader then
    begin
      Result := TPendingLoad.Create;
      FLoads.Add(AKey, Result);
    end;
  finally
    TMonitor.Exit(FLoads);
  end;
end;

procedure TIAM4DUserProvider.TSharedCache.EndLoad(const AKey: string; const ALoad: IPendingLoad;
  const AFailure: Exception; const AClientKey: string);
begin
  TMonitor.Enter(FLoads);
  try
    FLoads.Remove(AKey);
  finally
    TMonitor.Exit(FLoads);
  end;
  ALoad.Ended(AFailure, AClientKey);
end;

class function TIAM4DUserProvider.AcquireCache(const AKey: string; ATTLSeconds,
  AMaxEntries: Integer): TSharedCache;
begin
  // Before the initialization or after the finalization: a cache of its own
  if not GGate.Enter then
  begin
    Result := TSharedCache.Create(ATTLSeconds, AMaxEntries);
    Result.Users := 1;
    Exit;
  end;
  try
    GProvidersLock.Enter;
    try
      if not GCaches.TryGetValue(AKey, Result) then
      begin
        Result := TSharedCache.Create(ATTLSeconds, AMaxEntries);
        try
          Result.Key := AKey;
          GCaches.Add(AKey, Result);
        except
          Result.Free;
          raise;
        end;
      end;
      Inc(Result.Users);
    finally
      GProvidersLock.Leave;
    end;
  finally
    GGate.Leave;
  end;
end;

class procedure TIAM4DUserProvider.ReleaseCache(ACache: TSharedCache);
var
  LRegistered: TSharedCache;
  LUnused: Boolean;
begin
  if not GGate.Enter then
  begin
    // After the finalization (WebBroker frees its web modules later, a request may still be served):
    // the registry is gone, other providers of the cache may be released at the same time. Every
    // change under the lock ended before the gate closed
    if TInterlocked.Decrement(ACache.Users) = 0 then
      ACache.Free;
    Exit;
  end;
  try
    GProvidersLock.Enter;
    try
      LUnused := TInterlocked.Decrement(ACache.Users) = 0;
      if LUnused and GCaches.TryGetValue(ACache.Key, LRegistered) and (LRegistered = ACache) then
        GCaches.Remove(ACache.Key);
    finally
      GProvidersLock.Leave;
    end;
  finally
    GGate.Leave;
  end;
  // No provider holds it, and the registry no longer hands it out
  if LUnused then
    ACache.Free;
end;

function TIAM4DUserProvider.FetchUserInfo(const AToken, ATokenSubject: string): string;
var
  LClaims: TJSONObject;
begin
  if not Assigned(FUserInfo) then
    raise EIAM4DInvalidConfigurationException.Create('The userinfo endpoint needs the Issuer or ' +
      'TIAM4DUserProviderConfig.UserInfoEndpoint.');
  // No subject to check the answer against: refused as an answer of another subject would be
  if ATokenSubject.Trim.IsEmpty then
    raise EIAM4DSecurityValidationException.Create(
      'The token has no subject (sub): its UserInfo response cannot be checked.', ecTokenInvalid);
  LClaims := FUserInfo.FetchClaims(AToken, ATokenSubject);
  try
    Result := LClaims.ToJSON;
  finally
    LClaims.Free;
  end;
end;

function TIAM4DUserProvider.GetUser(AContext: TWebContext): IIAM4DUser;
var
  LValue, LProfileValue: TJSONValue;
  LClaims, LProfile, LMerged: TJSONObject;
  LProfileJSON, LTokenSubject, LIssuer, LSubject, LKey: string;
  LSource: TIAM4DUserSource;
  LEntry: TIAM4DCachedUserInfo;
  LGeneration: UInt64;
  LCached, LLeader: Boolean;
  LPending, LWaitFor: IPendingLoad;
  LFailure: Exception;
begin
  Result := nil;
  if AContext.Data[CONTEXT_KEY_AUTH_STATUS] <> AUTH_STATUS_AUTHENTICATED then
    Exit;
  LValue := TJSONObject.ParseJSONValue(AContext.Data[CONTEXT_KEY_JWT_CLAIMS]);
  try
    if not (LValue is TJSONObject) then
      Exit;
    LClaims := TJSONObject(LValue);
    LTokenSubject := TIAM4DUserFactory.ReadString(LClaims, 'sub').ValueOrDefault;
    LIssuer := TIAM4DUserFactory.ReadString(LClaims, 'iss').ValueOrDefault;
    // Subject of SubjectClaimName and roles after the claims transformer, as LoggedUser
    LSubject := '';
    if not (Assigned(AContext.LoggedUser.CustomData) and AContext.LoggedUser.CustomData.TryGetValue('sub', LSubject)) then
      LSubject := LTokenSubject;

    // Loaded already in this request
    if AContext.Data.ContainsKey(CONTEXT_KEY_USER_PROFILE) then
    begin
      LProfileJSON := AContext.Data[CONTEXT_KEY_USER_PROFILE];
      LSource := TIAM4DUserSource(StrToIntDef(AContext.Data[CONTEXT_KEY_USER_SOURCE], Ord(usAccessToken)));
    end
    // The token alone only with the username: without it, UserInfo also in ulmTokenOnly (a provider
    // without UserInfo endpoint keeps the token; with the fallback the subject is the username)
    else if FOptions.UseToken(LClaims) and (not Assigned(FUserInfo) or FUsernameFallback or
      FUsernameClaim.IsEmpty or TIAM4DUserFactory.ReadString(LClaims, FUsernameClaim).HasValue) then
    begin
      LProfileJSON := LClaims.ToJSON;
      LSource := usAccessToken;
    end
    else
    begin
      // The Sub of the user, as Invalidate(User.Issuer, User.Sub), and the client and scopes of the
      // token: UserInfo answers with the claims of that client and those scopes
      LKey := TIAM4DSubjectCache<TIAM4DCachedUserInfo>.Key(LIssuer, LSubject, UserInfoVariant(LClaims));
      // The generation also on a miss: a load that an Invalidate overtakes is not cached. An entry
      // read with the token of another sub (SubjectClaimName not unique) is not used
      LCached := FCache.TryGet(LKey, LEntry, LGeneration) and (LEntry.TokenSubject = LTokenSubject);
      if not LCached then
      begin
        LPending := nil;
        LFailure := nil;
        // From BeginLoad on: the call it registers ends whatever is raised, or its waiters hang
        try
          try
            // One call for the requests of the same entry that arrive together: the others wait for it,
            // then read the cache. A call that failed for the identity provider fails them too; for
            // its token, or not cached: each makes its own
            if FCache.Enabled then
            begin
              LWaitFor := FSharedCache.BeginLoad(LKey, LLeader);
              if LLeader then
                LPending := LWaitFor
              else
                LWaitFor.WaitForEnd(FClientKey);
              LWaitFor := nil;
              // Loaded by the call waited for, or by one that ended just before this one began
              LCached := FCache.TryGet(LKey, LEntry, LGeneration) and (LEntry.TokenSubject = LTokenSubject);
            end;
            if not LCached then
            begin
              LEntry.TokenSubject := LTokenSubject;
              LEntry.JSON := FetchUserInfo(AContext.Data[CONTEXT_KEY_JWT_TOKEN], LTokenSubject);
              FCache.Store(LKey, LEntry, LGeneration);
            end;
          except
            // Still alive in the finally: freed once handled
            on E: Exception do
            begin
              LFailure := E;
              raise;
            end;
          end;
        finally
          if Assigned(LPending) then
            FSharedCache.EndLoad(LKey, LPending, LFailure, FClientKey);
        end;
      end;
      LProfileJSON := LEntry.JSON;
      LSource := usUserInfo;
    end;
    AContext.Data[CONTEXT_KEY_USER_PROFILE] := LProfileJSON;
    AContext.Data[CONTEXT_KEY_USER_SOURCE] := IntToStr(Ord(LSource));

    LProfileValue := TJSONObject.ParseJSONValue(LProfileJSON);
    try
      if LProfileValue is TJSONObject then
        LProfile := TJSONObject(LProfileValue)
      else
        LProfile := nil;
      // UserInfo (cached per subject) merged over the access token of this request
      LMerged := nil;
      try
        if LSource = usUserInfo then
        begin
          LMerged := TIAM4DUserFactory.MergeClaims(LClaims, LProfile);
          LProfile := LMerged;
        end;
        Result := TIAM4DUserFactory.Build(LSubject, LIssuer, TIAM4DUserFactory.ReadNumericDate(LClaims, 'auth_time'),
          AContext.LoggedUser.Roles.ToArray, LProfile, FOptions.ClaimMap, LSource);
      finally
        LMerged.Free;
      end;
    finally
      LProfileValue.Free;
    end;
  finally
    LValue.Free;
  end;
end;

procedure TIAM4DUserProvider.Invalidate(const AIssuer, ASubject: string);
begin
  FCache.Invalidate(AIssuer.TrimRight(['/']), ASubject);
  // Also as written in the tokens, with a trailing slash
  if AIssuer.EndsWith('/') then
    FCache.Invalidate(AIssuer, ASubject);
end;

procedure TIAM4DUserProvider.Invalidate(const ASubject: string);
begin
  FCache.InvalidateSubject(ASubject);
end;

procedure TIAM4DUserProvider.Clear;
begin
  FCache.Clear;
end;

function TIAM4DUserProvider.CacheCount: Integer;
begin
  Result := FCache.Count;
end;

initialization
  GProvidersLock := TCriticalSection.Create;
  GProviders := TDictionary<string, IIAM4DUserProvider>.Create;
  GCaches := TDictionary<string, TIAM4DUserProvider.TSharedCache>.Create;
  GDefaultProvider := NewDefaultProvider;
  GGate.Open;

finalization
  // A thread that comes later finds the gate closed; one that does not leave it keeps the objects
  // and GDefaultProvider (the RTL then releases only the variable). The providers released here
  // release their caches the way of a later thread
  if GGate.Close then
  begin
    GDefaultProvider := nil;
    FreeAndNil(GProviders);
    // The caches still in use are freed by their last provider
    FreeAndNil(GCaches);
    FreeAndNil(GProvidersLock);
  end
  else
    TIAM4DUnitGate.Keep(GDefaultProvider);

end.
