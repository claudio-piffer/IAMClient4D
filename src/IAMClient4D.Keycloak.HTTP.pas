{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Keycloak.HTTP.pas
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
/// HTTP clients of TIAM4DKeycloakClient and its requests to the Keycloak endpoints. Not part of the public API.
/// </summary>
unit IAMClient4D.Keycloak.HTTP;

interface

uses
  System.SysUtils,
  System.Classes,
  System.JSON,
  System.SyncObjs,
  System.Generics.Collections,
  System.Net.HttpClient,
  IAMClient4D.Core,
  IAMClient4D.Common.Security,
  IAMClient4D.Keycloak.Setup;

type
  /// <summary>
  /// Internal to TIAM4DKeycloakClient: not part of the public API.
  /// The HTTP clients of a Keycloak client and its requests to the endpoints of a configuration
  /// (discovery, token, UserInfo, revocation, end session)
  /// </summary>
  TIAM4DKeycloakHTTP = class
  private
    FSSLHelper: TIAM4DHTTPClientSSLHelper;

    // Pool of HTTP clients (connection reuse): each request borrows one, so the calls of a client
    // run in parallel. A new configuration or a change of the pins of the validator, by anyone,
    // bumps the generation: the clients of the previous one are freed when they come back (a
    // connection they keep open was checked against the pins of their time). The pool creates its
    // clients with FHTTPClientConfig. Under FHTTPClientLock, a leaf: nothing is taken or called under it
    FHTTPClientPool: TStack<THTTPClient>;
    FHTTPClientGeneration: Integer;
    FHTTPClientConfig: TIAM4DClientConfig;
    FHTTPClientSetupGeneration: Int64;
    // PinsVersionOf the validator for the clients of FHTTPClientGeneration
    FPinsVersion: Int64;
    FHTTPClientLock: TCriticalSection;

    /// <summary>
    /// A client of the pool when the pool is of the configuration of ASetup (APooled). Otherwise (a
    /// request overtaken by a new configuration, e.g. the logout of a session it does not store) a
    /// client built from ASetup.Config, never pooled: the clients of the pool have the SSL mode and
    /// timeouts of the other configuration. Each client checks certificates in the SSL mode of the
    /// configuration it was built from (TIAM4DHTTPClientSSLHelper.HandlerFor), whatever the current
    /// mode of the shared validator
    /// </summary>
    function AcquireHTTPClient(const ASetup: TIAM4DKeycloakSetup; out AGeneration: Integer;
      out APooled: Boolean): THTTPClient;
    procedure ReleaseHTTPClient(AClient: THTTPClient; AGeneration: Integer);
    // PinsVersionOf the validator, read before FHTTPClientLock (the lock of the validator is a leaf too)
    function CurrentPinsVersion: Int64;
    // Under FHTTPClientLock: records AVersion when the pins changed since FPinsVersion. A version older
    // than FPinsVersion (read before a change by a thread that took the lock late) is ignored.
    // IAM4D_PINS_VERSION_UNKNOWN is a change once: from then on no client is pooled
    function AdvancePinsLocked(AVersion: Int64): Boolean;
    // Under FHTTPClientLock: pins changed (AdvancePinsLocked) bump the generation; the pooled clients
    // go to AStale, freed by the caller after the lock
    procedure SyncPinsLocked(AVersion: Int64; var AStale: TArray<THTTPClient>);
    class procedure FreeClients(const AClients: TArray<THTTPClient>); static;
    /// <summary>
    /// The body of a failed answer for an error message: trimmed, cut after 512 characters (a
    /// proxy's HTML error page), the status text when empty
    /// </summary>
    class function ResponseDetail(const AResponse: IHTTPResponse): string; static;
  public
    /// <summary>The HTTP clients check certificates with ASSLValidator, the one of the client</summary>
    constructor Create(const ASSLValidator: IIAM4DSSLCertificateValidator);
    destructor Destroy; override;

    /// <summary>
    /// An HTTP client of the current configuration, not pooled, with the generation of that
    /// configuration (read in the same lock)
    /// </summary>
    function CreateHTTPClientOf(out AGeneration: Integer): THTTPClient;
    /// <summary>
    /// Generation of the HTTP clients: it changes with a configuration and with any change of the
    /// pins of the validator (TIAM4DSSLCertificateValidator.PinsVersion). A client of another
    /// generation must not be reused
    /// </summary>
    function HTTPClientGeneration: Integer;
    /// <summary>
    /// False while the validator has pins whose changes cannot be seen (an implementation of your
    /// own, IAM4D_PINS_VERSION_UNKNOWN): no HTTP client may be reused, whatever the generation
    /// </summary>
    function ReusesHTTPClients: Boolean;
    /// <summary>Runs AOperation on an HTTP client of the configuration of ASetup (AcquireHTTPClient)</summary>
    function ExecuteCallHTTP<T>(const ASetup: TIAM4DKeycloakSetup; const AOperation: TFunc<THTTPClient, T>): T;
    /// <summary>
    /// Frees the pooled clients; the borrowed ones are freed when they come back. The next ones are
    /// created with AConfig, for the configuration ASetupGeneration: AConfig must be the Config of
    /// the setup of that generation (AcquireHTTPClient builds from the setup it is given)
    /// </summary>
    procedure DiscardHTTPClients(const AConfig: TIAM4DClientConfig; ASetupGeneration: Int64);

    /// <summary>
    /// Discovery document of the configuration of ASetup, through the pool. AOwnRequestsOnly: the
    /// client has pinned keys or a validator given (read under its FConfigLock), the discovery cache
    /// is not used
    /// </summary>
    function FetchEndpoints(const ASetup: TIAM4DKeycloakSetup; AOwnRequestsOnly: Boolean): TIAM4DWellKnownEndpoints;
    /// <summary>
    /// GET of the UserInfo endpoint with AAccessToken; the parsed answer (the caller frees it).
    /// The subject is not checked here. A 5xx, a 429 and a connection error are tried once more
    /// </summary>
    /// <exception cref="EIAM4DSessionEndedException">401: the token is refused, the session is over</exception>
    /// <exception cref="EIAM4DHTTPServerErrorException">5xx or 429, also at the second attempt</exception>
    /// <exception cref="EIAM4DHTTPClientErrorException">Another 4xx (e.g. 403 insufficient_scope)</exception>
    function FetchUserInfo(const ASetup: TIAM4DKeycloakSetup; const AAccessToken: string): TJSONObject;
    /// <summary>
    /// Posts a form (application/x-www-form-urlencoded) and returns the response, whatever its
    /// status. The form may hold a password, a secret or a refresh token: its encoded copies
    /// and the lines of AParams are wiped after the request (AParams is left empty)
    /// </summary>
    function SendFormRequest(const ASetup: TIAM4DKeycloakSetup; const AURL: string; const AParams: TStrings): IHTTPResponse;
    /// <summary>
    /// Posts a form to the token endpoint (SendFormRequest)
    /// </summary>
    function SendTokenRequest(const ASetup: TIAM4DKeycloakSetup; const AParams: TStrings): IHTTPResponse;
    /// <exception cref="EIAM4DException">Raised when HTTP request fails or response is not 200/201</exception>
    /// <exception cref="EIAM4DNetworkUnreachableException">Raised on network errors</exception>
    function PostToTokenEndpoint(const ASetup: TIAM4DKeycloakSetup; const AParams: TStrings): TJSONObject;
    function ExchangeCodeForTokens(const ASetup: TIAM4DKeycloakSetup; const ACode, ACodeVerifier: string): TIAM4DTokens;
    /// <summary>
    /// POSTs one token to the revocation endpoint; unsupported_token_type is not an error
    /// (a server that cannot revoke access tokens: they expire)
    /// </summary>
    procedure RevokeToken(const ASetup: TIAM4DKeycloakSetup; const AToken, ATokenTypeHint: string);
    /// <summary>
    /// Ends a Keycloak session: POST of its refresh token to the end session endpoint
    /// (back-channel: no browser cookies needed). A refresh token Keycloak refuses (invalid_grant:
    /// revoked, expired, unknown) means there is nothing left to end: no exception
    /// </summary>
    /// <exception cref="EIAM4DException">Any other answer, or the request fails (network)</exception>
    procedure LogoutWithRefreshToken(const ASetup: TIAM4DKeycloakSetup; const ARefreshToken: string);

    class function EncodeFormParams(const AParams: TStrings): string; static;
    /// <exception cref="EIAM4DException">Raised when response status is not 200 or 201</exception>
    class procedure EnsureResponseHTTP200OrFail(const AResponse: IHTTPResponse; const AContext: string); static;
    /// <summary>
    /// True for an OAuth2 invalid_grant answer (400/401), with its error_description
    /// </summary>
    class function IsInvalidGrant(const AResponse: IHTTPResponse; out ADescription: string): Boolean; static;
  end;

implementation

uses
  System.Character,
  System.NetConsts,
  System.NetEncoding,
  System.Net.URLClient,
  IAMClient4D.Common.Constants,
  IAMClient4D.Common.JSONUtils,
  IAMClient4D.Common.SecureMemory,
  IAMClient4D.Exceptions,
  IAMClient4D.User,
  IAMClient4D.Discovery.Cache;

const
  // Idle clients kept for reuse; more concurrent requests create extra clients, freed afterwards
  IAM4D_HTTP_CLIENT_POOL_SIZE = 4;
  // UserInfo: attempts in all when the answer is a 5xx or a 429, or the connection fails
  USERINFO_ATTEMPTS = 2;

{ TIAM4DKeycloakHTTP }

constructor TIAM4DKeycloakHTTP.Create(const ASSLValidator: IIAM4DSSLCertificateValidator);
begin
  inherited Create;
  // Lock and pool first: a helper that raises leaves Destroy what it needs
  FHTTPClientLock := TCriticalSection.Create;
  FHTTPClientPool := TStack<THTTPClient>.Create;
  FSSLHelper := TIAM4DHTTPClientSSLHelper.Create(ASSLValidator);
  FPinsVersion := CurrentPinsVersion;
end;

destructor TIAM4DKeycloakHTTP.Destroy;
begin
  // Also after a constructor that raised: each step uses only what was created
  if Assigned(FHTTPClientLock) and Assigned(FHTTPClientPool) then
    DiscardHTTPClients(Default(TIAM4DClientConfig), 0);
  FHTTPClientPool.Free;
  FHTTPClientLock.Free;

  FSSLHelper.Free;
  inherited;
end;

function TIAM4DKeycloakHTTP.CurrentPinsVersion: Int64;
begin
  Result := TIAM4DSSLCertificateValidator.PinsVersionOf(FSSLHelper.SSLValidator);
end;

function TIAM4DKeycloakHTTP.AdvancePinsLocked(AVersion: Int64): Boolean;
begin
  if AVersion = IAM4D_PINS_VERSION_UNKNOWN then
    Result := FPinsVersion <> IAM4D_PINS_VERSION_UNKNOWN
  else
    // A TIAM4DSSLCertificateValidator only counts up
    Result := (FPinsVersion = IAM4D_PINS_VERSION_UNKNOWN) or (AVersion > FPinsVersion);
  if Result then
    FPinsVersion := AVersion;
end;

procedure TIAM4DKeycloakHTTP.SyncPinsLocked(AVersion: Int64; var AStale: TArray<THTTPClient>);
begin
  if not AdvancePinsLocked(AVersion) then
    Exit;
  Inc(FHTTPClientGeneration);
  AStale := FHTTPClientPool.ToArray;
  FHTTPClientPool.Clear;
end;

function TIAM4DKeycloakHTTP.ReusesHTTPClients: Boolean;
var
  LVersion: Int64;
  LStale: TArray<THTTPClient>;
begin
  LVersion := CurrentPinsVersion;
  FHTTPClientLock.Acquire;
  try
    SyncPinsLocked(LVersion, LStale);
    Result := FPinsVersion <> IAM4D_PINS_VERSION_UNKNOWN;
  finally
    FHTTPClientLock.Release;
  end;
  FreeClients(LStale);
end;

class procedure TIAM4DKeycloakHTTP.FreeClients(const AClients: TArray<THTTPClient>);
var
  LClient: THTTPClient;
begin
  for LClient in AClients do
    LClient.Free;
end;

function TIAM4DKeycloakHTTP.CreateHTTPClientOf(out AGeneration: Integer): THTTPClient;
var
  LConfig: TIAM4DClientConfig;
  LVersion: Int64;
  LStale: TArray<THTTPClient>;
begin
  // Before the generation: pins changed later bump it, and the client is not reused
  LVersion := CurrentPinsVersion;
  // A copy: a configuration or a pin change may write it meanwhile
  FHTTPClientLock.Acquire;
  try
    SyncPinsLocked(LVersion, LStale);
    LConfig := FHTTPClientConfig;
    AGeneration := FHTTPClientGeneration;
  finally
    FHTTPClientLock.Release;
  end;
  FreeClients(LStale);
  Result := TIAM4DHTTPClientFactory.CreateHTTPClient(LConfig, FSSLHelper);
end;

function TIAM4DKeycloakHTTP.HTTPClientGeneration: Integer;
var
  LVersion: Int64;
  LStale: TArray<THTTPClient>;
begin
  LVersion := CurrentPinsVersion;
  FHTTPClientLock.Acquire;
  try
    SyncPinsLocked(LVersion, LStale);
    Result := FHTTPClientGeneration;
  finally
    FHTTPClientLock.Release;
  end;
  FreeClients(LStale);
end;

function TIAM4DKeycloakHTTP.ExecuteCallHTTP<T>(const ASetup: TIAM4DKeycloakSetup; const AOperation: TFunc<THTTPClient, T>): T;
var
  LClient: THTTPClient;
  LGeneration: Integer;
  LPooled: Boolean;
begin
  // The lock covers only the pool: the request itself runs without it
  LClient := AcquireHTTPClient(ASetup, LGeneration, LPooled);
  try
    Result := AOperation(LClient);
  finally
    if LPooled then
      ReleaseHTTPClient(LClient, LGeneration)
    else
      LClient.Free;
  end;
end;

function TIAM4DKeycloakHTTP.AcquireHTTPClient(const ASetup: TIAM4DKeycloakSetup; out AGeneration: Integer;
  out APooled: Boolean): THTTPClient;
var
  LVersion: Int64;
  LStale: TArray<THTTPClient>;
begin
  Result := nil;
  // Before the generation: pins changed during the request bump it, and the client is not pooled
  // again (ReleaseHTTPClient)
  LVersion := CurrentPinsVersion;
  FHTTPClientLock.Acquire;
  try
    // A pooled client was built and used under the pins of now: whether it calls the validator
    // (IsCallbackNeeded) and the connections it keeps open still hold
    SyncPinsLocked(LVersion, LStale);
    APooled := ASetup.Generation = FHTTPClientSetupGeneration;
    AGeneration := FHTTPClientGeneration;
    if APooled and (FHTTPClientPool.Count > 0) then
      Result := FHTTPClientPool.Pop;
  finally
    FHTTPClientLock.Release;
  end;
  FreeClients(LStale);
  // Pooled or not, ASetup.Config: the pool of its generation was built from it (DiscardHTTPClients
  // gets the configuration of the setup), and no record is copied under the lock
  if Result = nil then
    Result := TIAM4DHTTPClientFactory.CreateHTTPClient(ASetup.Config, FSSLHelper);
end;

procedure TIAM4DKeycloakHTTP.ReleaseHTTPClient(AClient: THTTPClient; AGeneration: Integer);
var
  LVersion: Int64;
  LStale: TArray<THTTPClient>;
begin
  LVersion := CurrentPinsVersion;
  FHTTPClientLock.Acquire;
  try
    SyncPinsLocked(LVersion, LStale);
    // Pins whose changes cannot be seen: no client is kept
    if (AGeneration = FHTTPClientGeneration) and (FPinsVersion <> IAM4D_PINS_VERSION_UNKNOWN) and
       (FHTTPClientPool.Count < IAM4D_HTTP_CLIENT_POOL_SIZE) then
    begin
      FHTTPClientPool.Push(AClient);
      AClient := nil;
    end;
  finally
    FHTTPClientLock.Release;
  end;
  FreeClients(LStale);
  AClient.Free;
end;

procedure TIAM4DKeycloakHTTP.DiscardHTTPClients(const AConfig: TIAM4DClientConfig; ASetupGeneration: Int64);
var
  LClients: TArray<THTTPClient>;
  LVersion: Int64;
begin
  LVersion := CurrentPinsVersion;
  FHTTPClientLock.Acquire;
  try
    Inc(FHTTPClientGeneration);
    // The pins of now, recorded with this generation: the next call does not bump it again
    AdvancePinsLocked(LVersion);
    FHTTPClientConfig := AConfig;
    FHTTPClientSetupGeneration := ASetupGeneration;
    LClients := FHTTPClientPool.ToArray;
    FHTTPClientPool.Clear;
  finally
    FHTTPClientLock.Release;
  end;
  FreeClients(LClients);
end;

class function TIAM4DKeycloakHTTP.EncodeFormParams(const AParams: TStrings): string;
var
  LSB: TStringBuilder;
  LIndex: Integer;
begin
  // Use TStringBuilder for O(n) performance instead of O(n²) string concatenation
  LSB := TStringBuilder.Create;
  try
    for LIndex := 0 to AParams.Count - 1 do
    begin
      if LIndex > 0 then
        LSB.Append('&');
      LSB.Append(TNetEncoding.URL.Encode(AParams.Names[LIndex]))
         .Append('=')
         .Append(TNetEncoding.URL.Encode(AParams.ValueFromIndex[LIndex]));
    end;
    Result := LSB.ToString;
  finally
    // The builder's buffer holds the form too (password, secret, refresh token)
    for LIndex := 0 to LSB.Length - 1 do
      LSB.Chars[LIndex] := #0;
    LSB.Free;
  end;
end;

class function TIAM4DKeycloakHTTP.ResponseDetail(const AResponse: IHTTPResponse): string;
const
  // Keycloak's error JSON fits; a proxy's HTML error page is cut
  MAX_BODY_IN_MESSAGE = 512;
var
  LLength: Integer;
begin
  try
    Result := AResponse.ContentAsString.Trim;
  except
    // A charset that cannot be decoded: the status text still explains the error
    Result := '';
  end;
  if Result.IsEmpty then
    Result := AResponse.StatusText
  else if Result.Length > MAX_BODY_IN_MESSAGE then
  begin
    LLength := MAX_BODY_IN_MESSAGE;
    // Not between the two halves of a surrogate pair
    if Result.Chars[LLength - 1].IsHighSurrogate then
      Dec(LLength);
    Result := Result.Substring(0, LLength) + '...';
  end;
end;

class procedure TIAM4DKeycloakHTTP.EnsureResponseHTTP200OrFail(const AResponse: IHTTPResponse; const AContext: string);
begin
  if not (AResponse.StatusCode in [200, 201]) then
  begin
    // Redirects are not followed (TIAM4DHTTPClientFactory): say where the server pointed to
    if (AResponse.StatusCode >= 300) and (AResponse.StatusCode <= 399) then
      raise EIAM4DException.CreateFmt('%s failed: %d - redirect to "%s" not followed (check BaseURL and the proxy '
        + 'in front of Keycloak)', [AContext, AResponse.StatusCode, AResponse.HeaderValue['Location']]);
    raise EIAM4DException.CreateFmt('%s failed: %d - %s', [AContext, AResponse.StatusCode,
      ResponseDetail(AResponse)]);
  end;
end;

function TIAM4DKeycloakHTTP.ExchangeCodeForTokens(const ASetup: TIAM4DKeycloakSetup; const ACode, ACodeVerifier: string): TIAM4DTokens;
var
  LParams: TStringList;
  LJSONObj: TJSONObject;
begin
  LParams := TStringList.Create;
  try
    LParams.AddPair(IAM4D_OAUTH2_PARAM_GRANT_TYPE, IAM4D_OAUTH2_GRANT_TYPE_AUTHORIZATION_CODE);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_ID, ASetup.Config.ClientID);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_REDIRECT_URI, TIAM4DKeycloakSetup.RedirectURIOf(ASetup));
    LParams.AddPair(IAM4D_OAUTH2_PARAM_CODE, ACode);
    if ASetup.Config.GrantType = gtAuthorizationCode then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_CODE_VERIFIER, ACodeVerifier);
    if not (ASetup.Config.ClientSecret.Trim.IsEmpty) then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_SECRET, ASetup.Config.ClientSecret);

    LJSONObj := PostToTokenEndpoint(ASetup, LParams);
    try
      Result := TIAM4DTokens.FromJSONObject(LJSONObj);
    finally
      LJSONObj.Free;
    end;
  finally
    LParams.Free;
  end;
end;

function TIAM4DKeycloakHTTP.FetchEndpoints(const ASetup: TIAM4DKeycloakSetup; AOwnRequestsOnly: Boolean): TIAM4DWellKnownEndpoints;
var
  LRealmURL: string;
  LResponse: IHTTPResponse;
  LJSONObj: TJSONObject;
  LCacheKey: string;

  // Code, tokens and credentials go to these endpoints: never in clear text where the realm is not.
  // HTTPS realm: HTTPS only, also with the opt-in. Without the opt-in: no plain HTTP beyond the
  // loopback, also for a realm on the loopback
  procedure CheckEndpoints(const AEndpoints: TIAM4DWellKnownEndpoints);
  begin
    for var LEndpoint in [AEndpoints.AuthorizationEndpoint, AEndpoints.TokenEndpoint,
      AEndpoints.UserInfoEndpoint, AEndpoints.EndSessionEndpoint,
      AEndpoints.RevocationEndpoint, AEndpoints.JWKSUri] do
    begin
      if LEndpoint.Trim.IsEmpty then
        Continue;
      if not TIAM4DClientConfig.IsWellFormedHTTPURL(LEndpoint) then
        raise EIAM4DInvalidConfigurationException.Create(Format(
          'Discovery document of %s has an endpoint that is not an http:// or https:// URL: %s',
          [LRealmURL, LEndpoint]));
      if (LRealmURL.ToLower.StartsWith('https://') and not LEndpoint.Trim.ToLower.StartsWith('https://')) or
        ((not ASetup.Config.AllowInsecureHTTP) and TIAM4DClientConfig.IsInsecureHTTPURL(LEndpoint)) then
        raise EIAM4DInvalidConfigurationException.Create(Format(
          'Discovery document of %s has a plain HTTP endpoint: %s', [LRealmURL, LEndpoint]));
    end;
  end;

begin
  LRealmURL := TIAM4DKeycloakSetup.RealmURLOf(ASetup.Config);
  // A client with pinned keys or a validator given checks the certificate of its own discovery request
  if not AOwnRequestsOnly then
  begin
    LCacheKey := TIAM4DDiscoveryCache.KeyOf(LRealmURL, ASetup.Config.SSLValidationMode);
    if TIAM4DDiscoveryCache.TryGet(LCacheKey, Result) then
    begin
      // Cached by a client that may have had the opt-in
      CheckEndpoints(Result);
      Exit;
    end;
  end;

  try
    LResponse := ExecuteCallHTTP<IHTTPResponse>(ASetup,
      function(AClient: THTTPClient): IHTTPResponse
      begin
        Result := TIAM4DHTTPClientFactory.Execute(AClient, sHTTPMethodGet,
          LRealmURL + '/.well-known/openid-configuration', nil, nil, IAM4D_METADATA_MAX_RESPONSE_BYTES);
      end);
  except
    // An answer that is not a discovery document, as below
    on E: EIAM4DResponseTooLargeException do
      raise EIAM4DDiscoveryFailedException.Create(LRealmURL + '/.well-known/openid-configuration', E.Message);
  end;

  // An answer that is not a discovery document; network errors keep their own exceptions
  try
    EnsureResponseHTTP200OrFail(LResponse, 'HTTP request');
    LJSONObj := TIAM4DJSONUtils.SafeParseJSONObject(LResponse.ContentAsString, 'discovery document');
  except
    on E: EIAM4DException do
      raise EIAM4DDiscoveryFailedException.Create(LRealmURL + '/.well-known/openid-configuration', E.Message);
  end;
  try
    Result := TIAM4DWellKnownEndpoints.FromJSONObject(LJSONObj);
  finally
    LJSONObj.Free;
  end;

  CheckEndpoints(Result);

  if not AOwnRequestsOnly then
    TIAM4DDiscoveryCache.Put(LCacheKey, Result);
end;

function TIAM4DKeycloakHTTP.FetchUserInfo(const ASetup: TIAM4DKeycloakSetup; const AAccessToken: string): TJSONObject;
var
  LURL: string;
  LResponse: IHTTPResponse;
begin
  LURL := ASetup.Endpoints.UserInfoEndpoint;
  if LURL.Trim.IsEmpty then
    TIAM4DKeycloakSetup.RaiseNoEndpoint(ASetup, 'userinfo');

  LResponse := ExecuteCallHTTP<IHTTPResponse>(ASetup,
    function(AClient: THTTPClient): IHTTPResponse
    var
      LHeaders: TNetHeaders;
    begin
      SetLength(LHeaders, 1);
      LHeaders[0].Name := IAM4D_HTTP_HEADER_AUTHORIZATION;
      LHeaders[0].Value := IAM4D_HTTP_HEADER_AUTHORIZATION_BEARER + AAccessToken;
      // A second attempt after a 5xx, a 429 or a connection error (not after a timeout): a login
      // must not be lost, with its session ended, for a transient failure
      Result := TIAM4DHTTPClientFactory.GetWithRetry(AClient, LURL, LHeaders, USERINFO_ATTEMPTS,
        IAM4D_PROTOCOL_MAX_RESPONSE_BYTES);
    end);

  // Never the body in the error: it may hold the data of the person
  if LResponse.StatusCode <> 200 then
    TIAM4DUserInfoResponse.RaiseError(LResponse.StatusCode, LResponse.HeaderValue['WWW-Authenticate'],
      LResponse.HeaderValue['Retry-After'], LResponse.HeaderValue['Location']);
  TIAM4DUserInfoResponse.CheckContentType(LResponse.HeaderValue['Content-Type']);

  Result := TIAM4DJSONUtils.SafeParseJSONObject(LResponse.ContentAsString, 'UserInfo response');
end;

procedure TIAM4DKeycloakHTTP.RevokeToken(const ASetup: TIAM4DKeycloakSetup; const AToken, ATokenTypeHint: string);
var
  LParams: TStringList;
  LResponse: IHTTPResponse;
  LJSON: TJSONValue;
  LError: string;
begin
  LParams := TStringList.Create;
  try
    LParams.AddPair(IAM4D_OAUTH2_PARAM_TOKEN, AToken);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_TOKEN_TYPE_HINT, ATokenTypeHint);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_ID, ASetup.Config.ClientID);
    if not ASetup.Config.ClientSecret.Trim.IsEmpty then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_SECRET, ASetup.Config.ClientSecret);
    LResponse := SendFormRequest(ASetup, ASetup.Endpoints.RevocationEndpoint, LParams);
  finally
    LParams.Free;
  end;

  // RFC 7009 2.2: 200 also for a token already invalid or unknown
  if LResponse.StatusCode = 200 then
    Exit;
  LError := '';
  LJSON := TJSONObject.ParseJSONValue(LResponse.ContentAsString);
  try
    if LJSON is TJSONObject then
      LError := TJSONObject(LJSON).GetValue<string>(IAM4D_OAUTH2_ERROR, '');
  finally
    LJSON.Free;
  end;
  if (LResponse.StatusCode = 400) and (LError = IAM4D_OAUTH2_ERROR_UNSUPPORTED_TOKEN_TYPE) then
    Exit;
  raise EIAM4DException.CreateFmt('Revocation of the %s failed: %d - %s', [ATokenTypeHint,
    LResponse.StatusCode, ResponseDetail(LResponse)]);
end;

function TIAM4DKeycloakHTTP.SendFormRequest(const ASetup: TIAM4DKeycloakSetup; const AURL: string;
  const AParams: TStrings): IHTTPResponse;
var
  LContent: TBytesStream;
  LBytes: TBytes;
begin
  LContent := nil;
  try
    // Encoded straight into LBytes: no other copy of the values is left behind
    LBytes := TIAM4DHTTPClientFactory.EncodeFormBody(AParams);
    // The stream shares LBytes: wiping LBytes wipes the request body
    LContent := TBytesStream.Create(LBytes);
    Result := ExecuteCallHTTP<IHTTPResponse>(ASetup,
      function(AClient: THTTPClient): IHTTPResponse
      begin
        Result := TIAM4DHTTPClientFactory.Execute(AClient, sHTTPMethodPost, AURL,
          LContent, [TNetHeader.Create(sContentType, IAM4D_CONTENT_TYPE_FORM_URLENCODED)],
          IAM4D_PROTOCOL_MAX_RESPONSE_BYTES);
      end);
  finally
    // The form may hold a password, a secret or a refresh token
    SecureZero(LBytes);
    LContent.Free;
    SecureZeroStrings(AParams);
  end;
end;

function TIAM4DKeycloakHTTP.SendTokenRequest(const ASetup: TIAM4DKeycloakSetup; const AParams: TStrings): IHTTPResponse;
begin
  if ASetup.Endpoints.TokenEndpoint.Trim.IsEmpty then
  begin
    // Wiped as SendFormRequest would: the form may hold a password or a secret
    SecureZeroStrings(AParams);
    TIAM4DKeycloakSetup.RaiseNotConfigured;
  end;
  Result := SendFormRequest(ASetup, ASetup.Endpoints.TokenEndpoint, AParams);
end;

class function TIAM4DKeycloakHTTP.IsInvalidGrant(const AResponse: IHTTPResponse; out ADescription: string): Boolean;
var
  LJSONObj: TJSONObject;
  LError: string;
begin
  Result := False;
  ADescription := '';
  // Keycloak answers 400 (401 for an unauthorized client) with an OAuth2 error object
  if (AResponse.StatusCode <> 400) and (AResponse.StatusCode <> 401) then
    Exit;
  if not TIAM4DJSONUtils.TryParseJSONObject(AResponse.ContentAsString, LJSONObj) then
    Exit;
  try
    LError := LJSONObj.GetValue<string>(IAM4D_OAUTH2_ERROR, '');
    ADescription := LJSONObj.GetValue<string>(IAM4D_OAUTH2_ERROR_DESCRIPTION, '');
  finally
    LJSONObj.Free;
  end;
  Result := SameText(LError, IAM4D_OAUTH2_ERROR_INVALID_GRANT);
end;

function TIAM4DKeycloakHTTP.PostToTokenEndpoint(const ASetup: TIAM4DKeycloakSetup; const AParams: TStrings): TJSONObject;
var
  LResponse: IHTTPResponse;
begin
  LResponse := SendTokenRequest(ASetup, AParams);

  EnsureResponseHTTP200OrFail(LResponse, 'Token endpoint');

  Result := TIAM4DJSONUtils.SafeParseJSONObject(LResponse.ContentAsString, 'Token response');
end;

procedure TIAM4DKeycloakHTTP.LogoutWithRefreshToken(const ASetup: TIAM4DKeycloakSetup; const ARefreshToken: string);
var
  LParams: TStringList;
  LResponse: IHTTPResponse;
  LDescription: string;
begin
  // No session to end
  if ARefreshToken.Trim.IsEmpty or ASetup.Endpoints.EndSessionEndpoint.Trim.IsEmpty then
    Exit;

  LParams := TStringList.Create;
  try
    LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_ID, ASetup.Config.ClientID);
    if not ASetup.Config.ClientSecret.Trim.IsEmpty then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_SECRET, ASetup.Config.ClientSecret);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_REFRESH_TOKEN, ARefreshToken);
    // Trimmed as in the check above
    LResponse := SendFormRequest(ASetup, ASetup.Endpoints.EndSessionEndpoint.Trim, LParams);
  finally
    LParams.Free;
  end;

  // Keycloak answers 204 No Content, also for a session already closed on the server
  if LResponse.StatusCode in [200, 204] then
    Exit;
  // Refresh token refused (revoked, expired, unknown): no session left to end
  if IsInvalidGrant(LResponse, LDescription) then
    Exit;
  raise EIAM4DException.CreateFmt('Logout failed: %d - %s', [LResponse.StatusCode, ResponseDetail(LResponse)]);
end;

end.
