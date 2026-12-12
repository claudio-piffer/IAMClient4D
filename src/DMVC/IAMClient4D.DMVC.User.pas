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
/// The user of a request on the API side (Context.IAMUser): how it is loaded
/// (TIAM4DUserProviderConfig, TIAM4DJWTMiddlewareConfig.User) and its provider (IIAM4DUserProvider:
/// Context.IAMUserProvider, TIAM4DJWTAuthenticator.UserProvider).
/// </summary>
unit IAMClient4D.DMVC.User;

interface

uses
  MVCFramework,
  IAMClient4D.User;

const
  /// <summary>
  /// LoggedUser.UserName given by UsernameFallbackToSubject: the prefix and the subject of the token,
  /// or IAM4D_USERNAME_FALLBACK_CLIENT_PREFIX and its azp
  /// </summary>
  IAM4D_USERNAME_FALLBACK_SUBJECT_PREFIX = 'sub:';
  IAM4D_USERNAME_FALLBACK_CLIENT_PREFIX = 'client:';

type
  /// <summary>
  /// How the API builds Context.IAMUser (TIAM4DJWTMiddlewareConfig.User).
  /// </summary>
  /// <remarks>
  /// LoadMode (default ulmTokenOnly: the access token alone): ulmAuto calls the UserInfo
  /// endpoint when the access token lacks the claim of a RequiredProperties entry (default
  /// [upUsername, upGivenName, upFamilyName]) or a RequiredClaims entry; ulmAlwaysUserInfo always.
  /// In every mode, ulmTokenOnly included, a token without the username reads UserInfo (then its
  /// cache): a protected action needs LoggedUser.UserName. Only a provider without UserInfo endpoint
  /// never calls the network, and UsernameFallbackToSubject takes the prefixed subject of the token instead.
  /// The UserInfo response is merged over the claims of the access token
  /// (TIAM4DUserFactory.MergeClaims): identity, auth_time and roles stay the ones of the token.
  /// The UserInfo endpoint is called with the bearer token of the request (no secret of the API),
  /// at most once per CacheTTLSeconds for an issuer, subject, client (azp) and set of scopes of the
  /// token, since UserInfo answers with the claims of that client and those scopes (0 = no cache, a
  /// call per request that reads Context.IAMUser). Requests of the same entry that arrive together
  /// share one call: the others wait for it, and fail with it when the identity provider failed (5xx,
  /// 429, network, timeout, certificate, configuration) for a provider with the same HTTP timeouts,
  /// SSLValidationMode and SSLValidator; otherwise, and for any other failure, which may be about the
  /// token of the call, each makes its own. The cache may
  /// serve data up to CacheTTLSeconds old, also after a logout.
  /// UserInfoEndpoint '' = the userinfo_endpoint of the discovery document of the Issuer. The calls go
  /// through TIAM4DUserInfoClient (unit IAMClient4D.UserInfo): HTTP connections reused.
  /// The cache is shared by the providers with the same Issuer, UserInfoEndpoint, CacheTTLSeconds
  /// and MaxCacheEntries (WebBroker: one authenticator per web module).
  /// </remarks>
  TIAM4DUserProviderConfig = record
    LoadMode: TIAM4DUserLoadMode;
    ClaimMap: TIAM4DUserClaimMap;
    RequiredProperties: TIAM4DUserProperties;
    RequiredClaims: TArray<TIAM4DClaimRef>;
    CacheTTLSeconds: Integer; // default 300
    MaxCacheEntries: Integer; // default 10000
    UserInfoEndpoint: string;
    // default False. Development and test only: with an Issuer not in plain HTTP (an empty one
    // too: custom validator), accepts a UserInfoEndpoint in
    // plain HTTP to a host other than the loopback (the access tokens travel in clear text)
    AllowInsecureHTTP: Boolean;
    // default False: a token without the username (ClaimMap[upUsername]) reads it from UserInfo, and
    // a protected action is refused (403) when UserInfo has none either. True: LoggedUser.UserName is
    // 'sub:' and the subject of the token (SubjectClaimName, else sub), else 'client:' and its azp
    // (IAM4D_USERNAME_FALLBACK_*_PREFIX), without calling UserInfo for it; e.g. the client
    // credentials tokens of identity providers that give them no preferred_username. The prefix
    // keeps a client "admin" from passing for the user admin: the default user profile of Keycloak
    // refuses ':' in usernames (26.8); another identity provider, or a realm without that check,
    // may allow it.
    // IIAM4DUser.Username stays absent (never the subject); in ulmTokenOnly Context.IAMUser is then
    // built from the token alone. The claims transformer runs after it. It applies to every token
    // without the username, a person's too (UserName is then 'sub:' and the sub, while
    // Context.IAMUser.Username in ulmAuto or ulmAlwaysUserInfo comes from UserInfo)
    UsernameFallbackToSubject: Boolean;
  private
    procedure SetDefaults;
  public
    class operator Initialize(out Dest: TIAM4DUserProviderConfig);
    class function Default: TIAM4DUserProviderConfig; static;
    /// <summary>Load mode, claim map, required properties and required claims</summary>
    function Options: TIAM4DUserOptions;
  end;

  /// <summary>
  /// Users of the requests of one authenticator, with their UserInfo cache. Invalidate takes the
  /// Issuer and Sub of IIAM4DUser (Sub: the subject of SubjectClaimName).
  /// </summary>
  IIAM4DUserProvider = interface
    ['{B1F5A9C3-6E27-4D8B-9A41-3C7E2F9D0B64}']
    /// <summary>
    /// The user of an authenticated request (nil otherwise). Loaded once per request.
    /// </summary>
    /// <exception cref="EIAM4DSessionEndedException">UserInfo 401</exception>
    /// <exception cref="EIAM4DSecurityValidationException">UserInfo of another subject</exception>
    /// <exception cref="EIAM4DHTTPClientErrorException">UserInfo 4xx (e.g. 403: the token has no openid scope)</exception>
    /// <exception cref="EIAM4DHTTPServerErrorException">UserInfo 5xx or 429</exception>
    /// <exception cref="EIAM4DException">Identity provider unavailable (network, discovery)</exception>
    function GetUser(AContext: TWebContext): IIAM4DUser;
    /// <summary>Drops the cached UserInfo of the subject of one issuer (every client and scopes)</summary>
    procedure Invalidate(const AIssuer, ASubject: string); overload;
    /// <summary>Drops the cached UserInfo of the subject, for every issuer (every client and scopes)</summary>
    procedure Invalidate(const ASubject: string); overload;
    procedure Clear;
    function CacheCount: Integer;
  end;

implementation

{ TIAM4DUserProviderConfig }

procedure TIAM4DUserProviderConfig.SetDefaults;
begin
  LoadMode := ulmTokenOnly;
  ClaimMap := TIAM4DUserClaimMap.Default;
  RequiredProperties := TIAM4DUserOptions.Default.RequiredProperties;
  RequiredClaims := nil;
  CacheTTLSeconds := 300;
  MaxCacheEntries := 10000;
  UserInfoEndpoint := '';
  AllowInsecureHTTP := False;
  UsernameFallbackToSubject := False;
end;

class operator TIAM4DUserProviderConfig.Initialize(out Dest: TIAM4DUserProviderConfig);
begin
  Dest.SetDefaults;
end;

class function TIAM4DUserProviderConfig.Default: TIAM4DUserProviderConfig;
begin
  Result.SetDefaults;
end;

function TIAM4DUserProviderConfig.Options: TIAM4DUserOptions;
begin
  Result := TIAM4DUserOptions.Default
    .WithLoadMode(LoadMode)
    .WithClaimMap(ClaimMap)
    .WithRequiredProperties(RequiredProperties)
    .WithRequiredClaims(RequiredClaims);
end;

end.
