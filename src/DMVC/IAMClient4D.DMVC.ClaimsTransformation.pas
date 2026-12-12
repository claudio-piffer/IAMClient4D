{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.DMVC.ClaimsTransformation.pas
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

unit IAMClient4D.DMVC.ClaimsTransformation;

interface

uses
  System.SysUtils,
  System.JSON,
  MVCFramework,
  IAMClient4D.DMVC.Internal;

type
  /// <summary>
  /// Claims transformation: enriches the logged user of a request after its JWT has been validated,
  /// e.g. with the application roles kept in the application database (authentication by the
  /// identity provider, authorization by the application).
  /// </summary>
  /// <remarks>
  /// Called once per request, only for a valid token, after LoggedUser has been populated from the
  /// claims (UserName, Roles, CustomData: 'sub' is the subject of SubjectClaimName).
  /// The token and its claims are not changed: Context.JWT, Context.Keycloak and the claims JSON
  /// keep what the identity provider signed; the Require*Role helpers and DMVC's RequireRoleEndpointFilter read
  /// LoggedUser.Roles. Roles are compared case-sensitively, as Keycloak names them, both by
  /// IAMClient4D and by RequireRoleEndpointFilter (Roles.Contains).
  /// Called concurrently by the server threads: the implementation must be thread-safe.
  /// An exception rejects the request with 503 (temporarily_unavailable): the token is valid, the
  /// source of the data is not available.
  /// </remarks>
  IIAM4DClaimsTransformer = interface
    ['{6B2E9C41-0D7A-4F3B-8E15-A93C27D4F086}']
    /// <param name="AContext">Current request</param>
    /// <param name="AClaims">Validated claims (read only, freed after the call)</param>
    /// <param name="AUser">Logged user to enrich (Roles, CustomData)</param>
    procedure Transform(AContext: TWebContext; const AClaims: TJSONObject; AUser: TMVCUser);
  end;

  /// <summary>
  /// Loads the application roles of a user. ASubject is LoggedUser.CustomData['sub']
  /// (claim SubjectClaimName, default 'sub'): a stable identifier, unlike email or username.
  /// A subject is unique only within its issuer (OIDC Core 2): with tokens of more than one
  /// identity provider, read the issuer from AClaims ('iss') to find the user.
  /// Returns an empty array for a user unknown to the application.
  /// </summary>
  TIAM4DRolesLoader = reference to function(const ASubject: string; const AClaims: TJSONObject): TArray<string>;

  TIAM4DRolesMode = (
    rmMerge,    // token roles + loaded roles
    rmReplace); // loaded roles only: the application is the only source of roles

  /// <summary>
  /// Claims transformer setting LoggedUser.Roles from a roles loader (e.g. a database query),
  /// with an optional in-memory cache per user (issuer and subject: the same subject from two
  /// identity providers is two users, so a transformer can be shared by several bundles).
  /// </summary>
  /// <remarks>
  /// With a cache, a role granted or revoked in the application takes effect within
  /// CacheTTLSeconds, or at once after Invalidate(Issuer, Subject), Invalidate(Subject) or Clear
  /// (a load already running then does not cache what it read).
  /// Without a subject the loader is not called: in rmReplace mode the user gets no roles.
  /// The loader is called outside the cache lock: it may be called more than once for the same
  /// subject when concurrent requests miss the cache together.
  /// </remarks>
  TIAM4DRolesClaimsTransformer = class(TInterfacedObject, IIAM4DClaimsTransformer)
  private
    FLoader: TIAM4DRolesLoader;
    FMode: TIAM4DRolesMode;
    // Issuer + subject; its generation keeps the roles read before an Invalidate or Clear out of it
    FCache: TIAM4DSubjectCache<TArray<string>>;
  public
    /// <param name="ALoader">Loads the roles of a subject (required)</param>
    /// <param name="AMode">rmMerge keeps the token roles, rmReplace drops them</param>
    /// <param name="ACacheTTLSeconds">Cache duration per subject; 0 = no cache, the loader runs on every request</param>
    /// <param name="AMaxCacheEntries">Subjects kept at most: when full, expired entries are purged first, then an eighth of the oldest</param>
    constructor Create(const ALoader: TIAM4DRolesLoader; AMode: TIAM4DRolesMode = rmReplace;
      ACacheTTLSeconds: Integer = 60; AMaxCacheEntries: Integer = 10000);
    destructor Destroy; override;

    procedure Transform(AContext: TWebContext; const AClaims: TJSONObject; AUser: TMVCUser);

    /// <summary>Drops the cached roles of a subject, for every issuer: call it when its roles change.</summary>
    procedure Invalidate(const ASubject: string); overload;
    /// <summary>Drops the cached roles of the subject of one issuer (claim iss of its tokens).</summary>
    procedure Invalidate(const AIssuer, ASubject: string); overload;
    /// <summary>Drops every cached role.</summary>
    procedure Clear;
    /// <summary>Cached users, issuer and subject (expired entries included until purged).</summary>
    function CacheCount: Integer;

    property Mode: TIAM4DRolesMode read FMode;
  end;

implementation

uses
  IAMClient4D.Exceptions;

{ TIAM4DRolesClaimsTransformer }

constructor TIAM4DRolesClaimsTransformer.Create(const ALoader: TIAM4DRolesLoader; AMode: TIAM4DRolesMode;
  ACacheTTLSeconds: Integer; AMaxCacheEntries: Integer);
begin
  inherited Create;
  if not Assigned(ALoader) then
    raise EIAM4DInvalidConfigurationException.Create('TIAM4DRolesClaimsTransformer: the roles loader is required.');
  if ACacheTTLSeconds < 0 then
    raise EIAM4DInvalidConfigurationException.Create('TIAM4DRolesClaimsTransformer: ACacheTTLSeconds must be 0 or greater.');
  if AMaxCacheEntries < 1 then
    raise EIAM4DInvalidConfigurationException.Create('TIAM4DRolesClaimsTransformer: AMaxCacheEntries must be 1 or greater.');

  FLoader := ALoader;
  FMode := AMode;
  FCache := TIAM4DSubjectCache<TArray<string>>.Create(ACacheTTLSeconds, AMaxCacheEntries);
end;

destructor TIAM4DRolesClaimsTransformer.Destroy;
begin
  FCache.Free;
  inherited;
end;

procedure TIAM4DRolesClaimsTransformer.Transform(AContext: TWebContext; const AClaims: TJSONObject; AUser: TMVCUser);
var
  LSubject, LIssuer, LKey, LRole, LTrimmed, LExisting: string;
  LRoles: TArray<string>;
  LFound: Boolean;
  LGeneration: UInt64;
begin
  LSubject := '';
  LIssuer := '';
  if Assigned(AUser.CustomData) then
  begin
    if not AUser.CustomData.TryGetValue('sub', LSubject) then
      LSubject := '';
    if not AUser.CustomData.TryGetValue('iss', LIssuer) then
      LIssuer := '';
  end;

  if FMode = rmReplace then
    AUser.Roles.Clear;

  if LSubject.IsEmpty then
    Exit;

  // A subject is unique only within its issuer (OIDC Core 2): the key carries both
  LKey := TIAM4DSubjectCache<TArray<string>>.Key(LIssuer, LSubject);
  if not FCache.TryGet(LKey, LRoles, LGeneration) then
  begin
    // Outside the lock: a slow database must not serialize the other requests
    LRoles := FLoader(LSubject, AClaims);
    FCache.Store(LKey, Copy(LRoles), LGeneration);
  end;

  // Case-sensitive, as PopulateContext, the Require*Role helpers and RequireRoleEndpointFilter
  for LRole in LRoles do
  begin
    LTrimmed := LRole.Trim;
    if LTrimmed.IsEmpty then
      Continue;
    LFound := False;
    for LExisting in AUser.Roles do
      if LExisting = LTrimmed then
      begin
        LFound := True;
        Break;
      end;
    if not LFound then
      AUser.Roles.Add(LTrimmed);
  end;
end;

procedure TIAM4DRolesClaimsTransformer.Invalidate(const ASubject: string);
begin
  FCache.InvalidateSubject(ASubject);
end;

procedure TIAM4DRolesClaimsTransformer.Invalidate(const AIssuer, ASubject: string);
begin
  FCache.Invalidate(AIssuer, ASubject);
end;

procedure TIAM4DRolesClaimsTransformer.Clear;
begin
  FCache.Clear;
end;

function TIAM4DRolesClaimsTransformer.CacheCount: Integer;
begin
  Result := FCache.Count;
end;

end.
