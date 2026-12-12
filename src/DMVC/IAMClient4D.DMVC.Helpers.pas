{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.DMVC.Helpers.pas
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

unit IAMClient4D.DMVC.Helpers;

interface

uses
  System.SysUtils,
  System.DateUtils,
  System.JSON,
  System.Generics.Collections,
  MVCFramework,
  IAMClient4D.User,
  IAMClient4D.DMVC.DTO,
  IAMClient4D.DMVC.User;

type
  /// <summary>
  /// Class helper for TWebContext providing JWT claims access in DMVC controllers.
  /// THREAD-SAFETY: Each HTTP request has its own TWebContext instance.
  /// The Context.Data dictionary is isolated per-request and does not require synchronization.
  /// </summary>
  TIAM4DJWTHelper = class helper for TWebContext
  private
    /// <summary>
    /// Executes a procedure with parsed JWT claims object.
    /// Memory-safe: automatically frees TJSONObject after procedure execution.
    /// </summary>
    procedure ExecuteWithClaims(const AProc: TProc<TJSONObject>);
    /// <summary>Raises the EMVCException of a failed load of the user (401, 403, 503 or 500)</summary>
    procedure RaiseUserLoadError(const E: Exception);
  public
    /// <summary>
    /// Returns JWT claims from current request context.
    /// Each call parses the claims of the request: keep the result in a local variable.
    /// THREAD-SAFETY: Each HTTP request has its own TWebContext instance.
    /// The Context.Data dictionary is isolated per-request and does not require synchronization.
    /// </summary>
    function JWT: TIAM4DJWTClaims;

    /// <summary>
    /// Checks if the current request has valid JWT authentication.
    /// </summary>
    function IsAuthenticated: Boolean;

    /// <summary>
    /// Gets custom claim value from JWT payload. Returns empty string if not found.
    /// The claim readers of this helper take the exact name ('.' and '/' are part of it, never a
    /// JSON path) and read as TIAM4DUserFactory: null is absent; as text, a string as it is, a
    /// number or a boolean as its JSON text, an object or an array as compact JSON.
    /// </summary>
    function GetCustomClaim(const AClaimName: string): string; overload;

    /// <summary>
    /// Gets custom claim value from JWT payload with default fallback (missing or null).
    /// </summary>
    function GetCustomClaim(const AClaimName, ADefault: string): string; overload;

    /// <summary>
    /// Tries to get custom claim value. Returns True if found and not null, False otherwise.
    /// </summary>
    function TryGetCustomClaim(const AClaimName: string; out AValue: string): Boolean;

    /// <summary>
    /// Gets custom claim as integer with default fallback: a number with an integer value or a
    /// string of decimal digits (TIAM4DUserFactory.ReadInteger) in the range of Integer.
    /// </summary>
    function GetCustomClaimAsInteger(const AClaimName: string; ADefault: Integer = 0): Integer;

    /// <summary>
    /// Gets custom claim as boolean with default fallback: a boolean or the string true/false (any case).
    /// </summary>
    function GetCustomClaimAsBoolean(const AClaimName: string; ADefault: Boolean = False): Boolean;

    /// <summary>
    /// Gets custom claim as TDateTime (UTC) from Unix seconds: a JSON number (fraction truncated) or
    /// an integer as ReadInteger (negative before 1970, or a string of digits). Returns 0 if claim
    /// not found or invalid.
    /// </summary>
    function GetCustomClaimAsDateTime(const AClaimName: string): TDateTime;

    /// <summary>
    /// Throws HTTP 401 if user is not authenticated, with a WWW-Authenticate Bearer challenge
    /// (error="invalid_token" when a token was sent), or 503 with Retry-After when the token
    /// could not be validated because the identity provider is unavailable.
    /// </summary>
    procedure RequireAuthentication;

    /// <summary>
    /// Throws HTTP 403 if user doesn't have at least one of the specified roles.
    /// Checks LoggedUser.Roles: RolesClaimName claim, Keycloak realm roles and client roles of Audience/ExpectedAzp.
    /// Roles are compared case-sensitively, as Keycloak names them, and as DMVC's
    /// RequireRoleEndpointFilter does on the same LoggedUser.Roles.
    /// Every 403 of these helpers carries WWW-Authenticate: Bearer error="insufficient_scope" (RFC 6750 3.1)
    /// and the message "Insufficient permissions": the roles, groups or scope required are logged
    /// (warning), never sent to the client. RequireScope keeps the scope in the challenge (RFC 6750 3).
    /// An empty ARoles always answers 403.
    /// </summary>
    procedure RequireAnyRole(const ARoles: TArray<string>);

    /// <summary>
    /// Throws HTTP 403 if user doesn't have all of the specified roles (same roles as RequireAnyRole).
    /// An empty ARoles always answers 403 (deny by default).
    /// </summary>
    procedure RequireAllRoles(const ARoles: TArray<string>);

    /// <summary>
    /// Throws HTTP 403 if user doesn't have the specified scope (challenge with scope="AScope").
    /// </summary>
    procedure RequireScope(const AScope: string);

    /// <summary>
    /// Returns Keycloak-specific claims (realm_access, resource_access, groups).
    /// Each call parses the claims of the request: keep the result in a local variable.
    /// THREAD-SAFETY: Same as JWT() method - request-scoped and thread-safe.
    /// </summary>
    function Keycloak: TIAM4DKeycloakClaims;

    /// <summary>
    /// Throws HTTP 403 if user doesn't have the specified Keycloak realm role.
    /// Reads realm_access of the token, not LoggedUser.Roles: a claims transformer does not change
    /// it, also in rmReplace. For the roles after the transformer use RequireAnyRole.
    /// </summary>
    procedure RequireRealmRole(const ARole: string);

    /// <summary>
    /// Throws HTTP 403 if user doesn't have at least one of the specified Keycloak realm roles.
    /// Reads the token, as RequireRealmRole.
    /// </summary>
    procedure RequireAnyRealmRole(const ARoles: TArray<string>);

    /// <summary>
    /// Throws HTTP 403 if user doesn't belong to the specified Keycloak group.
    /// Reads the groups claim of the token: a claims transformer does not change it.
    /// </summary>
    procedure RequireGroup(const AGroup: string);

    /// <summary>
    /// Returns True if the current request was not authenticated (no token or invalid token),
    /// typically indicating a public endpoint. Useful for logging and debugging.
    /// </summary>
    function IsPublicEndpoint: Boolean;

    /// <summary>
    /// The user of the request (nil when not authenticated): Sub, Issuer, the standard claims of
    /// the person, the custom ones (Attributes) and the roles of LoggedUser. From the access token
    /// or the UserInfo endpoint, as TIAM4DJWTMiddlewareConfig.User says; loaded once per request,
    /// only when read. An identity provider that cannot give it raises EMVCException: 401 (session
    /// ended), 403 (token not allowed to read it) or 503 (unavailable, with Retry-After).
    /// </summary>
    function IAMUser: IIAM4DUser;

    /// <summary>
    /// The user provider of the authenticator of the request (nil for a custom authenticator): its
    /// Invalidate drops the cached UserInfo, e.g. after the user changed the profile.
    /// </summary>
    function IAMUserProvider: IIAM4DUserProvider;
  end;

implementation

uses
  MVCFramework.Commons,
  MVCFramework.Logger,
  IAMClient4D.DMVC.Common,
  IAMClient4D.DMVC.User.Internal;

const
  // The only text of a 403 the client gets: the required roles, groups and scopes are the
  // access policy of the API (logged, not sent)
  FORBIDDEN_MESSAGE = 'Insufficient permissions';

function HasUserRole(AContext: TWebContext; const ARole: string): Boolean;
var
  LRole: string;
begin
  for LRole in AContext.LoggedUser.Roles do
    if LRole = ARole then
      Exit(True);
  Result := False;
end;

// RFC 6750 3.1: 403 for a valid token lacking the privileges.
// ADetail (what was required) goes to the log only; the scope stays in the challenge (RFC 6750 3)
procedure RaiseForbidden(AContext: TWebContext; const ADetail: string; const AScope: string = '');
begin
  LogW('403 for "' + SanitizeLogText(AContext.LoggedUser.UserName) + '" [' +
    SanitizeLogText(AContext.Request.HTTPMethodAsString + ' ' + AContext.Request.PathInfo) + ']: ' +
    SanitizeLogText(ADetail));
  AContext.Response.SetCustomHeader('WWW-Authenticate',
    BearerChallenge(AContext.Data[CONTEXT_KEY_REALM], 'insufficient_scope', FORBIDDEN_MESSAGE, AScope));
  raise EMVCException.Create(HTTP_STATUS.Forbidden, FORBIDDEN_MESSAGE);
end;

{ TIAM4DJWTHelper }

/// <summary>
/// Memory-safe helper: Executes a procedure with parsed JWT claims object.
/// Automatically handles TJSONObject lifecycle - no manual Free() required by caller.
/// </summary>
procedure TIAM4DJWTHelper.ExecuteWithClaims(const AProc: TProc<TJSONObject>);
var
  LClaimsJSON: string;
  LJsonValue: TJSONValue;
begin
  if not Self.Data.ContainsKey(CONTEXT_KEY_JWT_CLAIMS) then
    Exit;

  LClaimsJSON := Self.Data[CONTEXT_KEY_JWT_CLAIMS];
  if LClaimsJSON.IsEmpty then
    Exit;

  // nil when the text is not JSON; "as TJSONObject" would raise on a JSON value that is not an object
  LJsonValue := TJSONObject.ParseJSONValue(LClaimsJSON);
  try
    if LJsonValue is TJSONObject then
      AProc(TJSONObject(LJsonValue));
  finally
    LJsonValue.Free;
  end;
end;

function TIAM4DJWTHelper.JWT: TIAM4DJWTClaims;
var
  LClaims: TIAM4DJWTClaims;
begin
  LClaims := TIAM4DJWTClaims.Empty;
  ExecuteWithClaims(
    procedure(LJsonObj: TJSONObject)
    begin
      LClaims := TIAM4DJWTClaims.ParseFromPayload(LJsonObj);
      LClaims.RawToken := Self.Data[CONTEXT_KEY_JWT_TOKEN];
    end);
  Result := LClaims;
end;

function TIAM4DJWTHelper.IsAuthenticated: Boolean;
begin
  Result := Self.Data.ContainsKey(CONTEXT_KEY_JWT_CLAIMS) and
    (Self.Data[CONTEXT_KEY_JWT_CLAIMS] <> '');
end;

function TIAM4DJWTHelper.GetCustomClaim(const AClaimName: string): string;
begin
  Result := GetCustomClaim(AClaimName, '');
end;

function TIAM4DJWTHelper.GetCustomClaim(const AClaimName, ADefault: string): string;
var
  LValue: string;
begin
  if not TryGetCustomClaim(AClaimName, LValue) then
    LValue := ADefault;
  Result := LValue;
end;

// The readers of IIAM4DUser (TIAM4DUserFactory): the claim name is a key, never a JSON path
// (e.g. https://app.example.com/tenant, the custom claims of Auth0 and Okta)
function TIAM4DJWTHelper.TryGetCustomClaim(const AClaimName: string; out AValue: string): Boolean;
var
  LText: TIAM4DOptional<string>;
begin
  LText := TIAM4DOptional<string>.None;
  ExecuteWithClaims(
    procedure(LJsonObj: TJSONObject)
    begin
      LText := TIAM4DUserFactory.ReadText(LJsonObj, AClaimName);
    end);
  Result := LText.TryGetValue(AValue);
end;

function TIAM4DJWTHelper.GetCustomClaimAsInteger(const AClaimName: string; ADefault: Integer): Integer;
var
  LValue: TIAM4DOptional<Int64>;
begin
  LValue := TIAM4DOptional<Int64>.None;
  ExecuteWithClaims(
    procedure(LJsonObj: TJSONObject)
    begin
      LValue := TIAM4DUserFactory.ReadInteger(LJsonObj, AClaimName);
    end);
  if LValue.HasValue and (LValue.Value >= Low(Integer)) and (LValue.Value <= High(Integer)) then
    Result := LValue.Value
  else
    Result := ADefault;
end;

function TIAM4DJWTHelper.GetCustomClaimAsBoolean(const AClaimName: string; ADefault: Boolean): Boolean;
var
  LValue: TIAM4DOptional<Boolean>;
begin
  LValue := TIAM4DOptional<Boolean>.None;
  ExecuteWithClaims(
    procedure(LJsonObj: TJSONObject)
    begin
      LValue := TIAM4DUserFactory.ReadBoolean(LJsonObj, AClaimName);
    end);
  Result := LValue.ValueOrDefault(ADefault);
end;

function TIAM4DJWTHelper.GetCustomClaimAsDateTime(const AClaimName: string): TDateTime;
var
  LValue: TIAM4DOptional<Int64>;
begin
  LValue := TIAM4DOptional<Int64>.None;
  ExecuteWithClaims(
    procedure(LJsonObj: TJSONObject)
    begin
      // A NumericDate (fraction truncated), else an integer: a date before 1970 is negative, and a
      // string of digits was accepted before
      LValue := TIAM4DUserFactory.ReadNumericDate(LJsonObj, AClaimName);
      if not LValue.HasValue then
        LValue := TIAM4DUserFactory.ReadInteger(LJsonObj, AClaimName);
    end);
  if LValue.HasValue then
    Result := UnixToDateTime(LValue.Value, True)
  else
    Result := 0;
end;

function TIAM4DJWTHelper.Keycloak: TIAM4DKeycloakClaims;
var
  LClaims: TIAM4DKeycloakClaims;
begin
  LClaims := TIAM4DKeycloakClaims.Empty;
  ExecuteWithClaims(
    procedure(LJsonObj: TJSONObject)
    begin
      LClaims := TIAM4DKeycloakClaims.ParseFromPayload(LJsonObj);
    end);
  Result := LClaims;
end;

procedure TIAM4DJWTHelper.RequireAuthentication;
var
  LStatus: string;
begin
  if IsAuthenticated then
    Exit;

  LStatus := Self.Data[CONTEXT_KEY_AUTH_STATUS];
  // Token not judged: the identity provider could not be reached
  if LStatus = AUTH_STATUS_UNAVAILABLE then
  begin
    if Self.Data[CONTEXT_KEY_RETRY_AFTER] <> '' then
      Self.Response.SetCustomHeader('Retry-After', Self.Data[CONTEXT_KEY_RETRY_AFTER]);
    raise EMVCException.Create(HTTP_STATUS.ServiceUnavailable, 'Token validation temporarily unavailable');
  end;

  // RFC 6750 3.1: error code only when a token was sent
  if LStatus = AUTH_STATUS_INVALID_TOKEN then
    Self.Response.SetCustomHeader('WWW-Authenticate',
      BearerChallenge(Self.Data[CONTEXT_KEY_REALM], 'invalid_token', 'Invalid or expired JWT token'))
  else
    Self.Response.SetCustomHeader('WWW-Authenticate', BearerChallenge(Self.Data[CONTEXT_KEY_REALM], '', ''));
  raise EMVCException.Create(HTTP_STATUS.Unauthorized, 'Authentication required');
end;

procedure TIAM4DJWTHelper.RaiseUserLoadError(const E: Exception);
var
  LStatus, LRetryAfter: Integer;
  LError, LMessage: string;
begin
  LStatus := IAM4DUserLoadErrorStatus(E, LError, LMessage, LRetryAfter);
  if LStatus >= HTTP_STATUS.InternalServerError then
  begin
    LogE('User information unavailable [' + E.ClassName + ']: ' + SanitizeLogText(E.Message));
    if LRetryAfter > 0 then
      Self.Response.SetCustomHeader('Retry-After', IntToStr(LRetryAfter));
  end
  else
  begin
    LogD('User information refused [' + E.ClassName + ']: ' + SanitizeLogText(E.Message));
    Self.Response.SetCustomHeader('WWW-Authenticate', BearerChallenge(Self.Data[CONTEXT_KEY_REALM], LError, LMessage));
  end;
  raise EMVCException.Create(LStatus, LMessage);
end;

function TIAM4DJWTHelper.IAMUser: IIAM4DUser;
begin
  if not IsAuthenticated then
    Exit(nil);
  try
    Result := IAM4DRequestUser(Self);
  except
    on E: EMVCException do
      raise;
    on E: Exception do
    begin
      RaiseUserLoadError(E);
      Result := nil; // not reached
    end;
  end;
end;

function TIAM4DJWTHelper.IAMUserProvider: IIAM4DUserProvider;
begin
  Result := IAM4DFindUserProvider(Self.Data[CONTEXT_KEY_AUTHENTICATED_BY]);
end;

procedure TIAM4DJWTHelper.RequireAnyRole(const ARoles: TArray<string>);
var
  LRole: string;
begin
  RequireAuthentication;
  // LoggedUser.Roles, case-sensitive, as DMVC's RequireRoleEndpointFilter: Keycloak does not emit
  // a top-level "roles" claim by default
  for LRole in ARoles do
    if HasUserRole(Self, LRole) then
      Exit;

  RaiseForbidden(Self, Format('Insufficient permissions: user must have at least one of these roles: [%s]',
    [string.Join(', ', ARoles)]));
end;

procedure TIAM4DJWTHelper.RequireAllRoles(const ARoles: TArray<string>);
var
  LRole: string;
begin
  RequireAuthentication;
  // Deny by default: an empty list grants nothing, as in RequireAnyRole
  if Length(ARoles) = 0 then
    RaiseForbidden(Self, 'Insufficient permissions: no roles required (empty list)');
  for LRole in ARoles do
    if not HasUserRole(Self, LRole) then
      RaiseForbidden(Self, Format('Insufficient permissions: user must have all of these roles: [%s]',
        [string.Join(', ', ARoles)]));
end;

procedure TIAM4DJWTHelper.RequireScope(const AScope: string);
var
  LClaims: TIAM4DJWTClaims;
begin
  RequireAuthentication;
  LClaims := JWT;
  if not LClaims.HasScope(AScope) then
    RaiseForbidden(Self, Format('Insufficient permissions: required scope "%s" not found', [AScope]), AScope);
end;

procedure TIAM4DJWTHelper.RequireRealmRole(const ARole: string);
var
  LKeycloak: TIAM4DKeycloakClaims;
begin
  RequireAuthentication;

  LKeycloak := Keycloak;
  if not LKeycloak.RealmAccess.HasRole(ARole) then
    RaiseForbidden(Self, Format('Insufficient permissions: required realm role "%s" not found', [ARole]));
end;

procedure TIAM4DJWTHelper.RequireAnyRealmRole(const ARoles: TArray<string>);
var
  LKeycloak: TIAM4DKeycloakClaims;
begin
  RequireAuthentication;

  LKeycloak := Keycloak;
  if not LKeycloak.RealmAccess.HasAnyRole(ARoles) then
    RaiseForbidden(Self, Format('Insufficient permissions: user must have at least one of these realm roles: [%s]',
      [string.Join(', ', ARoles)]));
end;

procedure TIAM4DJWTHelper.RequireGroup(const AGroup: string);
var
  LKeycloak: TIAM4DKeycloakClaims;
begin
  RequireAuthentication;

  LKeycloak := Keycloak;
  if not LKeycloak.HasGroup(AGroup) then
    RaiseForbidden(Self, Format('Insufficient permissions: required group membership "%s" not found', [AGroup]));
end;

function TIAM4DJWTHelper.IsPublicEndpoint: Boolean;
begin
  Result := not IsAuthenticated;
end;

end.
