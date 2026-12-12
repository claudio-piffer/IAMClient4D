{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Keycloak.Setup.pas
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
/// What a configuration of TIAM4DKeycloakClient gives its requests (TIAM4DKeycloakSetup). Not part of the public API.
/// </summary>
unit IAMClient4D.Keycloak.Setup;

interface

uses
  IAMClient4D.Core,
  IAMClient4D.Callback.Handler;

type
  /// <summary>
  /// Internal to TIAM4DKeycloakClient: not part of the public API.
  /// What a configuration gives the requests. Published whole (PublishSetup) and never changed
  /// afterwards: a request takes one copy (GetSetup) and builds its URLs, credentials and
  /// parameters from it alone, so the credentials of a configuration never go to an endpoint of
  /// another one
  /// </summary>
  TIAM4DKeycloakSetup = record
    Config: TIAM4DClientConfig;
    // Empty while the client is not configured, also after a failed configuration
    Endpoints: TIAM4DWellKnownEndpoints;
    // Requested scopes: the configured ones, plus openid for the grants of a user
    Scopes: TArray<string>;
    // Authorization Code only, nil while the client is not configured
    CallbackHandler: IIAM4DCallbackHandler;
    // Grows at each configuration: the id_token validator of another one is not used
    Generation: Int64;

    class function RealmURLOf(const AConfig: TIAM4DClientConfig): string; static;
    class function ScopesOf(const AConfig: TIAM4DClientConfig): TArray<string>; static;
    class function RedirectURIOf(const ASetup: TIAM4DKeycloakSetup): string; static;
    /// <summary>
    /// Raises for an endpoint missing from ASetup: "not configured" when the client has no
    /// configuration (one in progress or failed), otherwise the discovery document lacks it
    /// </summary>
    class procedure RaiseNoEndpoint(const ASetup: TIAM4DKeycloakSetup; const AEndpointName: string); static;
    /// <summary>Raises the error of a client not configured: no configuration, one in progress, or the last one failed</summary>
    class procedure RaiseNotConfigured; static;
    /// <summary>
    /// TIAM4DKeycloakClient.AllowsInsecureHTTPTo for this setup: AllowInsecureHTTP, and AURL has the
    /// host of the BaseURL or of the issuer, counted only when that one is plain http
    /// </summary>
    function AllowsInsecureHTTPTo(const AURL: string): Boolean;
  end;

implementation

uses
  System.SysUtils,
  System.Generics.Collections,
  System.Net.URLClient,
  IAMClient4D.Common.Constants,
  IAMClient4D.Exceptions;

const
  // Empty endpoints: never configured, a configuration in progress or the last one failed
  NOT_CONFIGURED_MESSAGE = 'Client not configured: no configuration, one in progress, or the last one failed.';

{ TIAM4DKeycloakSetup }

class function TIAM4DKeycloakSetup.ScopesOf(const AConfig: TIAM4DClientConfig): TArray<string>;

  procedure AddIfMissing(const AScope: string);
  begin
    if TArray.IndexOf<string>(Result, AScope) = -1 then
      Result := Result + [AScope];
  end;

begin
  Result := nil;
  for var LScope: string in AConfig.Scopes do
    AddIfMissing(LScope);
  // id_token of a user: needed by the login checks and by Logout; offline scopes are the caller's choice
  if AConfig.GrantType in [gtAuthorizationCode, gtPassword] then
    AddIfMissing(IAM4D_OAUTH2_SCOPE_OPENID);
end;

class function TIAM4DKeycloakSetup.RealmURLOf(const AConfig: TIAM4DClientConfig): string;
begin
  Result := AConfig.BaseURL.TrimRight(['/']) + '/realms/' + AConfig.Realm;
end;

class function TIAM4DKeycloakSetup.RedirectURIOf(const ASetup: TIAM4DKeycloakSetup): string;
begin
  if (ASetup.Config.GrantType <> gtAuthorizationCode) or not Assigned(ASetup.CallbackHandler) then
    Exit('');
  Result := ASetup.CallbackHandler.RedirectURI;
end;

class procedure TIAM4DKeycloakSetup.RaiseNoEndpoint(const ASetup: TIAM4DKeycloakSetup; const AEndpointName: string);
begin
  // Every discovery document has a token endpoint: without it there is no configuration
  if ASetup.Endpoints.TokenEndpoint.Trim.IsEmpty then
    raise EIAM4DException.Create(NOT_CONFIGURED_MESSAGE);
  raise EIAM4DException.CreateFmt('The discovery document has no %s endpoint', [AEndpointName]);
end;

class procedure TIAM4DKeycloakSetup.RaiseNotConfigured;
begin
  raise EIAM4DException.Create(NOT_CONFIGURED_MESSAGE);
end;

function TIAM4DKeycloakSetup.AllowsInsecureHTTPTo(const AURL: string): Boolean;

  // Lower-case host of AURL, '' when it cannot be parsed or, with AHTTPOnly, its scheme is not http
  function HostOf(const AValue: string; AHTTPOnly: Boolean): string;
  var
    LURI: TURI;
  begin
    try
      LURI := TURI.Create(AValue.Trim);
      if AHTTPOnly and not SameText(LURI.Scheme, 'http') then
        Exit('');
      Result := LURI.Host.ToLower;
    except
      Result := '';
    end;
  end;

var
  LHost: string;
begin
  if not Config.AllowInsecureHTTP then
    Exit(False);
  LHost := HostOf(AURL, False);
  // Only the hosts the client itself reaches in clear text
  Result := (LHost <> '') and ((LHost = HostOf(Config.BaseURL, True)) or
    (LHost = HostOf(Endpoints.Issuer, True)));
end;

end.
