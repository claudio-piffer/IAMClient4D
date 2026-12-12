{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Keycloak.AuthURL.pas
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
/// Browser URLs (authorization request, logout) and callback handler of TIAM4DKeycloakClient. Not part of the public API.
/// </summary>
unit IAMClient4D.Keycloak.AuthURL;

interface

uses
  System.Classes,
  IAMClient4D.Core,
  IAMClient4D.Callback.Handler,
  IAMClient4D.Keycloak.Setup;

type
  /// <summary>
  /// Internal to TIAM4DKeycloakClient: not part of the public API.
  /// State, nonce and PKCE pair of a login
  /// </summary>
  TIAM4DKeycloakAuthParams = record
    State: string;
    Nonce: string;
    PKCEVerifier: string;
    PKCEChallenge: string;
    /// <summary>
    /// New state and nonce (128 bits of the CSPRNG of the library each, the format
    /// IsValidStateFormat expects) and a new PKCE pair (S256)
    /// </summary>
    class function Generate: TIAM4DKeycloakAuthParams; static;
    /// <summary>
    /// Wipes the four values. A value still shared (the context of the handler, a copy taken for an
    /// exchange) is only released here: its last holder wipes it (TIAM4DOAuthContext.Clear)
    /// </summary>
    procedure Clear;
  end;

  /// <summary>
  /// Internal to TIAM4DKeycloakClient: not part of the public API.
  /// URLs of the browser (authorization request, logout) and callback handler of a configuration
  /// </summary>
  TIAM4DKeycloakAuthURL = class
  public
    class function CreateCallbackHandler(const AConfig: TIAM4DClientConfig;
      ACallbackMode: TIAM4DCallbackMode): IIAM4DCallbackHandler; static;
    class function IsValidStateFormat(const AState: string): Boolean; static;
    class function EffectiveMaxAge(const AConfig: TIAM4DClientConfig;
      const AOptions: TIAM4DAuthRequestOptions): Integer; static;
    /// <summary>Authorization request of a login with AParams (all four set)</summary>
    class function BuildAuthURL(const ASetup: TIAM4DKeycloakSetup; const AOptions: TIAM4DAuthRequestOptions;
      const AParams: TIAM4DKeycloakAuthParams): string; static;
    /// <summary>End session endpoint and post-logout redirect of ASetup: raises before any token is read</summary>
    class procedure CheckLogoutURLArgs(const ASetup: TIAM4DKeycloakSetup; const APostLogoutRedirectURI: string); static;
    /// <summary>
    /// Parameters of a logout request added to AParams: client_id, and when not empty id_token_hint,
    /// post_logout_redirect_uri, state. AIDTokenHint: the id_token of the session to end ('': none,
    /// Keycloak asks the user). Checks ASetup and APostLogoutRedirectURI first (CheckLogoutURLArgs)
    /// </summary>
    class procedure AddLogoutParams(const ASetup: TIAM4DKeycloakSetup; const AIDTokenHint, APostLogoutRedirectURI,
      AState: string; AParams: TStrings); static;
    /// <summary>End session endpoint with the parameters of AddLogoutParams in the query</summary>
    class function BuildLogoutURL(const ASetup: TIAM4DKeycloakSetup; const AIDTokenHint, APostLogoutRedirectURI,
      AState: string): string; static;
  end;

implementation

uses
  System.SysUtils,
  IAMClient4D.Common.Constants,
  IAMClient4D.Common.CryptoUtils,
  IAMClient4D.Common.PKCEGenerator,
  IAMClient4D.Common.SecureMemory,
  IAMClient4D.Exceptions,
  IAMClient4D.Callback.Handler.Local,
  IAMClient4D.Callback.Handler.External,
  IAMClient4D.Callback.Handler.AppRedirect,
  IAMClient4D.Keycloak.HTTP;

{ TIAM4DKeycloakAuthParams }

class function TIAM4DKeycloakAuthParams.Generate: TIAM4DKeycloakAuthParams;

  // 128 bits of the CSPRNG of the library as 32 hex characters (the format IsValidStateFormat expects)
  function RandomHex128: string;
  var
    LBytes: TBytes;
    LByte: Byte;
  begin
    Result := '';
    LBytes := TIAM4DCryptoUtils.GenerateSecureRandomBytes(16);
    for LByte in LBytes do
      Result := Result + IntToHex(LByte, 2).ToLower;
  end;

begin
  Result.State := RandomHex128;
  Result.Nonce := RandomHex128;

  TIAM4DPKCEGenerator.Generate(Result.PKCEVerifier, Result.PKCEChallenge);
end;

procedure TIAM4DKeycloakAuthParams.Clear;
begin
  SecureZeroString(State);
  SecureZeroString(Nonce);
  SecureZeroString(PKCEVerifier);
  SecureZeroString(PKCEChallenge);
end;

{ TIAM4DKeycloakAuthURL }

class function TIAM4DKeycloakAuthURL.CreateCallbackHandler(const AConfig: TIAM4DClientConfig;
  ACallbackMode: TIAM4DCallbackMode): IIAM4DCallbackHandler;
var
  LLocal: TIAM4DLocalCallbackHandler;
begin
  case ACallbackMode of
    cbmLocalServer:
      begin
        LLocal := TIAM4DLocalCallbackHandler.Create(
          AConfig.CallbackPort,
          IAM4D_OAUTH2_CALLBACK_DEFAULT_PATH,
          AConfig.AppActivation,
          AConfig.LoopbackRedirectHost);
        // Held by the interface before the call: freed if it raises
        Result := LLocal;
        LLocal.SetCallbackPages(AConfig.CallbackPages);
      end;

    cbmExternal:
      begin
        Result := TIAM4DExternalCallbackHandler.Create(
          AConfig.ExternalCallbackURL);
      end;

    cbmAppRedirect:
      begin
        Result := TIAM4DAppRedirectCallbackHandler.Create(
          AConfig.ExternalCallbackURL);
      end;
  else
    raise EIAM4DException.Create('Unsupported callback mode');
  end;
end;

class function TIAM4DKeycloakAuthURL.IsValidStateFormat(const AState: string): Boolean;
const
  EXPECTED_LENGTH = 32;
  VALID_CHARS = ['0'..'9', 'a'..'f', 'A'..'F'];
var
  I: Integer;
begin
  Result := False;

  if AState.Length <> EXPECTED_LENGTH then
    Exit;

  for I := 1 to AState.Length do
  begin
    if not CharInSet(AState[I], VALID_CHARS) then
      Exit;
  end;

  Result := True;
end;

class function TIAM4DKeycloakAuthURL.EffectiveMaxAge(const AConfig: TIAM4DClientConfig;
  const AOptions: TIAM4DAuthRequestOptions): Integer;
begin
  if AOptions.MaxAge = IAM4D_MAX_AGE_CONFIGURED then
    Result := AConfig.MaxAge
  else
    Result := AOptions.MaxAge;
end;

class function TIAM4DKeycloakAuthURL.BuildAuthURL(const ASetup: TIAM4DKeycloakSetup;
  const AOptions: TIAM4DAuthRequestOptions; const AParams: TIAM4DKeycloakAuthParams): string;
var
  LParams: TStringList;
  LIdpHint: string;
  LPrompt: string;
  LMaxAge: Integer;
  LIndex: Integer;
begin
  if ASetup.Config.GrantType <> gtAuthorizationCode then
    raise EIAM4DException.Create('GenerateAuthURL is only for the Authorization Code grant type.');
  if ASetup.Endpoints.AuthorizationEndpoint.Trim.IsEmpty then
    TIAM4DKeycloakSetup.RaiseNotConfigured;

  if AParams.State.IsEmpty or AParams.Nonce.IsEmpty or AParams.PKCEVerifier.IsEmpty or AParams.PKCEChallenge.IsEmpty then
    raise EIAM4DException.Create(
      'OAuth2 parameters (state, nonce, PKCE) not initialized. ' +
      'Call InitializeAuthorizationFlow before GenerateAuthURL: once per login, a completed or ' +
      'failed login leaves none.');

  LParams := TStringList.Create;
  try
    LParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_ID, ASetup.Config.ClientID);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_REDIRECT_URI, TIAM4DKeycloakSetup.RedirectURIOf(ASetup));
    LParams.AddPair(IAM4D_OAUTH2_PARAM_RESPONSE_TYPE, IAM4D_OAUTH2_RESPONSE_TYPE_CODE);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_SCOPE, string.Join(' ', ASetup.Scopes));
    LParams.AddPair(IAM4D_OAUTH2_PARAM_STATE, AParams.State);
    LParams.AddPair(IAM4D_OAUTH2_PARAM_NONCE, AParams.Nonce);
    if not AOptions.LoginHint.IsEmpty then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_LOGIN_HINT, AOptions.LoginHint);
    // The options of the login replace the configured values, they do not add to them
    if Length(AOptions.AcrValues) > 0 then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_ACR_VALUES, string.Join(' ', AOptions.AcrValues))
    else if Length(ASetup.Config.AcrValues) > 0 then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_ACR_VALUES, string.Join(' ', ASetup.Config.AcrValues));
    // The argument wins over the configured provider; IAM4D_IDP_HINT_NONE drops both
    LIdpHint := AOptions.IdpHint;
    if LIdpHint.IsEmpty then
      LIdpHint := ASetup.Config.IdpHint;
    if LIdpHint = IAM4D_IDP_HINT_NONE then
      LIdpHint := '';
    if not LIdpHint.IsEmpty then
      LParams.AddPair(IAM4D_KEYCLOAK_PARAM_IDP_HINT, LIdpHint);
    LPrompt := AOptions.Prompt;
    if LPrompt.IsEmpty then
      LPrompt := ASetup.Config.Prompt;
    if not LPrompt.IsEmpty then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_PROMPT, LPrompt);
    LMaxAge := EffectiveMaxAge(ASetup.Config, AOptions);
    if LMaxAge <> IAM4D_MAX_AGE_NONE then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_MAX_AGE, IntToStr(LMaxAge));
    if Length(AOptions.UILocales) > 0 then
      LParams.AddPair(IAM4D_OAUTH2_PARAM_UI_LOCALES, string.Join(' ', AOptions.UILocales));
    if not ASetup.Config.KeycloakAction.IsEmpty then
      LParams.AddPair(IAM4D_KEYCLOAK_PARAM_KC_ACTION, ASetup.Config.KeycloakAction);
    for LIndex := 0 to High(AOptions.ParameterNames) do
      LParams.AddPair(AOptions.ParameterNames[LIndex], AOptions.ParameterValues[LIndex]);
    if ASetup.Config.GrantType = gtAuthorizationCode then
    begin
      LParams.AddPair(IAM4D_OAUTH2_PARAM_CODE_CHALLENGE, AParams.PKCEChallenge);
      LParams.AddPair(IAM4D_OAUTH2_PARAM_CODE_CHALLENGE_METHOD, IAM4D_OAUTH2_CODE_CHALLENGE_METHOD_S256);
    end;

    Result := ASetup.Endpoints.AuthorizationEndpoint + '?' + TIAM4DKeycloakHTTP.EncodeFormParams(LParams);
  finally
    LParams.Free;
  end;
end;

class procedure TIAM4DKeycloakAuthURL.CheckLogoutURLArgs(const ASetup: TIAM4DKeycloakSetup;
  const APostLogoutRedirectURI: string);
begin
  if ASetup.Endpoints.EndSessionEndpoint.Trim.IsEmpty then
    TIAM4DKeycloakSetup.RaiseNoEndpoint(ASetup, 'end session');
  if not APostLogoutRedirectURI.Trim.IsEmpty then
  begin
    // Spelled http:// or https://: http:\\ would escape the check on plain HTTP
    if not TIAM4DClientConfig.IsWellFormedHTTPURL(APostLogoutRedirectURI) then
      raise EIAM4DInvalidConfigurationException.CreateFmt(
        'post_logout_redirect_uri must use HTTP(S): %s', [APostLogoutRedirectURI]);
    if (not ASetup.Config.AllowInsecureHTTP) and TIAM4DClientConfig.IsInsecureHTTPURL(APostLogoutRedirectURI) then
      raise EIAM4DInvalidConfigurationException.CreateFmt(
        'post_logout_redirect_uri in plain HTTP to a host other than the loopback: %s ' +
        '(WithAllowInsecureHTTP: tests only)', [APostLogoutRedirectURI]);
  end;
end;

class procedure TIAM4DKeycloakAuthURL.AddLogoutParams(const ASetup: TIAM4DKeycloakSetup; const AIDTokenHint,
  APostLogoutRedirectURI, AState: string; AParams: TStrings);
begin
  CheckLogoutURLArgs(ASetup, APostLogoutRedirectURI);
  AParams.AddPair(IAM4D_OAUTH2_PARAM_CLIENT_ID, ASetup.Config.ClientID);
  // Without it Keycloak asks the user to confirm
  if not AIDTokenHint.Trim.IsEmpty then
    AParams.AddPair(IAM4D_OAUTH2_PARAM_ID_TOKEN_HINT, AIDTokenHint);
  if not APostLogoutRedirectURI.Trim.IsEmpty then
    AParams.AddPair(IAM4D_OAUTH2_PARAM_POST_LOGOUT_REDIRECT_URI, APostLogoutRedirectURI);
  if not AState.Trim.IsEmpty then
    AParams.AddPair(IAM4D_OAUTH2_PARAM_STATE, AState);
end;

class function TIAM4DKeycloakAuthURL.BuildLogoutURL(const ASetup: TIAM4DKeycloakSetup; const AIDTokenHint,
  APostLogoutRedirectURI, AState: string): string;
var
  LParams: TStringList;
begin
  LParams := TStringList.Create;
  try
    AddLogoutParams(ASetup, AIDTokenHint, APostLogoutRedirectURI, AState, LParams);
    // Trimmed as in the check of AddLogoutParams
    Result := ASetup.Endpoints.EndSessionEndpoint.Trim + '?' + TIAM4DKeycloakHTTP.EncodeFormParams(LParams);
  finally
    LParams.Free;
  end;
end;

end.
