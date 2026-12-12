{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Keycloak.IDToken.pas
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
/// Validator and checks of the id_tokens of TIAM4DKeycloakClient. Not part of the public API.
/// </summary>
unit IAMClient4D.Keycloak.IDToken;

interface

uses
  System.SyncObjs,
  System.JSON,
  IAMClient4D.Common.Security,
  IAMClient4D.Security.Core,
  IAMClient4D.Callback.Handler,
  IAMClient4D.Keycloak.Setup;

type
  /// <summary>
  /// Internal to TIAM4DKeycloakClient: not part of the public API.
  /// The id_tokens of a client: their validator, for the configuration of its generation, and the
  /// checks of OpenID Connect Core on them
  /// </summary>
  TIAM4DKeycloakIDTokenVerifier = class
  private
    // Validator of the id_tokens: issuer, keys and timeouts of the current configuration, whose
    // generation is FIDTokenValidatorGeneration. Read and written under FIDTokenValidatorLock
    // (GetIDTokenValidator, SetIDTokenValidator), a leaf: nothing is taken or called under it
    FIDTokenValidator: IIAM4DJWTValidator;
    FIDTokenValidatorGeneration: Int64;
    FIDTokenValidatorLock: TCriticalSection;
  public
    constructor Create;
    destructor Destroy; override;
    /// <summary>
    /// Validator of the id_tokens for the discovery document of ASetup: issuer of the discovery,
    /// keys of its jwks_uri (fetched with the SSL mode and the timeouts of the client), audience
    /// client_id, clock skew IAM4D_AUTH_TIME_CLOCK_SKEW_SECONDS. ASSLValidator: the one of the client;
    /// AOwnRequestsOnly: it has pinned keys or was given, the keys are fetched through it, never by a
    /// provider shared with other clients. Both read under FConfigLock of the client
    /// </summary>
    procedure CreateIDTokenValidator(const ASetup: TIAM4DKeycloakSetup;
      const ASSLValidator: IIAM4DSSLCertificateValidator; AOwnRequestsOnly: Boolean);
    function GetIDTokenValidator(out AGeneration: Int64): IIAM4DJWTValidator;
    // The previous validator is released outside the lock
    procedure SetIDTokenValidator(const AValidator: IIAM4DJWTValidator; AGeneration: Int64);
    /// <summary>
    /// Validates an id_token received from the token endpoint (OpenID Connect Core 3.1.3.7):
    /// signature (algorithm allow-list, alg=none refused) with the keys of the jwks_uri, iss equal to
    /// the issuer of the discovery, aud containing client_id, azp required with several audiences and
    /// equal to client_id when present, exp in the future and iat neither in the future nor older than
    /// the request, both within the clock skew. at_hash is not checked (CheckAccessTokenHash).
    /// Returns the claims (the caller frees them)
    /// </summary>
    /// <exception cref="EIAM4DSecurityValidationException">ecTokenInvalid or the code of the
    /// validator: the id_token is not valid;
    /// EIAM4DJWKSUnavailableException (ecDiscoveryFailed): the keys cannot be fetched</exception>
    function VerifyIDTokenClaims(const ASetup: TIAM4DKeycloakSetup; const AIDToken: string): TJSONObject;
    /// <summary>
    /// OpenID Connect Core 3.1.3.8: at_hash, when present, is the hash of AAccessToken, the access
    /// token of the same token response, for the alg of the header (c_hash and s_hash belong to the
    /// hybrid flow). AIDToken verified (VerifyIDTokenClaims), AClaims its claims
    /// </summary>
    /// <exception cref="EIAM4DSecurityValidationException">ecAccessTokenHashMismatch: another hash;
    /// ecTokenInvalid: at_hash not a string, or no hash defined for the alg</exception>
    class procedure CheckAccessTokenHash(const AIDToken: string; const AClaims: TJSONObject;
      const AAccessToken: string); static;
    /// <summary>VerifyIDTokenClaims, then CheckAccessTokenHash</summary>
    function VerifyIDToken(const ASetup: TIAM4DKeycloakSetup; const AIDToken, AAccessToken: string): TJSONObject;
    /// <summary>
    /// Checks the id_token of the code exchange: VerifyIDToken, then nonce of the flow and, when
    /// max_age was sent, auth_time (OpenID Connect Core 3.1.3.7, points 11 and 13)
    /// </summary>
    procedure ValidateIDToken(const ASetup: TIAM4DKeycloakSetup; const AIDToken, AAccessToken: string;
      const AContext: TIAM4DOAuthContext);
    /// <summary>
    /// Checks the id_token of a grant without nonce (password, client credentials): VerifyIDToken.
    /// An empty one is accepted (nothing to trust)
    /// </summary>
    procedure ValidateDirectIDToken(const ASetup: TIAM4DKeycloakSetup; const AIDToken, AAccessToken: string);
    /// <summary>
    /// Identity of the id_token of a refresh (OpenID Connect Core 12.2): iss, sub and aud equal to
    /// the ones of APreviousIDToken, nonce absent or equal, azp absent or AClientID. Read before
    /// VerifyIDToken, which checks signature and times: a token whose identity changed is refused
    /// also when the keys in cache or the clock refuse it. Nothing to compare (no refreshed or
    /// previous id_token, or one that cannot be decoded: VerifyIDToken refuses it) is not a change
    /// </summary>
    /// <exception cref="EIAM4DSecurityValidationException">ecTokenInvalid: another identity</exception>
    class procedure CheckRefreshedIdentity(const AIDToken, APreviousIDToken, AClientID: string); static;
    /// <summary>
    /// Whether a session the client no longer stores may be ended on the server, given the sid
    /// (claim of the id_token) of that session and of the stored one. Keycloak gives the logins of
    /// one browser the same SSO session: ending one ends the other. No stored session: yes. Both
    /// sids present and different: yes. Same sid, or a sid missing in either: no
    /// </summary>
    class function SessionMayEnd(const AIDToken: string; AHasStored: Boolean;
      const AStoredIDToken: string): Boolean; static;
  end;

/// <summary>
/// Claims of an id_token, decoded without checking its signature or its times: to be trusted
/// only for an id_token already verified (stored, or after VerifyIDToken / ValidateIDToken).
/// CheckRefreshedIdentity reads an unverified one only to refuse a change of identity
/// </summary>
function IDTokenClaims(const AIDToken: string): TJSONObject;

implementation

uses
  System.SysUtils,
  System.Math,
  System.NetEncoding,
  System.Generics.Collections,
  IAMClient4D.Core,
  IAMClient4D.Common.Constants,
  IAMClient4D.Common.JSONUtils,
  IAMClient4D.Common.SecureMemory,
  IAMClient4D.Exceptions,
  IAMClient4D.Security.JWT,
  IAMClient4D.Security.JWT.JWKS;

const
  CLAIM_ISS = 'iss';
  CLAIM_SUB = 'sub';
  CLAIM_AUD = 'aud';
  CLAIM_AZP = 'azp';

function IDTokenFailure(const AReason: string;
  AErrorCode: TIAM4DErrorCode = ecTokenInvalid): EIAM4DSecurityValidationException;
begin
  // The reason only: never the token
  Result := EIAM4DSecurityValidationException.Create('ID Token validation failed: ' + AReason, AErrorCode);
end;

/// <summary>Audiences of a claim set, sorted (aud is a string or an array of strings)</summary>
function IDTokenAudiences(const AClaims: TJSONObject): TArray<string>;
var
  LValue, LItem: TJSONValue;
begin
  Result := nil;
  LValue := AClaims.Values[CLAIM_AUD];
  if LValue is TJSONString then
    Result := [TJSONString(LValue).Value]
  else if LValue is TJSONArray then
    for LItem in TJSONArray(LValue) do
      if LItem is TJSONString then
        Result := Result + [TJSONString(LItem).Value];
  TArray.Sort<string>(Result);
end;

function IDTokenClaims(const AIDToken: string): TJSONObject;
var
  LParts: TArray<string>;
begin
  LParts := AIDToken.Split(['.']);
  if Length(LParts) <> 3 then
    raise IDTokenFailure('the ID Token of the session has an invalid format.');
  Result := TIAM4DJSONUtils.SafeParseJSONObject(
    TEncoding.UTF8.GetString(TNetEncoding.Base64URL.DecodeStringToBytes(LParts[1])), 'ID Token payload');
end;

/// <summary>sid of an id_token, '' when it has none or cannot be decoded</summary>
function IDTokenSessionID(const AIDToken: string): string;
var
  LClaims: TJSONObject;
  LSid: TJSONValue;
begin
  Result := '';
  if AIDToken.Trim.IsEmpty then
    Exit;
  try
    LClaims := IDTokenClaims(AIDToken);
  except
    Exit;
  end;
  try
    LSid := LClaims.Values['sid'];
    if LSid is TJSONString then
      Result := TJSONString(LSid).Value;
  finally
    LClaims.Free;
  end;
end;

{ TIAM4DKeycloakIDTokenVerifier }

class procedure TIAM4DKeycloakIDTokenVerifier.CheckAccessTokenHash(const AIDToken: string;
  const AClaims: TJSONObject; const AAccessToken: string);
var
  LAtHash: TJSONValue;
  LHeader: TJSONObject;
  LAlg, LExpected: string;
begin
  LAtHash := AClaims.Values['at_hash'];
  if not Assigned(LAtHash) then
    Exit;
  if not (LAtHash is TJSONString) then
    raise IDTokenFailure('at_hash is not a string.');
  // AIDToken is verified: its header is the signed one
  LHeader := TIAM4DJSONUtils.SafeParseJSONObject(
    TEncoding.UTF8.GetString(TNetEncoding.Base64URL.DecodeStringToBytes(AIDToken.Split(['.'])[0])), 'ID Token header');
  try
    LAlg := LHeader.GetValue<string>('alg', '');
  finally
    LHeader.Free;
  end;
  try
    LExpected := ComputeOIDCTokenHash(LAlg, AAccessToken);
  except
    on ENotSupportedException do
      raise IDTokenFailure(Format('at_hash cannot be checked for alg "%s".', [LAlg]));
  end;
  if not SecureStringEquals(TJSONString(LAtHash).Value, LExpected) then
    raise IDTokenFailure('at_hash is not the hash of the access token of the response.', ecAccessTokenHashMismatch);
end;

constructor TIAM4DKeycloakIDTokenVerifier.Create;
begin
  inherited Create;
  FIDTokenValidatorLock := TCriticalSection.Create;
end;

destructor TIAM4DKeycloakIDTokenVerifier.Destroy;
begin
  FIDTokenValidatorLock.Free;
  inherited;
end;

procedure TIAM4DKeycloakIDTokenVerifier.CreateIDTokenValidator(const ASetup: TIAM4DKeycloakSetup;
  const ASSLValidator: IIAM4DSSLCertificateValidator; AOwnRequestsOnly: Boolean);
var
  LHTTPConfig: TIAM4DHTTPClientConfig;
  LJWKSProvider: TIAM4DJWKSProvider;
  LJWKS: IIAM4DJWKSProvider;
  LValidator: TIAM4DJWTValidator;
  LValidatorRef: IIAM4DJWTValidator;
begin
  // The keys are fetched like the other requests of the client: same SSL mode and pinned keys
  // (the validator of the client), same timeouts
  // Under FConfigLock of the client: the configuration of ASetup is in the mode of ASSLValidator
  LHTTPConfig := TIAM4DHTTPClientConfig.FromClientConfig(ASetup.Config);
  // Without pins nor a validator given: the provider of the process for this SSL mode and timeouts,
  // whose keys the other clients of the realm already fetched (nil when TIAM4DSharedJWKSProviders is
  // disabled)
  LJWKS := nil;
  if not AOwnRequestsOnly then
    LJWKS := TIAM4DSharedJWKSProviders.Acquire(LHTTPConfig, ASetup.Endpoints.Issuer, ASetup.Endpoints.JWKSUri);
  if not Assigned(LJWKS) then
  begin
    // The client holds the mode of ASSLValidator: the provider does not, a new configuration of
    // the client changes it whatever the provider is doing (a refresh of the keys)
    LJWKSProvider := TIAM4DJWKSProvider.Create(LHTTPConfig, ASSLValidator, False);
    LJWKS := LJWKSProvider;
    // jwks_uri of the discovery document already fetched: no second discovery request. The
    // provider caches the keys and refreshes them when Keycloak rotates them (unknown kid)
    if not (ASetup.Endpoints.Issuer.Trim.IsEmpty or ASetup.Endpoints.JWKSUri.Trim.IsEmpty) then
      LJWKSProvider.SetJWKSUri(ASetup.Endpoints.Issuer, ASetup.Endpoints.JWKSUri);
  end;

  // Empty issuer in the discovery document: every id_token is refused
  LValidator := TIAM4DJWTValidator.Create(ASetup.Endpoints.Issuer, ASetup.Config.ClientID, LJWKS, LHTTPConfig);
  LValidatorRef := LValidator;
  LValidatorRef.ClockSkewSeconds := IAM4D_AUTH_TIME_CLOCK_SKEW_SECONDS;
  // The id_token was issued while the client waited for the token response: iat older than
  // the clock skew plus the response timeout is not plausible
  LValidator.SetIatMaxAge(IAM4D_AUTH_TIME_CLOCK_SKEW_SECONDS + Max(ASetup.Config.ResponseTimeout div 1000, 60));
  // Each id_token is validated once: nothing to gain from keeping its claims
  LValidator.SetTokenCacheEnabled(False);
  // Keycloak access tokens (typ Bearer) are not ID tokens
  LValidator.SetExpectedTokenType(IAM4D_KEYCLOAK_TOKEN_TYPE_ID);
  SetIDTokenValidator(LValidatorRef, ASetup.Generation);
end;

function TIAM4DKeycloakIDTokenVerifier.GetIDTokenValidator(out AGeneration: Int64): IIAM4DJWTValidator;
begin
  FIDTokenValidatorLock.Acquire;
  try
    Result := FIDTokenValidator;
    AGeneration := FIDTokenValidatorGeneration;
  finally
    FIDTokenValidatorLock.Release;
  end;
end;

procedure TIAM4DKeycloakIDTokenVerifier.SetIDTokenValidator(const AValidator: IIAM4DJWTValidator; AGeneration: Int64);
var
  LPrevious: IIAM4DJWTValidator;
begin
  FIDTokenValidatorLock.Acquire;
  try
    LPrevious := FIDTokenValidator;
    FIDTokenValidator := AValidator;
    FIDTokenValidatorGeneration := AGeneration;
  finally
    FIDTokenValidatorLock.Release;
  end;
end;

class function TIAM4DKeycloakIDTokenVerifier.SessionMayEnd(const AIDToken: string; AHasStored: Boolean;
  const AStoredIDToken: string): Boolean;
var
  LSid, LStoredSid: string;
begin
  if not AHasStored then
    Exit(True);
  LSid := IDTokenSessionID(AIDToken);
  LStoredSid := IDTokenSessionID(AStoredIDToken);
  // Without both sids the two sessions cannot be told apart: the stored one is kept
  Result := (LSid <> '') and (LStoredSid <> '') and (LSid <> LStoredSid);
end;

function TIAM4DKeycloakIDTokenVerifier.VerifyIDTokenClaims(const ASetup: TIAM4DKeycloakSetup;
  const AIDToken: string): TJSONObject;
var
  LAzp: TJSONValue;
  LValid: Boolean;
  LIDTokenValidator: IIAM4DJWTValidator;
  LGeneration: Int64;
begin
  // A reference of its own: a new configuration may replace the validator meanwhile
  LIDTokenValidator := GetIDTokenValidator(LGeneration);
  if not Assigned(LIDTokenValidator) then
    raise EIAM4DException.Create('Client not configured: the ID Token cannot be validated.');
  // Issuer and audience of the configuration the request was sent with, or none
  if LGeneration <> ASetup.Generation then
    raise EIAM4DException.Create('The client was configured again during the request: the ID Token is not validated.');

  Result := nil;
  try
    LValid := LIDTokenValidator.ValidateToken(AIDToken, Result);
  except
    // Keys not reachable: a problem of the identity provider, not of the token
    on E: EIAM4DJWKSUnavailableException do
    begin
      FreeAndNil(Result);
      raise;
    end;
    on E: EIAM4DSecurityValidationException do
    begin
      FreeAndNil(Result);
      // The code of the validator (ecJWTExpired, ecJWTAudienceMismatch...), ecTokenInvalid otherwise
      if E.ErrorCode = ecUnknown then
        raise IDTokenFailure(E.Message)
      else
        raise IDTokenFailure(E.Message, E.ErrorCode);
    end;
  end;
  if not LValid then
  begin
    FreeAndNil(Result);
    raise IDTokenFailure('claims not valid.');
  end;

  // OpenID Connect Core 3.1.3.7, points 4-5: the validator requires azp with several audiences;
  // when present, it must be this client
  LAzp := Result.Values[CLAIM_AZP];
  if Assigned(LAzp) and not ((LAzp is TJSONString) and
    SecureStringEquals(TJSONString(LAzp).Value, ASetup.Config.ClientID)) then
  begin
    FreeAndNil(Result);
    raise IDTokenFailure(Format('authorized party (azp) is not the client "%s".', [ASetup.Config.ClientID]));
  end;
end;

function TIAM4DKeycloakIDTokenVerifier.VerifyIDToken(const ASetup: TIAM4DKeycloakSetup;
  const AIDToken, AAccessToken: string): TJSONObject;
begin
  Result := VerifyIDTokenClaims(ASetup, AIDToken);
  try
    CheckAccessTokenHash(AIDToken, Result, AAccessToken);
  except
    FreeAndNil(Result);
    raise;
  end;
end;

procedure TIAM4DKeycloakIDTokenVerifier.ValidateDirectIDToken(const ASetup: TIAM4DKeycloakSetup;
  const AIDToken, AAccessToken: string);
begin
  if AIDToken.Trim.IsEmpty then
    Exit;
  VerifyIDToken(ASetup, AIDToken, AAccessToken).Free;
end;

class procedure TIAM4DKeycloakIDTokenVerifier.CheckRefreshedIdentity(const AIDToken, APreviousIDToken, AClientID: string);
var
  LClaims, LPrevious: TJSONObject;
  LNonce, LPreviousNonce, LAzp: TJSONValue;
begin
  // OpenID Connect Core 12.2: the refresh response might not contain an id_token. No id_token at
  // the login: nothing to compare with
  if AIDToken.Trim.IsEmpty or APreviousIDToken.Trim.IsEmpty then
    Exit;

  // Not verified yet: only compared. One that cannot be decoded is refused by VerifyIDToken
  try
    LClaims := IDTokenClaims(AIDToken);
  except
    Exit;
  end;
  try
    try
      LPrevious := IDTokenClaims(APreviousIDToken);
    except
      Exit;
    end;
    try
      if LClaims.GetValue<string>(CLAIM_ISS, '') <> LPrevious.GetValue<string>(CLAIM_ISS, '') then
        raise IDTokenFailure('the issuer (iss) of the refreshed ID Token is not the one of the login.');

      if LClaims.GetValue<string>(CLAIM_SUB, '') <> LPrevious.GetValue<string>(CLAIM_SUB, '') then
        raise IDTokenFailure('the subject (sub) of the refreshed ID Token is not the one of the login.');

      if string.Join(#0, IDTokenAudiences(LClaims)) <> string.Join(#0, IDTokenAudiences(LPrevious)) then
        raise IDTokenFailure('the audience (aud) of the refreshed ID Token is not the one of the login.');

      // Issued to another client: not the session of this one (the login was checked by VerifyIDToken)
      LAzp := LClaims.Values[CLAIM_AZP];
      if Assigned(LAzp) and not ((LAzp is TJSONString) and SecureStringEquals(TJSONString(LAzp).Value, AClientID)) then
        raise IDTokenFailure(Format('the authorized party (azp) of the refreshed ID Token is not the client "%s".',
          [AClientID]));

      // A nonce, if present, is the one of the login
      LNonce := LClaims.Values[IAM4D_OAUTH2_PARAM_NONCE];
      if Assigned(LNonce) then
      begin
        LPreviousNonce := LPrevious.Values[IAM4D_OAUTH2_PARAM_NONCE];
        if not (Assigned(LPreviousNonce) and (LNonce is TJSONString) and (LPreviousNonce is TJSONString) and
          SecureStringEquals(TJSONString(LNonce).Value, TJSONString(LPreviousNonce).Value)) then
          raise IDTokenFailure('the nonce of the refreshed ID Token is not the one of the login.');
      end;
    finally
      LPrevious.Free;
    end;
  finally
    LClaims.Free;
  end;
end;

procedure TIAM4DKeycloakIDTokenVerifier.ValidateIDToken(const ASetup: TIAM4DKeycloakSetup;
  const AIDToken, AAccessToken: string; const AContext: TIAM4DOAuthContext);
const
  CLAIM_AUTH_TIME = 'auth_time';
var
  LJSONValue: TJSONObject;
  LNonceValue: string;
  LAuthTime, LOldest: Int64;
  LError: EIAM4DSecurityValidationException;
begin
  if AIDToken.Trim.IsEmpty then
    raise EIAM4DSecurityValidationException.Create('ID Token is empty, cannot validate nonce.', ecTokenInvalid);

  // Signature, iss, aud, azp, exp and iat first: the claims below are trusted only afterwards
  LJSONValue := VerifyIDToken(ASetup, AIDToken, AAccessToken);
  try
    LNonceValue := (LJSONValue as TJSONObject).GetValue<string>(IAM4D_OAUTH2_PARAM_NONCE, '');
    if LNonceValue.Trim.IsEmpty then
      raise EIAM4DSecurityValidationException.Create('Missing nonce in ID Token payload.', ecNonceValidationFailed);

    // Use constant-time comparison for consistency with other security checks
    if not SecureStringEquals(LNonceValue, AContext.Nonce) then
      raise EIAM4DSecurityValidationException.Create(
        'Nonce mismatch in ID Token. Possible replay attack or session mix-up.', ecNonceValidationFailed);

    // max_age travels through the browser: removed from the URL, Keycloak would reuse an older
    // SSO session without asking for the credentials. Only auth_time proves the authentication
    // happened within max_age of the request (counted from the start of the flow, so a slow
    // login or a required action after it is not refused)
    if AContext.MaxAge <> IAM4D_MAX_AGE_NONE then
    begin
      if not TryGetNumericDateClaim(LJSONValue as TJSONObject, CLAIM_AUTH_TIME, LAuthTime) then
        LAuthTime := 0;
      LOldest := AContext.AuthRequestTime - AContext.MaxAge - IAM4D_AUTH_TIME_CLOCK_SKEW_SECONDS;
      LError := nil;
      if LAuthTime <= 0 then
        LError := EIAM4DSecurityValidationException.Create(
          'Missing auth_time in ID Token: max_age was requested, the time of the authentication cannot be verified.',
          ecTokenInvalid)
      else if LAuthTime < LOldest then
        LError := EIAM4DSecurityValidationException.Create(Format(
          'Authentication too old: auth_time %d is more than max_age (%d s) before the login request.',
          [LAuthTime, AContext.MaxAge]), ecTokenInvalid);
      if Assigned(LError) then
      begin
        LError.Context.AddOrSetValue('max_age', IntToStr(AContext.MaxAge));
        if LAuthTime > 0 then
          LError.Context.AddOrSetValue(CLAIM_AUTH_TIME, IntToStr(LAuthTime));
        raise LError;
      end;
    end;
  finally
    LJSONValue.Free;
  end;
end;

end.
