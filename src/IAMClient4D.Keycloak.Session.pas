{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Keycloak.Session.pas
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
/// Session of TIAM4DKeycloakClient: tokens in the token storage, user, generations. Not part of the public API.
/// </summary>
unit IAMClient4D.Keycloak.Session;

interface

uses
  System.SyncObjs,
  IAMClient4D.Core,
  IAMClient4D.Storage.Core,
  IAMClient4D.User,
  IAMClient4D.Keycloak.Setup;

const
  // TryLoadTokensOf: no tokens read (another configuration); never a token generation
  NO_TOKEN_GENERATION = -1;

type
  // Validity checks of the storage a load runs: the others are not called (they report False)
  TValidityRead = (vrAccess, vrRefresh);
  TValidityReads = set of TValidityRead;
  // Outcome of StoreRefreshedTokens: stored, or not stored because the client was configured again
  // or another write (login, clear) came first
  TRefreshStore = (rsStored, rsOtherConfiguration, rsOtherSession);

  /// <summary>
  /// Internal to TIAM4DKeycloakClient: not part of the public API.
  /// The session of a client: its tokens in the token storage, its user and their generations.
  /// Every read and write of the storage runs under one lock, a leaf: nothing else is taken under
  /// it, and nothing is called under it but the storage it owns and SessionMayEnd (pure)
  /// </summary>
  TIAM4DKeycloakSession = class
  private
    FTokenStorage: IIAM4DTokenStorage;
    // Serializes the writes of FTokenStorage (leaf lock: nothing else is taken under it).
    // FTokenGeneration grows at each write: a refresh stores its tokens only when no login,
    // logout or new configuration wrote in the meantime
    FTokenSaveLock: TCriticalSection;
    FTokenGeneration: Int64;
    // User of the session (GetUser), set and cleared with the tokens; under FTokenSaveLock.
    // FSessionGeneration grows at each login and clear, not at a refresh: LoadUser stores its user
    // only when the session did not change meanwhile
    FUser: IIAM4DUser;
    FSessionGeneration: Int64;
    // Generation of the configuration the stored tokens belong to; under FTokenSaveLock. A login of
    // another one stores nothing
    FTokenSetupGeneration: Int64;
    // A session dropped whose clear the storage refused; under FTokenSaveLock. Its tokens are still
    // stored but never read again (LoadTokensLocked): set by DropSessionLocked, reset by a clear
    // that succeeds or a login stored
    FSessionDropped: Boolean;

    /// <summary>
    /// Under FTokenSaveLock: the stored tokens (False: none) and the validity checks of AReads;
    /// ATokens only with ALoadTokens. The only place that reads the storage: none after a drop whose
    /// clear failed (FSessionDropped). A storage that cannot (it raises) ends the session, for every
    /// storage (DropSessionLocked, its own error ignored), and its error is raised
    /// </summary>
    function LoadTokensLocked(out ATokens: TIAM4DTokens; out AAccessTokenValid, ARefreshTokenValid: Boolean;
      AReads: TValidityReads; ALoadTokens: Boolean = True): Boolean;
    /// <summary>
    /// Under FTokenSaveLock: no session any more. Storage cleared, token and session generations
    /// advanced, user cleared; the generations and the user also when the storage refuses the clear
    /// (its error is raised), and its tokens are no longer read (FSessionDropped)
    /// </summary>
    procedure DropSessionLocked;
  public
    constructor Create(const AStorage: IIAM4DTokenStorage);
    destructor Destroy; override;

    /// <summary>
    /// From here a request of a configuration before AGeneration stores no tokens (StoreTokens)
    /// </summary>
    procedure SetTokenSetupGeneration(AGeneration: Int64);
    procedure ClearTokens;
    /// <summary>
    /// Stores the tokens and the user of a login, replacing any others; the requested scopes of
    /// ASetup are kept when the answer has none. AReadReplaced: returns the
    /// refresh token of the tokens replaced ('' when none or unreadable), read in the
    /// same lock as the save, so two logins at once each get the session they overwrote (password
    /// grant: its sessions are never shared, the one replaced is always ended)
    /// </summary>
    /// <exception cref="EIAM4DException">The client was configured again since ASetup: nothing stored</exception>
    function StoreTokens(const ASetup: TIAM4DKeycloakSetup; const ATokens: TIAM4DTokens; const AUser: IIAM4DUser = nil;
      AReadReplaced: Boolean = False): string;
    /// <summary>Stores AUser only if no login or clear happened since ASessionGeneration</summary>
    function TryStoreUser(const AUser: IIAM4DUser; ASessionGeneration: Int64): Boolean;
    function GetUser: IIAM4DUser;
    /// <summary>
    /// Stores the tokens of a refresh only if the client was not configured again since ASetup and
    /// no write happened since AGeneration. A save the storage refuses ends the session
    /// (DropSessionLocked) and raises: the stored tokens are those of before, whose refresh token
    /// Keycloak may have rotated
    /// </summary>
    function StoreRefreshedTokens(const ASetup: TIAM4DKeycloakSetup; const ATokens: TIAM4DTokens;
      AGeneration: Int64): TRefreshStore;
    function CurrentTokenGeneration: Int64;
    /// <summary>
    /// The stored tokens (False: none), with the token generation and the validity of their access
    /// and refresh tokens for the storage, all read in one lock (no login stored in between).
    /// Tokens are sent only to the endpoints of their configuration: those of another one than
    /// ASetup raise, with AGeneration NO_TOKEN_GENERATION. A storage that cannot be read ends the
    /// session and raises (LoadTokensLocked)
    /// </summary>
    /// <exception cref="EIAM4DException">The client was configured again since ASetup was read</exception>
    function TryLoadTokensOf(const ASetup: TIAM4DKeycloakSetup; out ATokens: TIAM4DTokens; out AGeneration: Int64;
      out AAccessTokenValid, ARefreshTokenValid: Boolean; AReads: TValidityReads): Boolean;
    /// <summary>
    /// TryLoadTokensOf with the session generation, read in the same lock: what is built from these
    /// tokens (the user) is stored only while the session is still that one (TryStoreUser)
    /// </summary>
    function TryLoadSessionOf(const ASetup: TIAM4DKeycloakSetup; out ATokens: TIAM4DTokens;
      out ASessionGeneration: Int64): Boolean;
    /// <summary>
    /// False when the session is no longer ASessionGeneration (a login, a clear). The storage is
    /// not read
    /// </summary>
    function IsCurrentSession(ASessionGeneration: Int64): Boolean;
    /// <summary>
    /// The stored tokens (False: none) and the validity of their access and refresh tokens, read in
    /// one lock: no login or clear in between. For local reads; tokens sent to an endpoint are loaded
    /// with TryLoadTokensOf
    /// </summary>
    function LoadStoredTokens(out ATokens: TIAM4DTokens; out AAccessTokenValid, ARefreshTokenValid: Boolean;
      AReads: TValidityReads): Boolean;
    /// <summary>ClearTokens, only if no write happened since AGeneration (a newer login stays)</summary>
    procedure ClearTokensOf(AGeneration: Int64);
    /// <summary>ClearTokens, only while the stored access token is AAccessToken (a newer login stays)</summary>
    procedure ClearTokensWith(const AAccessToken: string);
    /// <summary>
    /// SessionMayEnd of ASession (the tokens of that session as the client held them) against the
    /// stored session, read under FTokenSaveLock. Stored tokens with the refresh token of ASession
    /// are that session itself: yes. A drop whose clear failed leaves no stored session, nor does a
    /// storage that cannot be read (LoadTokensLocked ends its session)
    /// </summary>
    function MayEndUnstoredSession(const ASession: TIAM4DTokens): Boolean;
    /// <summary>
    /// Stored tokens valid for AGrantType (refresh token for a user, access token for a client), the
    /// tokens themselves not loaded. A storage that cannot tell ends the session: False, no exception
    /// </summary>
    function IsAuthenticated(AGrantType: TIAM4DGrantType): Boolean;
    /// <summary>
    /// The stored access token, if still AAccessToken, saved as expired (ATokens: the tokens read).
    /// The storage refusing the save ends the session and raises; AEndSession then says whether
    /// those tokens are of the configuration of ASetup, so the caller ends their session on the server
    /// </summary>
    procedure ExpireAccessToken(const ASetup: TIAM4DKeycloakSetup; const AAccessToken: string;
      var ATokens: TIAM4DTokens; var AEndSession: Boolean);
  end;

implementation

uses
  System.SysUtils,
  IAMClient4D.Common.SecureMemory,
  IAMClient4D.Exceptions,
  IAMClient4D.Keycloak.IDToken;

const
  TOKENS_OF_OTHER_CONFIGURATION_MESSAGE = 'The client was configured again during the request: call it again.';

{ TIAM4DKeycloakSession }

constructor TIAM4DKeycloakSession.Create(const AStorage: IIAM4DTokenStorage);
begin
  inherited Create;
  FTokenSaveLock := TCriticalSection.Create;
  FTokenStorage := AStorage;
end;

destructor TIAM4DKeycloakSession.Destroy;
begin
  FTokenSaveLock.Free;
  inherited;
end;

procedure TIAM4DKeycloakSession.SetTokenSetupGeneration(AGeneration: Int64);
begin
  FTokenSaveLock.Acquire;
  try
    FTokenSetupGeneration := AGeneration;
  finally
    FTokenSaveLock.Release;
  end;
end;

procedure TIAM4DKeycloakSession.DropSessionLocked;
begin
  try
    // Set first: a clear that raises leaves the tokens, which no read returns any more
    FSessionDropped := True;
    FTokenStorage.ClearTokens;
    FSessionDropped := False;
  finally
    // A refresh or a user load in progress stores nothing of the session dropped
    Inc(FTokenGeneration);
    FUser := nil;
    Inc(FSessionGeneration);
  end;
end;

procedure TIAM4DKeycloakSession.ClearTokens;
begin
  FTokenSaveLock.Acquire;
  try
    DropSessionLocked;
  finally
    FTokenSaveLock.Release;
  end;
  // A login in progress is not the session: its context and callback server stay
end;

function TIAM4DKeycloakSession.LoadTokensLocked(out ATokens: TIAM4DTokens;
  out AAccessTokenValid, ARefreshTokenValid: Boolean; AReads: TValidityReads; ALoadTokens: Boolean): Boolean;
begin
  ATokens := Default(TIAM4DTokens);
  AAccessTokenValid := False;
  ARefreshTokenValid := False;
  // The tokens of a dropped session the storage could not clear: no session
  if FSessionDropped then
    Exit(False);
  try
    Result := FTokenStorage.HasTokens;
    if Result then
    begin
      if ALoadTokens then
        ATokens := FTokenStorage.LoadTokens;
      // Only those the caller uses: a check it does not need cannot make the load fail
      if vrAccess in AReads then
        AAccessTokenValid := FTokenStorage.IsAccessTokenValid;
      if vrRefresh in AReads then
        ARefreshTokenValid := FTokenStorage.IsRefreshTokenValid;
    end;
  except
    // Tokens that cannot be read are no session: the next call asks for a login instead of
    // raising the error of the storage again, and the user of that session goes with them
    ATokens := Default(TIAM4DTokens);
    try
      DropSessionLocked;
    except
      // The error of the load is the one raised
    end;
    raise;
  end;
end;

function TIAM4DKeycloakSession.LoadStoredTokens(out ATokens: TIAM4DTokens;
  out AAccessTokenValid, ARefreshTokenValid: Boolean; AReads: TValidityReads): Boolean;
begin
  FTokenSaveLock.Acquire;
  try
    Result := LoadTokensLocked(ATokens, AAccessTokenValid, ARefreshTokenValid, AReads);
  finally
    FTokenSaveLock.Release;
  end;
end;

procedure TIAM4DKeycloakSession.ClearTokensOf(AGeneration: Int64);
begin
  FTokenSaveLock.Acquire;
  try
    if FTokenGeneration = AGeneration then
      DropSessionLocked;
  finally
    FTokenSaveLock.Release;
  end;
end;

procedure TIAM4DKeycloakSession.ClearTokensWith(const AAccessToken: string);
var
  LTokens: TIAM4DTokens;
  LAccessTokenValid, LRefreshTokenValid: Boolean;
begin
  FTokenSaveLock.Acquire;
  try
    if LoadTokensLocked(LTokens, LAccessTokenValid, LRefreshTokenValid, []) and
      SecureStringEquals(LTokens.AccessToken, AAccessToken) then
      DropSessionLocked;
  finally
    FTokenSaveLock.Release;
  end;
end;

function TIAM4DKeycloakSession.StoreTokens(const ASetup: TIAM4DKeycloakSetup; const ATokens: TIAM4DTokens;
  const AUser: IIAM4DUser; AReadReplaced: Boolean): string;
var
  LTokens, LReplaced: TIAM4DTokens;
  LAccessTokenValid, LRefreshTokenValid: Boolean;
begin
  Result := '';
  // RFC 6749 5.1: no scope in the answer = the requested ones. Kept with the tokens, so a later
  // change of the requested scopes does not change what was granted
  LTokens := ATokens;
  if LTokens.Scope.Trim.IsEmpty then
    LTokens.Scope := string.Join(' ', ASetup.Scopes);
  FTokenSaveLock.Acquire;
  try
    // A login sent before a new configuration: its tokens do not become those of the new one
    if ASetup.Generation <> FTokenSetupGeneration then
      raise EIAM4DException.Create('The client was configured again during the request: its tokens are not stored.');
    // A stored session that cannot be read (e.g. a corrupted entry) cannot be ended either: it is
    // dropped (LoadTokensLocked) and the new tokens are saved all the same
    if AReadReplaced then
      try
        // No local expiry check (its buffer is for the refresh): a refresh token Keycloak refuses
        // is no error when the session is ended
        if LoadTokensLocked(LReplaced, LAccessTokenValid, LRefreshTokenValid, []) then
          Result := LReplaced.RefreshToken;
      except
        Result := '';
      end;
    FTokenStorage.SaveTokens(LTokens);
    // Saved over the tokens of a dropped session: those stored now are this login
    FSessionDropped := False;
    Inc(FTokenGeneration);
    // A new login: its user replaces the previous one, also when it is another person
    FUser := AUser;
    Inc(FSessionGeneration);
  finally
    FTokenSaveLock.Release;
  end;
end;

function TIAM4DKeycloakSession.TryStoreUser(const AUser: IIAM4DUser; ASessionGeneration: Int64): Boolean;
begin
  FTokenSaveLock.Acquire;
  try
    Result := FSessionGeneration = ASessionGeneration;
    if Result then
      FUser := AUser;
  finally
    FTokenSaveLock.Release;
  end;
end;

function TIAM4DKeycloakSession.GetUser: IIAM4DUser;
begin
  FTokenSaveLock.Acquire;
  try
    Result := FUser;
  finally
    FTokenSaveLock.Release;
  end;
end;

function TIAM4DKeycloakSession.StoreRefreshedTokens(const ASetup: TIAM4DKeycloakSetup; const ATokens: TIAM4DTokens;
  AGeneration: Int64): TRefreshStore;
begin
  FTokenSaveLock.Acquire;
  try
    // First: a new configuration also clears the tokens, which changes the token generation
    if FTokenSetupGeneration <> ASetup.Generation then
      Exit(rsOtherConfiguration);
    if FTokenGeneration <> AGeneration then
      Exit(rsOtherSession);
    try
      FTokenStorage.SaveTokens(ATokens);
    except
      // The storage keeps the tokens of before (contract of SaveTokens): with rotation their
      // refresh token is no longer valid. No session, in the same lock: a login stored after this
      // is not touched
      try
        DropSessionLocked;
      except
        // The error of the save is the one raised
      end;
      raise;
    end;
    Inc(FTokenGeneration);
    Result := rsStored;
  finally
    FTokenSaveLock.Release;
  end;
end;

procedure TIAM4DKeycloakSession.ExpireAccessToken(const ASetup: TIAM4DKeycloakSetup; const AAccessToken: string;
  var ATokens: TIAM4DTokens; var AEndSession: Boolean);
var
  LAccessTokenValid, LRefreshTokenValid: Boolean;
begin
  // Same session: the generation stays, so a renewal in progress still stores its tokens
  FTokenSaveLock.Acquire;
  try
    if not LoadTokensLocked(ATokens, LAccessTokenValid, LRefreshTokenValid, []) then
      Exit;
    if not SecureStringEquals(ATokens.AccessToken, AAccessToken) then
      Exit;
    ATokens.AccessTokenExpiry := 0;
    try
      FTokenStorage.SaveTokens(ATokens);
    except
      // The refused token would stay the one returned, and sent again: as for the tokens of a
      // refresh that cannot be stored, the session ends here and on the server
      AEndSession := FTokenSetupGeneration = ASetup.Generation;
      try
        DropSessionLocked;
      except
        // The error of the save is the one raised
      end;
      raise;
    end;
  finally
    FTokenSaveLock.Release;
  end;
end;

function TIAM4DKeycloakSession.CurrentTokenGeneration: Int64;
begin
  FTokenSaveLock.Acquire;
  try
    Result := FTokenGeneration;
  finally
    FTokenSaveLock.Release;
  end;
end;

function TIAM4DKeycloakSession.TryLoadTokensOf(const ASetup: TIAM4DKeycloakSetup; out ATokens: TIAM4DTokens;
  out AGeneration: Int64; out AAccessTokenValid, ARefreshTokenValid: Boolean; AReads: TValidityReads): Boolean;
begin
  ATokens := Default(TIAM4DTokens);
  AAccessTokenValid := False;
  ARefreshTokenValid := False;
  AGeneration := NO_TOKEN_GENERATION;
  FTokenSaveLock.Acquire;
  try
    // Tokens of a configuration published since ASetup was read (its login stored them): not sent
    // to the endpoints of ASetup, nor cleared by its operations
    if FTokenSetupGeneration <> ASetup.Generation then
      raise EIAM4DException.Create(TOKENS_OF_OTHER_CONFIGURATION_MESSAGE);
    AGeneration := FTokenGeneration;
    Result := LoadTokensLocked(ATokens, AAccessTokenValid, ARefreshTokenValid, AReads);
  finally
    FTokenSaveLock.Release;
  end;
end;

function TIAM4DKeycloakSession.TryLoadSessionOf(const ASetup: TIAM4DKeycloakSetup; out ATokens: TIAM4DTokens;
  out ASessionGeneration: Int64): Boolean;
var
  LTokenGeneration: Int64;
  LAccessTokenValid, LRefreshTokenValid: Boolean;
begin
  FTokenSaveLock.Acquire;
  try
    ASessionGeneration := FSessionGeneration;
    Result := TryLoadTokensOf(ASetup, ATokens, LTokenGeneration, LAccessTokenValid, LRefreshTokenValid, []);
  finally
    FTokenSaveLock.Release;
  end;
end;

function TIAM4DKeycloakSession.IsCurrentSession(ASessionGeneration: Int64): Boolean;
begin
  FTokenSaveLock.Acquire;
  try
    Result := FSessionGeneration = ASessionGeneration;
  finally
    FTokenSaveLock.Release;
  end;
end;

function TIAM4DKeycloakSession.IsAuthenticated(AGrantType: TIAM4DGrantType): Boolean;
var
  LTokens: TIAM4DTokens;
  LAccessTokenValid, LRefreshTokenValid: Boolean;
begin
  // Presence and validity of the same tokens, in one lock. The tokens themselves are not loaded:
  // a storage that cannot decode them does not make this property raise
  FTokenSaveLock.Acquire;
  try
    try
      case AGrantType of
        gtAuthorizationCode, gtPassword:
          Result := LoadTokensLocked(LTokens, LAccessTokenValid, LRefreshTokenValid, [vrRefresh], False) and
            LRefreshTokenValid;
        gtClientCredentials:
          Result := LoadTokensLocked(LTokens, LAccessTokenValid, LRefreshTokenValid, [vrAccess], False) and
            LAccessTokenValid;
      else
        Result := False;
      end;
    except
      // A storage that cannot tell is no session: LoadTokensLocked ended it. A property does not raise
      Result := False;
    end;
  finally
    FTokenSaveLock.Release;
  end;
end;

function TIAM4DKeycloakSession.MayEndUnstoredSession(const ASession: TIAM4DTokens): Boolean;
var
  LStored: TIAM4DTokens;
  LHasStored, LAccessTokenValid, LRefreshTokenValid: Boolean;
begin
  FTokenSaveLock.Acquire;
  try
    try
      LHasStored := LoadTokensLocked(LStored, LAccessTokenValid, LRefreshTokenValid, []);
    except
      // Not readable: dropped by LoadTokensLocked, no session left to protect
      LHasStored := False;
    end;
    // Still the tokens of the session to end: not another login
    if LHasStored and not ASession.RefreshToken.IsEmpty and
      SecureStringEquals(LStored.RefreshToken, ASession.RefreshToken) then
      Exit(True);
    Result := TIAM4DKeycloakIDTokenVerifier.SessionMayEnd(ASession.IDToken, LHasStored, LStored.IDToken);
  finally
    FTokenSaveLock.Release;
  end;
end;

end.
