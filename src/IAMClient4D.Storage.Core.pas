{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Storage.Core.pas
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

unit IAMClient4D.Storage.Core;

interface

uses
  System.SysUtils,
  IAMClient4D.Core,
  IAMClient4D.Exceptions;

type
  /// <summary>
  /// Token storage interface for OAuth2 token persistence.
  /// </summary>
  /// <remarks>
  /// Abstraction: Allows different storage implementations (memory, file, database, etc.).
  /// Encryption: Implementations should encrypt sensitive token data.
  /// Validation: Provides token expiry validation without decryption (if possible).
  /// Thread-safety: Implementation-specific - check concrete class documentation.
  /// Lifecycle: Save tokens after successful auth, load for API calls, clear on logout.
  /// Locks: TIAM4DKeycloakClient calls every method under its token lock, from any thread, and some
  /// calls also under another lock of the client: the configuration (ClearTokens in Configure), the
  /// completion of a login (the save of a StartAuthorizationFlowAsync login, on a worker thread),
  /// the refresh (GetAccessToken, GetUserInfo and LoadUser when they refresh; Logout; RevokeTokens).
  /// The locks are re-entrant, so a method must not:
  /// - wait for the main thread (TThread.Synchronize, a queued call it waits for) or for another
  ///   thread that may call the client: that thread waits for the lock held here, a deadlock;
  /// - call Configure: it takes the configuration lock after the token lock, the reverse of
  ///   Configure on another thread, and on this thread the tokens being saved may survive the new
  ///   configuration;
  /// - call the client: on this thread it does not block, but it re-enters this storage in the
  ///   middle of the operation in progress.
  /// Notify a UI with TThread.Queue, without waiting.
  /// </remarks>
  IIAM4DTokenStorage = interface(IInterface)
    ['{45558823-10A9-4D7C-BA15-72CD2207F728}']
    /// <summary>
    /// Saves OAuth2 tokens to storage.
    /// </summary>
    /// <remarks>
    /// A save that raises must leave the stored tokens as they were: a login whose tokens cannot be
    /// stored is discarded, and the client keeps the session and the user it had.
    /// </remarks>
    procedure SaveTokens(const Tokens: TIAM4DTokens);

    /// <summary>
    /// Loads OAuth2 tokens from storage.
    /// </summary>
    /// <remarks>
    /// Raises only for data that cannot be read (corrupted, not decryptable, unsupported format):
    /// the client then ends the session (tokens cleared, user dropped). A transient failure (a file
    /// locked by another process, a database briefly unreachable) is retried inside the storage
    /// before raising. The same holds for HasTokens, IsAccessTokenValid and IsRefreshTokenValid.
    /// </remarks>
    function LoadTokens: TIAM4DTokens;

    /// <summary>
    /// Clears all stored tokens.
    /// </summary>
    procedure ClearTokens;

    /// <summary>
    /// Returns true if tokens exist in storage.
    /// </summary>
    function HasTokens: Boolean;

    /// <summary>
    /// Returns true if access token is valid (not expired).
    /// </summary>
    /// <remarks>
    /// The check of the AES storage, with its expiry buffer, is TIAM4DTokenExpiry; the same for
    /// IsRefreshTokenValid.
    /// </remarks>
    function IsAccessTokenValid: Boolean;

    /// <summary>
    /// Returns true if refresh token is valid (not expired).
    /// </summary>
    /// <remarks>
    /// A refresh token without a local expiry has RefreshTokenExpiry = IAM4D_NO_TOKEN_EXPIRY, a
    /// far date: comparing the expiry with the clock is enough.
    /// </remarks>
    function IsRefreshTokenValid: Boolean;
  end;

  /// <summary>
  /// Expiry check of a stored token with the expiry buffer, as the AES storage applies it; for
  /// custom storages
  /// </summary>
  TIAM4DTokenExpiry = record
    /// <summary>
    /// True when the current UTC time is before AExpiry minus the buffer. The buffer is at most
    /// half of ALifetimeSeconds: a token shorter than twice the buffer is still used for its first
    /// half. ALifetimeSeconds 0 or less (lifetime unknown): the whole buffer. ABufferSeconds
    /// negative: no buffer
    /// </summary>
    class function IsValid(const AExpiry: TDateTime; ALifetimeSeconds, ABufferSeconds: Integer): Boolean; static;
    /// <summary>Lifetime of the access token: ExpiresIn</summary>
    class function AccessLifetimeSeconds(const ATokens: TIAM4DTokens): Integer; static;
    /// <summary>
    /// Lifetime of the refresh token: RefreshExpiresIn; ExpiresIn without a refresh token (its
    /// expiry is that of the access token); 0 for a refresh token without a local expiry
    /// </summary>
    class function RefreshLifetimeSeconds(const ATokens: TIAM4DTokens): Integer; static;
  end;

implementation

uses
  System.DateUtils,
  IAMClient4D.Common.Constants;

{ TIAM4DTokenExpiry }

class function TIAM4DTokenExpiry.IsValid(const AExpiry: TDateTime; ALifetimeSeconds, ABufferSeconds: Integer): Boolean;
var
  LBufferSeconds: Double;
begin
  // A negative buffer would keep an expired token valid
  if ABufferSeconds > 0 then
    LBufferSeconds := ABufferSeconds
  else
    LBufferSeconds := 0;
  if (ALifetimeSeconds > 0) and (ALifetimeSeconds / 2 < LBufferSeconds) then
    LBufferSeconds := ALifetimeSeconds / 2;
  Result := TDateTime.NowUTC < AExpiry - LBufferSeconds / IAM4D_SECOND_PER_DAY;
end;

class function TIAM4DTokenExpiry.AccessLifetimeSeconds(const ATokens: TIAM4DTokens): Integer;
begin
  Result := ATokens.ExpiresIn;
end;

class function TIAM4DTokenExpiry.RefreshLifetimeSeconds(const ATokens: TIAM4DTokens): Integer;
begin
  if ATokens.RefreshExpiresIn > 0 then
    Result := ATokens.RefreshExpiresIn
  else if ATokens.RefreshToken.Trim.IsEmpty then
    Result := ATokens.ExpiresIn
  else
    Result := 0;
end;

end.