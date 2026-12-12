{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Common.Security.pas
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

unit IAMClient4D.Common.Security;

interface

uses
  System.SysUtils,
  System.Generics.Collections,
  System.SyncObjs,
  System.Net.URLClient,
  System.Hash;

const
  // TIAM4DSSLCertificateValidator.PinsVersionOf: pins whose changes cannot be seen
  IAM4D_PINS_VERSION_UNKNOWN = -1;

type
  IIAM4DSSLCertificateValidator = interface;

  /// <summary>
  /// Reason for certificate rejection during validation
  /// </summary>
  TIAM4DCertificateRejectionReason = (
    crrNone,
    crrEmptySubject,
    crrNotYetValid,
    crrExpired,
    crrPublicKeyPinningFailed,
    crrSystemValidationFailed,
    crrUnknown);

  /// <summary>
  /// Event handler for certificate validation notifications
  /// </summary>
  /// <remarks>
  /// Runs inside an HTTP request, on the thread THTTPClient validates on: the thread of the request
  /// on Windows, Linux and Android, a thread of NSURLSession on macOS and iOS, while the thread of
  /// the request waits. Some requests run under a lock of the component that sends them: the
  /// Keycloak client during Configure (discovery) and during a refresh, Logout and RevokeTokens;
  /// TIAM4DUserInfoClient during its discovery. A handler must therefore not:
  /// - call the component whose request is validated, nor a client that shares this validator: on
  ///   macOS and iOS it deadlocks (the thread of the request holds the lock and waits for this one),
  ///   elsewhere it re-enters the request in progress;
  /// - wait for the main thread or for another thread that may call that component.
  /// Log, or hand the data to another thread without waiting.
  /// </remarks>
  TIAM4DCertificateValidationEvent = procedure(
    Sender: TObject;
    const Certificate: TCertificate;
    Accepted: Boolean;
    Reason: TIAM4DCertificateRejectionReason;
    const Message: string
    ) of object;

  /// <summary>
  /// SSL certificate validation mode
  /// </summary>
  /// <remarks>
  /// svmStrict: Standard validation (system certificate store).
  /// svmAllowSelfSigned: Accepts any certificate within its validity dates, without checking
  /// chain or host name (INSECURE without pinned keys - use only for testing).
  /// Pinned public keys are checked in both modes.
  /// </remarks>
  TIAM4DSSLValidationMode = (
    svmStrict,

    svmAllowSelfSigned);

  /// <summary>
  /// Interface for SSL certificate validation.
  /// </summary>
  /// <remarks>
  /// Supports multiple validation modes and public key pinning.
  /// Thread-safe implementation.
  /// Use for custom certificate validation in HTTPS connections.
  /// ValidateCertificate of an implementation of your own runs on the thread and under the locks
  /// described for TIAM4DCertificateValidationEvent, with the same rules.
  /// THTTPClient calls it only in svmAllowSelfSigned, with pinned keys (HasPinnedPublicKeys), or on
  /// Android: in svmStrict without pins the platform alone validates
  /// (TIAM4DHTTPClientSSLHelper.IsCallbackNeeded).
  /// </remarks>
  IIAM4DSSLCertificateValidator = interface
    ['{5FF8B6BC-8AF5-433F-9415-57F2ECC9F011}']

    /// <summary>
    /// Sets SSL validation mode
    /// </summary>
    procedure SetValidationMode(AMode: TIAM4DSSLValidationMode);

    /// <summary>
    /// Gets current SSL validation mode
    /// </summary>
    function GetValidationMode: TIAM4DSSLValidationMode;

    /// <summary>
    /// Adds public key hashes for certificate pinning (format: see TIAM4DSSLCertificateValidator.CalculatePublicKeyHash)
    /// </summary>
    procedure AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);

    /// <summary>
    /// Clears all pinned public keys
    /// </summary>
    procedure ClearPinnedPublicKeys;

    /// <summary>
    /// True when at least one public key is pinned
    /// </summary>
    function HasPinnedPublicKeys: Boolean;

    /// <summary>
    /// Validates certificate according to current mode and pinned keys. ASystemAccepted is the
    /// verdict of the platform (chain, host name, dates): svmStrict requires it
    /// </summary>
    function ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
  end;

  /// <summary>
  /// SSL certificate validator with support for pinning and custom validation modes.
  /// </summary>
  /// <remarks>
  /// Thread-safe: All public methods are protected by critical section.
  /// Validation modes: Strict (platform verdict), AllowSelfSigned (validity dates only, compared
  /// in UTC: TCertificate.Start and Expiry are UTC, as THTTPClient reports them).
  /// Public key pinning, in both modes: SHA-256 of TCertificate.PublicKey as the platform reports
  /// it (64 hex chars, any case). On Windows and Android it is the RSA modulus in hex: other key
  /// types cannot be pinned. A rejected certificate reports its hash in OnCertificateValidation.
  /// On Linux the platform validates the certificate without calling back: pinning is refused.
  /// Events: OnCertificateValidation provides detailed validation information. It is raised only
  /// when the library installs the certificate callback: svmAllowSelfSigned, pinned keys, or
  /// Android; in svmStrict without pins the platform alone validates (no event).
  /// Security: Exceptions in event handlers are silently caught to prevent disruption.
  /// </remarks>
  TIAM4DSSLCertificateValidator = class(TInterfacedObject, IIAM4DSSLCertificateValidator)
  private
    FValidationMode: TIAM4DSSLValidationMode;
    FPinnedPublicKeyHashes: TDictionary<string, Boolean>;
    FLock: TCriticalSection;
    FOnCertificateValidation: TIAM4DCertificateValidationEvent;
    // Live claims (ClaimValidationMode), under FLock: only the destructor of a claim decrements it
    FModeClaims: Integer;
    // Changes of the pins (PinsVersion), under FLock
    FPinsVersion: Int64;

    // Under FLock
    procedure CheckModeNotHeld(AMode: TIAM4DSSLValidationMode; AOwnClaims: Integer);
    procedure DoOnCertificateValidation(const Certificate: TCertificate;
      Accepted: Boolean; Reason: TIAM4DCertificateRejectionReason; const Message: string);

  public
    constructor Create;
    destructor Destroy; override;

    /// <summary>
    /// Sets SSL validation mode
    /// </summary>
    /// <exception cref="EIAM4DInvalidConfigurationException">Another mode held by a component
    /// (ClaimValidationMode): it would change under it</exception>
    procedure SetValidationMode(AMode: TIAM4DSSLValidationMode);

    /// <summary>
    /// Gets current SSL validation mode
    /// </summary>
    function GetValidationMode: TIAM4DSSLValidationMode;

    /// <summary>
    /// For a component that receives the validator from its caller (TIAM4DUserInfoClient,
    /// TIAM4DJWKSProvider: the SSLValidator of a DMVC authenticator) or owns it (the Keycloak client):
    /// sets AMode and holds it while the returned claim lives: releasing its last reference ends it.
    /// The claim keeps the validator alive: hold the validator through an interface, as for any
    /// TInterfacedObject (with an object variable alone, releasing the claim frees it). Components of
    /// the same mode share the validator; one of another mode would change it under them, so it is
    /// refused, as is SetValidationMode to another mode.
    /// </summary>
    /// <exception cref="EIAM4DInvalidConfigurationException">Held by another component in another
    /// mode: use one validator per configuration</exception>
    function ClaimValidationMode(AMode: TIAM4DSSLValidationMode): IInterface;
    /// <summary>
    /// For the holder of AClaim (ClaimValidationMode): changes the mode, unless another component
    /// holds it too
    /// </summary>
    /// <exception cref="EIAM4DInvalidConfigurationException">Held by another component too, or AClaim
    /// not a claim of this validator</exception>
    procedure ChangeClaimedValidationMode(const AClaim: IInterface; AMode: TIAM4DSSLValidationMode);
    /// <summary>
    /// ClaimValidationMode of a TIAM4DSSLCertificateValidator; another implementation of
    /// IIAM4DSSLCertificateValidator gets SetValidationMode and nil (no claim)
    /// </summary>
    class function ClaimValidationModeOf(const AValidator: IIAM4DSSLCertificateValidator;
      AMode: TIAM4DSSLValidationMode): IInterface; static;

    /// <summary>
    /// Adds SHA-256 hashes of public keys for pinning: 64 hex characters, any case (see CalculatePublicKeyHash)
    /// </summary>
    /// <exception cref="ENotSupportedException">On Linux: libcurl does not call back for a certificate
    /// the system accepted, a pin could not be enforced.</exception>
    procedure AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);

    /// <summary>
    /// Clears all pinned public key hashes
    /// </summary>
    procedure ClearPinnedPublicKeys;

    /// <summary>
    /// True when at least one public key is pinned
    /// </summary>
    function HasPinnedPublicKeys: Boolean;
    /// <summary>
    /// Counts the changes of the pins (AddPinnedPublicKeys, ClearPinnedPublicKeys): the pools of HTTP
    /// clients reuse a client only while it is the same, since a connection the client keeps open was
    /// checked against the pins of its time
    /// </summary>
    function PinsVersion: Int64;
    /// <summary>
    /// PinsVersion of a TIAM4DSSLCertificateValidator. Another implementation: 0 without pins,
    /// IAM4D_PINS_VERSION_UNKNOWN with pins (their changes cannot be seen: no HTTP client is reused)
    /// </summary>
    class function PinsVersionOf(const AValidator: IIAM4DSSLCertificateValidator): Int64; static;

    /// <summary>
    /// Validates certificate based on current mode and pinning rules
    /// </summary>
    function ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
    /// <summary>
    /// As ValidateCertificate, in AMode instead of the current mode; the pins are the current ones.
    /// For an HTTP client created for AMode: a change of the mode of a shared validator (a new
    /// configuration) does not change how its requests in progress are checked
    /// </summary>
    function ValidateCertificateInMode(AMode: TIAM4DSSLValidationMode; const Certificate: TCertificate;
      ASystemAccepted: Boolean): Boolean;

    /// <summary>
    /// Calculates SHA-256 hash of a public key string (whitespace and PEM headers removed);
    /// for a pin, pass TCertificate.PublicKey of the server certificate
    /// </summary>
    /// <remarks>
    /// A pin is not the RFC 7469 SPKI hash: THTTPClient reports no DER, only the RSA modulus as
    /// uppercase hex (Windows, Android, macOS/iOS). The pin is SHA-256 of that text, so it can be
    /// computed from the certificate without IAMClient4D:
    ///   openssl x509 -in server.pem -noout -modulus | cut -d= -f2 | tr -d '\r\n' | openssl dgst -sha256
    /// Only RSA keys can be pinned (an EC key reports no PublicKey: the certificate is refused);
    /// on macOS/iOS only 2048-bit RSA keys are reported. Verified by tests\TLS.
    /// </remarks>
    class function CalculatePublicKeyHash(const APublicKeyString: string): string;

    /// <summary>
    /// Removes whitespace from the key text hashed for pinning (TCertificate.PublicKey); the hash
    /// of a PEM key never matches a pin
    /// </summary>
    class function NormalizePublicKeyFormat(const APublicKey: string): string;

    /// <summary>
    /// Raised after each decision, outside the lock of the validator; exceptions of the handler are
    /// swallowed. Thread and locks: see TIAM4DCertificateValidationEvent
    /// </summary>
    property OnCertificateValidation: TIAM4DCertificateValidationEvent
      read FOnCertificateValidation write FOnCertificateValidation;
  end;

implementation

uses
  System.TypInfo,
  System.DateUtils,
  IAMClient4D.Exceptions,
  IAMClient4D.Common.CryptoHashUtils;

type
  // A ClaimValidationMode: ends when its last reference is released
  TIAM4DSSLModeClaim = class(TInterfacedObject)
  private
    FValidator: TIAM4DSSLCertificateValidator;
    FValidatorRef: IIAM4DSSLCertificateValidator;
  public
    constructor Create(AValidator: TIAM4DSSLCertificateValidator);
    destructor Destroy; override;
  end;

{ TIAM4DSSLCertificateValidator }

constructor TIAM4DSSLCertificateValidator.Create;
begin
  inherited Create;
  FValidationMode := svmStrict;
  FPinnedPublicKeyHashes := TDictionary<string, Boolean>.Create;
  FLock := TCriticalSection.Create;
  FOnCertificateValidation := nil;
end;

procedure TIAM4DSSLCertificateValidator.DoOnCertificateValidation(
  const Certificate: TCertificate;
  Accepted: Boolean;
  Reason: TIAM4DCertificateRejectionReason;
  const Message: string);
begin
  if Assigned(FOnCertificateValidation) then
  begin
    try
      FOnCertificateValidation(Self, Certificate, Accepted, Reason, Message);
    except
      //ignore
    end;
  end;
end;

destructor TIAM4DSSLCertificateValidator.Destroy;
begin
  FreeAndNil(FPinnedPublicKeyHashes);
  FreeAndNil(FLock);
  inherited;
end;

procedure TIAM4DSSLCertificateValidator.SetValidationMode(AMode: TIAM4DSSLValidationMode);
begin
  FLock.Enter;
  try
    CheckModeNotHeld(AMode, 0);
    FValidationMode := AMode;
  finally
    FLock.Leave;
  end;
end;

function TIAM4DSSLCertificateValidator.GetValidationMode: TIAM4DSSLValidationMode;
begin
  FLock.Enter;
  try
    Result := FValidationMode;
  finally
    FLock.Leave;
  end;
end;

procedure TIAM4DSSLCertificateValidator.CheckModeNotHeld(AMode: TIAM4DSSLValidationMode; AOwnClaims: Integer);
begin
  if (FModeClaims > AOwnClaims) and (FValidationMode <> AMode) then
    raise EIAM4DInvalidConfigurationException.Create(Format('SSLValidationMode %s refused: the SSL ' +
      'certificate validator is held in %s by a component using it (a JWKS provider, a UserInfo client, a ' +
      'Keycloak client for its configuration), and would change under it. Use one validator per configuration.',
      [GetEnumName(TypeInfo(TIAM4DSSLValidationMode), Ord(AMode)),
       GetEnumName(TypeInfo(TIAM4DSSLValidationMode), Ord(FValidationMode))]));
end;

function TIAM4DSSLCertificateValidator.ClaimValidationMode(AMode: TIAM4DSSLValidationMode): IInterface;
var
  LClaim: IInterface;
begin
  FLock.Enter;
  try
    CheckModeNotHeld(AMode, 0);
    FValidationMode := AMode;
    // Counted here, under the same lock as the check
    LClaim := TIAM4DSSLModeClaim.Create(Self);
    Inc(FModeClaims);
  finally
    FLock.Leave;
  end;
  // After the lock: Result may be the caller's variable, and the claim it held ends here
  Result := LClaim;
end;

procedure TIAM4DSSLCertificateValidator.ChangeClaimedValidationMode(const AClaim: IInterface;
  AMode: TIAM4DSSLValidationMode);
begin
  // is: False for nil and for an interface that is not a Delphi object (as would raise EInvalidCast)
  if not ((AClaim is TIAM4DSSLModeClaim) and (TIAM4DSSLModeClaim(AClaim as TObject).FValidator = Self)) then
    raise EIAM4DInvalidConfigurationException.Create('ChangeClaimedValidationMode: not a claim of this ' +
      'SSL certificate validator.');
  FLock.Enter;
  try
    // One claim is the caller's, alive while it holds AClaim
    CheckModeNotHeld(AMode, 1);
    FValidationMode := AMode;
  finally
    FLock.Leave;
  end;
end;

class function TIAM4DSSLCertificateValidator.ClaimValidationModeOf(const AValidator: IIAM4DSSLCertificateValidator;
  AMode: TIAM4DSSLValidationMode): IInterface;
begin
  if AValidator is TIAM4DSSLCertificateValidator then
    Result := (AValidator as TIAM4DSSLCertificateValidator).ClaimValidationMode(AMode)
  else
  begin
    AValidator.SetValidationMode(AMode);
    Result := nil;
  end;
end;

{ TIAM4DSSLModeClaim }

constructor TIAM4DSSLModeClaim.Create(AValidator: TIAM4DSSLCertificateValidator);
begin
  inherited Create;
  FValidator := AValidator;
  FValidatorRef := AValidator;
end;

destructor TIAM4DSSLModeClaim.Destroy;
begin
  // The only place a claim ends; FValidatorRef keeps the validator alive until after it
  FValidator.FLock.Enter;
  try
    Dec(FValidator.FModeClaims);
  finally
    FValidator.FLock.Leave;
  end;
  inherited;
end;

procedure TIAM4DSSLCertificateValidator.AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
const
  SHA256_HEX_LENGTH = 64;
var
  LHash: string;
  LNormalizedHash: string;
  LIndex: Integer;
begin
  if Length(APublicKeyHashes) = 0 then
    Exit;

{$IFDEF LINUX}
  // THTTPClient (libcurl) calls OnValidateServerCertificate only for a certificate the system
  // refused: a pin could not be enforced
  raise ENotSupportedException.Create('Public key pinning is not supported on Linux');
{$ENDIF}

  for LHash in APublicKeyHashes do
  begin
    if LHash.Trim.IsEmpty then
      raise EArgumentException.Create('Public key hash cannot be empty');

    LNormalizedHash := LHash.Trim.ToLower;

    if Length(LNormalizedHash) <> SHA256_HEX_LENGTH then
      raise EArgumentException.CreateFmt(
        'Invalid public key hash length. Expected %d hexadecimal characters (SHA-256), got %d. ' +
        'Use TIAM4DSSLCertificateValidator.CalculatePublicKeyHash() to generate valid hashes.',
        [SHA256_HEX_LENGTH, Length(LNormalizedHash)]);

    for LIndex := 1 to Length(LNormalizedHash) do
    begin
      if not CharInSet(LNormalizedHash[LIndex], ['0'..'9', 'a'..'f']) then
        raise EArgumentException.CreateFmt(
          'Invalid character "%s" at position %d in public key hash. ' +
          'Hash must contain only hexadecimal characters (0-9, a-f).',
          [LNormalizedHash[LIndex], LIndex]);
    end;
  end;

  FLock.Enter;
  try
    for LHash in APublicKeyHashes do
    begin
      LNormalizedHash := LHash.Trim.ToLower;
      FPinnedPublicKeyHashes.AddOrSetValue(LNormalizedHash, True);
    end;
    Inc(FPinsVersion);
  finally
    FLock.Leave;
  end;
end;

function TIAM4DSSLCertificateValidator.PinsVersion: Int64;
begin
  FLock.Enter;
  try
    Result := FPinsVersion;
  finally
    FLock.Leave;
  end;
end;

class function TIAM4DSSLCertificateValidator.PinsVersionOf(const AValidator: IIAM4DSSLCertificateValidator): Int64;
begin
  if AValidator is TIAM4DSSLCertificateValidator then
    Result := (AValidator as TIAM4DSSLCertificateValidator).PinsVersion
  else if AValidator.HasPinnedPublicKeys then
    Result := IAM4D_PINS_VERSION_UNKNOWN
  else
    Result := 0;
end;

function TIAM4DSSLCertificateValidator.HasPinnedPublicKeys: Boolean;
begin
  FLock.Enter;
  try
    Result := FPinnedPublicKeyHashes.Count > 0;
  finally
    FLock.Leave;
  end;
end;

procedure TIAM4DSSLCertificateValidator.ClearPinnedPublicKeys;
begin
  FLock.Enter;
  try
    FPinnedPublicKeyHashes.Clear;
    Inc(FPinsVersion);
  finally
    FLock.Leave;
  end;
end;

class function TIAM4DSSLCertificateValidator.NormalizePublicKeyFormat(const APublicKey: string): string;
begin
  Result := TIAM4DPublicKeyHashUtils.NormalizePublicKeyFormat(APublicKey);
end;

class function TIAM4DSSLCertificateValidator.CalculatePublicKeyHash(const APublicKeyString: string): string;
begin
  Result := TIAM4DPublicKeyHashUtils.CalculatePublicKeyHash(APublicKeyString);
end;

function TIAM4DSSLCertificateValidator.ValidateCertificate(const Certificate: TCertificate;
  ASystemAccepted: Boolean): Boolean;
begin
  Result := ValidateCertificateInMode(GetValidationMode, Certificate, ASystemAccepted);
end;

function TIAM4DSSLCertificateValidator.ValidateCertificateInMode(AMode: TIAM4DSSLValidationMode;
  const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
var
  LNow: TDateTime;
  LCertHash: string;
  LReason: TIAM4DCertificateRejectionReason;
  LMessage: string;
begin
  Result := False;
  LReason := crrNone;
  LMessage := '';
  // THTTPClient reports Start and Expiry in UTC on every platform
  LNow := TDateTime.NowUTC;

  FLock.Enter;
  try
    case AMode of
      svmAllowSelfSigned:
        begin
          if Certificate.Subject = '' then
          begin
            LReason := crrEmptySubject;
            LMessage := 'Certificate subject is empty';
          end
          else if Certificate.Start > LNow then
          begin
            LReason := crrNotYetValid;
            LMessage := Format('Certificate not yet valid (starts: %s UTC, now: %s UTC)',
              [DateTimeToStr(Certificate.Start), DateTimeToStr(LNow)]);
          end
          else if Certificate.Expiry < LNow then
          begin
            LReason := crrExpired;
            LMessage := Format('Certificate expired (expiry: %s UTC, now: %s UTC)',
              [DateTimeToStr(Certificate.Expiry), DateTimeToStr(LNow)]);
          end;
        end;
      svmStrict:
        if not ASystemAccepted then
        begin
          LReason := crrSystemValidationFailed;
          LMessage := 'Certificate refused by the system validation';
        end;
    end;

    if LMessage.IsEmpty and (FPinnedPublicKeyHashes.Count > 0) then
    begin
      // The pins are stored in lowercase; no key reported (not RSA on Windows/Android) matches none
      if Certificate.PublicKey.Trim.IsEmpty then
        LCertHash := ''
      else
        LCertHash := CalculatePublicKeyHash(Certificate.PublicKey).ToLower;

      if LCertHash.IsEmpty then
      begin
        LReason := crrPublicKeyPinningFailed;
        LMessage := Format('Public key pinning failed: no public key reported (%d pins configured)',
          [FPinnedPublicKeyHashes.Count]);
      end
      else if not FPinnedPublicKeyHashes.ContainsKey(LCertHash) then
      begin
        LReason := crrPublicKeyPinningFailed;
        LMessage := Format('Public key pinning failed (hash: %s, %d pins configured)',
          [LCertHash, FPinnedPublicKeyHashes.Count]);
      end;
    end;

    if LMessage.IsEmpty then
    begin
      Result := True;
      LMessage := 'Certificate accepted';
    end;
  finally
    FLock.Leave;
  end;

  DoOnCertificateValidation(Certificate, Result, LReason, LMessage);
end;

end.

