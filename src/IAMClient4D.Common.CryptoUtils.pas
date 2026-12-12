{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Common.CryptoUtils.pas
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

unit IAMClient4D.Common.CryptoUtils;

interface

uses
  System.SysUtils,
  System.Hash,
  IAMClient4D.Exceptions;

/// <summary>
/// Computes HMAC-SHA256 of data with given key
/// </summary>
function HMAC_SHA256(const Key, Data: TBytes): TBytes;

/// <summary>
/// Converts UInt64 to 8-byte big-endian representation
/// </summary>
function UInt64ToBigEndian8(const V: UInt64): TBytes;

type
  /// <summary>
  /// Cryptographic utility class for secure random generation.
  /// </summary>
  /// <remarks>
  /// Random bytes from the CSPRNG of the system: BCryptGenRandom on Windows, SecRandomCopyBytes
  /// on iOS, getentropy on macOS, getrandom on Linux (/dev/urandom when the kernel or a seccomp
  /// filter refuses it), /dev/urandom on Android (getrandom of bionic needs API 28).
  /// Suitable for generating keys, nonces, and other security-critical random data.
  /// All methods are static and thread-safe.
  /// </remarks>
  TIAM4DCryptoUtils = class
  public
    /// <summary>
    /// Generates cryptographically secure random bytes
    /// </summary>
    class function GenerateSecureRandomBytes(const ACount: Integer): TBytes;
{$IFDEF IAM4D_TEST_HOOKS}
    // Test hook (IAM4D_TEST_HOOKS only), Linux: getrandom fills half the buffer, then fails with
    // ENOSYS, so /dev/urandom gives the rest
    class var TestRefuseGetRandom: Boolean;
{$ENDIF}
  end;

implementation

{$IF Defined(MSWINDOWS)}
const
  BCRYPT_USE_SYSTEM_PREFERRED_RNG = $00000002;

// No algorithm handle: the system-preferred RNG (Windows Vista and later)
function BCryptGenRandom(hAlgorithm: Pointer; pbBuffer: PByte; cbBuffer: Cardinal;
  dwFlags: Cardinal): Integer; stdcall; external 'bcrypt.dll';
{$ELSEIF Defined(IOS)}
uses
  iOSapi.Security;
{$ELSEIF Defined(MACOS)}
uses
  Posix.Base,
  Posix.Errno,
  Posix.SysTypes;

const
  GETENTROPY_MAX = 256;

// macOS 10.12 and later; at most GETENTROPY_MAX bytes per call
function getentropy(buffer: Pointer; size: size_t): Integer; cdecl;
  external libc name _PU + 'getentropy';
{$ELSEIF Defined(POSIX)}
uses
  Posix.Base,
  Posix.Errno,
  Posix.Fcntl,
  Posix.SysTypes,
  Posix.Unistd;

{$IFDEF LINUX}
const
  // x86_64 and ARM64 ABI; Posix.Fcntl declares it for Android only
  O_CLOEXEC = $80000;
{$IF Defined(CPUX64)}
  SYS_getrandom = 318;
{$ELSEIF Defined(CPUARM64)}
  SYS_getrandom = 278;
{$ENDIF}

// getrandom through syscall: the getrandom of glibc (2.25 and later) would keep the binary from
// loading with an older glibc
function syscall(ANumber: NativeInt): NativeInt; cdecl; varargs;
  external libc name _PU + 'syscall';
{$ENDIF}
{$ENDIF}

function HMAC_SHA256(const Key, Data: TBytes): TBytes;
begin
  Result := THashSHA2.GetHMACAsBytes(Data, Key, THashSHA2.TSHA2Version.SHA256);
end;

function UInt64ToBigEndian8(const V: UInt64): TBytes;
begin
  SetLength(Result, 8);
  Result[0] := Byte(V shr 56);
  Result[1] := Byte(V shr 48);
  Result[2] := Byte(V shr 40);
  Result[3] := Byte(V shr 32);
  Result[4] := Byte(V shr 24);
  Result[5] := Byte(V shr 16);
  Result[6] := Byte(V shr 8);
  Result[7] := Byte(V);
end;

{ TIAM4DCryptoUtils }

{$IF Defined(MACOS) and not Defined(IOS)}
procedure FillRandom(ABuffer: PByte; ACount: Integer);
begin
  var LDone: Integer := 0;
  while LDone < ACount do
  begin
    var LChunk: Integer := ACount - LDone;
    if LChunk > GETENTROPY_MAX then
      LChunk := GETENTROPY_MAX;
    if getentropy(ABuffer + LDone, LChunk) <> 0 then
      raise EIAM4DCryptoUtilsException.CreateFmt('Unable to generate random bytes using getentropy (errno %d)',
        [errno]);
    Inc(LDone, LChunk);
  end;
end;
{$ELSEIF Defined(POSIX) and not Defined(IOS)}
// Fills ACount bytes from /dev/urandom; read may return fewer bytes or fail with EINTR.
// O_CLOEXEC: a process started by another thread meanwhile does not inherit the descriptor
procedure ReadURandom(ABuffer: PByte; ACount: Integer);
begin
  var LHandle: Integer := open('/dev/urandom', O_RDONLY or O_CLOEXEC);
  if LHandle < 0 then
    raise EIAM4DCryptoUtilsException.CreateFmt('Unable to open /dev/urandom (errno %d)', [errno]);
  try
    var LDone: Integer := 0;
    while LDone < ACount do
    begin
      var LRead: ssize_t := __read(LHandle, ABuffer + LDone, ACount - LDone);
      if LRead > 0 then
        Inc(LDone, LRead)
      else if LRead = 0 then
        raise EIAM4DCryptoUtilsException.Create('Unable to read /dev/urandom: unexpected end of file')
      else
      begin
        var LError: Integer := errno;
        if LError <> EINTR then
          raise EIAM4DCryptoUtilsException.CreateFmt('Unable to read /dev/urandom (errno %d)', [LError]);
      end;
    end;
  finally
    __close(LHandle);
  end;
end;

{$IFDEF LINUX}
// getrandom waits only until the kernel pool is seeded, then never blocks. ENOSYS (kernel before
// 3.17) or EPERM (seccomp filter of a container): the rest comes from /dev/urandom
procedure FillRandom(ABuffer: PByte; ACount: Integer);
begin
  var LDone: Integer := 0;
  while LDone < ACount do
  begin
    var LRead: NativeInt;
{$IFDEF IAM4D_TEST_HOOKS}
    if TIAM4DCryptoUtils.TestRefuseGetRandom then
    begin
      if LDone = 0 then
        LRead := syscall(SYS_getrandom, ABuffer, NativeUInt((ACount + 1) div 2), Cardinal(0))
      else
      begin
        __error()^ := ENOSYS;
        LRead := -1;
      end;
    end
    else
{$ENDIF}
      LRead := syscall(SYS_getrandom, ABuffer + LDone, NativeUInt(ACount - LDone), Cardinal(0));
    if LRead > 0 then
      Inc(LDone, LRead)
    else if LRead = 0 then
      raise EIAM4DCryptoUtilsException.Create('Unable to generate random bytes using getrandom: no bytes')
    else
    begin
      var LError: Integer := errno;
      if (LError = ENOSYS) or (LError = EPERM) then
      begin
        ReadURandom(ABuffer + LDone, ACount - LDone);
        Exit;
      end;
      if LError <> EINTR then
        raise EIAM4DCryptoUtilsException.CreateFmt('Unable to generate random bytes using getrandom (errno %d)',
          [LError]);
    end;
  end;
end;
{$ELSE}
procedure FillRandom(ABuffer: PByte; ACount: Integer);
begin
  ReadURandom(ABuffer, ACount);
end;
{$ENDIF}
{$ENDIF}

class function TIAM4DCryptoUtils.GenerateSecureRandomBytes(const ACount: Integer): TBytes;
begin
  if ACount <= 0 then
    raise EIAM4DCryptoUtilsException.Create('Count must be a value > 0');

  SetLength(Result, ACount);
  {$IF Defined(MSWINDOWS)}
  var LStatus: Integer := BCryptGenRandom(nil, @Result[0], ACount, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if LStatus <> 0 then
    raise EIAM4DCryptoUtilsException.CreateFmt('Unable to generate random bytes using BCryptGenRandom (NTSTATUS 0x%.8x)',
      [Cardinal(LStatus)]);
  {$ELSEIF Defined(IOS)}
  var LStatus: Integer := SecRandomCopyBytes(kSecRandomDefault, ACount, @Result[0]);
  if LStatus <> errSecSuccess then
    raise EIAM4DCryptoUtilsException.CreateFmt('Unable to generate random bytes using SecRandomCopyBytes (OSStatus %d)',
      [LStatus]);
  {$ELSEIF Defined(POSIX)}
  FillRandom(@Result[0], ACount);
  {$ELSE}
  {$MESSAGE ERROR 'No CSPRNG for this platform'}
  {$ENDIF}
end;

end.
