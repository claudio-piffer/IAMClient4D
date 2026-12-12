{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Crypto.AES256_CBC_HMAC_LB.pas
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

unit IAMClient4D.Crypto.AES256_CBC_HMAC_LB;

interface

uses
  System.SysUtils,
  System.Classes,
  System.Hash,
  uTPLb_AES,
  uTPLb_BlockCipher,
  uTPLb_StreamCipher,
  IAMClient4D.Common.CryptoUtils,
  IAMClient4D.Exceptions;

/// <summary>
/// Derives encryption and MAC keys from 32-byte master key using HMAC-SHA256
/// </summary>
procedure DeriveFromRawKey32(const Key32: TBytes; out Kenc, Kmac: TBytes);

type
  /// <summary>
  /// AES-256-CBC encryption using LockBox library.
  /// </summary>
  /// <remarks>
  /// Standard AES-256-CBC (NIST SP 800-38A) with PKCS#7 padding, on the AES block cipher of LockBox3.
  /// Output: IV (16 CSPRNG bytes) || ciphertext (plaintext padded to a multiple of 16 bytes, 1 to 16
  /// bytes of padding). Decrypt checks the padding: authenticate the frame before decrypting it, as
  /// the storage provider does (Encrypt-then-MAC), so that the padding check is no oracle.
  /// Thread-safety: Not thread-safe. Create separate instance per thread.
  /// Memory: Destructor securely clears key material; the buffers holding plaintext are wiped.
  /// Library: Uses TurboPower LockBox for AES implementation.
  /// </remarks>
  TLB_AES256CBC = class
  public const
    BLOCK_SIZE = 16;
  private
    FAES: IBlockCipher;
    FKey: TSymetricKey;
    FCodec: IBlockCodec;
  public
    /// <summary>
    /// Creates AES-256-CBC cipher with 32-byte encryption key
    /// </summary>
    constructor Create(const Kenc32: TBytes);
    destructor Destroy; override;

    /// <summary>
    /// Encrypts plaintext, returns IV || ciphertext (fresh random IV)
    /// </summary>
    function Encrypt(const Plain: TBytes): TBytes;

    /// <summary>
    /// Decrypts IV || ciphertext, returns plaintext
    /// </summary>
    /// <exception cref="EAES256RawException">Length not a multiple of 16 bytes, shorter than two
    /// blocks, or invalid padding</exception>
    function Decrypt(const CipherWithIV: TBytes): TBytes;
  end;

implementation

uses
  IAMClient4D.Common.SecureMemory;

procedure DeriveFromRawKey32(const Key32: TBytes; out Kenc, Kmac: TBytes);
begin
  if Length(Key32) <> 32 then
    raise EAES256RawException.Create('Raw key must be 32 bytes.');
  Kenc := THashSHA2.GetHMACAsBytes(TEncoding.ASCII.GetBytes('enc'), Key32, THashSHA2.TSHA2Version.SHA256);
  Kmac := THashSHA2.GetHMACAsBytes(TEncoding.ASCII.GetBytes('mac'), Key32, THashSHA2.TSHA2Version.SHA256);
end;

constructor TLB_AES256CBC.Create(const Kenc32: TBytes);
var
  LSeed: TBytesStream;
begin
  if Length(Kenc32) <> 32 then
    raise EAES256RawException.Create('Kenc must be 32 bytes.');
  FAES := TAES.Create(256);

  LSeed := TBytesStream.Create(Kenc32);
  try
    FKey := FAES.GenerateKey(LSeed);
  finally
    LSeed.Free;
  end;
  // References FKey, which it does not own: released before it
  FCodec := FAES.MakeBlockCodec(FKey);
end;

destructor TLB_AES256CBC.Destroy;
begin
  // TAESBlockCodec.Destroy zeroes its state
  FCodec := nil;
  // TAESKey.Destroy zeroes the expanded key (Burn), which starts with the key itself
  FKey.Free;

  inherited;
end;

function TLB_AES256CBC.Encrypt(const Plain: TBytes): TBytes;
var
  LIV, LIn, LOut: TBytes;
  LInStream, LOutStream: TBytesStream;
  LPad: Byte;
  LBlocks, I, J, LOffset: Integer;
begin
  // PKCS#7: 1 to BLOCK_SIZE bytes, each the padding length
  LPad := BLOCK_SIZE - Length(Plain) mod BLOCK_SIZE;
  LBlocks := (Length(Plain) + LPad) div BLOCK_SIZE;
  LIV := TIAM4DCryptoUtils.GenerateSecureRandomBytes(BLOCK_SIZE);
  SetLength(Result, (LBlocks + 1) * BLOCK_SIZE);
  Move(LIV[0], Result[0], BLOCK_SIZE);

  // Fixed-size streams over arrays of their own: wiped below, never reallocated
  SetLength(LIn, BLOCK_SIZE);
  SetLength(LOut, BLOCK_SIZE);
  LInStream := TBytesStream.Create(LIn);
  LOutStream := TBytesStream.Create(LOut);
  try
    for I := 0 to LBlocks - 1 do
    begin
      // Plaintext block xor the previous ciphertext block (the IV for the first): Result[LOffset]
      for J := 0 to BLOCK_SIZE - 1 do
      begin
        LOffset := I * BLOCK_SIZE + J;
        if LOffset < Length(Plain) then
          LIn[J] := Plain[LOffset] xor Result[LOffset]
        else
          LIn[J] := LPad xor Result[LOffset];
      end;
      FCodec.Encrypt_Block(LInStream, LOutStream);
      Move(LOut[0], Result[(I + 1) * BLOCK_SIZE], BLOCK_SIZE);
    end;
  finally
    FCodec.Burn;
    LInStream.Free;
    LOutStream.Free;
    SecureZero(LIn);
  end;
end;

function TLB_AES256CBC.Decrypt(const CipherWithIV: TBytes): TBytes;
var
  LIn, LOut, LPlain: TBytes;
  LInStream, LOutStream: TBytesStream;
  LPad: Byte;
  LBlocks, I, J: Integer;
  LValid: Boolean;
begin
  if (Length(CipherWithIV) < 2 * BLOCK_SIZE) or (Length(CipherWithIV) mod BLOCK_SIZE <> 0) then
    raise EAES256RawException.Create('AES-256-CBC: the IV and ciphertext must be whole blocks, at least two.');
  LBlocks := Length(CipherWithIV) div BLOCK_SIZE - 1;

  SetLength(LIn, BLOCK_SIZE);
  SetLength(LOut, BLOCK_SIZE);
  SetLength(LPlain, LBlocks * BLOCK_SIZE);
  LInStream := TBytesStream.Create(LIn);
  LOutStream := TBytesStream.Create(LOut);
  try
    for I := 0 to LBlocks - 1 do
    begin
      Move(CipherWithIV[(I + 1) * BLOCK_SIZE], LIn[0], BLOCK_SIZE);
      FCodec.Decrypt_Block(LOutStream, LInStream);
      for J := 0 to BLOCK_SIZE - 1 do
        LPlain[I * BLOCK_SIZE + J] := LOut[J] xor CipherWithIV[I * BLOCK_SIZE + J];
    end;

    LPad := LPlain[High(LPlain)];
    LValid := (LPad >= 1) and (LPad <= BLOCK_SIZE);
    if LValid then
      for J := Length(LPlain) - LPad to High(LPlain) do
        LValid := LValid and (LPlain[J] = LPad);
    if not LValid then
      raise EAES256RawException.Create('AES-256-CBC: invalid padding.');

    // A copy, not SetLength: a shrunk array may be moved, leaving the plaintext in the freed block
    Result := Copy(LPlain, 0, Length(LPlain) - LPad);
  finally
    FCodec.Burn;
    LInStream.Free;
    LOutStream.Free;
    SecureZero(LOut);
    SecureZero(LPlain);
  end;
end;

end.