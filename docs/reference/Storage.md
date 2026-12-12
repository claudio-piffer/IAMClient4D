# Token storage reference

**English** | [Italiano](Storage.it.md)

This reference explains how the Keycloak client stores its tokens. It covers the storage interface, the library's AES-encrypted in-memory storage, the available cryptographic providers, key management and the integration of custom storage implementations. For client authentication flows, see [Core.md](Core.md). The compile-time selection of the cryptographic provider is described in [Security.md](Security.md#crypto-providers).

## Contents

- [Interface](#interface)
- [How the client uses the storage](#how-the-client-uses-the-storage)
- [AES in-memory storage](#aes-in-memory-storage)
- [Storage crypto providers](#storage-crypto-providers)
- [Keys and AAD](#keys-and-aad)
- [Custom storage](#custom-storage)
- [Platforms](#platforms)

## Interface

The `IIAM4DTokenStorage` interface is defined in `IAMClient4D.Storage.Core`. Its methods have the following contracts:

| Method | Contract |
|---|---|
| `SaveTokens(const Tokens: TIAM4DTokens)` | Replaces the stored tokens. If the method raises an exception, the previously stored tokens must remain unchanged. |
| `LoadTokens: TIAM4DTokens` | Returns the stored tokens, or an empty record (`Default(TIAM4DTokens)`) if none are stored. Raises an exception only if the data cannot be read (corruption, decryption failure or an unsupported format). See **A read that fails** below. |
| `ClearTokens` | Removes the tokens. |
| `HasTokens: Boolean` | Returns whether tokens are currently stored. |
| `IsAccessTokenValid: Boolean` | Returns `True` if tokens are stored and the current time is earlier than `AccessTokenExpiry` minus the expiry buffer. The buffer is capped at half the token's lifetime (see **Expiry buffer** below). |
| `IsRefreshTokenValid: Boolean` | Applies the same check to `RefreshTokenExpiry`. A refresh token without a local expiry uses the distant future date `IAM4D_NO_TOKEN_EXPIRY`, with the same comparison rules. |

The `TIAM4DTokens` record (unit `IAMClient4D.Core`) holds `AccessToken`, `RefreshToken`, `IDToken`, `ExpiresIn`, `RefreshExpiresIn`, `AccessTokenExpiry`, `RefreshTokenExpiry` (UTC `TDateTime`) and `Scope` (the granted scopes as a space-separated string). The record provides `TIAM4DTokens.ToJSONObject` and `FromJSONObject` for serialization. `TIAM4DTokenSerializer` (unit `IAMClient4D.Common.TokenSerializer`) also provides `ToJSONString`, `FromJSONString`, `ToBytes` and `FromBytes`. Expiry dates are serialized in ISO 8601 UTC format.

When the token response contains a `refresh_expires_in` value of 0 or omits it altogether (as with a Keycloak offline token), `RefreshTokenExpiry` is set to `IAM4D_NO_TOKEN_EXPIRY` (9999-01-01 UTC). The client can then use the refresh token until the server rejects it. If the response contains no refresh token, `RefreshTokenExpiry` is set to `AccessTokenExpiry`: the session ends when the access token expires.

## How the client uses the storage

The following describes how `TIAM4DKeycloakClient` interacts with `IIAM4DTokenStorage`. Any custom storage implementation must support this behaviour:

- **No storage given**: when `TIAM4DKeycloakClient.Create` receives `nil` as its storage argument, it creates AES-encrypted in-memory storage with a random 32-byte key, the AAD `IAMClient4D/v1` and a 120-second expiry buffer (capped at half the lifetime of each token). The builder uses the same defaults when no storage method is called, but honours the buffer configured through `WithTokenExpiryBuffer`.
- **Cleared at configuration**: the client calls `ClearTokens` both when it is created and when it is configured (`Build`, `BuildAsync`). Any tokens left in the storage by a previous run or another client are discarded. The library does not support session persistence across application restarts.
- **Writes**: the client holds a lock while calling `SaveTokens` and `ClearTokens` during login, refresh, logout and revocation. Keep these operations short.
- **A save that fails**: the client relies on the storage preserving its previously stored tokens if a save fails.

  If the tokens obtained during a login cannot be saved, the client discards the new login and ends its Keycloak session, leaving the previous session and user intact.

  If a save fails during a token refresh, the client ends the session. It clears the stored tokens (with refresh token rotation, the previously stored refresh token is no longer valid), ends the Keycloak session using the newly issued refresh token and propagates the storage exception. The next call requires a new login. If saving a renewed Client Credentials token fails, the client clears the tokens, just as it does for any other renewal error.
- **Reads**: `HasTokens`, `LoadTokens`, `IsAccessTokenValid` and `IsRefreshTokenValid` may be called from any thread, but run under the same lock as writes. They never run concurrently with a save or clear operation performed by the same client.
- **Locks held during a call**: the client holds its token lock during every storage method call. Depending on the operation, it may also hold one of the following locks:

  - the configuration lock when calling `ClearTokens` during `Configure`, `Build` or `BuildAsync`;
  - the login completion lock when saving tokens obtained through `StartAuthorizationFlowAsync` on a worker thread;
  - the refresh lock during `GetAccessToken`, `GetUserInfo` and `LoadUser` when they refresh the tokens, and during `Logout` and `RevokeTokens`.

  These locks are re-entrant. To avoid deadlocks and unexpected behaviour, a storage method must not:
  - wait for the main thread (through `TThread.Synchronize` or by waiting for a call scheduled with `TThread.Queue`), or for another thread that may call the client. That thread could be waiting for the lock already held by the storage method, resulting in a deadlock. Even a concurrent call to `IsAuthenticated` or `GetAccessToken` on the main thread is enough;
  - call the client's `Configure` method. This would acquire the configuration lock after the token lock, reversing the lock order of a `Configure` call on another thread. On the same thread, the tokens currently being saved could survive the new configuration;
  - call the client at all. Although a call from the same thread does not block, it can re-enter the storage while an operation is still in progress.

  To notify the application, use `TThread.Queue` without waiting for the queued callback to execute. The library does not detect these prohibited calls.
- **A read that fails**: if a read method raises an exception, the client ends the session by calling `ClearTokens`, discards the user and propagates the storage exception. `IsAuthenticated` returns `False` instead. For this reason, storage implementations should raise exceptions only when the data cannot be read. Transient failures, such as a file temporarily locked by another process or a briefly unavailable database, must be retried within the storage implementation. Propagating such a failure would log the user out.
- **A clear that fails**: if `ClearTokens` raises an exception while the client is ending a session (logout, revocation, a rejected refresh, a failed save during refresh or a failed read), the client still considers the session ended. It stops reading the tokens left in the storage until a successful login saves new tokens or a subsequent clear succeeds. `IsAuthenticated` returns `False`, and `GetAccessToken` requires a new login (or requests a new token for Client Credentials).

  The call propagates the storage error, except for `IsAuthenticated`, which returns `False`. There are two further exceptions to this rule: when a refresh returns an ID token belonging to a different identity, or an ID token whose `at_hash` does not match the new access token, the original validation error takes precedence. The storage error is included in its `Context` under `IAM4D_CONTEXT_TOKEN_STORAGE_ERROR`.
- **Expiry buffer**: the client relies on `IsAccessTokenValid` and `IsRefreshTokenValid` to determine token validity. When the access token is no longer valid, it refreshes the tokens (Authorization Code and password grant) or requests a new access token (Client Credentials). `IsAuthenticated` uses `IsRefreshTokenValid` for Authorization Code and the password grant, and `IsAccessTokenValid` for Client Credentials.

  The AES storage caps the expiry buffer at half the token's lifetime. It uses `ExpiresIn` for the access token and `RefreshExpiresIn` for the refresh token (or `ExpiresIn` if there is no refresh token). This allows a token whose lifetime is shorter than twice the configured buffer to remain usable for the first half of its lifetime, rather than being considered expired immediately. Previously, for example, a 60-second refresh token with the default 120-second buffer caused `IsAuthenticated` to return `False` immediately after login.

  If the lifetime is 0 or negative (unknown), the full configured buffer is used. A negative buffer is treated as 0. Custom storage implementations can use the same logic through `TIAM4DTokenExpiry` (unit `IAMClient4D.Storage.Core`): `IsValid(Expiry, LifetimeSeconds, BufferSeconds)`, together with `AccessLifetimeSeconds` and `RefreshLifetimeSeconds` of a `TIAM4DTokens` record.
- **Invalidation**: after a 401 response, `InvalidateAccessToken` saves the same tokens with `AccessTokenExpiry := 0`. The storage implementation must then return `False` from `IsAccessTokenValid`.

## AES in-memory storage

The `TIAM4DAESMemoryTokenStorageRawKey32` class (unit `IAMClient4D.Storage.AESMemoryTokenStorage`) implements `IIAM4DTokenStorage`. Tokens are encrypted and kept exclusively in process memory. They are never written to disk by the storage implementation and are lost when the process ends.

| Constructor | Description |
|---|---|
| `Create(AKey32, AAAD: TBytes; ATokenExpiryBufferSeconds = 120)` | Uses the cryptographic provider selected at compile time, with `AKey32` as its key. A key length other than 32 bytes raises `EIAM4DStorageException`. |
| `Create(ACryptoProvider: IIAM4DStorageCryptoProvider; AAAD: TBytes; ATokenExpiryBufferSeconds = 120)` | Uses the supplied storage crypto provider. A `nil` provider or a negative buffer raises `EIAM4DStorageException`. |

Both constructors apply an expiry buffer capped at half the lifetime of each token (see **Expiry buffer** above).

The storage retains its own copy of `AAAD`, while the encryption key remains inside the cryptographic provider.

The storage behaves as follows:

- **Save**: the tokens are serialized as UTF-8 JSON, prefixed with a 4-byte big-endian length and encrypted using the AAD. The resulting blob consists of two version bytes (format 1.0) followed by the provider's output. The previous blob is wiped. Payloads larger than 10 MiB (`MAX_FRAME_SIZE`) are rejected.
- **Load**: the storage checks the format version (major version 1), uses the provider to decrypt and authenticate the data, and then parses the result.
- **Expiry checks without decryption**: the storage keeps `AccessTokenExpiry`, `RefreshTokenExpiry` and the lifetimes of both tokens in plaintext alongside the encrypted blob. This allows `IsAccessTokenValid` and `IsRefreshTokenValid` to check expiry without decrypting the tokens. Both compare the expiry against `TDateTime.NowUTC` using `TIAM4DTokenExpiry.IsValid`.
- **Errors**: if serialization or encryption fails during `SaveTokens`, the method raises `EIAM4DStorageException` ("Failed to save tokens (RawKey32): ...") and preserves the previously stored tokens. During `LoadTokens`, a blob of two bytes or less ("Corrupted blob (too short).") or one with an unsupported major version ("Unsupported blob format version ...") raises `EIAM4DStorageException` without clearing the tokens. A decryption, authentication or parsing failure raises `EIAM4DStorageException` ("Failed to load tokens (RawKey32): ...", including the provider's error reason) and clears the tokens.
- **Wiping**: plaintext buffers and the serialized JSON string are overwritten, as is the old blob on each save. The blob and AAD are overwritten on destruction. Byte buffers are overwritten in three passes: zeros, `$FF`, then zeros.
- **Thread safety**: the storage is safe for concurrent use and uses `TLightweightMREW`. `HasTokens` and the expiry checks acquire a shared lock, whereas `SaveTokens`, `LoadTokens` and `ClearTokens` acquire an exclusive lock (a load that fails to decrypt the blob clears the tokens). All calls to the crypto provider take place under the exclusive lock, so the provider itself does not need to be thread-safe.

## Storage crypto providers

The storage crypto provider contract is defined in `IAMClient4D.Storage.Crypto.Interfaces`, and the factory is in `IAMClient4D.Storage.Crypto.Factory`. The storage provider is selected at compile time together with the JWT crypto provider (`IAM4D_TMS`, `IAM4D_TAURUSTLS` or neither; see [Security.md](Security.md#crypto-providers)).

| | LockBox3 (default) | TMS (`IAM4D_TMS`) | TaurusTLS (`IAM4D_TAURUSTLS`) |
|---|---|---|---|
| Class (unit) | `TIAM4DLockBox3StorageCryptoProvider` (`IAMClient4D.Storage.Crypto.LockBox3`) | `TIAM4DTMSStorageCryptoProvider` (`IAMClient4D.Storage.Crypto.TMS`) | `TIAM4DTaurusTLSStorageCryptoProvider` (`IAMClient4D.Storage.Crypto.TaurusTLS`) |
| `GetAlgorithm` | `AES-256-CBC-HMAC-SHA256` | `AES-256-GCM` | `AES-256-GCM` |
| Construction | Encrypt-then-MAC | AEAD | AEAD (OpenSSL `EVP_aes_256_gcm`) |
| Keys | `Kenc = HMAC-SHA256(Key32, 'enc')`, `Kmac = HMAC-SHA256(Key32, 'mac')` | `Key32` used directly | `Key32` used directly |
| Frame | `[IV 16][ciphertext][HMAC tag 32]` | `[nonce 12][ciphertext][tag 16]` | `[nonce 12][ciphertext][tag 16]` |
| Random | 16-byte IV from the CSPRNG | Nonce from the CSPRNG | Nonce from `RAND_bytes` |
| Thread-safe | no | no | yes |

- **LockBox3** uses standard AES-256-CBC with PKCS#7 padding (1 to 16 bytes), ensuring that the ciphertext consists of one or more complete blocks. The authentication tag is `HMAC-SHA256(Kmac, AAD || IV || ciphertext || length of AAD as 8-byte big-endian)`. It is compared in constant time and verified before decryption. Frames produced by versions prior to 3.1 are not supported.
- **TMS**: if the authentication tag does not match, the plaintext written by the library is wiped.
- **TaurusTLS** loads OpenSSL when the provider is created. If OpenSSL is missing or its version is earlier than 3.0, it raises `EIAM4DOpenSSLException`.
- Each provider wipes its key material on destruction.

Each provider uses a different frame format, so a blob written by one provider cannot be read by another. This is not an issue for in-memory storage.

`TIAM4DStorageCryptoProviderFactory` provides the following methods:

| Method | Description |
|---|---|
| `CreateProvider(AKey32; AType = scpDefault)` | Creates a new instance of the provider selected at compile time. A key length other than 32 bytes, or specifying `scpCustom`, raises `EArgumentException`. `scpCustom` is deprecated and will be removed in 4.0.0. Pass the provider instance directly to the storage instead. |
| `GetDefaultProviderName` | `LockBox3`, `TMS Cryptography Pack` or `TaurusTLS (OpenSSL)`. |
| `GetDefaultAlgorithmName` | `AES-256-CBC-HMAC-SHA256` or `AES-256-GCM`. |

To implement your own crypto provider, use the `IIAM4DStorageCryptoProvider` interface:

| Method | Contract |
|---|---|
| `Encrypt(APlaintext, AAAD): TBytes` | Returns a self-contained encrypted frame, including the IV or nonce and authentication tag. Raises `EIAM4DStorageEncryptionException` on failure. |
| `Decrypt(ACiphertext, AAAD): TBytes` | Authenticates the ciphertext and AAD before returning the plaintext. Tampered data, an incorrect key or mismatched AAD raises `EIAM4DStorageDecryptionException`. |
| `GetProviderName`, `GetAlgorithm` | Return the provider and algorithm names for messages and logging. |

The provider does not need to be thread-safe because the AES storage serialises all calls to it. Make sure to wipe its key material on destruction.

The storage crypto exceptions are defined in `IAMClient4D.Storage.Crypto.Interfaces`. The base class, `EIAM4DStorageCryptoException`, descends from `EIAM4DException`, exposes the `ProviderName` property and uses the `ErrorCode` `ecUnknown`. Its descendants are `EIAM4DStorageEncryptionException` (`ecStorageEncryptionFailed`) and `EIAM4DStorageDecryptionException` (`ecStorageDecryptionFailed`). The AES storage wraps these exceptions in `EIAM4DStorageException`.

## Keys and AAD

The encryption key protects tokens against partial exposure of process memory, such as through crash dumps or swapped memory pages, provided the key itself is not exposed. Because the key resides in the same process, this protection does not extend to an attacker who can read both the encrypted tokens and the key.

| Builder call | Key | AAD |
|---|---|---|
| None, or `WithIAMClient4DAESStorage` | Random 32-byte key generated by the CSPRNG at `Build` | `IAMClient4D/v1` |
| `WithIAMClient4DAESStorage(AKey32, AAAD = nil)` | A copy of `AKey32`. A key length other than 32 bytes raises `EArgumentException` | `AAAD`, or `IAMClient4D/v1` when empty |
| `WithCustomStorage(AStorage)` | the storage's own | the storage's own |

- The builder retains its own copy of the key and AAD until it is destroyed, at which point it zeroes them. Wipe your own copy after `Build` using `SecureZero` from `IAMClient4D.Common.SecureMemory`.
- Random bytes are generated by `TIAM4DCryptoUtils.GenerateSecureRandomBytes` (unit `IAMClient4D.Common.CryptoUtils`), which uses the platform's cryptographically secure random number generator (CSPRNG): `BCryptGenRandom` on Windows, `SecRandomCopyBytes` on iOS, `getentropy` on macOS, `getrandom` on Linux (falling back to `/dev/urandom` if the kernel or a seccomp filter rejects the call), and `/dev/urandom` on Android.
- The additional authenticated data (AAD) is authenticated but not encrypted. It binds the encrypted blob to a specific context, such as an application or a format version. If the AAD supplied during decryption differs from the original, decryption fails.
- `WithTokenExpiryBuffer` (120 seconds by default) configures the expiry buffer of the AES storage created by the builder, capped at half the lifetime of each token. It does not configure storage supplied through `WithCustomStorage`, which applies its own expiry policy.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.Common.CryptoUtils,IAMClient4D.Common.SecureMemory -->
```delphi
var LKey := TIAM4DCryptoUtils.GenerateSecureRandomBytes(32);
try
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
    .WithIAMClient4DAESStorage(LKey, TEncoding.UTF8.GetBytes('my-app/tokens/v1'))
    .WithTokenExpiryBuffer(60)
    .Build;
finally
  SecureZero(LKey); // the builder and the storage keep their own copies
end;
```

## Custom storage

The builder's `WithCustomStorage(AStorage)` method uses the supplied `AStorage` instead of the default AES storage. Passing `nil` raises `EArgumentNilException`. A subsequent call to `WithIAMClient4DAESStorage` replaces the custom storage; otherwise, the custom implementation takes precedence regardless of the order in which the other builder methods are called.

A custom storage implementation must comply with the contract described in [How the client uses the storage](#how-the-client-uses-the-storage). In particular, reads must be thread-safe, and storage methods must neither wait for the main thread nor call the client. `LoadTokens` must return an empty record when no tokens are stored. Expiry checks must use UTC and an expiry buffer (`TIAM4DTokenExpiry` provides the same logic as the AES storage). After `AccessTokenExpiry := 0`, the result must be `IsAccessTokenValid = False`.

Custom storage should also keep tokens encrypted, as they grant access to the user's resources until they expire.

The following example creates AES storage using a crypto provider selected explicitly in application code:

<!-- snippet ver=3.0 kind=body ctx=client,storage uses=IAMClient4D.Storage.AESMemoryTokenStorage,IAMClient4D.Storage.Crypto.Interfaces,IAMClient4D.Storage.Crypto.Factory,IAMClient4D.Common.CryptoUtils -->
```delphi
var LProvider: IIAM4DStorageCryptoProvider :=
  TIAM4DStorageCryptoProviderFactory.CreateProvider(TIAM4DCryptoUtils.GenerateSecureRandomBytes(32));
Writeln(LProvider.GetProviderName, ': ', LProvider.GetAlgorithm);
LClient := TIAM4DClientConfigBuilder.New
  .ForClientCredentials('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-service', 'iam4d-test-only-secret')
  .WithCustomStorage(TIAM4DAESMemoryTokenStorageRawKey32.Create(LProvider, TEncoding.UTF8.GetBytes('my-service/v1'), 60))
  .Build;
```

You can also implement your own storage. The following example uses a decorator that delegates token storage to the AES implementation and notifies the application whenever tokens are saved or cleared, including when a session starts or ends.

<!-- snippet ver=3.0 kind=decl ctx=client,storage uses=IAMClient4D.Storage.AESMemoryTokenStorage,IAMClient4D.Common.CryptoUtils -->
```delphi
type
  TNotifyingTokenStorage = class(TInterfacedObject, IIAM4DTokenStorage)
  private
    FInner: IIAM4DTokenStorage;
    FOnChange: TProc<Boolean>;
  public
    constructor Create(const AInner: IIAM4DTokenStorage; const AOnChange: TProc<Boolean>);
    procedure SaveTokens(const Tokens: TIAM4DTokens);
    function LoadTokens: TIAM4DTokens;
    procedure ClearTokens;
    function HasTokens: Boolean;
    function IsAccessTokenValid: Boolean;
    function IsRefreshTokenValid: Boolean;
  end;

constructor TNotifyingTokenStorage.Create(const AInner: IIAM4DTokenStorage; const AOnChange: TProc<Boolean>);
begin
  inherited Create;
  FInner := AInner;
  FOnChange := AOnChange;
end;

procedure TNotifyingTokenStorage.SaveTokens(const Tokens: TIAM4DTokens);
begin
  FInner.SaveTokens(Tokens);
  // Called under the token lock of the client: keep the handler short, never wait for the main thread
  FOnChange(True);
end;

function TNotifyingTokenStorage.LoadTokens: TIAM4DTokens;
begin
  Result := FInner.LoadTokens;
end;

procedure TNotifyingTokenStorage.ClearTokens;
begin
  FInner.ClearTokens;
  FOnChange(False);
end;

function TNotifyingTokenStorage.HasTokens: Boolean;
begin
  Result := FInner.HasTokens;
end;

function TNotifyingTokenStorage.IsAccessTokenValid: Boolean;
begin
  Result := FInner.IsAccessTokenValid;
end;

function TNotifyingTokenStorage.IsRefreshTokenValid: Boolean;
begin
  Result := FInner.IsRefreshTokenValid;
end;

procedure BuildClient;
var
  LKey: TBytes;
begin
  LKey := TIAM4DCryptoUtils.GenerateSecureRandomBytes(32);
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
    .WithCustomStorage(TNotifyingTokenStorage.Create(
      TIAM4DAESMemoryTokenStorageRawKey32.Create(LKey, TEncoding.UTF8.GetBytes('my-app/v1')),
      procedure(AHasTokens: Boolean)
      begin
        // Any thread: a UI must queue the update to the main thread
        Writeln('Session ', BoolToStr(AHasTokens, True));
      end))
    .Build;
end;
```

## Platforms

The AES in-memory storage contains no platform-specific code and runs on every platform supported by the library: Windows, Linux, Android, iOS and macOS. Random bytes are obtained from the system CSPRNG. The requirements of the selected cryptographic provider still apply: TaurusTLS requires the OpenSSL libraries to be deployed on the target system, while TMS requires its source files and a valid license (see [Security.md](Security.md#crypto-providers)).
