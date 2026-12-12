# Security reference

**English** | [Italiano](Security.it.md)

This reference covers the security features of IAMClient4D 3.1, including JWT validation, signature verification, JWKS key management, cryptographic providers, TLS certificate validation and pinning, HTTP client configuration and the rules governing plain HTTP connections. For client authentication flows, see [Core.md](Core.md); for token storage, see [Storage.md](Storage.md). The DMVC JWT filter, which uses the validator described here, is documented in [DMVC.md](DMVC.md). If you are upgrading from 2.x, see sections 2 and 3.3 of [MIGRATION_3.1.md](../MIGRATION_3.1.md).

The examples use the sample environment described in [Docker/README.md](../../Docker/README.md), with `http://localhost:18180/auth/realms/iamclient4d` as the issuer and `api-server` as the audience.

## Contents

- [JWT validation](#jwt-validation)
  - [Validation steps](#validation-steps)
  - [Constructors](#constructors)
  - [Configuration](#configuration)
  - [Validated token cache](#validated-token-cache)
  - [Example](#example)
  - [Interfaces](#interfaces)
  - [Factory](#factory)
  - [Exceptions](#exceptions)
- [Signature verifiers](#signature-verifiers)
- [JWKS provider](#jwks-provider)
- [Crypto providers](#crypto-providers)
- [TLS certificate validation](#tls-certificate-validation)
- [HTTP client configuration](#http-client-configuration)
- [Plain HTTP rules](#plain-http-rules)
- [Tests](#tests)

## JWT validation

Units: `IAMClient4D.Security.JWT` (`TIAM4DJWTValidator`), `IAMClient4D.Security.Core` (interfaces).

`TIAM4DJWTValidator` validates signed JWTs in JWS compact serialization. It checks the structure, header and claims, and verifies the signature against a key from the expected issuer's JWKS. `ValidateToken` returns `True` together with the parsed claims on success and raises an exception on failure. It never returns `False`.

An expected issuer must be configured. Key discovery and lookup are performed exclusively for that issuer, never for the `iss` supplied by the token itself. If the expected issuer is empty, the validator rejects every token without making any network requests.

### Validation steps

The validator performs the following checks in order, raising an exception as soon as a check fails.

| # | Check | Rule |
|---|---|---|
| 1 | Token cache | If the token has already been validated (same SHA-256 hash), the validator returns a copy of the cached claims and skips the remaining steps. See [Validated token cache](#validated-token-cache). |
| 2 | Expected issuer | Not empty. |
| 3 | Structure | Exactly three parts, each encoded in canonical base64url (alphabet `A-Z a-z 0-9 - _`, no padding, no length of 4n+1, and all unused bits set to zero). Empty signatures are handled by the `alg` checks. |
| 4 | Header and payload | Both must be JSON objects. Duplicate names in either object, including nested objects, raise `EIAM4DSecurityValidationException` (RFC 7515 4, RFC 7519 4). |
| 5 | `alg` | Required and must match an entry in the allow-list exactly, including case (RFC 7515). The value `none` is always rejected, regardless of case. |
| 6 | Header `typ` | When `StrictTyp` is enabled (the default), the header must be present and match an allowed header type (default `JWT`). The comparison is case-insensitive, and the `application/` prefix is optional. |
| 7 | `crit` | Rejected if present, since no extensions are supported (RFC 7515 4.1.11). |
| 8 | Payload `typ` | With `SetExpectedTokenType`: a `typ` claim must be a string equal (case-sensitive) to the expected value. A token without `typ` passes. |
| 9 | `iss` | Required and must match the expected issuer after trailing `/` characters have been removed from both values. The comparison is case-sensitive and constant-time. |
| 10 | Key | Retrieved from the JWKS provider using the expected issuer and the header's `kid`. If the provider implements `IIAM4DJWKSKeySelector`, only keys compatible with `alg` are considered. If no key is found, the validator raises `EIAM4DJWKSKeyNotFoundException`. |
| 11 | Key `alg` | When the JWK declares `alg`, it must equal the `alg` of the token (RFC 8725 3.1). |
| 12 | Signature | Checked by the signature verifier. An invalid signature raises `EIAM4DJWTSignatureInvalidException`. |
| 13 | `aud` | When audience validation is enabled (the default), an expected audience must be configured. The `aud` claim must be present, either as a non-empty string matching that audience or as an array containing it. Other JSON types are rejected. `ErrorCode`: `ecJWTAudienceMismatch`. |
| 14 | `azp` | When `SetExpectedAzp` is used, the claim must be present and match the expected value. Otherwise, if audience validation is enabled and `SetRequireAzpWhenMultipleAud(True)` is set (the default), the claim is required whenever `aud` contains more than one value. An array with a single value counts as a single audience. |
| 15 | `jti` | With `SetJtiValidation`: present (the replay check is step 19). |
| 16 | `iat` | When `SetIatMaxAge` is used, the claim must be present, no later than the current time plus clock skew, and no older than the configured maximum age. |
| 17 | `exp` | Required. The token is rejected when `exp <= now - clock skew` (`ErrorCode`: `ecJWTExpired`). |
| 18 | `nbf` | Optional. The token is rejected when `now + clock skew < nbf` (`ErrorCode`: `ecJWTNotYetValid`). |
| 19 | `jti` replay | When `SetJtiValidation` is enabled, a previously seen `jti` is rejected. |

The `exp`, `nbf` and `iat` claims must be JSON numbers (NumericDate values, which may include a fractional part). Strings, negative values, dates beyond 9999-12-31 and non-finite numbers are rejected. The `nbf` value is rounded up; the other two are rounded down. The public function `TryGetNumericDateClaim(AClaims, AName, out AValue, ARoundUp)` follows the same rules and returns `False` if the claim is missing or `null`.

The `ComputeOIDCTokenHash(AAlg, AValue)` function, defined in the same unit, computes the `at_hash` of an access token using the `alg` of the id_token (OpenID Connect Core 3.1.3.6). It takes the left half of the SHA-256, SHA-384 or SHA-512 hash of the token's octets and encodes it in base64url without padding. The hash algorithm is selected according to the 256, 384 or 512 suffix of `RS`, `PS`, `ES` and `HS` algorithms; any other `alg` raises `ENotSupportedException`.

The validator does not check `at_hash`, because it has no access to the access token itself. The Keycloak client performs this check on the id_token in each token response.

Issuer, audience and `azp` are compared in constant time. `sub` is not checked.

### Constructors

All constructors take the expected issuer and audience. If no verifier is supplied, the validator creates a `TUniversalJWTSignatureVerifier` using the crypto provider selected at compile time. If no JWKS provider is supplied, it creates its own `TIAM4DJWKSProvider` using the specified HTTP configuration. This provider is not shared with other validators.

| Parameters after issuer and audience | Verifier | JWKS provider | HTTP configuration |
|---|---|---|---|
| `AHTTPConfig` | default | own | `AHTTPConfig` |
| `AVerifier, AHTTPConfig` | `AVerifier` | own | `AHTTPConfig` |
| `ASSLValidationMode = svmStrict` | default | own | 30 s connection, 60 s response |
| `AVerifier, ASSLValidationMode` | `AVerifier` | own | 30 s / 60 s |
| `AJWKSProvider, AHTTPConfig` | default | `AJWKSProvider` | `AHTTPConfig` |
| `AVerifier, AJWKSProvider, AHTTPConfig` | `AVerifier` | `AJWKSProvider` | `AHTTPConfig` |
| `AJWKSProvider, ASSLValidationMode = svmStrict` | default | `AJWKSProvider` | 30 s / 60 s |

Passing `nil` as a custom verifier raises `EIAM4DSecurityValidationException`. The HTTP configuration applies only to a JWKS provider created by the validator itself.

`TIAM4DJWTValidator` inherits from `TInterfacedObject`, and `ValidateToken` is not a public method of the class. Keep an `IIAM4DJWTValidator` reference to manage the lifetime of the object and call `ValidateToken` through that interface. The `Set*` methods remain public on the class.

### Configuration

The following defaults apply when a validator is created directly. The Keycloak client (for id_token validation) and the DMVC filter override some of these settings, as described below the table.

| Method | Default | Effect |
|---|---|---|
| `ClockSkewSeconds` (property of `IIAM4DJWTValidator`) | 5 | Clock tolerance for `exp`, `nbf`, `iat` and `jti` retention. Accepts values from 0 to 300; values outside this range raise `EIAM4DSecurityValidationException`. |
| `SetAllowedAlgs(AAlgs)` | the algorithms of the verifier (`GetSupportedAlgorithms` of the crypto provider) | Allow-list of exact, case-sensitive algorithm names. An empty list rejects every token. `none` is always rejected, and HS* algorithms are not supported by any verifier. |
| `SetStrictTyp(AValue)` | `True` | Checks the header `typ` (step 6). `False` skips the check. |
| `SetAllowedHeaderTypes(ATypes)` | `['JWT']` | Header `typ` values accepted when `StrictTyp` is enabled. `['JWT', 'at+jwt']` also accepts RFC 9068 access tokens (Keycloak client option "Use 'at+jwt' as access token header type"); `['at+jwt']` accepts only those tokens. Keep `['JWT']` for ID tokens. An empty list or an empty value raises `EArgumentException`. |
| `SetExpectedTokenType(AValue)` | `''` (not checked) | Expected payload `typ` (RFC 8725 3.11). Keycloak uses `Bearer` for access tokens and `ID` for ID tokens. This check prevents an ID token from being accepted as an access token. |
| `SetAudienceValidationEnabled(AValue)` | `True` | Checks `aud` (step 13). Disable only for token profiles without a usable `aud`. Also on `IIAM4DJWTValidatorConfigurable`. |
| `SetExpectedAzp(AValue)` | `''` (not checked) | Expected `azp` (step 14). |
| `SetRequireAzpWhenMultipleAud(AValue)` | `True` | `azp` required when `aud` has several values (OIDC Core). Ignored with audience validation off. |
| `SetJtiValidation(AEnabled, ATTLSeconds = 3600)` | off | Enables replay protection: a token can be accepted only once, even across concurrent requests, because checking and recording its identifier is atomic. A `jti` is retained until `exp` plus clock skew, and for at least `ATTLSeconds`. The TTL must be between 0 and 86400 seconds; otherwise, `EIAM4DSecurityValidationException` is raised. Once the number of remembered `jti` values exceeds 100000, every token is rejected. Disabling the check clears these values. The validated token cache is bypassed while replay protection is enabled. |
| `ClearJtiCache` | | Forgets the remembered `jti` values. |
| `SetIatMaxAge(AMaxAgeSeconds)` | 0 (off) | Maximum token age from `iat`. Negative: `EIAM4DSecurityValidationException`. |
| `SetTokenCacheEnabled(AValue)` | `True` | Validated token cache. `False` clears it. |
| `SetMaxTokenCacheEntries(AValue)` | 10000 | At least 1. |
| `SetTokenCacheCleanupInterval(AValue)` | 60 s | Interval between removals of expired entries. Minimum 1. |
| `SetTokenCachePreExpiryBuffer(AValue)` | 30 s | A cached token stops producing cache hits this many seconds before `exp`. Minimum 0. |
| `ClearTokenCache` | | Clears the token cache. Validations already in progress when the cache is cleared do not add their results to it. |

Every policy setter (clock skew, algorithms, header and payload types, audience, `azp`, `jti`, `iat` max age, pre-expiry buffer) clears the token cache.

The setters are synchronised with `ValidateToken`. Each validation uses a snapshot of the policy taken at the beginning of the call. If a setter changes the policy during validation, a token accepted under the previous policy is not added to the cache. However, the setter does not interrupt validations already in progress; they finish under the old policy. If this distinction matters, configure the validator before validating the first token. `ValidateToken` supports concurrent calls, sharing the signature verifier and JWKS provider across threads.

The library applies the following settings in its own components:

- **Keycloak client (id_token):** a clock skew of 300 s, `SetIatMaxAge(300 + max(response timeout in s, 60))`, token caching disabled, expected token type `ID`, the client ID as the audience, and the issuer from the discovery document. After validation, the client checks `azp` and, if present, verifies `at_hash` against the access token from the same response (`ecAccessTokenHashMismatch`). The `c_hash` and `s_hash` claims belong to the hybrid flow, which the library does not use (the code flow receives neither the code nor the state in the id_token).
- **DMVC filter:** clock skew 60 s, expected token type `Bearer`, header types `['JWT', 'at+jwt']` (see [DMVC.md](DMVC.md)).

### Validated token cache

The cache is enabled by default and uses the SHA-256 hash of the token as its key. A cache hit requires only a shared lock (`TLightweightMREW`) and returns a copy of the parsed claims. An entry remains eligible for a cache hit until the earliest of the following limits:

- `exp` minus the pre-expiry buffer (30 s);
- `iat` plus the max age, when `SetIatMaxAge` is set;
- 300 seconds after the token was added to the cache. At that point, the token must be validated again, allowing the validator to stop accepting signatures from keys removed from the JWKS.

Tokens without `exp` are not cached. When the cache is full, expired entries are removed first, followed by one eighth of the remaining entries in least-recently-used order.

### Example

<!-- snippet ver=3.0 kind=decl ctx=jwt,security uses=IAMClient4D.Security.JWT.JWKS -->
```delphi
// Returns the subject of a valid access token of the sample realm
function ValidateAccessToken(const AToken: string): string;
var
  LValidator: TIAM4DJWTValidator;
  LValidatorRef: IIAM4DJWTValidator;
  LClaims: TJSONObject;
begin
  LValidator := TIAM4DJWTValidator.Create(
    'http://localhost:18180/auth/realms/iamclient4d', 'api-server', svmStrict);
  LValidatorRef := LValidator; // owns the object from here on
  LValidator.SetAllowedHeaderTypes(['JWT', 'at+jwt']);
  LValidator.SetExpectedTokenType('Bearer');
  try
    LValidatorRef.ValidateToken(AToken, LClaims);
    try
      Result := LClaims.GetValue<string>('sub', '');
    finally
      LClaims.Free;
    end;
  except
    on E: EIAM4DJWKSUnavailableException do
      // Keys not available: the identity provider is down, the token is not invalid
      raise;
    on E: EIAM4DSecurityValidationException do
      Result := ''; // token refused: E.Message says why
  end;
end;
```

In a real server application, create the validator once and share it across requests. Creating a new validator for every call causes the JWKS to be fetched again each time.

### Interfaces

Unit `IAMClient4D.Security.Core`.

| Interface | Members | Notes |
|---|---|---|
| `IIAM4DJWTValidator` | `ValidateToken(AToken, out AClaims): Boolean`, `ClockSkewSeconds`, `ExpectedIssuer`, `ExpectedAudience`, `ExpectedAzp` | The caller frees `AClaims`. |
| `IIAM4DJWTValidatorConfigurable` | `AudienceValidationEnabled`, `SetExpectedAzp`, `SetRequireAzpWhenMultipleAud` | Optional, separate so that third-party validators need not implement it. `TIAM4DJWTValidator` implements both. |
| `IIAM4DJWTSignatureVerifier` | `Verify(ASigningInput, ASignatureBytes, APublicKeyJWK, AAlg): Boolean`, `GetSupportedAlgorithms` | Must be safe for concurrent use. `GetSupportedAlgorithms` gives the default allow-list. |
| `IIAM4DJWKSProvider` | `GetPublicKey(AIssuer, AKeyId)`, `SetManualKey`, `ClearCache`, `SetCacheTTL`, `SetSSLValidationMode` | `GetPublicKey` returns a new object the caller frees; a missing key raises `EIAM4DJWKSKeyNotFoundException` (`TIAM4DJWKSProvider`) or returns `nil` (other implementations: the validator treats it as missing). `SetManualKey` copies the JWK. |
| `IIAM4DJWKSKeySelector` | `GetPublicKeyForAlg(AIssuer, AKeyId, AAlg)` | Optional for a JWKS provider: among keys sharing a `kid` (RFC 7517 4.5), the one whose type fits `alg` (RS*/PS*: RSA; ES256/384/512: EC P-256/384/521). Used by the validator when present. |

### Factory

`TIAM4DJWTValidatorFactory.CreateValidator`, defined in `IAMClient4D.Security.JWT.Factory`, provides 11 overloads returning an `IIAM4DJWTValidator`. Each call creates a new validator. After the issuer and audience, the overloads accept, in order, an optional crypto provider (`IIAM4DCryptoProvider`) or provider type (`TIAM4DCryptoProviderType`), an optional JWKS provider, and either an SSL validation mode (default `svmStrict`, with 30 s connection and 60 s response timeouts) or a `TIAM4DHTTPClientConfig`. The `cpDefault` value selects the provider compiled into the library. Using `cpCustom` raises `EArgumentException`; pass a provider instance instead. This value is deprecated and will be removed in 4.0.0.

<!-- snippet ver=3.0 kind=body ctx=jwt,security uses=IAMClient4D.Security.JWT.Factory,IAMClient4D.Security.JWT.JWKS -->
```delphi
// Shared JWKS provider of the process (strict TLS, 10 s timeouts)
var LValidator: IIAM4DJWTValidator := TIAM4DJWTValidatorFactory.CreateValidator(
  'http://localhost:18180/auth/realms/iamclient4d', 'api-server',
  TIAM4DJWKSProvider.GetInstance, svmStrict);
(LValidator as IIAM4DJWTValidatorConfigurable).SetExpectedAzp('iam4d-sample-service');
```

The factory exposes only the interface. To configure header and payload types, `jti` validation, `iat` limits or cache settings, create a `TIAM4DJWTValidator` directly.

### Exceptions

The exceptions are defined in `IAMClient4D.Exceptions` (and `IAMClient4D.Security.JWT.JWKS`). They all inherit from `EIAM4DSecurityValidationException`, so a single `on E: EIAM4DSecurityValidationException` handler can catch every validation failure. Any other exception raised during validation is wrapped in an `EIAM4DSecurityValidationException` with the message "General error during JWT validation".

| Exception | Raised when |
|---|---|
| `EIAM4DJWTIssuerMismatchException` | `iss` is not the expected issuer |
| `EIAM4DJWKSKeyNotFoundException` | no signing key with the `kid` (and the type of `alg`) in the JWKS of the issuer; keys the verifiers cannot use are skipped, an RSA key below `MinModulusBits` too |
| `EIAM4DJWTSignatureInvalidException` | the signature does not verify (also an RSA key below `MinModulusBits` set with `SetManualKey`) |
| `EIAM4DJWKSUnavailableException` | The discovery or JWKS endpoint is unreachable, returns an error or supplies invalid data, and no usable cached key is available. This is not a token error: a server should respond with 503 rather than 401. `RetryAfterSeconds` indicates how many seconds remain before the provider contacts the identity provider again (0 means on the next request, or unknown). |
| `EIAM4DSecurityValidationException` | every other check |

## Signature verifiers

The signature verifiers are defined in the `IAMClient4D.Security.JWT.Verifiers.*` units. They all implement `IIAM4DJWTSignatureVerifier`, are stateless and support concurrent use provided that their crypto provider does too. Algorithm names are case-sensitive. Each verifier has a parameterless constructor that uses the compiled crypto provider, as well as a constructor accepting an `IIAM4DCryptoProvider`. `Verify` returns `False` if the key or signature is invalid.

Key parameters are read through `TIAM4DJWKReader` (unit `IAMClient4D.Security.Core`). The `kty` value must be a case-sensitive JSON string identifying the key type, while `n`, `e`, `x` and `y` must be JSON strings encoded in canonical base64url, following the same rules as the token parts (alphabet `A-Z a-z 0-9 - _`, no padding, no length of 4n+1, and unused bits set to zero). Keys that do not meet these requirements cannot verify a signature.

The verifiers use `TryGetRSAPublicKey`, which additionally calls `TIAM4DRSAPublicKey.IsValid`, and `TryGetECPublicKey`, which checks the `crv` of the algorithm and the coordinate sizes of `x` and `y` (`ECCoordinateSize`). `IsUsablePublicKey` returns `True` if the key can be used by one of the verifiers (for EC keys, on their declared `crv`). The JWKS provider uses this rule when selecting keys.

| Class (unit) | Algorithms | Rules |
|---|---|---|
| `TUniversalJWTSignatureVerifier` (`.Universal`) | RS*, PS*, ES* | Dispatches to the three below. An `alg` that is not RS/PS/ES 256/384/512, or not supported by the provider (`SupportsAlgorithm`), raises `EIAM4DSecurityValidationException` with the provider name and its algorithms. `GetSupportedAlgorithms` = those of the provider. Property `CryptoProvider`. |
| `TRSAJWTSignatureVerifier` (`.RSA`) | RS256, RS384, RS512 | JWK `kty` `RSA`, `n` and `e`; key checked with `TIAM4DRSAPublicKey.IsValid`; leading zero bytes of `n` ignored; signature exactly as long as the modulus. Builds the EMSA-PKCS1-v1_5 encoding and passes it to `RSAVerifyPKCS1`. |
| `TRSAPSSJWTSignatureVerifier` (`.RSAPSS`) | PS256, PS384, PS512 | Same key and length checks; `RSAVerifyPSS` with MGF1, salt length = hash length (32, 48, 64). |
| `TECDSAJWTSignatureVerifier` (`.ECDSA`) | ES256, ES384, ES512 | JWK `kty` `EC` and `crv` of the algorithm (P-256, P-384, P-521), `x` and `y` of the full coordinate size (32, 48, 66 bytes); signature raw `R || S` (64, 96, 132 bytes), not DER. A provider implementing `IIAM4DECDSAMessageVerifier` receives the signing input; the others receive its digest through `ECDSAVerify`. |

### RSA key rules

The RSA key requirements are implemented by `TIAM4DRSAPublicKey` (unit `IAMClient4D.Security.Crypto.Interfaces`) and enforced by the verifiers and every built-in crypto provider. `IsValid(AModulus, AExponent)` returns `True` when all the following conditions are met:

- `n` is odd, from `MinModulusBits` to 16384 bits (`MAX_MODULUS_BITS`);
- `e` is odd, 3 <= e < n;
- `e` is at most 64 bits when `n` exceeds 3072 bits.

The process-wide class property `MinModulusBits` defaults to 2048 (RFC 7518 3.3 and 4.2). It accepts values between 1024 and 16384; values outside this range raise `EArgumentOutOfRangeException`. Set it at startup, before validating any tokens. Lower the minimum only when compatibility with a legacy identity provider requires it:

<!-- snippet ver=3.0 kind=body ctx=jwt uses=IAMClient4D.Security.Crypto.Interfaces -->
```delphi
TIAM4DRSAPublicKey.MinModulusBits := 1024; // legacy only: 1024-bit RSA is no longer secure
```

Other members: `Stripped` (value without leading zero bytes), `ModulusSize` (k in bytes).

## JWKS provider

`TIAM4DJWKSProvider`, defined in `IAMClient4D.Security.JWT.JWKS`, implements both `IIAM4DJWKSProvider` and `IIAM4DJWKSKeySelector`. A single provider can manage keys for multiple issuers.

### Key lookup

- **Discovery:** the provider reads `<issuer>/.well-known/openid-configuration`. The document must contain the requested `issuer` (OpenID Connect Discovery 1.0 4.3, ignoring trailing `/` characters) and a `jwks_uri`. The provider caches the `jwks_uri` for each issuer and performs discovery again when the cache TTL expires or a JWKS fetch fails.
- **`SetJWKSUri(AIssuer, AJWKSUri)`:** retrieves keys directly from `AJWKSUri`, bypassing discovery. This is useful for identity providers without discovery support or when their JWKS is available at a different address. An empty `AJWKSUri` restores discovery. The setting is retained by `ClearCache`. An empty issuer raises `EIAM4DSecurityValidationException`.
- **`jwks_uri` scheme:** must be `http://` or `https://`, and `https://` when the issuer is `https://`. This applies to the discovered value and to `SetJWKSUri`; otherwise `EIAM4DSecurityValidationException` (raised as `EIAM4DJWKSUnavailableException` during discovery).
- **Signing keys only:** the provider caches only keys that the signature verifiers can use (`TIAM4DJWKReader.IsUsablePublicKey`: RSA keys with `n` and `e` accepted by `TIAM4DRSAPublicKey.IsValid`, or EC keys on P-256, P-384 or P-521 with `x` and `y`). The `use` field must be absent or equal to `sig`, and `key_ops` must be absent or contain `verify` (RFC 7517 4.2, 4.3). Other keys are ignored, so an incomplete key appearing earlier in the JWKS cannot prevent a subsequent valid key from being found.
- **Selection:** the provider returns the first signing key matching the token's `kid` and, when `GetPublicKeyForAlg` is used, the key type required by `alg`. If the token has no `kid`, the first matching key is returned.
- **Manual keys:** `SetManualKey(AIssuer, AKeyId, AJWK)` stores a copy of the supplied JWK, which takes precedence over fetched keys for that issuer and `kid`. This is useful for tests and static configurations. `GetPublicKeyForAlg` returns manual keys as supplied.

### Cache and refresh

| Behaviour | Default | Setter |
|---|---|---|
| Key cache TTL | 3600 s | `SetCacheTTL(ASeconds)`, >= 0 |
| Maximum number of cached keys across all issuers. The least recently used keys are evicted first. Each key counts once, regardless of whether it is looked up with or without `kid`. An evicted key is restored only at the next refresh of its issuer, subject to the refresh interval. Set the limit high enough to hold the keys of all issuers. | 100 | `SetMaxCachedKeys(ACount)`, >= 1 |
| Minimum interval between two refreshes of one issuer | 30 s | `SetMinRefreshIntervalSeconds(ASeconds)`, >= 0 (0 disables the limit: not recommended) |
| Negative `kid` cache TTL | 60 s | `SetNegativeKidTTLSeconds(ASeconds)`, >= 0 |
| Negative `kid` cache size (expired, then oldest dropped) | 1000 | `SetMaxNegativeKidEntries(ACount)`, >= 1 |

Out-of-range values raise `EIAM4DSecurityValidationException`.

- **Unknown `kid` (key rotation):** an unknown key identifier triggers a JWKS refresh for the issuer, subject to the minimum refresh interval following a successful refresh, or the backoff described below following a failed one. During the interval after a successful refresh, tokens with unknown keys are rejected without further network requests.
- **Single flight:** only one refresh per issuer runs at a time. Concurrent callers either wait for that refresh or use keys already in the cache.
- **Replacement:** a refresh replaces the issuer's entire key set. Once the refresh completes, keys that are no longer published can no longer be used to validate signatures.
- **Stale while revalidate:** when a cached key has passed its TTL, it is returned immediately while a background thread refreshes the JWKS. Only one refresh per issuer runs at a time, subject to the refresh interval after success and the backoff after failure. If the provider is not held through an interface reference, the refresh runs synchronously within the request instead. If the background thread cannot be started, the cached key is still returned and another refresh is attempted after the backoff.
- **Identity provider unavailable:** expired keys remain usable for up to 24 hours beyond their TTL. If no usable key is available, the provider raises `EIAM4DJWKSUnavailableException`.
- **Backoff after a failed refresh:** consecutive failures delay the next attempt for that issuer by 1, 2, 4... seconds, or by the server's `Retry-After` value if it is longer. Both delays are capped at the refresh interval. Setting the interval to 0 allows another attempt on the next request. After a timeout, the provider waits for the full refresh interval, since each refresh can block waiting requests for up to the timeout. A successful refresh resets the backoff sequence. Until the next attempt is due, requests use cached keys (including expired ones) or immediately receive `EIAM4DJWKSUnavailableException`, with the remaining delay in `RetryAfterSeconds`. Background refreshes follow the same rules.

  The provider retains refresh state (last refresh, backoff and discovered JWKS URI) for up to 100 issuers. Beyond this limit, it discards the state of the least recently refreshed issuer that is not currently being refreshed. A subsequent request requiring that issuer's JWKS triggers an immediate refresh, even if its previous interval or backoff would not yet have elapsed.
- **HTTP:** each refresh uses a separate `THTTPClient` created by `TIAM4DHTTPClientFactory`, with redirects disabled. Requests are not serialised. Each request is subject to the response timeout; network errors, 429 responses and transient 5xx responses are retried, but timeouts and certificate errors are not (`GetWithRetry`, at most three attempts). A `Retry-After` of one second or more causes the refresh to fail immediately (`EIAM4DJWKSUnavailableException`) rather than holding up other requests waiting for that issuer's keys. Discovery and JWKS responses exceeding 1 MiB (`IAM4D_METADATA_MAX_RESPONSE_BYTES`) are rejected regardless of status, without retrying, and their downloads are stopped (on macOS, iOS and Android, error responses are read to the end and their bytes discarded). This also raises `EIAM4DJWKSUnavailableException`. The same size limit applies to discovery in the Keycloak client and `TIAM4DUserInfoClient`.

Other members include `ClearCache` (clears keys, the negative cache, discovery results and refresh intervals, but retains manual keys and settings supplied through `SetJWKSUri`), `TryPrefetch(AIssuer)` (populates the cache without raising exceptions), `NegativeKidCacheCount` and `CachedKeyCount` (for diagnostics), and `SetSSLValidationMode(AMode)`.

All public methods are thread-safe. The caches are protected by `TLightweightMREW`.

### Constructors and instances

| Constructor | HTTP configuration | TLS validator |
|---|---|---|
| `Create(AHTTPConfig)` | `AHTTPConfig` | own, in the mode of `AHTTPConfig` |
| `Create(AHTTPConfig, ASSLValidator, AHoldSSLMode = True)` | `AHTTPConfig` | `ASSLValidator`, shared with the caller (its pinned keys apply); its mode is held while the provider lives (see `IIAM4DSSLCertificateValidator`), and `SetSSLValidationMode` changes it only when no other component holds it. `AHoldSSLMode` False: the caller already holds the mode of `ASSLValidator` (the Keycloak client for the provider of its id_token validator), the provider neither sets nor holds it, and `SetSSLValidationMode` changes only the mode of its downloads (with a validator of another implementation, the certificates of these downloads are refused while the validator's mode differs from theirs); a validator in a mode other than the one of `AHTTPConfig` raises `EIAM4DInvalidConfigurationException`. The provider downloads its keys in its own mode (the one of `AHTTPConfig`, or of its last `SetSSLValidationMode`), whatever the current mode of the validator: when the caller changes the mode of the shared validator, the provider does not follow it. `nil`: `EArgumentNilException`. |
| `Create(ASSLValidationMode = svmStrict)` | 10 s connection, 10 s response | own |

- `GetInstance` / `ReleaseInstance`: a process-wide instance created with `Create` (strict, 10 s / 10 s).
- `TIAM4DSharedJWKSProviders` maintains one provider per HTTP configuration (SSL mode and timeouts). Keycloak clients that have neither pinned keys nor a custom validator supplied through `WithSSLValidator` use these shared providers, allowing applications that create a client for each login to reuse previously fetched keys. Members: `Acquire(AHTTPConfig, AIssuer, AJWKSUri)` (returns `nil` when sharing is disabled), `Clear`, `Count` and `Enabled` (defaults to `True`; setting it to `False` releases the shared providers). Clients with pinned keys or a validator supplied through `WithSSLValidator` instead use a dedicated JWKS provider with their own validator. All members are thread-safe.

Keep an `IIAM4DJWKSProvider` reference to any provider you create. The provider is reference-counted, and background refreshes rely on that reference to manage its lifetime.

<!-- snippet ver=3.0 kind=body ctx=jwt,security uses=IAMClient4D.Security.JWT.JWKS -->
```delphi
const
  CIssuer = 'http://localhost:18180/auth/realms/iamclient4d';
var LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(10000, 20000, svmStrict));
var LJWKSRef: IIAM4DJWKSProvider := LJWKS;
// No discovery request: the JWKS address is known
LJWKS.SetJWKSUri(CIssuer, CIssuer + '/protocol/openid-connect/certs');
LJWKS.SetMinRefreshIntervalSeconds(60);
// Validators sharing the provider share its keys
var LApiValidator: IIAM4DJWTValidator := TIAM4DJWTValidator.Create(CIssuer, 'api-server', LJWKSRef, svmStrict);
var LAppValidator: IIAM4DJWTValidator := TIAM4DJWTValidator.Create(CIssuer, 'iam4d-sample-app', LJWKSRef, svmStrict);
```

## Crypto providers

Unit `IAMClient4D.Security.Crypto.Interfaces` (contracts), `IAMClient4D.Security.Crypto.Factory` (selection).

Select the crypto provider at compile time in `src/IAMClient4D.Config.inc`, or define the corresponding symbol in the project settings. Exactly one provider is compiled into the library; the units for the other providers compile as empty stubs.

| Symbol | Derived define | JWT signatures (unit) | Token storage (unit) | Requirements |
|---|---|---|---|---|
| none (default) | `IAM4D_CRYPTO_LOCKBOX3` | LockBox3: `IAMClient4D.Security.Crypto.LockBox3` | AES-256-CBC + HMAC-SHA256: `IAMClient4D.Storage.Crypto.LockBox3` | LockBox3, shipped in `src/Lib/LockBox3` |
| `IAM4D_TMS` | `IAM4D_CRYPTO_TMS` | TMS Cryptography Pack: `IAMClient4D.Security.Crypto.TMS` | AES-256-GCM: `IAMClient4D.Storage.Crypto.TMS` | TMS Cryptography Pack 1.5.1 or later in the search path (commercial license) |
| `IAM4D_TAURUSTLS` | `IAM4D_CRYPTO_TAURUSTLS` | OpenSSL through TaurusTLS: `IAMClient4D.Security.Crypto.TaurusTLS`, `IAMClient4D.Crypto.TaurusTLS.Common` | AES-256-GCM: `IAMClient4D.Storage.Crypto.TaurusTLS` | the TaurusTLS `Source` folder in the search path (Indy of Delphi; tested with TaurusTLS 1.1), OpenSSL 3.0 or later deployed |

Defining both `IAM4D_TMS` and `IAM4D_TAURUSTLS` causes a fatal compilation error. To enable either provider, remove the dot from `{.$DEFINE IAM4D_TMS}` or `{.$DEFINE IAM4D_TAURUSTLS}`, then rebuild the project and its dependencies. TaurusTLS is not bundled with the library: clone it separately or initialise the optional submodule with `git submodule update --init src/Lib/TaurusTLS`.

| Algorithms | LockBox3 | TMS | TaurusTLS |
|---|---|---|---|
| RS256, RS384, RS512 | yes | yes | yes |
| PS256, PS384, PS512 | yes | yes | yes |
| ES256, ES384, ES512 | no | yes | yes |
| `GetProviderName` | `LockBox3` | `TMS Cryptography Pack` | `TaurusTLS (OpenSSL)` |

- All providers accept RSA keys from `MinModulusBits` up to 16384 bits. TMS supports verification with moduli of up to 8192 bits; verification fails for larger keys even if they otherwise meet the key requirements.
- LockBox3 rejects ES* tokens as unsupported (ES* algorithms are excluded from its default allow-list). Calling `ECDSAVerify` raises `EIAM4DCryptoNotSupportedException`.
- TMS supports ECDSA verification only over the original message (`IIAM4DECDSAMessageVerifier`). Calling `ECDSAVerify` with a precomputed digest raises `EIAM4DCryptoNotSupportedException`.
- All three providers support concurrent use. LockBox3 and TMS create their cryptographic objects separately for each call.

`TIAM4DCryptoProviderFactory.CreateProvider(AType = cpDefault)` returns a new instance of the compiled provider. The `cpCustom` value raises `EArgumentException` (it is deprecated and will be removed in 4.0.0; pass the provider instance instead). `GetDefaultProviderName` returns the provider name listed above.

### Custom provider

To use your own crypto provider, implement `IIAM4DCryptoProvider` and pass it to `TUniversalJWTSignatureVerifier.Create(AProvider)` or to a `CreateValidator` overload. Your implementation must support concurrent use, because each validator shares a single verifier and therefore a single crypto provider across threads.

| Method | Contract |
|---|---|
| `RSAVerifyPKCS1(AExpectedEM, ASignature, AModulus, AExponent)` | `ASignature^e mod n` equal to the EMSA-PKCS1-v1_5 encoding `AExpectedEM`. Big-endian values; signature exactly k bytes. |
| `RSAVerifyPSS(AMessage, ASignature, AModulus, AExponent, AHashAlg, ASaltLen)` | RSASSA-PSS over the message (hashed by the provider). |
| `ECDSAVerify(AHash, AR, AS_, AX, AY, ACurve)` | Over the digest of the curve hash (32, 48, 64 bytes); `R`, `S`, `x`, `y` of the full coordinate size. `False` for any other size. Not supported: raise `EIAM4DCryptoNotSupportedException`. |
| `GetSupportedAlgorithms`, `SupportsAlgorithm(AAlg)` | Case-sensitive names. |
| `GetProviderName` | For messages and logs. |

Like the built-in providers, custom implementations must reject keys that fail `TIAM4DRSAPublicKey.IsValid` and signatures whose length is not exactly k bytes. You can also implement `IIAM4DECDSAMessageVerifier.ECDSAVerifyMessage(AMessage, ...)` if your provider needs the signing input rather than its digest.

### TaurusTLS (OpenSSL)

- RS*: raw RSA public operation (`BN_mod_exp`), encoded message compared in constant time. PS* and ES*: `EVP_DigestVerify` over the message; `ECDSAVerify` over a digest: `EVP_PKEY_verify`.
- Public keys imported as DER SubjectPublicKeyInfo (`d2i_PUBKEY`), without the RSA/EC_KEY APIs deprecated in OpenSSL 3.0.
- OpenSSL is loaded when the first provider is created. This operation is thread-safe. If OpenSSL is missing or older than 3.0, the library raises `EIAM4DOpenSSLException` (`ecCryptoProviderUnavailable`). TaurusTLS loads both libcrypto and libssl, so both libraries must be deployed. If the application already uses TaurusTLS for TLS connections, the same libraries are shared.
- Library names searched by TaurusTLS: Win64 `libcrypto-4-x64.dll` then `-3-x64`, Win32 `libcrypto-4.dll` then `-3`, Unix `.so.4` then `.so.3` (and the matching libssl). Other platforms: see the TaurusTLS documentation.

`TIAM4DOpenSSL` (unit `IAMClient4D.Crypto.TaurusTLS.Common`), all members thread-safe:

| Member | Description |
|---|---|
| `LibraryPath` | Folder of libcrypto and libssl. Empty: environment variable `OPENSSL_LIBRARY_PATH`, then the OS search path. Effective only if set before OpenSSL is loaded. |
| `EnsureLoaded` | Loads OpenSSL on the first call and checks the version; once loaded, takes no lock. |
| `VersionNumber`, `VersionText` | `OPENSSL_VERSION_NUMBER` format; `major.minor.patch`. |
| `LastErrorMessage` | Drains the OpenSSL error queue of the calling thread. |
| `EnterCalls`, `TryEnterCalls`, `LeaveCalls`, `CloseCalls`, `SetUnloadHandler` | For the providers of the library: the gate around their OpenSSL calls (see below). |

When TaurusTLS unloads OpenSSL (`GetOpenSSLLoader.Unload` or TaurusTLS unit finalization), the crypto providers stop accepting OpenSSL calls. Before `OPENSSL_cleanup`, a TaurusTLS lifecycle action waits for in-flight calls to finish, for up to three seconds, and releases cached keys. While OpenSSL is unloaded, all operations on `TIAM4DTaurusTLSCryptoProvider` and `TIAM4DTaurusTLSStorageCryptoProvider` raise `EIAM4DOpenSSLException`. When OpenSSL is loaded again, either by TaurusTLS or through `EnsureLoaded` (including calls made by a new provider or `VersionNumber`), the existing providers become usable again.

If a call does not finish within the three-second wait, the gate remains closed for as long as that call is in progress. Cached keys from the unloaded OpenSSL instance are not freed at that point. Instead, they are discarded without calling OpenSSL before a subsequent load reopens the gate. If that call is still running when OpenSSL is reloaded, the gate remains closed. After the call finishes, the first `EnsureLoaded` invocation (including one through a new provider or `VersionNumber`) discards the old keys and reopens the gate. If another unload occurs first, it discards the keys instead. In the meantime, only the outstanding call may still obtain keys from the unloaded OpenSSL instance. Once the provider units begin finalization, the gate remains closed permanently and `EnsureLoaded` raises an exception.

`TIAM4DTaurusTLSCryptoProvider` maintains a public key cache shared by all instances (exposed through class members). It stores parsed keys (`EVP_PKEY`) for PS* and ES* algorithms, indexed by their DER SubjectPublicKeyInfo representation, so a rotated key produces a new entry. RS* algorithms do not parse keys.

| Member | Description |
|---|---|
| `KeyCacheCapacity` | Default 64 (`DEFAULT_KEY_CACHE_CAPACITY`), 0 disables, at most 4096 (`MAX_KEY_CACHE_CAPACITY`); other values `EArgumentOutOfRangeException`. Least recently used dropped first. |
| `KeyCacheStats` | `TIAM4DKeyCacheStats`: `Count`, `Capacity`, `Hits`, `Misses`, `Evictions`. |
| `ClearKeyCache` | Frees the cached keys (counters kept). |

Keys are freed when evicted from the cache, during unit finalization and when TaurusTLS unloads OpenSSL. While OpenSSL is unloaded, `ClearKeyCache` and changes to `KeyCacheCapacity` have no effect.

## TLS certificate validation

Unit `IAMClient4D.Common.Security`.

### Validation modes

`TIAM4DSSLValidationMode`:

| Mode | Certificate accepted when |
|---|---|
| `svmStrict` (default) | the platform accepts it (chain, host name, dates) and, with pinned keys, its key is pinned |
| `svmAllowSelfSigned` | its subject is not empty and the current time is within its validity dates (both in UTC, as `THTTPClient` reports the dates); chain and host name are not checked. With pinned keys, its key must be pinned. Without pins it is insecure: tests only. |

The Keycloak client selects the validation mode through the builder's `WithStrictSSL` and `WithAllowSelfSignedSSL` methods ([Core.md](Core.md)). The following example connects to the HTTPS gateway in the sample environment (`tls` profile), which uses a self-signed certificate:

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('https://localhost:24443/auth', 'iamclient4d', 'iam4d-sample-app')
  .WithAllowSelfSignedSSL // test certificate: chain and host name not checked
  .Build;
```

### When the validator is called

The library installs `OnValidateServerCertificate` on a `THTTPClient` only when certificate validation requires a callback (`TIAM4DHTTPClientSSLHelper.IsCallbackNeeded`): in `svmAllowSelfSigned` mode or when public key pins are configured. In `svmStrict` mode without pins, certificate validation is handled entirely by the platform. Android is an exception: the callback is always installed because Android's `THTTPClient` accepts untrusted CAs and expired certificates when no callback is present, recording the failure in `SecureFailureReasons` but continuing the request. Installing the callback ensures that the platform's validation result is enforced.

### Public key pinning

- Pins are checked in both validation modes on every client request, including discovery, token, UserInfo and logout requests, as well as JWKS downloads for id_token validation. In `svmStrict` mode, the certificate must also pass the platform's validation checks.
- A pin is the SHA-256 hash, represented as 64 hexadecimal characters (case-insensitive), of `TCertificate.PublicKey` as reported by `THTTPClient`: the RSA modulus in uppercase hexadecimal on Windows, Android, macOS and iOS. This is not the SPKI hash defined by RFC 7469, since `THTTPClient` does not expose the DER representation.
- Only RSA public keys can be pinned. Once pins are configured, certificates for which the platform reports no public key (EC) are rejected. On macOS and iOS, only 2048-bit RSA keys are reported. The sample environment's `tls` gateway uses a P-256 EC certificate and therefore cannot be pinned.
- On Linux, libcurl validates certificates without invoking the callback. Consequently, `AddPinnedPublicKeys` raises `ENotSupportedException`, as does `Build` when `WithPinnedPublicKeys` is configured.
- Include a pin for the next certificate's public key before rotating the key, so that existing clients can continue connecting after the rotation.

The following OpenSSL commands compute a pin from the server certificate using the same approach as `tests/TLS`:

```bash
openssl s_client -connect host:443 -servername host </dev/null | openssl x509 > server.pem
openssl x509 -in server.pem -noout -modulus | cut -d= -f2 | tr -d '\r\n' | openssl dgst -sha256
```

In Delphi, `TIAM4DSSLCertificateValidator.CalculatePublicKeyHash(TCertificate.PublicKey)` produces the same value: it removes whitespace, computes the SHA-256 hash of the UTF-8 text and returns the hexadecimal representation. It expects the modulus text reported by `TCertificate.PublicKey`, not a PEM-encoded public key. Hashing a PEM key will not produce a matching pin. When a certificate is rejected, its hash is included in the message passed to `OnCertificateValidation`.

Configure client pins through `WithPinnedPublicKeys` on the builder, or through `AddPinnedPublicKeys` and `ClearPinnedPublicKeys` on `IIAM4DClient`. For the DMVC filter, use `PinnedPublicKeys` or `SSLValidator` in its configuration ([DMVC.md](DMVC.md)).

### IIAM4DSSLCertificateValidator

| Method | Description |
|---|---|
| `SetValidationMode(AMode)`, `GetValidationMode` | Validation mode. Another mode while a component holds it (see below) raises `EIAM4DInvalidConfigurationException`. |
| `AddPinnedPublicKeys(AHashes)` | Adds pins. Empty, not 64 characters or not hex: `EArgumentException`; Linux: `ENotSupportedException`. An empty array is ignored. |
| `ClearPinnedPublicKeys`, `HasPinnedPublicKeys` | |
| `ValidateCertificate(ACertificate, ASystemAccepted): Boolean` | `ASystemAccepted` is the verdict of the platform; `svmStrict` must require it. |

`TIAM4DSSLCertificateValidator` implements the interface and is thread-safe (using a critical section). Its default mode is `svmStrict`. It exposes the class functions `CalculatePublicKeyHash` and `NormalizePublicKeyFormat`. `ValidateCertificateInMode(AMode, ACertificate, ASystemAccepted)` validates a certificate in the specified `AMode` instead of the current mode, using the current pins.

`PinsVersion` tracks changes to the pins (`AddPinnedPublicKeys`, `ClearPinnedPublicKeys`). `PinsVersionOf(AValidator)` obtains the version for any validator: 0 for another implementation without pins, or `IAM4D_PINS_VERSION_UNKNOWN` for another implementation with pins. `ClaimValidationModeOf(AValidator, AMode)` calls `ClaimValidationMode` (described below) for a `TIAM4DSSLCertificateValidator`. For other implementations, it calls `SetValidationMode(AMode)` and returns `nil`, since no claim is held.

A validator passed to `TIAM4DJWKSProvider` or `TIAM4DUserInfoClient` is shared with the caller (for example, a DMVC authenticator passes its `SSLValidator`). The provider or client uses the validation mode specified by its configuration and holds that mode throughout its lifetime. `ClaimValidationMode` returns a claim that holds the mode until its last reference is released; only the holder can release the claim or change the claimed mode through `ChangeClaimedValidationMode`.

If another component requests a different mode on the same validator, it raises `EIAM4DInvalidConfigurationException` instead of changing the mode used by existing components. The same applies to `SetSSLValidationMode` on a JWKS provider and to `SetValidationMode` on the validator while another component holds the mode. Components configured with the same mode can share a validator, as the authenticators in web modules using the same configuration do.

The Keycloak client holds the mode of its configuration on its `SSLValidator`, whether it owns the validator or receives it through `WithSSLValidator`. The mode is held from the first configuration, but not before it or after a failed configuration. Clients created with the same validator and configured in the same mode can therefore share it. Reconfiguring a client with a different mode is rejected while another component holds that validator's mode.

Pins added to a shared validator apply to the next request from every JWKS provider, UserInfo client and Keycloak client using it. Clearing pins in one component clears them for all. HTTP client pools reuse a client only while the validator's `PinsVersion` still matches the version recorded when the client was created, because an existing connection was validated against the pins in effect at that time. When a custom validator has pins, HTTP clients are not reused. A custom implementation of the interface does not have its mode held; only `TIAM4DJWKSProvider.Create` with `AHoldSSLMode` set to False checks that the validator's mode matches the HTTP configuration.

The `OnCertificateValidation` event (`TIAM4DCertificateValidationEvent`: `Sender`, `Certificate`, `Accepted`, `Reason`, `Message`) is raised after the validation decision and is intended for logging and diagnostics. Exceptions raised by the event handler are ignored. The event fires only when the certificate callback is installed, as described above. `Reason` is a `TIAM4DCertificateRejectionReason` with one of the following values: `crrNone`, `crrEmptySubject`, `crrNotYetValid`, `crrExpired`, `crrPublicKeyPinningFailed`, `crrSystemValidationFailed` or `crrUnknown`.

To receive events from the Keycloak client's very first request (the discovery request made by `Build`), create the validator yourself and pass it to the builder using `WithSSLValidator`. The same validator can also be used by a JWKS provider:

<!-- snippet ver=3.0 kind=decl ctx=jwt,security uses=IAMClient4D.Security.JWT.JWKS -->
```delphi
type
  TCertificateLog = class
  public
    procedure CertificateValidated(Sender: TObject; const Certificate: TCertificate;
      Accepted: Boolean; Reason: TIAM4DCertificateRejectionReason; const Message: string);
  end;

procedure TCertificateLog.CertificateValidated(Sender: TObject; const Certificate: TCertificate;
  Accepted: Boolean; Reason: TIAM4DCertificateRejectionReason; const Message: string);
begin
  if not Accepted then
    Writeln('Certificate of ', Certificate.Subject, ' refused: ', Message);
end;

// JWKS provider whose downloads accept only a pinned server key
function CreatePinnedJWKSProvider(const ALog: TCertificateLog): IIAM4DJWKSProvider;
var
  LValidator: TIAM4DSSLCertificateValidator;
  LValidatorRef: IIAM4DSSLCertificateValidator;
begin
  LValidator := TIAM4DSSLCertificateValidator.Create;
  LValidatorRef := LValidator;
  LValidator.OnCertificateValidation := ALog.CertificateValidated;
  // SHA-256 of the modulus of the server certificate (OpenSSL recipe above)
  LValidator.AddPinnedPublicKeys(['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']);
  Result := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Default, LValidatorRef);
end;
```

**Handler threads and locking.** Both `OnCertificateValidation` and `ValidateCertificate` on a custom validator run within the HTTP request, on whichever thread `THTTPClient` uses to validate certificates. On Windows, Linux and Android this is the request thread; on macOS and iOS it is an `NSURLSession` thread, while the request thread waits for validation to finish. Some requests are made while the sending component holds a lock: this includes the Keycloak client's `Configure` (discovery), token refresh, `Logout` and `RevokeTokens`, and discovery in `TIAM4DUserInfoClient`. A handler must therefore avoid the following:

- Calling the component whose request is being validated, or a client sharing the validator. On macOS and iOS, this causes a deadlock because the request thread holds the lock while waiting for the handler. On other platforms, it re-enters the request already in progress.
- Waiting for the main thread (for example, with `TThread.Synchronize`) or for another thread that may call the component.

The handler should log the information or pass it to another thread without waiting for that thread to finish. The library does not detect these unsafe calls.

A custom validator must implement `IIAM4DSSLCertificateValidator` (see section 3.3 of [MIGRATION_3.1.md](../MIGRATION_3.1.md)). Connect it to a `THTTPClient` through `TIAM4DHTTPClientSSLHelper`, or pass it to the Keycloak client through `WithSSLValidator`. `THTTPClient` invokes it only in `svmAllowSelfSigned` mode, when pins are configured (`HasPinnedPublicKeys`), or on Android. In `svmStrict` mode without pins, validation is performed entirely by the platform.

## HTTP client configuration

Unit `IAMClient4D.Core`.

### TIAM4DHTTPClientConfig

This record holds the HTTP client settings. `ConnectionTimeout` limits name resolution and connection establishment. `ResponseTimeout` limits the entire request made by the library, including connecting, sending and receiving the response, and also serves as the send timeout. Both values are in milliseconds. On macOS, iOS and Android, the response timeout limits only the wait for incoming data, so a response that continues to arrive gradually is not interrupted.

| Member | Description |
|---|---|
| `Create(AConnectionTimeout = 30000, AResponseTimeout = 60000, ASSLValidationMode = svmStrict)` | |
| `Default` | 30000, 60000, `svmStrict`. |
| `FromClientConfig(AClientConfig)` | Timeouts and SSL mode of a `TIAM4DClientConfig`. |
| `ConnectionTimeout`, `ResponseTimeout`, `SSLValidationMode` | Read/write. |

### TIAM4DHTTPClientFactory

The factory creates `THTTPClient` instances that the caller is responsible for freeing. Each client uses the configured timeouts, sets `SendTimeout` to `ResponseTimeout`, and identifies itself with the user agent `IAMClient4D/` followed by `IAM4D_VERSION` (`IAMClient4D/3.1.0`). It also sets `HandleRedirects = False`: 3xx responses are returned rather than followed, because a redirect could send credentials to an `http://` URL or another host without the pin check.

| Method | Description |
|---|---|
| `CreateHTTPClient(AConfig)`, `CreateHTTPClient(AClientConfig)`, `CreateHTTPClient` | SSL mode of the configuration (default configuration for the last). `svmAllowSelfSigned` uses a shared validator in that mode, without pins. |
| `CreateHTTPClient(AClientConfig, ASSLHelper)` | Validates with the validator of `ASSLHelper` (its pins included); the caller keeps the helper alive and frees it. |
| `Execute(AClient, AMethod, AURL, ASource, AHeaders, AMaxResponseBytes = 0)` | Executes one request subject to `ResponseTimeout` as an overall deadline. WinHTTP itself applies the timeout per network operation; on Windows, the library cancels the request at the deadline. On macOS, iOS and Android, there is no overall request deadline. Raises `EIAM4DNetworkTimeoutException`, `EIAM4DSSLCertificateException` (certificate rejected) or `EIAM4DNetworkUnreachableException` (other network errors), never a raw `ENetException`. When `AMaxResponseBytes` is greater than 0, a body exceeding that limit raises `EIAM4DResponseTooLargeException` regardless of status and the download is stopped. On macOS, iOS and Android, responses with a status of 300 or higher are read to the end and discarded. |
| `GetWithRetry(AClient, AUrl, AHeaders, AMaxRetries = 3, AMaxResponseBytes = 0, AMaxRetryAfterSeconds = IAM4D_POST_RETRY_AFTER_MAX_SECONDS)` | Makes up to `AMaxRetries` attempts for network errors (with exponential backoff), 429 responses and transient 5xx responses. Retry delays follow the rules of `PostFormUrlEncodedWithRetry`, with `Retry-After` limited to `AMaxRetryAfterSeconds`. Other 4xx responses, timeouts, certificate errors and oversized response bodies are not retried. After the final attempt, or if the retry delay cannot be honoured, the 429/5xx response is returned rather than raised as an exception. |
| `PostFormUrlEncodedWithRetry(AClient, AUrl, AForm, AHeaders, AMaxRetries = 3)` | POST is not idempotent, so requests are retried only after a 429 or 503 response. The retry follows `Retry-After` (decimal seconds), or a backoff if the header is absent. The response is returned immediately if `Retry-After` is not expressed in decimal seconds (for example, an HTTP date or `0x1E`), exceeds `IAM4D_POST_RETRY_AFTER_MAX_SECONDS` (30), or would exceed the remaining `ResponseTimeout` budget measured from the beginning of the call. Network errors, timeouts and other status codes are not retried. After the final attempt, the response is returned rather than raised as an exception. The request body (the one used by `THTTPClient.Post`) is encoded once and zeroed after the last attempt. The caller retains ownership of `AForm`. |
| `EncodeFormBody(AForm)` | Encodes `AForm` as an `application/x-www-form-urlencoded` body using the same byte representation as `THTTPClient.Post`. To avoid leaving copies of the values in freed memory, the lines are read once without copying them and the UTF-8 buffers are zeroed. The caller is responsible for zeroing the returned buffer (`SecureZero`). The client's token, revocation and logout requests use this routine. |
| `TryParseRetryAfter(AValue, out ASeconds)` | `Retry-After` in the delay-seconds form: decimal digits only (spaces around them ignored). |

`TIAM4DHTTPClientSSLHelper` connects an `IIAM4DSSLCertificateValidator` to `THTTPClient.OnValidateServerCertificate`. Its members include `ValidateServerCertificate`, `ValidateServerCertificateStrict`, `ValidateServerCertificateSelfSigned`, `KeepPlatformVerdict`, `IsCallbackNeeded` and `SSLValidator`.

`HandlerFor(AMode)` returns the handler appropriate for a client created in `AMode`: `ValidateServerCertificateSelfSigned` for `svmAllowSelfSigned`, or `ValidateServerCertificateStrict` for `svmStrict`. With a `TIAM4DSSLCertificateValidator`, the handler validates in `AMode` regardless of the validator's current mode, so a subsequent mode change on a shared validator does not affect HTTP clients that have already been created. Other implementations cannot validate in an explicitly specified mode: they validate only if their current mode is `AMode`, otherwise the certificate is rejected. Custom validators must therefore apply `SetValidationMode` and report the current mode through `GetValidationMode`. The library's clients use this helper, and its owner is responsible for freeing it.

`IIAM4DClient.CreateHTTPClient` returns a client with the SSL configuration and pins of the Keycloak client ([Core.md](Core.md)).

### TLS versions and cipher suites

TLS versions and cipher suites are determined by the platform. The library does not set a minimum TLS version or configure cipher suites, so it does not reject a server on the basis of its TLS version if the operating system accepts it. All library requests (discovery, token, JWKS, UserInfo, logout, revocation and Admin API), including those made through `TIAM4DAuthorizedHTTPClient`, use `THTTPClient` and therefore the platform's TLS stack. To enforce TLS 1.2 or later for all these requests, configure the TLS stack at system level. The selected crypto provider (`IAM4D_TAURUSTLS`, `IAM4D_TMS`) is not involved in TLS connections.

For its internal requests, the library leaves `THTTPClient.SecureProtocols` empty, allowing the system to select the protocol versions. There is no library option to change this setting. If you configure a `THTTPClient` yourself, such as one returned by `IIAM4DClient.CreateHTTPClient` or exposed through `TIAM4DAuthorizedHTTPClient.HTTPClient`, the Delphi 13 RTL handles the setting as follows:

| Platform | TLS stack | `SecureProtocols` |
|---|---|---|
| Windows | WinHTTP (Schannel) | Sets the versions of the WinHTTP session. If WinHTTP refuses the set (a Windows without TLS 1.3 in WinHTTP), the RTL sets it again without TLS 1.3 and does not check the result. |
| Linux | libcurl | Ignored: libcurl and its TLS library choose the versions. |
| macOS, iOS | `NSURLSession` | The lowest and the highest version of the set become minimum and maximum: a version left out between them is enabled all the same. |
| Android | `HttpsURLConnection` | No effect: the RTL sets the versions on an `SSLEngine` that the connection does not use. |

## Plain HTTP rules

The library considers a URL to be plain HTTP to a non-loopback host if its scheme is `http` and its host is neither `localhost`, an IPv4 literal in `127.0.0.0/8`, nor `::1` (`TIAM4DClientConfig.IsInsecureHTTPURL`). URLs that cannot be parsed are treated as non-loopback. A hostname such as `127.0.0.1.example.com` does not qualify as loopback. An `http` URL that does not begin with `http://` is also treated as non-loopback: the RTL interprets backslashes as slashes and sends `http:\\host` over plain HTTP.

Where only HTTP(S) URLs are permitted, the URL must begin with `http://` or `https://` and contain a host (`TIAM4DClientConfig.IsWellFormedHTTPURL`). This applies to the Keycloak client and Admin API `BaseURL`, the issuer and UserInfo endpoint of `TIAM4DUserInfoClient`, discovery document endpoints and the post-logout redirect URI. Invalid URLs raise `EIAM4DInvalidConfigurationException`, identifying the offending value, even when `AllowInsecureHTTP` is enabled.

| Where | Rule | Override |
|---|---|---|
| Keycloak client `BaseURL` and external callback URL | Plain HTTP to a non-loopback host: `EIAM4DInvalidConfigurationException` at `Build` / configuration | `WithAllowInsecureHTTP` (builder), `TIAM4DClientConfig.WithAllowInsecureHTTP` |
| `GenerateLogoutURL` post-logout redirect URI | HTTP(S) only; plain HTTP to a non-loopback host refused | same `AllowInsecureHTTP` |
| Discovery document of an `https` realm | Any `http` endpoint (authorization, token, userinfo, end session, revocation, JWKS): `EIAM4DInvalidConfigurationException` | none |
| Discovery document of an `http` realm | Without the opt-in, plain HTTP to a non-loopback host refused, also for a realm on the loopback and for a document cached by a client with the opt-in | `AllowInsecureHTTP` of the client |
| App redirect (`WithAppRedirect`) | Private-use scheme only; `http` and `https` refused (`EArgumentException`) | none |
| JWKS provider | `jwks_uri` must be HTTP(S), and HTTPS for an HTTPS issuer | none |
| `TIAM4DUserInfoClient`, DMVC `User.UserInfoEndpoint` | A UserInfo endpoint given explicitly must not be plain HTTP to a non-loopback host, unless the issuer is too (an empty issuer counts as `https`); otherwise `EIAM4DInvalidConfigurationException` at creation, a startup error in DMVC. A discovered endpoint must be `https` when the issuer is `https`, and must not be plain HTTP to another host when the issuer is on the loopback | `AAllowInsecureHTTP` of the constructors, `User.AllowInsecureHTTP` (not for the discovered endpoint of an `https` issuer) |
| `TIAM4DAuthorizedHTTPClient` | Bearer not sent over plain HTTP to a non-loopback host (`EIAM4DInvalidConfigurationException`); a URL that is not HTTP(S): `EArgumentException`; redirects never followed | `AllowInsecureHTTP` property |
| Admin API base URL ([AdminAPI.md](AdminAPI.md#construction)) | Plain HTTP to a non-loopback host: `EIAM4DInvalidConfigurationException` at creation | `AAllowInsecureHTTP` of the constructors; with `Create(AClient, ...)`, also the `AllowInsecureHTTP` of the `TIAM4DKeycloakClient` for the hosts of its `BaseURL` and issuer |

`AllowInsecureHTTP` defaults to `False` throughout the library. Enabling it allows authorization codes, tokens, passwords and client secrets to travel in clear text. Use it only in test environments (for example, when a phone connects to a Keycloak instance on the local network), never in production.

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
// Keycloak on the LAN, reached from a test device
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://192.168.1.10:18180/auth', 'iamclient4d', 'iam4d-sample-app')
  .WithAllowInsecureHTTP // test environments only
  .Build;
```

When used independently of the client, the validator and JWKS provider enforce only the `jwks_uri` rule described above: an `http://` issuer is accepted on any host.

## Tests

| Folder | Covers |
|---|---|
| [tests/JWT](../../tests/JWT/README.md) | Validator and JWKS provider against a fake identity provider: `alg`, issuer isolation, unknown `kid` storms, refresh interval, negative cache, stale keys, signing keys only, discovery issuer, `SetJWKSUri`, token cache, parallel `jti` replay. |
| [tests/Crypto](../../tests/Crypto/README.md) | Each crypto provider against RFC 7515/7520 and OpenSSL JWS vectors, AES-256-GCM vectors, AES token storage. |
| [tests/TLS](../../tests/TLS/README.md) | Validation modes and pinning over real TLS handshakes (Windows, Linux). |
