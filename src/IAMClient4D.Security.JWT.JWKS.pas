{
  ---------------------------------------------------------------------------
  Unit Name  : IAMClient4D.Security.JWT.JWKS.pas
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

unit IAMClient4D.Security.JWT.JWKS;

interface

uses
  System.SysUtils,
  System.Classes,
  System.JSON,
  System.Generics.Collections,
  System.SyncObjs,
  System.Net.HttpClient,
  System.Net.URLClient,
  IAMClient4D.Security.Core,
  IAMClient4D.Common.Security,
  IAMClient4D.Common.JSONUtils,
  IAMClient4D.Core,
  IAMClient4D.Exceptions;

type
  /// <summary>
  /// The keys of an issuer cannot be obtained: OIDC discovery or JWKS endpoint unreachable,
  /// failing or invalid. Not a token error: a server answers 503, not 401.
  /// </summary>
  EIAM4DJWKSUnavailableException = class(EIAM4DSecurityValidationException)
  private
    FRetryAfterSeconds: Integer;
  protected
    constructor CreateCopy(ASource: EIAM4DException); override;
  public
    constructor Create(const AMessage: string; ARetryAfterSeconds: Integer = 0);
    /// <summary>
    /// Seconds before the provider contacts the identity provider again (0: at the next request,
    /// or unknown).
    /// </summary>
    property RetryAfterSeconds: Integer read FRetryAfterSeconds;
  end;

  /// <summary>
  /// Enterprise-grade JWKS provider with automatic discovery, caching, and DoS protection.
  /// </summary>
  /// <remarks>
  /// Fetches public keys from OIDC providers via well-known discovery.
  /// Pattern: Singleton with GetInstance/ReleaseInstance (also supports direct instantiation).
  /// Discovery: Auto-discovers JWKS URI from issuer/.well-known/openid-configuration; the document must
  /// carry the requested issuer (OIDC Discovery 1.0 4.3, trailing "/" ignored). SetJWKSUri skips discovery.
  /// Keys: only RSA/EC keys usable for signatures ("use" absent or "sig", "key_ops" absent or with "verify")
  /// that a verifier can use (TIAM4DJWKReader.IsUsablePublicKey): an incomplete or weak key is skipped.
  /// Errors: failures to reach the identity provider raise EIAM4DJWKSUnavailableException.
  /// HTTP: one THTTPClient shared by all issuers. It does not serialize requests (a slow issuer does not
  /// delay the others) and refreshes are rare (one per issuer at a time, at most one per interval).
  /// Each discovery or JWKS request ends within the ResponseTimeout of the HTTP configuration; a timeout
  /// is not retried (TIAM4DHTTPClientFactory.GetWithRetry). A 429 or 5xx with a Retry-After of one
  /// second or more is not waited for: the refresh fails at once instead of holding the requests
  /// that wait for it.
  /// Failed refresh: the next one comes after 1, 2, 4... seconds (consecutive failures of the issuer),
  /// or after the Retry-After of the server when longer; the refresh interval caps both (a longer
  /// Retry-After is cut to it); after a timeout, the interval (each refresh holds the requests waiting
  /// for it up to the timeout). Meanwhile the cached keys, even expired, are served; without one
  /// EIAM4DJWKSUnavailableException tells the seconds left (RetryAfterSeconds). A success resets the
  /// sequence.
  /// Cache: Thread-safe caching with configurable TTL (default 3600 seconds), at most MaxCachedKeys
  /// keys of all the issuers together (default 100, least recently used dropped first).
  /// Clock: TTL, refresh interval, LRU and negative cache are measured on a monotonic clock
  /// (TIAM4DPlatformUtils.MonotonicMilliseconds): a change of the system time does not shorten or
  /// lengthen them.
  /// Responses: a discovery or JWKS response over 1 MiB, whatever its status, is refused, its download
  /// stopped (an error response to the end on macOS, iOS and Android, the bytes dropped) and not retried.
  /// Negative cache: Prevents repeated fetches for non-existent kids (default 60 seconds, at most 1000 entries).
  /// Key rotation: an unknown kid refreshes the JWKS of its issuer, at most once per refresh interval (default 30 seconds).
  /// Single flight: one refresh per issuer at a time; the other callers wait for it or use the keys already cached.
  /// Discovery: the jwks_uri of each issuer is cached (rediscovered after the cache TTL or a failed JWKS fetch).
  /// Stale keys: when the JWKS cannot be refreshed, expired keys stay usable up to 24 hours past the cache TTL.
  /// Stale while revalidate: a cached key past its TTL is returned at once and the JWKS of its issuer is
  /// refreshed on a background thread (one per issuer, at most once per refresh interval): the request does
  /// not wait for the identity provider. The new set replaces the old one, so a kid no longer published
  /// stops validating as soon as the refresh ends. A provider not held through an interface refreshes
  /// in the request instead (the thread keeps a reference to it).
  /// Manual keys: Supports static key configuration for testing (overrides discovery).
  /// Thread-safety: All public methods are thread-safe with TLightweightMREW (Multiple Reader Exclusive Writer).
  /// SSL validation: Configurable modes (strict/self-signed/disabled).
  /// Memory: Returns cloned TJSONObject - caller must free.
  /// </remarks>
  TIAM4DJWKSProvider = class(TInterfacedObject, IIAM4DJWKSProvider, IIAM4DJWKSKeySelector)
  private
    type
      /// <summary>
      /// Cached JWK with LRU tracking: one object per key of a JWKS, whatever the lookups
      /// that reach it (kid, kid and key family, and the same two without kid).
      /// </summary>
      TCachedKey = class
      public
        Key: TJSONObject;
        Issuer: string;
        // Entries of FKeyCache that point to this key
        Lookups: TArray<string>;
        // Monotonic milliseconds (NowMs)
        FetchedAt: Int64;
        LastUsedAt: Int64;
        destructor Destroy; override;
      end;

      /// <summary>
      /// Discovery result and JWKS refresh state of an issuer.
      /// </summary>
      TIssuerState = record
        JWKSUri: string;
        // Monotonic milliseconds (NowMs), meaningful when Discovered / Refreshed
        DiscoveredAt: Int64;
        LastRefreshAt: Int64;
        Discovered: Boolean;
        Refreshed: Boolean;
        LastError: string;
        RefreshInProgress: Boolean;
        // Consecutive failed refreshes (0 after a success); with Failures > 0 the next refresh
        // starts at RetryAt (NowMs) or later
        Failures: Integer;
        RetryAt: Int64;
      end;
    const
      DEFAULT_MAX_CACHED_KEYS = 100; 
      DEFAULT_MIN_REFRESH_INTERVAL_SECONDS = 30;
      DEFAULT_MAX_NEGATIVE_KID_ENTRIES = 1000;
      MAX_ISSUER_STATES = 100;
      MAX_STALE_KEY_SECONDS = 86400;
      // A discovery document or a JWKS is a few KB: longest response body, any status
      // (TIAM4DHTTPClientFactory.GetWithRetry, EIAM4DResponseTooLargeException not retried)
      MAX_RESPONSE_BYTES = IAM4D_METADATA_MAX_RESPONSE_BYTES;
      // A refresh is waited for by the requests of its issuer: a Retry-After is never waited for,
      // the refresh fails at once (EIAM4DJWKSUnavailableException) and delays the next one (FailRefresh)
      MAX_RETRY_AFTER_SECONDS = 0;
      // Backoff 2^(Failures - 1) seconds: Failures stops here (2^30, above any refresh interval)
      MAX_BACKOFF_FAILURES = 31;
      // Retry-After given to a timeout: an identity provider that does not answer holds the requests
      // waiting for each refresh up to the timeout, so it is not asked again before the refresh interval
      TIMEOUT_RETRY_AFTER_SECONDS = MaxInt;
  private
    class var FInstance: IIAM4DJWKSProvider;
    class var FInstanceLock: TCriticalSection;

  private
    // The cached keys (owned), in the order they were stored: FMaxCachedKeys limits these
    FKeys: TObjectList<TCachedKey>;
    // Lookup (issuer and kid, see MakeKeyLookup) to a key of FKeys: up to four per key
    FKeyCache: TDictionary<string, TCachedKey>;
    FMaxCachedKeys: Integer;
    FManualKeys: TDictionary<string, TJSONObject>;
    FCacheLock: TLightweightMREW;
    FCacheTTL: Integer;
    FSSLValidator: IIAM4DSSLCertificateValidator;
    // Certificate callbacks of the refresh clients, in the mode each client was created for
    FSSLHelper: TIAM4DHTTPClientSSLHelper;
    // Claim on the mode of FSSLValidator (TIAM4DSSLCertificateValidator.ClaimValidationModeOf); nil: not held
    FSSLModeClaim: IInterface;
    // AHoldSSLMode of the constructor: False, the mode of the validator is the caller's
    FHoldSSLMode: Boolean;
    // The SSL mode of the refreshes: the one of the configuration, changed only by
    // SetSSLValidationMode (under FSSLModeLock). Not the current mode of FSSLValidator: an owner
    // sharing it (the Keycloak client) changes it for a new configuration, served by another provider
    FSSLMode: TIAM4DSSLValidationMode;
    // SetSSLValidationMode: one change at a time. Not FCacheLock: a validator of the caller
    // may call back into the provider (ClearCache) from SetValidationMode
    FSSLModeLock: TCriticalSection;
    FHTTPConfig: TIAM4DHTTPClientConfig;
    // Lookup to the NowMs it was not found
    FNegativeKidCache: TDictionary<string, Int64>;
    FNegativeTtlSec: Integer;
    FMaxNegativeKidEntries: Integer;
    // Guarded by TMonitor on FRefreshSync (lock order: FRefreshSync, then FCacheLock)
    FIssuerStates: TDictionary<string, TIssuerState>;
    FStaticJWKSUris: TDictionary<string, string>;
    FRefreshSync: TObject;
    FMinRefreshIntervalSec: Integer;

    procedure DoInit(const AHTTPConfig: TIAM4DHTTPClientConfig; const ASSLValidator: IIAM4DSSLCertificateValidator;
      AHoldSSLMode: Boolean = True);
    /// <summary>
    /// HTTP client of one refresh (discovery and keys; the caller frees it). Its certificate
    /// callback follows the current mode and pins of FSSLValidator, which the caller may change
    /// after the provider was created (pins added to a shared validator): decided per refresh, never
    /// changed while a request runs. The callback of the factory, whose validator knows no pins, is
    /// always replaced
    /// </summary>
    function NewFetchClient: THTTPClient;
    function MakeNegKey(const AIssuer, AKeyId: string): string;
    function IsKidNegCached(const AIssuer, AKeyId: string): Boolean;
    procedure PutKidNegCache(const AIssuer, AKeyId: string);
    procedure PruneNegativeKidCache(ANow: Int64; AMaxEntries: Integer);
    // A response over MAX_RESPONSE_BYTES, whatever its status, raises EIAM4DJWKSUnavailableException
    function DiscoverJWKSUri(const AClient: THTTPClient; const AIssuer: string): string;
    function FetchJWKS(const AClient: THTTPClient; const AJWKSUri: string): TJSONObject;
    /// <summary>First signing key with AKeyId ('' = any) and, when AFamily is set, of that family</summary>
    function FindKeyInJWKS(const AJWKS: TJSONObject; const AKeyId: string; const AFamily: string = ''): TJSONObject;
    function IsSigningKey(const AKey: TJSONObject): Boolean;
    /// <summary>Key family of an algorithm: 'RSA', 'EC:P-256', 'EC:P-384', 'EC:P-521'; '' if unknown</summary>
    class function KeyFamilyOfAlg(const AAlg: string): string; static;
    /// <summary>Key family of a JWK: 'RSA' or 'EC:' + crv</summary>
    class function KeyFamilyOfKey(const AKey: TJSONObject): string; static;
    /// <summary>Cache id of a kid restricted to a family: kid + #1 + family (#1 is not in a kid)</summary>
    class function KeyLookupId(const AKeyId, AFamily: string): string; static;
    /// <summary>The kid of a lookup id, as shown in messages</summary>
    class function DisplayKeyId(const ALookupId: string): string; static;
    function GetPublicKeyFor(const AIssuer, AKeyId, AFamily: string): TJSONObject;
    function GetManualKeyLookup(const AIssuer, AKeyId: string): string;
    function NormalizeIssuer(const AIssuer: string): string;
    /// <summary>
    /// Raises when the JWKS URI is not HTTP(S), or is plain HTTP for an HTTPS issuer: the
    /// verification keys are not downloaded in clear text.
    /// </summary>
    class procedure CheckJWKSUriScheme(const AIssuer, AJWKSUri: string); static;
    /// <summary>
    /// Monotonic milliseconds of the internal intervals (TTL, refresh interval, LRU, negative cache):
    /// a change of the system time does not move them. Token times stay on UTC (the validator)
    /// </summary>
    class function NowMs: Int64; static;


    function MakeKeyLookup(const AIssuer, AKid: string): string;
    function TryGetFromManualKeys(const AIssuer, AKeyId: string; out AKey: TJSONObject): Boolean;
    function TryGetKeyFromCache(const AIssuer, AKeyId: string; AAllowStale: Boolean; out AKey: TJSONObject): Boolean;
    /// <summary>
    /// Stores a copy of AKey under the lookups of ALookups not taken once the limit is made room
    /// for (write lock held)
    /// </summary>
    procedure PutKeyInCache(const AIssuer: string; const ALookups: TArray<string>; AKey: TJSONObject);
    /// <summary>Drops a key with all its lookups (write lock held)</summary>
    procedure RemoveCachedKey(AKey: TCachedKey);
    procedure StoreIssuerKeys(const AIssuer: string; const AJWKS: TJSONObject);
    /// <summary>
    /// Drops the least recently used key. Its lookups without kid move to the first key of the same
    /// issuer (and family) still cached, as a refresh would assign them (write lock held)
    /// </summary>
    procedure EvictLRUKey;
    function IsKeyUsable(AEntry: TCachedKey; AAllowStale: Boolean): Boolean;

    function BeginRefresh(const AIssuer, AKeyId: string; out AKey: TJSONObject; out AJWKSUri: string): Boolean;
    /// <summary>Ends a refresh that stored the keys of AIssuer</summary>
    procedure EndRefresh(const AIssuer, AJWKSUri: string; ADiscovered: Boolean);
    /// <summary>
    /// Ends a failed refresh: the next one not before the returned seconds, 2^(failures - 1) and
    /// AServerRetryAfter at least, the refresh interval at most
    /// </summary>
    function FailRefresh(const AIssuer, AError: string; AServerRetryAfter: Integer): Integer;
    /// <summary>
    /// Retry-After of the server carried by an exception of DiscoverJWKSUri or FetchJWKS (0: none),
    /// before FailRefresh sets the seconds to the next attempt
    /// </summary>
    class function ServerRetryAfterOf(AError: Exception): Integer; static;
    /// <summary>Decimal seconds of the Retry-After of AResponse, 0 when absent or another form</summary>
    class function RetryAfterOf(const AResponse: IHTTPResponse): Integer; static;
    /// <summary>TIMEOUT_RETRY_AFTER_SECONDS for a timeout, 0 for any other error</summary>
    class function TimeoutRetryAfterOf(AError: Exception): Integer; static;
    /// <summary>
    /// RefreshKeys and EndRefresh (FailRefresh) on a thread. False when the provider has no interface reference:
    /// the caller refreshes. True: the caller serves the stale key; a thread that cannot start
    /// ends the refresh with its error, without raising.
    /// </summary>
    function StartBackgroundRefresh(const AIssuer, AKeyId, AFamily, AJWKSUri: string): Boolean;
    function RefreshKeys(const AIssuer, AKeyId, AFamily: string; var AJWKSUri: string;
      out ADiscovered: Boolean): TJSONObject;
  public
    /// <summary>
    /// Returns singleton instance (thread-safe lazy initialization).
    /// </summary>
    class function GetInstance: IIAM4DJWKSProvider;

    /// <summary>
    /// Releases singleton instance.
    /// </summary>
    class procedure ReleaseInstance;

    /// <summary>
    /// Creates JWKS provider with HTTP configuration.
    /// </summary>
    constructor Create(const AHTTPConfig: TIAM4DHTTPClientConfig); overload;

    /// <summary>
    /// Creates JWKS provider checking certificates with ASSLValidator (its pinned keys included),
    /// shared with the owner. Its mode is set to the one of AHTTPConfig and held while the provider
    /// lives (TIAM4DSSLCertificateValidator.ClaimValidationMode). AHoldSSLMode False: the caller
    /// already holds the mode of ASSLValidator, the one of AHTTPConfig; the provider neither sets
    /// nor holds it
    /// </summary>
    /// <exception cref="EIAM4DInvalidConfigurationException">ASSLValidator held by another component
    /// in another SSLValidationMode; with AHoldSSLMode False, ASSLValidator in a mode other than the
    /// one of AHTTPConfig</exception>
    constructor Create(const AHTTPConfig: TIAM4DHTTPClientConfig;
      const ASSLValidator: IIAM4DSSLCertificateValidator; AHoldSSLMode: Boolean = True); overload;

    /// <summary>
    /// Creates JWKS provider with SSL validation mode (uses default timeouts).
    /// </summary>
    constructor Create(const ASSLValidationMode: TIAM4DSSLValidationMode = svmStrict); overload;

    /// <summary>
    /// Destroys provider and clears all caches.
    /// </summary>
    destructor Destroy; override;

    /// <summary>
    /// Retrieves public key via OIDC discovery (returns cloned JWK - CALLER MUST FREE).
    /// </summary>
    /// <remarks>
    /// OWNERSHIP CONTRACT:
    ///   - Returns COPY (Clone) of cached key - caller owns and MUST free the returned object.
    ///   - Implementation guarantees: Always returns new TJSONObject instance, never cache reference.
    /// Features:
    ///   - Negative cache: Blocks repeated requests for non-existent kids (DoS protection)
    ///   - Key rotation: an unknown kid refreshes the JWKS, at most once per refresh interval per issuer
    ///   - Single flight: concurrent callers share one refresh per issuer
    ///   - Thread-safe: Read locks for cache access, write locks only for updates
    ///   - Optimized locking: Uses TLightweightMREW for concurrent reads
    /// AIssuer is used for discovery as is: pass only configured, trusted issuers.
    /// </remarks>
    /// <exception cref="EIAM4DJWKSUnavailableException">
    /// Discovery or JWKS fetch failed and no cached key can be used.
    /// </exception>
    /// <exception cref="EIAM4DSecurityValidationException">
    /// Key not found in the JWKS of the issuer.
    /// </exception>
    function GetPublicKey(const AIssuer, AKeyId: string): TJSONObject;

    /// <summary>
    /// GetPublicKey restricted to the keys whose type fits AAlg (IIAM4DJWKSKeySelector): with
    /// keys of different types under one kid, each token gets the one of its algorithm.
    /// Manual keys (SetManualKey) are returned as they are.
    /// </summary>
    function GetPublicKeyForAlg(const AIssuer, AKeyId, AAlg: string): TJSONObject;

    /// <summary>
    /// Sets manual public key for testing (overrides discovery for issuer/kid pair).
    /// </summary>
    /// <remarks>
    /// OWNERSHIP CONTRACT:
    ///   - Takes COPY of input key - caller retains ownership and can free APublicKeyJWK after call.
    ///   - Implementation guarantees: Clones input before storing internally.
    /// </remarks>
    /// <param name="AIssuer">Issuer URL (normalized automatically)</param>
    /// <param name="AKeyId">Key ID</param>
    /// <param name="APublicKeyJWK">Public key in JWK format (will be cloned)</param>
    procedure SetManualKey(const AIssuer, AKeyId: string; const APublicKeyJWK: TJSONObject);

    /// <summary>
    /// Fetches the keys of AIssuer from AJWKSUri, without OIDC discovery (empty AJWKSUri: discovery again).
    /// </summary>
    /// <remarks>
    /// For identity providers without discovery, or a JWKS endpoint reachable at another address.
    /// Kept by ClearCache.
    /// </remarks>
    procedure SetJWKSUri(const AIssuer, AJWKSUri: string);

    /// <summary>
    /// Clears all cached JWKS entries (manual keys and SetJWKSUri unaffected).
    /// </summary>
    procedure ClearCache;

    /// <summary>
    /// Sets cache time-to-live in seconds (must be >= 0).
    /// </summary>
    procedure SetCacheTTL(ASeconds: Integer);

    /// <summary>
    /// Sets SSL validation mode for JWKS and discovery endpoints. Created with AHoldSSLMode False,
    /// the validator of the caller keeps its mode: a TIAM4DSSLCertificateValidator checks the next
    /// downloads in AMode, another validator refuses their certificates while its mode is not AMode
    /// </summary>
    /// <exception cref="EIAM4DInvalidConfigurationException">Another mode while the certificate
    /// validator is held by another component too</exception>
    procedure SetSSLValidationMode(AMode: TIAM4DSSLValidationMode);

    /// <summary>
    /// Best-effort JWKS prefetch for an issuer (fills the cache, never raises).
    /// </summary>
    procedure TryPrefetch(const AIssuer: string);

    /// <summary>
    /// Sets negative-cache TTL (seconds) for missing kid lookups (default 60).
    /// </summary>
    procedure SetNegativeKidTTLSeconds(ASeconds: Integer);

    /// <summary>
    /// Sets maximum number of negative-cache entries (default 1000). When exceeded, expired and then oldest entries are dropped.
    /// </summary>
    procedure SetMaxNegativeKidEntries(ACount: Integer);

    /// <summary>
    /// Sets the minimum interval between two JWKS refreshes of the same issuer (default 30 seconds).
    /// </summary>
    /// <remarks>
    /// Within the interval after a successful refresh an unknown kid is rejected without network requests.
    /// A failed refresh is retried after 1, 2, 4... seconds, or after the Retry-After of the server when
    /// longer; the interval caps both. 0 disables the limit (every unknown kid reaches the identity
    /// provider, a failed refresh is retried at the next request): not recommended.
    /// </remarks>
    procedure SetMinRefreshIntervalSeconds(ASeconds: Integer);

    /// <summary>
    /// Sets the maximum number of cached keys, of all the issuers together (default 100). A key
    /// counts once, whatever the lookups it answers (with and without kid). When exceeded, the
    /// least recently used key is dropped.
    /// </summary>
    /// <remarks>
    /// A dropped key comes back with the next JWKS refresh of its issuer, not before the refresh
    /// interval: meanwhile its tokens are refused. Tokens without kid it verified go to the first key
    /// of its issuer (of their key type) still cached, the one a refresh would choose among them; with
    /// none they are refused too. Keep the limit above the keys of all the issuers.
    /// </remarks>
    procedure SetMaxCachedKeys(ACount: Integer);

    /// <summary>
    /// Returns the number of cached keys (diagnostics).
    /// </summary>
    function CachedKeyCount: Integer;

    /// <summary>
    /// Returns the number of negative-cache entries (diagnostics).
    /// </summary>
    function NegativeKidCacheCount: Integer;
  end;

  /// <summary>
  /// Process-wide JWKS providers, one per HTTP configuration (SSL validation mode and timeouts),
  /// shared by the clients without pinned public keys.
  /// </summary>
  /// <remarks>
  /// A host creating a client per login (uniGUI session, DLL, web request) reuses the keys already
  /// fetched for the realm instead of downloading the JWKS again at the first id_token of each client.
  /// Key rotation, refresh and single flight work as for one provider (TIAM4DJWKSProvider handles
  /// several issuers). A client with pinned public keys uses a provider of its own, with its validator.
  /// Enabled by default; Clear drops the providers (the clients keep the ones they hold). Thread-safe.
  /// After the finalization of the unit it is disabled: Acquire returns nil, Count 0.
  /// </remarks>
  TIAM4DSharedJWKSProviders = class sealed
  private
    class var FLock: TCriticalSection;
    class var FItems: TDictionary<string, IIAM4DJWKSProvider>;
    class var FEnabled: Boolean;
    class function GetEnabled: Boolean; static;
    class procedure SetEnabled(const AValue: Boolean); static;
    class procedure Initialize; static;
    class procedure Finalize; static;
    class function TakeItems: TArray<IIAM4DJWKSProvider>; static;
  public
    /// <summary>Key of an HTTP configuration: SSL validation mode and timeouts</summary>
    class function KeyOf(const AHTTPConfig: TIAM4DHTTPClientConfig): string; static;

    /// <summary>
    /// The provider shared by the clients with AHTTPConfig (created at first use), with the jwks_uri
    /// of AIssuer set to AJWKSUri when not empty; nil when disabled.
    /// </summary>
    class function Acquire(const AHTTPConfig: TIAM4DHTTPClientConfig; const AIssuer, AJWKSUri: string): IIAM4DJWKSProvider; static;

    /// <summary>Drops every shared provider</summary>
    class procedure Clear; static;

    /// <summary>Shared providers (diagnostics)</summary>
    class function Count: Integer; static;

    /// <summary>False: every client creates a provider of its own (shared providers dropped)</summary>
    class property Enabled: Boolean read GetEnabled write SetEnabled;
  end;

implementation

uses
  System.Math,
  Async.Core,
  IAMClient4D.Common.Constants,
  IAMClient4D.Common.PlatformUtils,
  IAMClient4D.Common.UnitGate;

var
  // Gate of the singleton (FInstance, FInstanceLock) and of the shared providers (FLock, FItems,
  // FEnabled): open from the initialization to the finalization
  GGate: TIAM4DUnitGate;

{ EIAM4DJWKSUnavailableException }

constructor EIAM4DJWKSUnavailableException.Create(const AMessage: string; ARetryAfterSeconds: Integer);
begin
  inherited Create(AMessage, ecDiscoveryFailed);
  FRetryAfterSeconds := ARetryAfterSeconds;
end;

constructor EIAM4DJWKSUnavailableException.CreateCopy(ASource: EIAM4DException);
begin
  inherited;
  if ASource is EIAM4DJWKSUnavailableException then
    FRetryAfterSeconds := EIAM4DJWKSUnavailableException(ASource).FRetryAfterSeconds;
end;

{ TIAM4DJWKSProvider }

class function TIAM4DJWKSProvider.GetInstance: IIAM4DJWKSProvider;
begin
  if not GGate.Enter then
    raise EIAM4DSecurityValidationException.Create(
      'JWKS singleton not available: the unit is not initialized or is finalized.');
  try
    FInstanceLock.Enter;
    try
      if not Assigned(FInstance) then
        FInstance := TIAM4DJWKSProvider.Create;
      Result := FInstance;
    finally
      FInstanceLock.Leave;
    end;
  finally
    GGate.Leave;
  end;
end;

class procedure TIAM4DJWKSProvider.ReleaseInstance;
var
  LReleased: IIAM4DJWKSProvider; // released after the gate
begin
  // After the finalization: released already
  if not GGate.Enter then
    Exit;
  try
    FInstanceLock.Enter;
    try
      LReleased := FInstance;
      FInstance := nil;
    finally
      FInstanceLock.Leave;
    end;
  finally
    GGate.Leave;
  end;
end;

procedure TIAM4DJWKSProvider.DoInit(const AHTTPConfig: TIAM4DHTTPClientConfig;
  const ASSLValidator: IIAM4DSSLCertificateValidator; AHoldSSLMode: Boolean);
begin
  FKeys := TObjectList<TCachedKey>.Create(True);
  FKeyCache := TDictionary<string, TCachedKey>.Create;
  FMaxCachedKeys := DEFAULT_MAX_CACHED_KEYS;
  FManualKeys := TDictionary<string, TJSONObject>.Create;
  FNegativeKidCache := TDictionary<string, Int64>.Create;
  FNegativeTtlSec := 60;
  FMaxNegativeKidEntries := DEFAULT_MAX_NEGATIVE_KID_ENTRIES;
  FIssuerStates := TDictionary<string, TIssuerState>.Create;
  FStaticJWKSUris := TDictionary<string, string>.Create;
  FRefreshSync := TObject.Create;
  FMinRefreshIntervalSec := DEFAULT_MIN_REFRESH_INTERVAL_SECONDS;

  FCacheTTL := 3600;
  if Assigned(ASSLValidator) then
    FSSLValidator := ASSLValidator
  else
    FSSLValidator := TIAM4DSSLCertificateValidator.Create;
  FHTTPConfig := AHTTPConfig;
  FSSLMode := AHTTPConfig.SSLValidationMode;
  FSSLHelper := TIAM4DHTTPClientSSLHelper.Create(FSSLValidator);
  FSSLModeLock := TCriticalSection.Create;
  FHoldSSLMode := AHoldSSLMode;
  // A validator shared with another component of another mode: refused before it changes
  if AHoldSSLMode then
    FSSLModeClaim := TIAM4DSSLCertificateValidator.ClaimValidationModeOf(FSSLValidator,
      FHTTPConfig.SSLValidationMode)
  // Held by the caller: the validator must already be in the mode of AHTTPConfig
  else if FSSLValidator.GetValidationMode <> FHTTPConfig.SSLValidationMode then
    raise EIAM4DInvalidConfigurationException.Create('TIAM4DJWKSProvider: with AHoldSSLMode False the SSL ' +
      'certificate validator must already be in the SSLValidationMode of AHTTPConfig.');

end;

constructor TIAM4DJWKSProvider.Create(const AHTTPConfig: TIAM4DHTTPClientConfig);
begin
  inherited Create;
  DoInit(AHTTPConfig, nil);
end;

constructor TIAM4DJWKSProvider.Create(const AHTTPConfig: TIAM4DHTTPClientConfig;
  const ASSLValidator: IIAM4DSSLCertificateValidator; AHoldSSLMode: Boolean);
begin
  if not Assigned(ASSLValidator) then
    raise EArgumentNilException.Create('ASSLValidator');
  inherited Create;
  DoInit(AHTTPConfig, ASSLValidator, AHoldSSLMode);
end;

constructor TIAM4DJWKSProvider.Create(const ASSLValidationMode: TIAM4DSSLValidationMode);
begin
  inherited Create;
  DoInit(TIAM4DHTTPClientConfig.Create(10000, 10000, ASSLValidationMode), nil);
end;

destructor TIAM4DJWKSProvider.Destroy;
begin
  if Assigned(FManualKeys) then
  begin
    for var LPair in FManualKeys do
      LPair.Value.Free;
    FManualKeys.Clear;
  end;

  if Assigned(FNegativeKidCache) then
    FNegativeKidCache.Clear;

  FreeAndNil(FKeyCache);
  FreeAndNil(FKeys);
  FreeAndNil(FManualKeys);
  FreeAndNil(FNegativeKidCache);
  FreeAndNil(FIssuerStates);
  FreeAndNil(FStaticJWKSUris);
  FreeAndNil(FRefreshSync);
  FreeAndNil(FSSLModeLock);
  FreeAndNil(FSSLHelper);

  // The claim before the validator
  FSSLModeClaim := nil;
  FSSLValidator := nil;

  inherited;
end;

class function TIAM4DJWKSProvider.NowMs: Int64;
begin
  Result := TIAM4DPlatformUtils.MonotonicMilliseconds;
end;

function TIAM4DJWKSProvider.NormalizeIssuer(const AIssuer: string): string;
begin
  Result := AIssuer.TrimRight(['/']);
end;

class procedure TIAM4DJWKSProvider.CheckJWKSUriScheme(const AIssuer, AJWKSUri: string);
var
  LUri: string;
begin
  LUri := AJWKSUri.Trim.ToLower;
  if not (LUri.StartsWith('https://') or LUri.StartsWith('http://')) then
    raise EIAM4DSecurityValidationException.CreateFmt('JWKS URI "%s" is not an HTTP(S) URL.', [AJWKSUri]);
  if AIssuer.Trim.ToLower.StartsWith('https://') and not LUri.StartsWith('https://') then
    raise EIAM4DSecurityValidationException.CreateFmt(
      'JWKS URI "%s" is plain HTTP while the issuer "%s" uses HTTPS.', [AJWKSUri, AIssuer]);
end;

procedure TIAM4DJWKSProvider.PutKidNegCache(const AIssuer, AKeyId: string);
var
  LK: string;
  LNow: Int64;
begin
  if AKeyId = '' then
    Exit;

  LK := MakeNegKey(AIssuer, AKeyId);
  LNow := NowMs;
  FCacheLock.BeginWrite;
  try
    if (FNegativeKidCache.Count >= FMaxNegativeKidEntries) and not FNegativeKidCache.ContainsKey(LK) then
      PruneNegativeKidCache(LNow, FMaxNegativeKidEntries - 1);
    FNegativeKidCache.AddOrSetValue(LK, LNow);
  finally
    FCacheLock.EndWrite;
  end;
end;

procedure TIAM4DJWKSProvider.PruneNegativeKidCache(ANow: Int64; AMaxEntries: Integer);
var
  LPair: TPair<string, Int64>;
  LExpired: TList<string>;
  LKey, LOldestKey: string;
  LOldest: Int64;
begin
  // Called inside the write lock: drops expired entries, then the oldest ones down to AMaxEntries
  LExpired := TList<string>.Create;
  try
    for LPair in FNegativeKidCache do
      if (ANow - LPair.Value) div 1000 > FNegativeTtlSec then
        LExpired.Add(LPair.Key);
    for LKey in LExpired do
      FNegativeKidCache.Remove(LKey);
  finally
    LExpired.Free;
  end;

  while FNegativeKidCache.Count > AMaxEntries do
  begin
    LOldest := High(Int64);
    LOldestKey := '';
    for LPair in FNegativeKidCache do
      if LPair.Value < LOldest then
      begin
        LOldest := LPair.Value;
        LOldestKey := LPair.Key;
      end;
    if LOldestKey = '' then
      Break;
    FNegativeKidCache.Remove(LOldestKey);
  end;
end;

function TIAM4DJWKSProvider.GetManualKeyLookup(const AIssuer, AKeyId: string): string;
begin
  Result := NormalizeIssuer(AIssuer) + '|' + AKeyId;
end;

function TIAM4DJWKSProvider.IsKeyUsable(AEntry: TCachedKey; AAllowStale: Boolean): Boolean;
var
  LElapsedSeconds: Int64;
begin
  if not Assigned(AEntry.Key) then
    Exit(False);

  LElapsedSeconds := (NowMs - AEntry.FetchedAt) div 1000;
  if AAllowStale then
    Result := LElapsedSeconds <= Int64(FCacheTTL) + MAX_STALE_KEY_SECONDS
  else
    Result := LElapsedSeconds <= FCacheTTL;
end;

function TIAM4DJWKSProvider.MakeKeyLookup(const AIssuer, AKid: string): string;
begin
  Result := NormalizeIssuer(AIssuer) + '|' + AKid;
end;

function TIAM4DJWKSProvider.IsKidNegCached(const AIssuer, AKeyId: string): Boolean;
var
  LK: string;
  LTS: Int64;
  LNeedsRemoval: Boolean;
begin
  if AKeyId = '' then
    Exit(False);

  LK := MakeNegKey(AIssuer, AKeyId);

  FCacheLock.BeginRead;
  try
    if FNegativeKidCache.TryGetValue(LK, LTS) then
    begin
      Result := (NowMs - LTS) div 1000 <= FNegativeTtlSec;
      LNeedsRemoval := not Result;
    end
    else
    begin
      Result := False;
      LNeedsRemoval := False;
    end;
  finally
    FCacheLock.EndRead;
  end;

  if LNeedsRemoval then
  begin
    FCacheLock.BeginWrite;
    try
      FNegativeKidCache.Remove(LK);
    finally
      FCacheLock.EndWrite;
    end;
  end;
end;

function TIAM4DJWKSProvider.MakeNegKey(const AIssuer, AKeyId: string): string;
begin
  Result := GetManualKeyLookup(NormalizeIssuer(AIssuer), AKeyId);
end;

function TIAM4DJWKSProvider.TryGetFromManualKeys(const AIssuer, AKeyId: string; out AKey: TJSONObject): Boolean;
var
  LManualKeyLookup: string;
begin
  Result := False;
  AKey := nil;

  LManualKeyLookup := GetManualKeyLookup(AIssuer, AKeyId);

  FCacheLock.BeginRead;
  try
    if FManualKeys.ContainsKey(LManualKeyLookup) then
    begin
      AKey := FManualKeys[LManualKeyLookup].Clone as TJSONObject;
      Result := True;
    end;
  finally
    FCacheLock.EndRead;
  end;
end;

function TIAM4DJWKSProvider.TryGetKeyFromCache(const AIssuer, AKeyId: string; AAllowStale: Boolean;
  out AKey: TJSONObject): Boolean;
var
  LLookup: string;
  LEntry: TCachedKey;
  LNow: Int64;
  LTouch: Boolean;
begin
  Result := False;
  AKey := nil;
  LTouch := False;
  LLookup := MakeKeyLookup(AIssuer, AKeyId);
  LNow := NowMs;

  FCacheLock.BeginRead;
  try
    if FKeyCache.TryGetValue(LLookup, LEntry) and IsKeyUsable(LEntry, AAllowStale) then
    begin
      AKey := LEntry.Key.Clone as TJSONObject;
      Result := True;
      // LRU to the second: a hit takes the exclusive lock at most once a second per key
      LTouch := LNow - LEntry.LastUsedAt >= 1000;
    end;
  finally
    FCacheLock.EndRead;
  end;

  if LTouch then
  begin
    FCacheLock.BeginWrite;
    try
      // Looked up again: the key may have been replaced or dropped between the two locks
      if FKeyCache.TryGetValue(LLookup, LEntry) then
        LEntry.LastUsedAt := LNow;
    finally
      FCacheLock.EndWrite;
    end;
  end;
end;

destructor TIAM4DJWKSProvider.TCachedKey.Destroy;
begin
  Key.Free;
  inherited;
end;

procedure TIAM4DJWKSProvider.RemoveCachedKey(AKey: TCachedKey);
var
  LLookup: string;
begin
  // A key and its lookups leave the cache together
  for LLookup in AKey.Lookups do
    FKeyCache.Remove(LLookup);
  FKeys.Remove(AKey);
end;

procedure TIAM4DJWKSProvider.PutKeyInCache(const AIssuer: string; const ALookups: TArray<string>;
  AKey: TJSONObject);
var
  LEntry: TCachedKey;
  LLookup: string;
begin
  // The limit counts keys, not lookups: a key with a kid has four
  while FKeys.Count >= FMaxCachedKeys do
    EvictLRUKey;

  LEntry := TCachedKey.Create;
  try
    LEntry.Key := AKey.Clone as TJSONObject;
    LEntry.Issuer := AIssuer;
    LEntry.FetchedAt := NowMs;
    LEntry.LastUsedAt := LEntry.FetchedAt;
    FKeys.Add(LEntry);
  except
    LEntry.Free;
    raise;
  end;

  for LLookup in ALookups do
    if not FKeyCache.ContainsKey(LLookup) then
    begin
      FKeyCache.Add(LLookup, LEntry);
      LEntry.Lookups := LEntry.Lookups + [LLookup];
    end;
end;

procedure TIAM4DJWKSProvider.StoreIssuerKeys(const AIssuer: string; const AJWKS: TJSONObject);
var
  LKeys: TJSONArray;
  LValue: TJSONValue;
  LKey: TJSONObject;
  LKid, LFamily, LId, LLookup: string;
  LIds, LLookups: TArray<string>;
  LFree: Boolean;
  I: Integer;
begin
  LKeys := AJWKS.GetValue<TJSONArray>('keys', nil);

  FCacheLock.BeginWrite;
  try
    // The fetched set replaces the previous one: keys no longer published stop validating
    for I := FKeys.Count - 1 downto 0 do
      if FKeys[I].Issuer = AIssuer then
        RemoveCachedKey(FKeys[I]);

    if not Assigned(LKeys) then
      Exit;

    for LValue in LKeys do
    begin
      if not (LValue is TJSONObject) then
        Continue;
      LKey := TJSONObject(LValue);
      if not IsSigningKey(LKey) then
        Continue;

      // The first key wins for each lookup, as in FindKeyInJWKS: kid alone, kid and key family,
      // and the same two without kid (tokens without kid)
      LKid := LKey.GetValue<string>('kid', '');
      LFamily := KeyFamilyOfKey(LKey);
      LIds := [LKid, KeyLookupId(LKid, LFamily)];
      if LKid <> '' then
        LIds := LIds + ['', KeyLookupId('', LFamily)];
      LLookups := nil;
      LFree := False;
      for LId in LIds do
      begin
        LLookup := MakeKeyLookup(AIssuer, LId);
        LLookups := LLookups + [LLookup];
        LFree := LFree or not FKeyCache.ContainsKey(LLookup);
      end;
      // No lookup left (same kid and family as a key before it): never returned, not stored.
      // All the lookups are passed: those that an eviction of a key of this issuer frees in
      // PutKeyInCache (without kid, when no other key takes them) go to this key
      if LFree then
        PutKeyInCache(AIssuer, LLookups, LKey);
    end;
  finally
    FCacheLock.EndWrite;
  end;
end;

procedure TIAM4DJWKSProvider.EvictLRUKey;
var
  LOldest, LEntry: TCachedKey;
  LIssuer, LPrefix, LLookup, LId: string;
  LKeyless: TArray<string>;
begin
  // Among keys used at the same time, the one stored first
  LOldest := nil;
  for LEntry in FKeys do
    if (LOldest = nil) or (LEntry.LastUsedAt < LOldest.LastUsedAt) then
      LOldest := LEntry;
  if not Assigned(LOldest) then
    Exit;

  // Lookups without kid: issuer|'' (any key) and issuer|#1family (see StoreIssuerKeys)
  LIssuer := LOldest.Issuer;
  LPrefix := MakeKeyLookup(LIssuer, '');
  LKeyless := nil;
  for LLookup in LOldest.Lookups do
  begin
    LId := LLookup.Substring(LPrefix.Length);
    if (LId = '') or LId.StartsWith(#1) then
      LKeyless := LKeyless + [LLookup];
  end;
  // Frees LOldest
  RemoveCachedKey(LOldest);

  // The keys of an issuer are in FKeys in the order of its JWKS: the first match is the key a
  // refresh would give the lookup, among those still cached. None: the lookup stays out
  for LLookup in LKeyless do
  begin
    LId := LLookup.Substring(LPrefix.Length);
    for LEntry in FKeys do
      if (LEntry.Issuer = LIssuer) and ((LId = '') or (KeyLookupId('', KeyFamilyOfKey(LEntry.Key)) = LId)) then
      begin
        FKeyCache.Add(LLookup, LEntry);
        LEntry.Lookups := LEntry.Lookups + [LLookup];
        Break;
      end;
  end;
end;

function TIAM4DJWKSProvider.DiscoverJWKSUri(const AClient: THTTPClient; const AIssuer: string): string;
var
  LDiscoveryUrl: string;
  LResponse: IHTTPResponse;
  LResponseText: string;
  LDiscoveryJSON: TJSONObject;
  LIssuerValue: TJSONValue;
  LDiscoveredIssuer: string;
begin
  LDiscoveryUrl := NormalizeIssuer(AIssuer) + '/.well-known/openid-configuration';

  // Every failure here is on the identity provider side, never on the token
  try
    LResponse := TIAM4DHTTPClientFactory.GetWithRetry(AClient, LDiscoveryUrl, nil, 3, MAX_RESPONSE_BYTES,
      MAX_RETRY_AFTER_SECONDS);

    if (Integer(LResponse.StatusCode) < 200) or (Integer(LResponse.StatusCode) > 299) then
      raise EIAM4DJWKSUnavailableException.Create(Format(
        'OpenID discovery failed for issuer "%s": %d %s. URL: %s',
        [AIssuer, Integer(LResponse.StatusCode), LResponse.StatusText, LDiscoveryUrl]), RetryAfterOf(LResponse));

    LResponseText := LResponse.ContentAsString(TEncoding.UTF8);
    LDiscoveryJSON := TIAM4DJSONUtils.SafeParseJSONObject(LResponseText, 'OpenID discovery response');
    try
      // OpenID Connect Discovery 1.0 4.3: the document must be the one of the requested issuer
      LIssuerValue := LDiscoveryJSON.Values['issuer'];
      if LIssuerValue is TJSONString then
        LDiscoveredIssuer := TJSONString(LIssuerValue).Value
      else
        LDiscoveredIssuer := '';
      if NormalizeIssuer(LDiscoveredIssuer) <> NormalizeIssuer(AIssuer) then
        raise EIAM4DJWKSUnavailableException.CreateFmt(
          'OpenID discovery document of issuer "%s" returned for issuer "%s". URL: %s',
          [LDiscoveredIssuer, AIssuer, LDiscoveryUrl]);

      Result := LDiscoveryJSON.GetValue<string>('jwks_uri', '');
      if Result.Trim.IsEmpty then
        raise EIAM4DJWKSUnavailableException.CreateFmt(
          'OpenID discovery for issuer "%s" succeeded but jwks_uri not found in response. URL: %s',
          [AIssuer, LDiscoveryUrl]);
      CheckJWKSUriScheme(AIssuer, Result);
    finally
      LDiscoveryJSON.Free;
    end;
  except
    // RetryAfterSeconds: the Retry-After of the server (ServerRetryAfterOf)
    on E: EIAM4DJWKSUnavailableException do
      raise;
    on E: Exception do
      raise EIAM4DJWKSUnavailableException.Create(Format(
        'Error during OpenID discovery for issuer "%s": %s', [AIssuer, E.Message]), TimeoutRetryAfterOf(E));
  end;
end;

function TIAM4DJWKSProvider.FetchJWKS(const AClient: THTTPClient; const AJWKSUri: string): TJSONObject;
var
  LResponse: IHTTPResponse;
  LResponseText: string;
begin
  // Every failure here is on the identity provider side, never on the token
  Result := nil;
  try
    LResponse := TIAM4DHTTPClientFactory.GetWithRetry(AClient, AJWKSUri, nil, 3, MAX_RESPONSE_BYTES,
      MAX_RETRY_AFTER_SECONDS);

    if (Integer(LResponse.StatusCode) < 200) or (Integer(LResponse.StatusCode) > 299) then
      raise EIAM4DJWKSUnavailableException.Create(Format(
        'Failed to fetch JWKS: %d %s. URL: %s',
        [Integer(LResponse.StatusCode), LResponse.StatusText, AJWKSUri]), RetryAfterOf(LResponse));

    LResponseText := LResponse.ContentAsString(TEncoding.UTF8);
    Result := TIAM4DJSONUtils.SafeParseJSONObject(LResponseText, 'JWKS response');
    if not (Result.Values['keys'] is TJSONArray) then
      raise EIAM4DJWKSUnavailableException.CreateFmt(
        'Invalid JWKS format: "keys" array missing. URL: %s', [AJWKSUri]);
  except
    on E: Exception do
    begin
      FreeAndNil(Result);
      // RetryAfterSeconds: the Retry-After of the server (ServerRetryAfterOf)
      if E is EIAM4DJWKSUnavailableException then
        raise;
      raise EIAM4DJWKSUnavailableException.Create(Format(
        'Error fetching JWKS from "%s": %s', [AJWKSUri, E.Message]), TimeoutRetryAfterOf(E));
    end;
  end;
end;

function TIAM4DJWKSProvider.IsSigningKey(const AKey: TJSONObject): Boolean;
var
  LUse, LKeyOps, LOp: TJSONValue;
begin
  // RSA or EC with the parameters the verifiers read: a key they refuse (no n, a curve without x)
  // would take the lookups of a valid key published after it
  if not TIAM4DJWKReader.IsUsablePublicKey(AKey) then
    Exit(False);

  // RFC 7517 4.2: a key with "use" other than "sig" is not for signatures
  LUse := AKey.Values['use'];
  if Assigned(LUse) and not ((LUse is TJSONString) and (TJSONString(LUse).Value = 'sig')) then
    Exit(False);

  // RFC 7517 4.3: with "key_ops", "verify" must be listed
  LKeyOps := AKey.Values['key_ops'];
  if not Assigned(LKeyOps) then
    Exit(True);
  if LKeyOps is TJSONArray then
    for LOp in TJSONArray(LKeyOps) do
      if (LOp is TJSONString) and (TJSONString(LOp).Value = 'verify') then
        Exit(True);
  Result := False;
end;

class function TIAM4DJWKSProvider.KeyFamilyOfAlg(const AAlg: string): string;
begin
  if AAlg.StartsWith('RS') or AAlg.StartsWith('PS') then
    Result := 'RSA'
  else if AAlg = 'ES256' then
    Result := 'EC:P-256'
  else if AAlg = 'ES384' then
    Result := 'EC:P-384'
  else if AAlg = 'ES512' then
    Result := 'EC:P-521'
  else
    Result := '';
end;

class function TIAM4DJWKSProvider.KeyFamilyOfKey(const AKey: TJSONObject): string;
begin
  Result := AKey.GetValue<string>('kty', '');
  if Result = 'EC' then
    Result := 'EC:' + AKey.GetValue<string>('crv', '');
end;

class function TIAM4DJWKSProvider.KeyLookupId(const AKeyId, AFamily: string): string;
begin
  if AFamily = '' then
    Result := AKeyId
  else
    Result := AKeyId + #1 + AFamily;
end;

class function TIAM4DJWKSProvider.DisplayKeyId(const ALookupId: string): string;
var
  LPos: Integer;
begin
  LPos := ALookupId.IndexOf(#1);
  if LPos < 0 then
    Result := ALookupId
  else
    Result := ALookupId.Substring(0, LPos);
end;

function TIAM4DJWKSProvider.FindKeyInJWKS(const AJWKS: TJSONObject;
  const AKeyId: string; const AFamily: string): TJSONObject;
var
  LKeysArray: TJSONArray;
  LKey: TJSONValue;
  LKeyObj: TJSONObject;
begin
  Result := nil;

  if not Assigned(AJWKS) then
    Exit;

  LKeysArray := AJWKS.GetValue<TJSONArray>('keys');
  if not Assigned(LKeysArray) then
    Exit;

  for LKey in LKeysArray do
  begin
    if not (LKey is TJSONObject) then
      Continue;
    LKeyObj := TJSONObject(LKey);
    if IsSigningKey(LKeyObj) and ((AKeyId = '') or (LKeyObj.GetValue<string>('kid', '') = AKeyId)) and
      ((AFamily = '') or (KeyFamilyOfKey(LKeyObj) = AFamily)) then
      Exit(LKeyObj.Clone as TJSONObject);
  end;
end;

function TIAM4DJWKSProvider.BeginRefresh(const AIssuer, AKeyId: string; out AKey: TJSONObject;
  out AJWKSUri: string): Boolean;
var
  LState: TIssuerState;
  LNow: Int64;
  LPair: TPair<string, TIssuerState>;
  LOldestIssuer: string;
  LOldest: Int64;
  LElapsedMs: Int64;
  LRetrySec: Integer;
  LWaitMs, LDeadline, LNowTick: UInt64;
begin
  // True: the caller refreshes the JWKS and then calls EndRefresh or FailRefresh. False: AKey is set.
  // Raises when the key is missing and the issuer was refreshed within the interval, or failed
  // before its RetryAt.
  AKey := nil;
  AJWKSUri := '';
  // A refresh is a discovery and a JWKS request, each bounded by the HTTP timeouts: the wait for
  // another thread's refresh ends with them (plus a margin) instead of never
  LWaitMs := 2 * (UInt64(Max(FHTTPConfig.ConnectionTimeout, 0)) + UInt64(Max(FHTTPConfig.ResponseTimeout, 0))) + 5000;
  LDeadline := TThread.GetTickCount64 + LWaitMs;
  TMonitor.Enter(FRefreshSync);
  try
    while True do
    begin
      if not FIssuerStates.TryGetValue(AIssuer, LState) then
        LState := Default(TIssuerState);
      if not LState.RefreshInProgress then
        Break;

      // Single flight: use the key already cached, even if expired, or wait for the refresh
      if TryGetKeyFromCache(AIssuer, AKeyId, True, AKey) then
        Exit(False);
      LNowTick := TThread.GetTickCount64;
      if LNowTick >= LDeadline then
        raise EIAM4DJWKSUnavailableException.Create(Format(
          'JWKS of issuer "%s" not available: the refresh in progress did not end within %d ms',
          [AIssuer, LWaitMs]), 1);
      TMonitor.Wait(FRefreshSync, Cardinal(LDeadline - LNowTick));
      if TryGetKeyFromCache(AIssuer, AKeyId, False, AKey) then
        Exit(False);
    end;

    LNow := NowMs;
    LElapsedMs := LNow - LState.LastRefreshAt;
    // After a failure: no attempt before RetryAt (FailRefresh), then at once
    if LState.Failures > 0 then
    begin
      if LNow < LState.RetryAt then
      begin
        if TryGetKeyFromCache(AIssuer, AKeyId, True, AKey) then
          Exit(False);
        LRetrySec := Integer((LState.RetryAt - LNow + 999) div 1000);
        raise EIAM4DJWKSUnavailableException.Create(Format(
          'JWKS of issuer "%s" not available, next attempt in %d seconds. Last error: %s',
          [AIssuer, LRetrySec, LState.LastError]), LRetrySec);
      end;
    end
    else if LState.Refreshed and (LElapsedMs < Int64(FMinRefreshIntervalSec) * 1000) then
    begin
      if TryGetKeyFromCache(AIssuer, AKeyId, True, AKey) then
        Exit(False);
      raise EIAM4DJWKSKeyNotFoundException.CreateFmt(
        'Public key with kid "%s" not found for issuer "%s" (JWKS refreshed less than %d seconds ago).',
        [DisplayKeyId(AKeyId), AIssuer, FMinRefreshIntervalSec], ecJWKSKeyNotFound);
    end;

    // Bounded: drop the idle issuer refreshed least recently, its interval and backoff with it (a request
    // that needs its JWKS refreshes it at once)
    if (FIssuerStates.Count >= MAX_ISSUER_STATES) and not FIssuerStates.ContainsKey(AIssuer) then
    begin
      LOldestIssuer := '';
      LOldest := High(Int64);
      for LPair in FIssuerStates do
        if (not LPair.Value.RefreshInProgress) and (LPair.Value.LastRefreshAt < LOldest) then
        begin
          LOldest := LPair.Value.LastRefreshAt;
          LOldestIssuer := LPair.Key;
        end;
      if LOldestIssuer <> '' then
        FIssuerStates.Remove(LOldestIssuer);
    end;

    if not FStaticJWKSUris.TryGetValue(AIssuer, AJWKSUri) and (LState.JWKSUri <> '') and
       LState.Discovered and ((LNow - LState.DiscoveredAt) div 1000 <= FCacheTTL) then
      AJWKSUri := LState.JWKSUri;
    LState.RefreshInProgress := True;
    LState.LastRefreshAt := LNow;
    LState.Refreshed := True;
    FIssuerStates.AddOrSetValue(AIssuer, LState);
    Result := True;
  finally
    TMonitor.Exit(FRefreshSync);
  end;
end;

procedure TIAM4DJWKSProvider.EndRefresh(const AIssuer, AJWKSUri: string; ADiscovered: Boolean);
var
  LState: TIssuerState;
begin
  TMonitor.Enter(FRefreshSync);
  try
    if FIssuerStates.TryGetValue(AIssuer, LState) then
    begin
      LState.RefreshInProgress := False;
      LState.LastError := '';
      LState.Failures := 0;
      LState.JWKSUri := AJWKSUri;
      if ADiscovered then
      begin
        LState.DiscoveredAt := NowMs;
        LState.Discovered := True;
      end;
      FIssuerStates[AIssuer] := LState;
    end;
    TMonitor.PulseAll(FRefreshSync);
  finally
    TMonitor.Exit(FRefreshSync);
  end;
end;

function TIAM4DJWKSProvider.FailRefresh(const AIssuer, AError: string; AServerRetryAfter: Integer): Integer;
var
  LState: TIssuerState;
  LFailures: Integer;
begin
  TMonitor.Enter(FRefreshSync);
  try
    // A refresh in progress keeps its state (BeginRefresh, ClearCache): not found only if never begun
    if not FIssuerStates.TryGetValue(AIssuer, LState) then
      LState := Default(TIssuerState);
    LFailures := Min(LState.Failures + 1, MAX_BACKOFF_FAILURES);
    // 1, 2, 4... seconds; the server may ask for more; the refresh interval bounds both
    Result := Min(Max(Min(1 shl (LFailures - 1), FMinRefreshIntervalSec), AServerRetryAfter),
      FMinRefreshIntervalSec);
    if FIssuerStates.ContainsKey(AIssuer) then
    begin
      LState.RefreshInProgress := False;
      LState.LastError := AError;
      LState.Failures := LFailures;
      LState.RetryAt := NowMs + Int64(Result) * 1000;
      // The next refresh runs the discovery again
      LState.JWKSUri := '';
      FIssuerStates[AIssuer] := LState;
    end;
    TMonitor.PulseAll(FRefreshSync);
  finally
    TMonitor.Exit(FRefreshSync);
  end;
end;

class function TIAM4DJWKSProvider.ServerRetryAfterOf(AError: Exception): Integer;
begin
  if AError is EIAM4DJWKSUnavailableException then
    Result := Max(EIAM4DJWKSUnavailableException(AError).RetryAfterSeconds, 0)
  else
    Result := 0;
end;

class function TIAM4DJWKSProvider.RetryAfterOf(const AResponse: IHTTPResponse): Integer;
begin
  if not TIAM4DHTTPClientFactory.TryParseRetryAfter(AResponse.HeaderValue['Retry-After'], Result) then
    Result := 0;
end;

class function TIAM4DJWKSProvider.TimeoutRetryAfterOf(AError: Exception): Integer;
begin
  if AError is EIAM4DNetworkTimeoutException then
    Result := TIMEOUT_RETRY_AFTER_SECONDS
  else
    Result := 0;
end;

function TIAM4DJWKSProvider.RefreshKeys(const AIssuer, AKeyId, AFamily: string; var AJWKSUri: string;
  out ADiscovered: Boolean): TJSONObject;
var
  LJWKS: TJSONObject;
  LClient: THTTPClient;
begin
  ADiscovered := AJWKSUri = '';
  LClient := NewFetchClient;
  try
    if ADiscovered then
      AJWKSUri := DiscoverJWKSUri(LClient, AIssuer);
    LJWKS := FetchJWKS(LClient, AJWKSUri);
  finally
    LClient.Free;
  end;
  try
    StoreIssuerKeys(AIssuer, LJWKS);
    Result := FindKeyInJWKS(LJWKS, AKeyId, AFamily);
  finally
    LJWKS.Free;
  end;
end;

function TIAM4DJWKSProvider.GetPublicKey(const AIssuer, AKeyId: string): TJSONObject;
begin
  Result := GetPublicKeyFor(AIssuer, AKeyId, '');
end;

function TIAM4DJWKSProvider.GetPublicKeyForAlg(const AIssuer, AKeyId, AAlg: string): TJSONObject;
begin
  Result := GetPublicKeyFor(AIssuer, AKeyId, KeyFamilyOfAlg(AAlg));
end;

var
  // Background refreshes still running: the finalization waits for them (bounded)
  GBackgroundRefreshes: Integer = 0;

// A refresh started just before the end of the program: waited for at most 5 seconds
procedure WaitForBackgroundRefreshes;
var
  LWait: Integer;
begin
  for LWait := 1 to 500 do
  begin
    if TInterlocked.CompareExchange(GBackgroundRefreshes, 0, 0) = 0 then
      Exit;
    Sleep(10);
  end;
end;

function TIAM4DJWKSProvider.StartBackgroundRefresh(const AIssuer, AKeyId, AFamily, AJWKSUri: string): Boolean;
var
  LSelf: IIAM4DJWKSProvider;
begin
  // A provider used only as an object (RefCount 0) would be freed by the reference of the thread
  if RefCount = 0 then
    Exit(False);
  LSelf := Self;
  TInterlocked.Increment(GBackgroundRefreshes);
  try
    // On the pool of the library: a host that sets TAsyncCore.ThreadPool waits for it when it frees the pool
    TAsyncCore.RunTask(
      procedure
      var
        LJWKSUri: string;
        LDiscovered: Boolean;
      begin
        try
          LJWKSUri := AJWKSUri;
          LDiscovered := False;
          try
            RefreshKeys(AIssuer, AKeyId, AFamily, LJWKSUri, LDiscovered).Free;
            EndRefresh(AIssuer, LJWKSUri, LDiscovered);
          except
            // Tried again after the backoff; the stale keys stay usable
            on E: Exception do
              FailRefresh(AIssuer, E.Message, ServerRetryAfterOf(E));
          end;
        finally
          // May free the provider: nothing of it is used afterwards
          LSelf := nil;
          TInterlocked.Decrement(GBackgroundRefreshes);
        end;
      end);
  except
    // The thread cannot start (pool shut down, no resources): not an error of the token nor of
    // the identity provider. The stale key is served and the refresh tried again after the backoff
    on E: Exception do
    begin
      TInterlocked.Decrement(GBackgroundRefreshes);
      FailRefresh(AIssuer, 'background refresh not started: ' + E.Message, 0);
    end;
  end;
  Result := True;
end;

function TIAM4DJWKSProvider.GetPublicKeyFor(const AIssuer, AKeyId, AFamily: string): TJSONObject;
var
  LNormalizedIssuer: string;
  LJWKSUri: string;
  LDiscovered: Boolean;
  LLookupId: string;
  LStaleKey, LOtherKey: TJSONObject;
  LRetrySec: Integer;
begin
  LNormalizedIssuer := NormalizeIssuer(AIssuer);

  if TryGetFromManualKeys(LNormalizedIssuer, AKeyId, Result) then
    Exit;

  // Cache, negative cache and refresh work on the kid restricted to the family
  LLookupId := KeyLookupId(AKeyId, AFamily);

  if TryGetKeyFromCache(LNormalizedIssuer, LLookupId, False, Result) then
    Exit;

  if IsKidNegCached(LNormalizedIssuer, LLookupId) then
    raise EIAM4DJWKSKeyNotFoundException.CreateFmt(
      'Public key with kid "%s" recently not found for issuer "%s" (negative cache).',
      [DisplayKeyId(LLookupId), LNormalizedIssuer], ecJWKSKeyNotFound);

  // Known kid past the TTL: served now, the JWKS refreshed in the background. An unknown kid
  // (rotation) still waits for the refresh below
  if TryGetKeyFromCache(LNormalizedIssuer, LLookupId, True, LStaleKey) then
  begin
    try
      // False: a refresh runs or ran within the interval, the key it returns is the stale one
      if BeginRefresh(LNormalizedIssuer, LLookupId, LOtherKey, LJWKSUri) then
      begin
        if StartBackgroundRefresh(LNormalizedIssuer, AKeyId, AFamily, LJWKSUri) then
          Exit(LStaleKey);
        // No interface reference: refreshed here, the stale key still served when it fails
        LDiscovered := False;
        try
          Result := RefreshKeys(LNormalizedIssuer, AKeyId, AFamily, LJWKSUri, LDiscovered);
        except
          on E: Exception do
          begin
            FailRefresh(LNormalizedIssuer, E.Message, ServerRetryAfterOf(E));
            Exit(LStaleKey);
          end;
        end;
        EndRefresh(LNormalizedIssuer, LJWKSUri, LDiscovered);
        if Assigned(Result) then
        begin
          FreeAndNil(LStaleKey);
          Exit;
        end;
        // Refreshed, kid no longer published: refused as below
        FreeAndNil(LStaleKey);
        PutKidNegCache(LNormalizedIssuer, LLookupId);
        raise EIAM4DJWKSKeyNotFoundException.Create(DisplayKeyId(LLookupId), LNormalizedIssuer);
      end;
      LOtherKey.Free;
      Exit(LStaleKey);
    except
      LStaleKey.Free;
      raise;
    end;
  end;

  if not BeginRefresh(LNormalizedIssuer, LLookupId, Result, LJWKSUri) then
    Exit;

  LDiscovered := False;
  try
    Result := RefreshKeys(LNormalizedIssuer, AKeyId, AFamily, LJWKSUri, LDiscovered);
  except
    on E: Exception do
    begin
      LRetrySec := FailRefresh(LNormalizedIssuer, E.Message, ServerRetryAfterOf(E));
      // Identity provider failing: keep using the keys fetched before
      if TryGetKeyFromCache(LNormalizedIssuer, LLookupId, True, Result) then
        Exit;
      // From the Retry-After of the server to the seconds before the next attempt
      if E is EIAM4DJWKSUnavailableException then
        EIAM4DJWKSUnavailableException(E).FRetryAfterSeconds := LRetrySec;
      raise;
    end;
  end;
  EndRefresh(LNormalizedIssuer, LJWKSUri, LDiscovered);

  if Assigned(Result) then
    Exit;

  PutKidNegCache(LNormalizedIssuer, LLookupId);
  raise EIAM4DJWKSKeyNotFoundException.Create(DisplayKeyId(LLookupId), LNormalizedIssuer);
end;

procedure TIAM4DJWKSProvider.SetManualKey(const AIssuer, AKeyId: string;
  const APublicKeyJWK: TJSONObject);
var
  LLookup: string;
begin
  if not Assigned(APublicKeyJWK) then
    raise EIAM4DSecurityValidationException.Create('Manual key cannot be nil');

  LLookup := GetManualKeyLookup(AIssuer, AKeyId);

  FCacheLock.BeginWrite;
  try
    if FManualKeys.ContainsKey(LLookup) then
      FManualKeys[LLookup].Free;

    FManualKeys.AddOrSetValue(LLookup, APublicKeyJWK.Clone as TJSONObject);
  finally
    FCacheLock.EndWrite;
  end;
end;

procedure TIAM4DJWKSProvider.SetJWKSUri(const AIssuer, AJWKSUri: string);
var
  LIssuer: string;
begin
  LIssuer := NormalizeIssuer(AIssuer);
  if LIssuer.Trim.IsEmpty then
    raise EIAM4DSecurityValidationException.Create('JWKS URI issuer cannot be empty');

  if not AJWKSUri.Trim.IsEmpty then
    CheckJWKSUriScheme(LIssuer, AJWKSUri.Trim);

  TMonitor.Enter(FRefreshSync);
  try
    if AJWKSUri.Trim.IsEmpty then
      FStaticJWKSUris.Remove(LIssuer)
    else
      FStaticJWKSUris.AddOrSetValue(LIssuer, AJWKSUri.Trim);
  finally
    TMonitor.Exit(FRefreshSync);
  end;
end;

procedure TIAM4DJWKSProvider.SetNegativeKidTTLSeconds(ASeconds: Integer);
begin
  if ASeconds < 0 then
    raise EIAM4DSecurityValidationException.Create('Negative kid TTL must be >= 0');

  FCacheLock.BeginWrite;
  try
    FNegativeTtlSec := ASeconds;
  finally
    FCacheLock.EndWrite;
  end;
end;

procedure TIAM4DJWKSProvider.SetMaxNegativeKidEntries(ACount: Integer);
begin
  if ACount < 1 then
    raise EIAM4DSecurityValidationException.Create('Max negative kid entries must be >= 1');

  FCacheLock.BeginWrite;
  try
    FMaxNegativeKidEntries := ACount;
    if FNegativeKidCache.Count > FMaxNegativeKidEntries then
      PruneNegativeKidCache(NowMs, FMaxNegativeKidEntries);
  finally
    FCacheLock.EndWrite;
  end;
end;

procedure TIAM4DJWKSProvider.SetMinRefreshIntervalSeconds(ASeconds: Integer);
begin
  if ASeconds < 0 then
    raise EIAM4DSecurityValidationException.Create('Min refresh interval must be >= 0');

  TMonitor.Enter(FRefreshSync);
  try
    FMinRefreshIntervalSec := ASeconds;
  finally
    TMonitor.Exit(FRefreshSync);
  end;
end;

function TIAM4DJWKSProvider.NegativeKidCacheCount: Integer;
begin
  FCacheLock.BeginRead;
  try
    Result := FNegativeKidCache.Count;
  finally
    FCacheLock.EndRead;
  end;
end;

procedure TIAM4DJWKSProvider.ClearCache;
var
  LPair: TPair<string, TIssuerState>;
  LIdle: TList<string>;
  LIssuer: string;
begin
  if not Assigned(FKeyCache) then
    Exit;

  FCacheLock.BeginWrite;
  try
    FKeyCache.Clear;
    FKeys.Clear;

    if Assigned(FNegativeKidCache) then
      FNegativeKidCache.Clear;
  finally
    FCacheLock.EndWrite;
  end;

  // Discovery results and refresh intervals too: the next lookup fetches at once
  TMonitor.Enter(FRefreshSync);
  try
    LIdle := TList<string>.Create;
    try
      for LPair in FIssuerStates do
        if not LPair.Value.RefreshInProgress then
          LIdle.Add(LPair.Key);
      for LIssuer in LIdle do
        FIssuerStates.Remove(LIssuer);
    finally
      LIdle.Free;
    end;
  finally
    TMonitor.Exit(FRefreshSync);
  end;
end;

procedure TIAM4DJWKSProvider.SetCacheTTL(ASeconds: Integer);
begin
  if ASeconds < 0 then
    raise EIAM4DSecurityValidationException.Create('Cache TTL must be >= 0');

  FCacheLock.BeginWrite;
  try
    FCacheTTL := ASeconds;
  finally
    FCacheLock.EndWrite;
  end;
end;

procedure TIAM4DJWKSProvider.SetSSLValidationMode(AMode: TIAM4DSSLValidationMode);
begin
  // One change at a time; the next refresh creates its HTTP client for the new mode
  FSSLModeLock.Enter;
  try
    if Assigned(FSSLModeClaim) then
      (FSSLValidator as TIAM4DSSLCertificateValidator).ChangeClaimedValidationMode(FSSLModeClaim, AMode)
    // The mode of a validator held by the caller is the caller's: only the requests of the provider
    // change mode
    else if FHoldSSLMode then
      FSSLValidator.SetValidationMode(AMode);
    FSSLMode := AMode;
  finally
    FSSLModeLock.Leave;
  end;
end;

function TIAM4DJWKSProvider.NewFetchClient: THTTPClient;
var
  LMode: TIAM4DSSLValidationMode;
begin
  // The mode of this refresh: a mode change meanwhile does not change how it is checked
  FSSLModeLock.Enter;
  try
    LMode := FSSLMode;
  finally
    FSSLModeLock.Leave;
  end;
  Result := TIAM4DHTTPClientFactory.CreateHTTPClient(FHTTPConfig);
  if TIAM4DHTTPClientSSLHelper.IsCallbackNeeded(LMode, FSSLValidator) then
    Result.OnValidateServerCertificate := FSSLHelper.HandlerFor(LMode)
  else
    Result.OnValidateServerCertificate := nil;
end;

procedure TIAM4DJWKSProvider.TryPrefetch(const AIssuer: string);
begin
  // The lookup without kid refreshes the whole key set when it is not cached
  try
    GetPublicKey(AIssuer, '').Free;
  except
    // ignore
  end;
end;

procedure TIAM4DJWKSProvider.SetMaxCachedKeys(ACount: Integer);
begin
  if ACount < 1 then
    raise EIAM4DSecurityValidationException.Create('Max cached keys must be >= 1');

  FCacheLock.BeginWrite;
  try
    FMaxCachedKeys := ACount;
    while FKeys.Count > FMaxCachedKeys do
      EvictLRUKey;
  finally
    FCacheLock.EndWrite;
  end;
end;

function TIAM4DJWKSProvider.CachedKeyCount: Integer;
begin
  FCacheLock.BeginRead;
  try
    Result := FKeys.Count;
  finally
    FCacheLock.EndRead;
  end;
end;

{ TIAM4DSharedJWKSProviders }

class procedure TIAM4DSharedJWKSProviders.Initialize;
begin
  FLock := TCriticalSection.Create;
  FItems := TDictionary<string, IIAM4DJWKSProvider>.Create;
  FEnabled := True;
end;

class procedure TIAM4DSharedJWKSProviders.Finalize;
begin
  FreeAndNil(FItems);
  FreeAndNil(FLock);
end;

class function TIAM4DSharedJWKSProviders.KeyOf(const AHTTPConfig: TIAM4DHTTPClientConfig): string;
begin
  Result := Format('%d|%d|%d', [Ord(AHTTPConfig.SSLValidationMode), AHTTPConfig.ConnectionTimeout,
    AHTTPConfig.ResponseTimeout]);
end;

class function TIAM4DSharedJWKSProviders.Acquire(const AHTTPConfig: TIAM4DHTTPClientConfig;
  const AIssuer, AJWKSUri: string): IIAM4DJWKSProvider;
var
  LKey: string;
begin
  Result := nil;
  // After the finalization (a client configured by a thread that outlives the unit): as disabled
  if not GGate.Enter then
    Exit;
  try
    LKey := KeyOf(AHTTPConfig);
    FLock.Acquire;
    try
      if not FEnabled then
        Exit;
      if not FItems.TryGetValue(LKey, Result) then
      begin
        Result := TIAM4DJWKSProvider.Create(AHTTPConfig);
        FItems.Add(LKey, Result);
      end;
    finally
      FLock.Release;
    end;
  finally
    GGate.Leave;
  end;
  // jwks_uri of the discovery of the client: no second discovery request. On the reference held here
  if not (AIssuer.Trim.IsEmpty or AJWKSUri.Trim.IsEmpty) then
    (Result as TIAM4DJWKSProvider).SetJWKSUri(AIssuer, AJWKSUri);
end;

// The providers dropped, released by the caller after the gate
class function TIAM4DSharedJWKSProviders.TakeItems: TArray<IIAM4DJWKSProvider>;
begin
  Result := FItems.Values.ToArray;
  FItems.Clear;
end;

class procedure TIAM4DSharedJWKSProviders.Clear;
var
  LDropped: TArray<IIAM4DJWKSProvider>;
begin
  if not GGate.Enter then
    Exit;
  try
    FLock.Acquire;
    try
      LDropped := TakeItems;
    finally
      FLock.Release;
    end;
  finally
    GGate.Leave;
  end;
end;

class function TIAM4DSharedJWKSProviders.Count: Integer;
begin
  if not GGate.Enter then
    Exit(0);
  try
    FLock.Acquire;
    try
      Result := FItems.Count;
    finally
      FLock.Release;
    end;
  finally
    GGate.Leave;
  end;
end;

class function TIAM4DSharedJWKSProviders.GetEnabled: Boolean;
begin
  if not GGate.Enter then
    Exit(False);
  try
    FLock.Acquire;
    try
      Result := FEnabled;
    finally
      FLock.Release;
    end;
  finally
    GGate.Leave;
  end;
end;

class procedure TIAM4DSharedJWKSProviders.SetEnabled(const AValue: Boolean);
var
  LDropped: TArray<IIAM4DJWKSProvider>;
begin
  if not GGate.Enter then
    Exit;
  try
    FLock.Acquire;
    try
      FEnabled := AValue;
      if not AValue then
        LDropped := TakeItems;
    finally
      FLock.Release;
    end;
  finally
    GGate.Leave;
  end;
end;

initialization
  TIAM4DJWKSProvider.FInstanceLock := TCriticalSection.Create;
  TIAM4DJWKSProvider.FInstance := nil;
  TIAM4DSharedJWKSProviders.Initialize;
  GGate.Open;

finalization
  WaitForBackgroundRefreshes;
  // A thread that comes later finds the gate closed; one that does not leave it keeps the objects
  // and FInstance (the RTL then releases only the variable)
  if GGate.Close then
  begin
    TIAM4DSharedJWKSProviders.Finalize;
    TIAM4DJWKSProvider.FInstance := nil;
    FreeAndNil(TIAM4DJWKSProvider.FInstanceLock);
  end
  else
    TIAM4DUnitGate.Keep(TIAM4DJWKSProvider.FInstance);

end.

