# Guida di migrazione a IAMClient4D 3.1 (dalla 2.x e dalla 3.0)

<!-- Traduzione italiana di docs/MIGRATION_3.1.md, allineata al commit 5104480. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](MIGRATION_3.1.md) | **Italiano**

Questa guida descrive le modifiche e le verifiche necessarie per migrare un'applicazione da IAMClient4D 2.x o 3.0 alla versione 3.1. La maggior parte del codice esistente continua a compilare senza modifiche. È però importante prestare attenzione ai controlli più rigorosi introdotti nella serie 3.x: in molti casi il codice rimane invariato, ma il comportamento a runtime è diverso.

Come consultare la guida:

- Se si parte dalla 2.x, consultare l'intera guida: i capitoli da 1 a 10 descrivono le modifiche introdotte nella 3.0 e mantenute nella 3.1, mentre il [capitolo 11](#11-dalla-30-alla-31) è dedicato alle novità della 3.1.
- Se si parte dalla 3.0, consultare il [capitolo 11](#11-dalla-30-alla-31) e la [checklist](#12-checklist) a partire dal punto 11.
- Quando è necessario modificare il codice, vengono riportati due esempi, **prima** (2.1 o 3.0) e **dopo** (3.1), accompagnati dalle indicazioni operative nella sezione **Cosa fare**, dove presente.
- Gli esempi "dopo" compilano con la 3.1. Gli esempi "prima (2.1)" compilano con la 2.1, ad eccezione di quelli relativi a DMVCFramework: il middleware della 2.1 richiede una versione di DMVCFramework precedente alla 3.5, non supportata dalla serie 3.x. Questi esempi sono quindi stati verificati soltanto rispetto alle dichiarazioni della 2.1. Gli esempi "prima (3.0)" compilano sia con la 3.0 sia con la 3.1: ciò che cambia è il comportamento, non il codice.
- Le modifiche della 3.1 sono documentate nel [CHANGELOG](../CHANGELOG.it.md#310---2026-12-12).

Indice:

1. [Requisiti](#1-requisiti)
2. [Sicurezza: comportamenti più severi](#2-sicurezza-comportamenti-più-severi)
3. [Interfacce](#3-interfacce)
4. [Rimossi e deprecati](#4-rimossi-e-deprecati)
5. [Errori ed eccezioni](#5-errori-ed-eccezioni)
6. [Admin API](#6-admin-api)
7. [Async.Core](#7-asynccore)
8. [Dati: date, scope, logout](#8-dati-date-scope-logout)
9. [DMVCFramework](#9-dmvcframework)
10. [Cosa si guadagna](#10-cosa-si-guadagna)
11. [Dalla 3.0 alla 3.1](#11-dalla-30-alla-31)
12. [Checklist](#12-checklist)

---

## 1. Requisiti

| | 2.x | 3.1 |
|---|---|---|
| Delphi | 12.3 o successiva (non verificato) | Delphi 12 o successiva, testata con Delphi 13. `IAMClient4D.Config.inc` interrompe la compilazione con un errore fatale se si utilizza una versione precedente |
| DMVCFramework | 3.4 o successiva | **3.5.0 o successiva**: il middleware usa `TMVCUser` e i filter bundle |
| Keycloak | 22 o successiva | 25 o successiva; test effettuati con le versioni 25.0, 26.7 e 26.8 |
| Provider crittografico | LockBox3 (predefinito) o TMS | LockBox3 (predefinito), TMS (1.5.1 o successiva) oppure TaurusTLS/OpenSSL 3.x-4.x. TMS e TaurusTLS non possono essere attivati contemporaneamente |
| Piattaforme | Win32, Win64 | Win32, Win64, Linux64, Android, iOS, macOS |

**Cosa fare:**

- Configurare il search path dei progetti come indicato nel [README](../README.it.md#installazione): le unit relative a DMVCFramework si trovano ora in `src\DMVC`, mentre `src\Lib\DelphiCSPRNG\src` non è più necessario (vedere la sezione [11.1](#111-requisiti-e-search-path)).
- Aggiornare DMVCFramework alla versione 3.5.0 o successiva prima di aggiornare il middleware. Il middleware di IAMClient4D 2.x non compila con DMVCFramework 3.5 e quello della serie 3.x non compila con la 3.4.
- A partire da Keycloak 26.8.2, i token utilizzati per accedere all'Admin REST API devono includere l'audience prevista dal client scope `kc-admin-api`. Aggiungere quindi questo scope ai client scope predefiniti del client che accede all'Admin API; in caso contrario, tutte le chiamate restituiranno HTTP 401.
- Su Linux il pinning delle chiavi pubbliche non è supportato: i metodi `AddPinnedPublicKeys` e `WithPinnedPublicKeys` sollevano l'eccezione `ENotSupportedException`.

---

## 2. Sicurezza: comportamenti più severi

Queste modifiche non richiedono interventi sul codice se la configurazione è già corretta. Possono però rendere inutilizzabili alcuni ambienti di test o configurazioni non conformi ai nuovi requisiti di sicurezza. È quindi opportuno verificare tutti i casi descritti di seguito.

### 2.1 `http://` in chiaro rifiutato fuori dal loopback

`BaseURL`, l'URL della callback esterna e tutti gli endpoint presenti nel documento di discovery devono utilizzare `https`, ad eccezione degli indirizzi di loopback (`localhost`, `127.0.0.0/8` o `::1`). Se il realm utilizza `https`, vengono rifiutati anche gli endpoint `http` pubblicati nel documento di discovery. In questi casi viene sollevata l'eccezione `EIAM4DInvalidConfigurationException`.

Prima (2.1), configurazione consentita:

<!-- snippet ver=2.1 kind=body ctx=client -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://keycloak.test.lan:8080', 'demo', 'demo_public')
  .Build;
```

Dopo (3.1), configurazione consentita esclusivamente per un server di test:

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://keycloak.test.lan:8080', 'demo', 'demo_public')
  .WithAllowInsecureHTTP // solo ambienti di test: i token viaggiano in chiaro
  .Build;
```

**Cosa fare:** utilizzare `https` negli ambienti di produzione. L'opzione `WithAllowInsecureHTTP` deve essere riservata agli ambienti di test e non va abilitata nelle configurazioni distribuite in produzione.

### 2.2 I redirect HTTP non vengono seguiti

I client HTTP della libreria non seguono più automaticamente i redirect. Nella 2.x, una risposta HTTP 307 comportava l'invio del form, incluso il client secret, all'indirizzo indicato nell'header `Location`. Ora una risposta 3xx viene trattata come un errore e il relativo messaggio riporta il valore di `Location`.

**Cosa fare:** configurare `BaseURL` con l'indirizzo definitivo di Keycloak. Se il proxy esegue un redirect (ad esempio da `http` a `https` o per aggiungere la `/` finale al percorso), correggere l'URL o la configurazione del proxy.

### 2.3 Viene controllato l'`iss` della risposta di autorizzazione (RFC 9207)

Quando il documento di discovery dichiara il supporto di `authorization_response_iss_parameter_supported`, come avviene con Keycloak 26, la callback deve includere un parametro `iss` che corrisponda all'issuer del client. Con il server di callback locale e con l'app redirect, la libreria esegue automaticamente questa verifica: un valore `iss` errato o mancante interrompe il login con `EIAM4DCallbackHandlerException`.

Nella modalità di callback esterna, utilizzata dalle applicazioni web, è invece l'applicazione a leggere i parametri della callback e deve quindi passare anche `iss` alla libreria.

Prima (2.1):

<!-- snippet ver=2.1 kind=decl ctx=client -->
```delphi
procedure HandleCallback(const ACode, AState: string);
begin
  LClient.CompleteAuthorizationFlow(ACode, AState);
end;
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=decl ctx=client -->
```delphi
procedure HandleCallback(const ACode, AState, AIss: string);
begin
  // AIss: il parametro iss della query dell'URL di callback ('' se assente)
  LClient.CompleteAuthorizationFlow(ACode, AState, AIss);
end;
```

**Cosa fare:** inoltrare il parametro `iss` presente nella query string dell'URL di callback. Se `AIss` è vuoto, nella modalità esterna la verifica non viene eseguita e il login si conclude senza la protezione prevista dalla RFC 9207.

Sempre nella modalità di callback esterna, il contesto del flusso di autorizzazione viene acquisito prima dello scambio del codice. Se `CompleteAuthorizationFlow` fallisce, non è quindi possibile ripetere l'operazione utilizzando lo stesso `state`: è necessario avviare un nuovo login.

### 2.4 L'id_token viene validato del tutto

Nella 2.x veniva verificato soltanto il `nonce` dell'ID token. A partire dalla 3.0, l'ID token viene validato come JWT durante lo scambio del codice di autorizzazione, a ogni refresh e nel flusso Client Credentials, se presente. In particolare, vengono verificati:

- la firma, utilizzando il JWKS del realm;
- la corrispondenza di `iss` con l'issuer e di `aud` con il client ID; se presente, anche `azp` deve corrispondere al client ID;
- `typ` uguale a `ID`;
- `exp` e `iat`, con una tolleranza di 300 secondi per la differenza tra gli orologi (clock skew).

Dopo un refresh, anche i claim `sub`, `aud` e `nonce` devono corrispondere a quelli dell'ID token ottenuto al login.

In caso di errore viene sollevata `EIAM4DSecurityValidationException`, anziché la generica `EIAM4DException` delle versioni precedenti.

**Cosa fare:**

- Verificare che il client possa raggiungere l'endpoint JWKS del realm. Il login comporta ora una richiesta GET aggiuntiva: se il JWKS non può essere recuperato, il login fallisce con `EIAM4DJWKSUnavailableException`.
- Mantenere sincronizzati gli orologi del client e di Keycloak. Una differenza superiore a 5 minuti impedisce il completamento del login.

### 2.5 JWT: `alg` esatto, chiavi RSA da 2048 bit in su

- Il valore dell'header `alg` viene confrontato distinguendo maiuscole e minuscole (RFC 7515): `rs256`, ad esempio, non viene più interpretato come RS256. I nomi passati a `SetAllowedAlgs` devono corrispondere a quelli registrati.
- Se una JWK dichiara `alg`, il suo valore deve coincidere con l'`alg` del token. Le chiavi con `use: enc` non vengono più utilizzate per verificare le firme.
- Le chiavi RSA devono avere un modulo compreso tra 2048 e 16384 bit e un esponente valido. Una chiave di dimensioni inferiori al minimo previsto viene rifiutata con `EIAM4DJWTSignatureInvalidException`.
- Vengono rifiutati i token con un header `crit`, una codifica base64url non canonica o claim `exp`/`nbf`/`iat` non numerici.
- L'aggiornamento del JWKS sostituisce l'intero insieme di chiavi dell'issuer. Una chiave che Keycloak non pubblica più cessa quindi di essere utilizzabile per la validazione al refresh successivo.
- L'`issuer` dichiarato nel documento di discovery deve corrispondere a quello richiesto. Una configurazione del frontend URL di Keycloak o del proxy che altera tale valore causa il fallimento della validazione.

È possibile ammettere chiavi da 1024 bit, esclusivamente per garantire la compatibilità con un identity provider legacy che non è possibile aggiornare o riconfigurare:

<!-- snippet ver=3.0 kind=body ctx=jwt uses=IAMClient4D.Security.Crypto.Interfaces -->
```delphi
// Vale per tutto il processo: impostarlo all'avvio, prima di validare qualsiasi token
TIAM4DRSAPublicKey.MinModulusBits := TIAM4DRSAPublicKey.LOWEST_MIN_MODULUS_BITS; // 1024
```

**Cosa fare:** verificare che `SetAllowedAlgs` utilizzi i nomi degli algoritmi nella forma registrata, ad esempio `RS256`, `PS256`, `ES256`. Per impostazione predefinita, Keycloak utilizza chiavi di almeno 2048 bit.

### 2.6 TLS: i pin vengono applicati in modo strict

- Nella 2.x, `svmStrict` non registrava alcuna callback per la validazione del certificato. Di conseguenza, i pin delle chiavi pubbliche non venivano verificati. Dalla 3.0 i pin vengono controllati dopo la validazione eseguita dal sistema, anche durante il download del JWKS.
- Su Android, in modalità `svmStrict`, viene ora rispettato l'esito della validazione di sistema: una CA non attendibile o un certificato scaduto comportano il rifiuto del certificato.
- In modalità `svmAllowSelfSigned`, un bug della 2.x causava il rifiuto di qualsiasi certificato non appena veniva impostato un pin. Il confronto dei pin non distingue più tra maiuscole e minuscole e il pinning funziona correttamente.

**Cosa fare:** se si utilizza il pinning, verificare che i pin corrispondano agli hash SHA-256 delle chiavi dei certificati in uso e aggiungere l'hash della nuova chiave prima di effettuare la rotazione.

### 2.7 Altri controlli più severi

- `TIAM4DPlatformUtils.OpenURL` apre esclusivamente URL `http` e `https`. Per qualsiasi altro schema (ad esempio `mailto:` o un protocollo personalizzato) restituisce False.
- `GetUserInfo` solleva `EIAM4DSecurityValidationException` se il claim `sub` della risposta non coincide con quello dell'ID token.
- Il server di callback locale restituisce HTTP 400 se l'header `Host` è diverso da `localhost`, `127.0.0.1` o `[::1]`, se la callback contiene uno `state` errato (in questo caso il login rimane in attesa) oppure se viene ricevuta una seconda callback con lo stesso `state`.
- `state` e `nonce` vengono generati utilizzando un generatore di numeri casuali crittograficamente sicuro (CSPRNG).

### 2.8 Login annullato: niente più `OnError`

La chiamata a `CancelAuthorizationFlow`, la distruzione del client durante il login e l'avvio di un nuovo login che sostituisce quello precedente portano ora la promise in attesa nello stato **Cancelled**. In questi casi viene eseguita la callback `OnFinally`, ma non `OnError`.

Prima (2.1), l'annullamento del login veniva gestito in `OnError`:

<!-- snippet ver=2.1 kind=body ctx=client,ui -->
```delphi
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      ShowMessage('Logged in');
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      ShowMessage('Login failed or cancelled: ' + AException.Message);
    end)
  .Run;
```

Dopo (3.1), le operazioni da eseguire al termine del flusso vanno gestite in `OnFinally`:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      ShowMessage('Logged in');
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      // Non viene chiamato quando il login è annullato
      ShowMessage('Login failed: ' + AException.Message);
    end)
  .OnFinally(
    procedure
    begin
      // Successo, errore o annullamento: qui si ripristina la UI
    end)
  .Run;
```

Cambia anche la gestione delle risposte di errore OAuth2. Se la risposta contiene lo `state` del flusso (`error=access_denied`, `login_required`), il login termina con `EIAM4DOAuth2CallbackException`, il cui `Context` contiene `error` ed `error_description`. Nella 2.x, in questo caso, la promise rimaneva indefinitamente in attesa.

---

## 3. Interfacce

### 3.1 Nuovi metodi: solo per chi implementa

Il codice che utilizza queste interfacce continua a compilare senza modifiche: ai metodi esistenti sono stati aggiunti soltanto parametri opzionali in coda o nuovi overload. Se invece si dispone di proprie **implementazioni** (ad esempio test double o decorator), è necessario implementare anche i nuovi metodi:

| Interfaccia | Membri aggiunti o modificati |
|---|---|
| `IIAM4DClient` | `AuthenticatePassword(Async)`, `CompleteAuthorizationFlow(Async)` con `AIss`, overload di `GenerateAuthURL` e `StartAuthorizationFlowAsync`, `InitializeAuthorizationFlow(AOptions)`, `GenerateLogoutURL`, `RevokeTokens(Async)`, `InvalidateAccessToken`, `GetIDTokenClaims`, `GetGrantedScopes`, `HasGrantedScope`, `GetKeycloakActionStatus`, `GetRedirectURI`, `CancelAuthorizationFlow` |
| `IIAM4DClientConfigBuilder` | `ForPassword`, `ForAuthorizationCode` con `AClientSecret`, `WithAllowInsecureHTTP`, `WithAppRedirect`, `WithAppActivation`, `WithCallbackPort`, `WithLoopbackRedirectHost`, `WithIdentityProvider`, `WithKeycloakAction`, `WithPrompt`, `WithMaxAge` |
| `IIAM4DUserManager` | `LinkFederatedIdentity`, `UnlinkFederatedIdentity` |
| `IIAM4DUserManagerAsync` | `LinkFederatedIdentityAsync`, `UnlinkFederatedIdentityAsync` |
| `IIAM4DSSLCertificateValidator` | `HasPinnedPublicKeys`; `ValidateCertificate` ha un parametro in più (3.3) |

I GUID di `IIAM4DUserManager` e `IIAM4DStorageCryptoProvider` sono cambiati. È necessario tenerne conto soltanto se l'applicazione utilizza direttamente i GUID sotto forma di stringa.

`IIAM4DUserManager` non è stata progettata come punto di estensione. Se è necessario personalizzarne il comportamento, è preferibile incapsulare `TIAM4DKeycloakUserManager` anziché implementare l'interfaccia da zero.

### 3.2 Opzioni della richiesta di autorizzazione

Con `TIAM4DAuthRequestOptions` è ora possibile specificare le opzioni di login per ogni singola richiesta. Le chiamate della 2.x continuano a compilare; il record consente di combinare più hint nella stessa richiesta.

Prima (2.1):

<!-- snippet ver=2.1 kind=body ctx=client -->
```delphi
LClient.StartAuthorizationFlowAsync.Run;
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient.StartAuthorizationFlowAsync(
  TIAM4DAuthRequestOptions.Create
    .WithLoginHint('john.doe@example.com')
    .WithIdpHint('google')
    .WithPrompt('login'))
  .Run;
```

### 3.3 Validatori di certificato personalizzati

Il metodo `ValidateCertificate` riceve ora anche l'esito della validazione eseguita dalla piattaforma e l'interfaccia espone il nuovo metodo `HasPinnedPublicKeys`. Il valore `crrStrictModeBypass` di `TIAM4DCertificateRejectionReason` è stato rinominato in `crrSystemValidationFailed`.

Prima (2.1):

<!-- snippet ver=2.1 kind=decl ctx=security -->
```delphi
type
  TMyValidator = class(TInterfacedObject, IIAM4DSSLCertificateValidator)
  private
    FMode: TIAM4DSSLValidationMode;
  public
    procedure SetValidationMode(AMode: TIAM4DSSLValidationMode);
    function GetValidationMode: TIAM4DSSLValidationMode;
    procedure AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
    procedure ClearPinnedPublicKeys;
    function ValidateCertificate(const Certificate: TCertificate): Boolean;
  end;

procedure TMyValidator.SetValidationMode(AMode: TIAM4DSSLValidationMode);
begin
  FMode := AMode;
end;

function TMyValidator.GetValidationMode: TIAM4DSSLValidationMode;
begin
  Result := FMode;
end;

procedure TMyValidator.AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
begin
end;

procedure TMyValidator.ClearPinnedPublicKeys;
begin
end;

function TMyValidator.ValidateCertificate(const Certificate: TCertificate): Boolean;
begin
  Result := Certificate.Expiry > Now;
end;
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=decl ctx=security -->
```delphi
type
  TMyValidator = class(TInterfacedObject, IIAM4DSSLCertificateValidator)
  private
    FMode: TIAM4DSSLValidationMode;
  public
    procedure SetValidationMode(AMode: TIAM4DSSLValidationMode);
    function GetValidationMode: TIAM4DSSLValidationMode;
    procedure AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
    procedure ClearPinnedPublicKeys;
    function HasPinnedPublicKeys: Boolean;
    function ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
  end;

procedure TMyValidator.SetValidationMode(AMode: TIAM4DSSLValidationMode);
begin
  FMode := AMode;
end;

function TMyValidator.GetValidationMode: TIAM4DSSLValidationMode;
begin
  Result := FMode;
end;

procedure TMyValidator.AddPinnedPublicKeys(const APublicKeyHashes: TArray<string>);
begin
end;

procedure TMyValidator.ClearPinnedPublicKeys;
begin
end;

function TMyValidator.HasPinnedPublicKeys: Boolean;
begin
  Result := False;
end;

function TMyValidator.ValidateCertificate(const Certificate: TCertificate; ASystemAccepted: Boolean): Boolean;
begin
  // In svmStrict il verdetto della piattaforma va rispettato
  Result := ((FMode <> svmStrict) or ASystemAccepted) and (Certificate.Expiry > Now);
end;
```

### 3.4 `SetOnCodeReceived` dei callback handler

La callback riceve un terzo argomento, il parametro `kc_action_status` della risposta, relativo alle application-initiated action di Keycloak. Il metodo è stato spostato in `TIAM4DRedirectCallbackHandlerBase`.

Prima (2.1):

<!-- snippet ver=2.1 kind=decl uses=IAMClient4D.Callback.Handler.Local -->
```delphi
procedure HookCallback(AHandler: TIAM4DLocalCallbackHandler);
begin
  AHandler.SetOnCodeReceived(
    procedure(ACode, AState: string)
    begin
      // scambio del code
    end);
end;
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=decl uses=IAMClient4D.Callback.Handler.Local -->
```delphi
procedure HookCallback(AHandler: TIAM4DLocalCallbackHandler);
begin
  AHandler.SetOnCodeReceived(
    procedure(ACode, AState, AKeycloakActionStatus: string)
    begin
      // scambio del code; AKeycloakActionStatus è '' fuori dalle action di Keycloak
    end);
end;
```

---

## 4. Rimossi e deprecati

### 4.1 Rimossi

| Rimosso | Sostituto |
|---|---|
| Unit `IAMClient4D.Common.TokenValidator` (`TIAM4DTokenValidator`, `IAM4D_DEFAULT_TOKEN_EXPIRATION_BUFFER_SECONDS`) | `IIAM4DTokenStorage.IsAccessTokenValid` / `IsRefreshTokenValid`, oppure i campi di scadenza di `TIAM4DTokens` (UTC) |
| `IAM4D_OAUTH2_CALLBACK_PORT_MIN` / `IAM4D_OAUTH2_CALLBACK_PORT_MAX` | Nessun sostituto: le costanti non erano utilizzate. Per impostare una porta fissa utilizzare `WithCallbackPort` |
| `TValidatedTokenCacheEntry` | Nessun sostituto: si trattava di un tipo interno esposto per errore |
| `IEventWrapper` / `TEventWrapper` (Async.Core) | Nessun sostituto: spostati nella sezione implementation |
| `TAsyncOperationController<T>.SetResult` (protected) | `TrySetResult`, per le sottoclassi |
| `TIAM4DCertificateRejectionReason.crrStrictModeBypass` | `crrSystemValidationFailed` (stesso ordinale) |

Nella 2.x, `TIAM4DTokenValidator` interpretava una scadenza pari a 0 come assenza di scadenza. A partire dalla 3.0, i controlli dello storage considerano invece un token con scadenza pari a 0 come scaduto.

Prima (2.1):

<!-- snippet ver=2.1 kind=decl uses=IAMClient4D.Core,IAMClient4D.Common.TokenValidator -->
```delphi
function NeedsRefresh(const ATokens: TIAM4DTokens): Boolean;
begin
  Result := not TIAM4DTokenValidator.IsAccessTokenValid(ATokens, 30);
end;
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=decl uses=IAMClient4D.Core,System.DateUtils -->
```delphi
function NeedsRefresh(const ATokens: TIAM4DTokens): Boolean;
begin
  // AccessTokenExpiry è UTC; 0 significa nessun token
  Result := (ATokens.AccessToken = '') or
    (ATokens.AccessTokenExpiry <= TDateTime.NowUTC + 30 / SecsPerDay);
end;
```

Nella maggior parte dei casi non è necessario eseguire direttamente questi controlli: `GetAccessToken` rinnova automaticamente il token quando si avvicina alla scadenza, in base al margine configurato con `WithTokenExpiryBuffer`.

### 4.2 Deprecati (warning W1000)

| Deprecato | Da usare al suo posto |
|---|---|
| `TIAM4DJWTMiddleware` | `IAM4DJWTBundle` (sezione 9.1). Il middleware non protegge le route Minimal API |
| `CONTEXT_KEY_STD_JSON`, `CONTEXT_KEY_KC_JSON` | `Context.JWT`, `Context.Keycloak`: le chiavi non vengono più popolate |
| `CACHE_KEY`, `KC_CACHE_KEY` | niente: non sono più usate |
| `EIAM4DAccessTokenExpiredException`, `EIAM4DInvalidAuthCodeException`, `EIAM4DPKCEValidationException`, `EIAM4DAuthorizationTimeoutException`, `EIAM4DEndpointsNotConfiguredException`, `EIAM4DUnknownRequiredActionException` | non vengono mai sollevate: togliere i rami `except` |

---

## 5. Errori ed eccezioni

### 5.1 Refresh: `EIAM4DRefreshTokenExpiredException`

Nella 2.x qualsiasi errore durante il refresh comportava la cancellazione dei token. L'errore `invalid_grant` veniva segnalato tramite una generica `EIAM4DException` ("Token endpoint failed: 400"). Dalla 3.0 vengono distinti due casi:

- `invalid_grant` (sessione chiusa, refresh token scaduto o revocato): viene sollevata `EIAM4DRefreshTokenExpiredException` e i token vengono cancellati;
- errori di rete, timeout e risposte 5xx: i token vengono conservati, `IsAuthenticated` rimane True e una chiamata successiva può tentare nuovamente il refresh.

Prima (2.1):

<!-- snippet ver=2.1 kind=body ctx=client,ui -->
```delphi
try
  LClient.GetAccessToken;
except
  on E: EIAM4DException do
    ShowMessage('Please log in again'); // qualsiasi errore chiudeva la sessione
end;
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
try
  LClient.GetAccessToken;
except
  on E: EIAM4DRefreshTokenExpiredException do
    ShowMessage('Please log in again'); // sessione chiusa, token azzerati
  on E: EIAM4DNetworkUnreachableException do
    ShowMessage('Identity provider unreachable, retry later'); // token conservati
end;
```

### 5.2 Gli errori di rete sono eccezioni della libreria

Le eccezioni della RTL `ENetHTTPClientException` ed `ENetHTTPRequestException` non vengono più propagate al codice chiamante. Vengono convertite nelle seguenti eccezioni della libreria:

- `EIAM4DNetworkTimeoutException`: `ResponseTimeout` limita ora la durata complessiva della richiesta;
- `EIAM4DNetworkUnreachableException`;
- `EIAM4DSSLCertificateException`.

Gli helper che gestiscono i retry (`GetWithRetry`, `PostFormUrlEncodedWithRetry`) non ripetono più le richieste in caso di timeout o di errori di validazione del certificato. Dopo l'ultimo tentativo restituiscono la risposta HTTP 429/5xx anziché sollevare un'eccezione.

Prima (2.1):

<!-- snippet ver=2.1 kind=body ctx=client,ui -->
```delphi
try
  LClient.GetUserInfo;
except
  on E: ENetHTTPClientException do
    ShowMessage('Network error: ' + E.Message);
end;
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
try
  LClient.LoadUser; // 3.1: legge l'endpoint UserInfo (GetUserInfo è deprecato)
except
  on E: EIAM4DNetworkTimeoutException do
    ShowMessage('Timeout: ' + E.Message);
  on E: EIAM4DNetworkUnreachableException do
    ShowMessage('Network error: ' + E.Message);
end;
```

### 5.3 Gerarchie cambiate

È importante verificare l'ordine dei gestori nei blocchi `except`, perché alcune classi di eccezioni hanno una nuova classe base:

| Classe | Classe base nella 2.x | Classe base nella 3.0 |
|---|---|---|
| `EIAM4DUserNotFoundException`, `EIAM4DRoleNotFoundException`, `EIAM4DGroupNotFoundException` | `EIAM4DException` | `EIAM4DHTTPNotFoundException` |
| `EIAM4DUserAlreadyExistsException` | `EIAM4DException` | `EIAM4DHTTPConflictException` |
| `EIAM4DInsufficientPermissionsException` | `EIAM4DException` | `EIAM4DHTTPClientErrorException` |
| `EIAM4DStorageCryptoException` | `Exception` | `EIAM4DException` |

Un gestore `on E: EIAM4DHTTPClientErrorException` posizionato per primo intercetta quindi anche gli errori "not found", "already exists" e 403. Analogamente, un gestore `on E: EIAM4DException` che precede quello specifico dello storage intercetta anche gli errori crittografici dello storage.

Altre modifiche alla gestione delle eccezioni:

- gli errori della callback OAuth2 sono rappresentati da `EIAM4DOAuth2CallbackException`, una classe allo stesso livello della gerarchia di `EIAM4DCallbackHandlerException`;
- gli errori relativi ai JWT vengono rappresentati da sottoclassi specifiche di `EIAM4DSecurityValidationException`: `EIAM4DJWTIssuerMismatchException`, `EIAM4DJWTSignatureInvalidException`, `EIAM4DJWKSKeyNotFoundException`, `EIAM4DJWKSUnavailableException`;
- le eccezioni rilanciate da `WaitForResult` conservano i valori di `ErrorCode`, `Context` e `StatusCode`.

---

## 6. Admin API

### 6.1 Errori HTTP tipizzati, "not found" è 404

Nella 2.x, qualsiasi codice di stato HTTP diverso da 200, 201 o 204 generava una `EIAM4DInvalidConfigurationException`. A partire dalla 3.0 vengono utilizzate eccezioni specifiche in base al codice di stato:

| Status | Eccezione |
|---|---|
| 403 | `EIAM4DInsufficientPermissionsException` |
| 404 | `EIAM4DHTTPNotFoundException`, o le sue sottoclassi `EIAM4DUserNotFoundException`, `EIAM4DRoleNotFoundException`, `EIAM4DGroupNotFoundException` |
| 409 | `EIAM4DHTTPConflictException`, oppure `EIAM4DUserAlreadyExistsException` da `CreateUser` |
| altri 4xx | `EIAM4DHTTPClientErrorException` |
| 5xx | `EIAM4DHTTPServerErrorException` |

Prima (2.1):

<!-- snippet ver=2.1 kind=body ctx=umgr,ui -->
```delphi
try
  LUserManager.GetUserByUsername('john.doe');
except
  on E: EIAM4DUserNotFoundException do
    ShowMessage('No such user');
  on E: EIAM4DInvalidConfigurationException do
    ShowMessage('Keycloak error: ' + E.Message); // 403, 409, 500...
end;
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=body ctx=umgr,ui -->
```delphi
try
  LUserManager.GetUserByUsername('john.doe');
except
  on E: EIAM4DUserNotFoundException do
    ShowMessage('No such user');
  on E: EIAM4DInsufficientPermissionsException do
    ShowMessage('Missing realm-management roles');
  on E: EIAM4DHTTPServerErrorException do
    ShowMessage('Keycloak unavailable: ' + E.Message);
end;
```

I messaggi di errore includono al massimo i primi 500 caratteri del corpo della risposta HTTP. Il contenuto completo è disponibile nella proprietà `ResponseBody`. L'URL riportato nel messaggio non include la query string.

### 6.2 `UpdateUser` sostituisce il profilo

Nella 2.x i campi `Email`, `FirstName` e `LastName`, se vuoti, non venivano inviati a Keycloak: non era quindi possibile cancellarne il valore. Lo stesso valeva per `RequiredActions`. Dalla 3.0 il record sostituisce l'intero profilo: i campi vuoti cancellano i rispettivi valori su Keycloak e `RequiredActions` viene sempre inviato. L'unica eccezione è `Username`, che continua a non essere inviato se vuoto.

Prima (2.1), aggiornamento tramite un record parziale:

<!-- snippet ver=2.1 kind=body ctx=umgr -->
```delphi
var LUser: TIAM4DUser;
LUser.ID := '5f2c0a5e-0000-0000-0000-000000000000';
LUser.Email := 'john.doe@example.com';
LUser.Enabled := True;
LUserManager.UpdateUser(LUser); // nomi e required action restavano com'erano
```

Dopo (3.1), recupero del profilo, modifica dei campi e aggiornamento:

<!-- snippet ver=3.0 kind=body ctx=umgr -->
```delphi
var LUser := LUserManager.GetUser('5f2c0a5e-0000-0000-0000-000000000000');
LUser.Email := 'john.doe@example.com';
LUserManager.UpdateUser(LUser); // viene inviato ogni campo di LUser
```

### 6.3 Altri cambi dell'Admin API

- **I nomi sono case-sensitive.** Come in Keycloak, il confronto dei nomi di ruoli, ruoli client e gruppi distingue tra maiuscole e minuscole. Questo riguarda `HasRole`, `HasClientRole`, `Assign*ByName`, la ricerca dei gruppi per percorso e `TIAM4DRoleLookupCache`. Il confronto degli ID rimane case-insensitive. La ricerca di un ruolo per nome utilizza `GET roles/{name}`.
- **`GetGroups` restituisce l'intera gerarchia sotto forma di elenco.** Nella 2.x venivano restituiti soltanto i gruppi di primo livello. Per mantenere il comportamento precedente, considerare solo i gruppi il cui `Path` contiene una sola `/`.
- **Validazione prima della richiesta:**
  - valori di paginazione con `FirstResult` < 0 o `MaxResults` < 1 causano una `EIAM4DInvalidConfigurationException`;
  - il campo `TemporaryPassword` di `CreateUser(s)` deve contenere da 8 a 4096 caratteri; in caso contrario viene sollevata `EIAM4DInvalidUserDataException`;
  - un segmento di percorso vuoto o uguale a `.` o `..` (ad esempio `UnlockUser('')`) causa una `EIAM4DInvalidConfigurationException`.
- **Email duplicate:** `GetUserByEmail` e `TryGetUserByEmail` sollevano `EIAM4DInvalidUserDataException` se due utenti condividono lo stesso indirizzo email. La 2.x restituiva il primo utente trovato. Inoltre, nella 2.x, questi due metodi e `IsUserLocked` non riuscivano a raggiungere Keycloak a causa di una variabile locale che nascondeva l'URL.
- **Ricerca per username:** è ammesso qualsiasi nome non vuoto di lunghezza non superiore a 255 caratteri, inclusi `@` e `+`. Anche `ValidateUsername` accetta questi due caratteri.
- **Altri metodi:**
  - `IsUserLocked` restituisce False soltanto in caso di HTTP 404; negli altri casi di errore solleva la relativa eccezione;
  - `RevokeUserSession(UserID, SessionID)` solleva `EIAM4DHTTPNotFoundException` se la sessione non appartiene all'utente indicato;
  - `AssignClientRolesToUser` verifica ogni ruolo e invia una sola richiesta per client.
- **Redirect e codifica dei percorsi:** i redirect non vengono più seguiti e una risposta 3xx genera `EIAM4DInvalidConfigurationException`. Gli spazi nei segmenti di percorso vengono ora codificati con `%20` (la 2.x usava `+`), il che risolve la ricerca dei ruoli con uno spazio nel nome.
- **Client HTTP:** ogni manager mantiene un pool di un massimo di 4 client HTTP.

---

## 7. Async.Core

### 7.1 `RunWithTimeout` termina con `EAsyncTimeoutException`

Nella 2.x, allo scadere del timeout, l'operazione terminava nello stato Cancelled (`EAsyncCancelException`). A partire dalla 3.0 termina invece nello stato Faulted con `EAsyncTimeoutException`; contestualmente, al task viene inviata una richiesta di annullamento.

Prima (2.1):

<!-- snippet ver=2.1 kind=body ctx=async,ui -->
```delphi
try
  TAsyncCore.RunWithTimeout<string>(
    function(const AOperation: IAsyncOperation): string
    begin
      Result := 'done';
    end, 5000).WaitForResult;
except
  on E: EAsyncCancelException do
    ShowMessage('Timed out or cancelled');
end;
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=body ctx=async,ui -->
```delphi
try
  TAsyncCore.RunWithTimeout<string>(
    function(const AOperation: IAsyncOperation): string
    begin
      Result := 'done';
    end, 5000).WaitForResult;
except
  on E: EAsyncTimeoutException do
    ShowMessage('Timed out');
  on E: EAsyncCancelException do
    ShowMessage('Cancelled');
end;
```

### 7.2 `dmQueue` accoda sempre

`dmQueue` utilizza ora `TThread.ForceQueue`. Anche quando la chiamata avviene dal main thread, la callback viene accodata ed eseguita alla successiva iterazione del message loop, anziché direttamente all'interno della chiamata. `TAsyncTaskCompletionSource` utilizza `dmQueue` come modalità predefinita.

**Cosa fare:** nelle applicazioni console o nei servizi privi di message loop, chiamare `CheckSynchronize` oppure utilizzare la nuova modalità `dmInline`, che esegue le callback sullo stesso thread che completa l'operazione:

<!-- snippet ver=3.0 kind=body ctx=client,ui uses=IAMClient4D.User -->
```delphi
LClient.LoadUserAsync
  .DispatchMode(TAsyncCallbackDispatchMode.dmInline) // non serve il main thread
  .OnSuccess(
    procedure(const AUser: IIAM4DUser)
    begin
      if Assigned(AUser) then // nil senza id_token
        ShowMessage(AUser.Username.ValueOrDefault);
    end)
  .Run;
```

### 7.3 Altri cambi di Async.Core

- **Eccezioni nelle callback:** un'eccezione sollevata all'interno di `OnSuccess`, `OnFinally` o `OnCancelled` non modifica più lo stato dell'operazione. Nella 2.x, un'eccezione in `OnSuccess` portava l'operazione dallo stato Completed allo stato Faulted, provocando l'esecuzione di `OnError`. Ora l'eccezione viene passata a `TAsyncCore.OnUnhandledError`, se configurato, oppure ad `ApplicationHandleException` sul main thread. In assenza di entrambi i gestori, viene scartata.
- **L'eccezione passata a `OnError`** è l'oggetto originale e conserva tutti i suoi campi. Non bisogna liberare l'oggetto né conservarne un riferimento.
- **I combinatori** (`ContinueWith`, `WhenAll`, `WhenAny`, `RunWithTimeout`) non dipendono più dal main thread. La chiamata a `Cancel` sull'operazione risultante la termina immediatamente.
- **`Delay` e `RunWithRetry`** utilizzano un timer condiviso per gestire le attese, senza occupare un thread del pool. Una chiamata a `Cancel` durante l'attesa termina quindi immediatamente l'operazione.
- **Argomenti di `RunWithRetry`:** se `AMaxRetries` < 0, viene sollevata `EArgumentOutOfRangeException` al momento della chiamata. Il nuovo parametro opzionale `AShouldRetry` consente di specificare per quali errori ripetere l'operazione.
- **`OnCancelled`** consente di registrare più gestori.

---

## 8. Dati: date, scope, logout

### 8.1 DMVC: date in ISO 8601 UTC

I valori `LoggedUser.CustomData['exp']`, `['iat']` e `['auth_time']` venivano precedentemente formattati con `DateTimeToStr`, in base alle impostazioni locali del server. Ora vengono rappresentati in formato ISO 8601, in UTC. Anche `LoggedSince` è espresso in UTC.

Prima (2.1):

<!-- snippet ver=2.1 kind=body ctx=dmvc_ctx -->
```delphi
var LExpiry := StrToDateTime(Context.LoggedUser.CustomData['exp']); // impostazioni locali del server
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx uses=System.DateUtils -->
```delphi
var LExpiry := ISO8601ToDate(Context.LoggedUser.CustomData['exp'], True); // UTC
```

Per i riferimenti temporali la libreria utilizza `TDateTime.NowUTC`. Il calcolo utilizzato nella 2.x produceva un errore di un'ora durante l'intervallo che si ripete al passaggio dall'ora legale all'ora solare.

### 8.2 Scope concessi

Gli scope concessi, restituiti nella risposta del token endpoint, vengono ora conservati e sono accessibili tramite `TIAM4DTokens.Scope`, `GetGrantedScopes` e `HasGrantedScope`. Il formato JSON utilizzato per serializzare i token include il campo `scope`. I documenti JSON della 2.x rimangono compatibili: in questo caso `Scope` risulta vuoto.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
if not LClient.HasGrantedScope('offline_access') then
  ShowMessage('Keycloak did not grant offline_access');
```

### 8.3 Logout con una POST back-channel

- **La richiesta:** se è disponibile un refresh token, `Logout` invia una richiesta POST all'`end_session_endpoint`, includendo `client_id`, il client secret e `refresh_token`. Nella 2.x veniva invece inviata una GET lato server con `id_token_hint`, esclusivamente nel flusso Authorization Code. I codici HTTP 200 e 204 indicano che la sessione è stata chiusa, mentre `invalid_grant` indica che era già chiusa. La GET con `id_token_hint` viene utilizzata soltanto in assenza di un refresh token.
- **Token e scope:** `Logout` cancella sempre i token, anche se la richiesta fallisce; in questo caso l'errore viene comunque propagato. Nella 2.x venivano cancellati anche gli scope configurati, per cui il login successivo richiedeva soltanto `openid`. Ora gli scope originali vengono ripristinati.
- **Logout nel browser:** il metodo `GenerateLogoutURL` è pubblico e consente di terminare la sessione SSO anche attraverso il browser.

### 8.4 Cache della discovery

Il documento di discovery viene mantenuto in una cache condivisa a livello di processo per un'ora, con una voce distinta per ogni combinazione di URL del realm e modalità di validazione SSL. Le modifiche apportate lato server diventano quindi visibili alla scadenza della cache oppure dopo una chiamata a `TIAM4DDiscoveryCache.Clear`.

---

## 9. DMVCFramework

### 9.1 Dal middleware al filter bundle

`TIAM4DJWTMiddleware` continua a funzionare, ma è deprecato. Si consiglia di passare al filter bundle, che consente di proteggere anche le route Minimal API.

Prima (2.1):

<!-- snippet ver=2.1 kind=body ctx=dmvc_engine -->
```delphi
FEngine.AddMiddleware(TIAM4DJWTMiddleware.Create(
  'https://keycloak.example.com/realms/demo', // Issuer
  'demo_api'));                               // Audience
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine -->
```delphi
// Prima dei controller e prima del filtro Swagger
FEngine.Use(IAM4DJWTBundle(
  'https://keycloak.example.com/realms/demo', // Issuer
  'demo_api'));                               // Audience
```

### 9.2 Errori di configurazione all'avvio

- Se `Issuer` o `TokenHeaderName` sono vuoti, la creazione dell'authenticator solleva `EIAM4DInvalidConfigurationException`.
- La stessa eccezione viene sollevata se `Audience` è vuota e `AudienceValidationEnabled` è attivo. Nella 2.x il server si avviava comunque, ma rispondeva HTTP 401 a ogni token ricevuto.
- Quando `TIAM4DJWTMiddlewareConfig` viene inizializzato impostando i singoli campi senza chiamare `Create`, l'operatore `Initialize` del managed record garantisce ora gli stessi valori predefiniti di `Create`. Nella 2.x i campi erano azzerati: la validazione dell'audience era disabilitata, il clock skew era pari a 0 e l'header era vuoto.
- I timeout HTTP predefiniti sono di 10000 ms per la connessione e 15000 ms per la ricezione (rispettivamente 30000 e 60000 ms nella 2.x).
- Le impostazioni `JWKS_URL`, `RolesClaimName` e `SubjectClaimName`, ignorate nella 2.x, vengono ora utilizzate.

### 9.3 Richieste che non passano più

- **Le richieste OPTIONS** sono soggette agli stessi controlli di autenticazione degli altri metodi HTTP. È quindi necessario gestire il preflight CORS prima del filtro di IAMClient4D.
- **Percorsi Swagger:** le richieste GET il cui percorso contiene `swagger`, `openapi` o `api-docs` e termina con `.json` non sono più escluse dai controlli. Se un controller espone direttamente il proprio documento, contrassegnarlo con `[IAM4DPublic]`.
- **Token non validi con `AllowAnonymous`:** se viene inviato un token non valido, il server restituisce HTTP 401 `invalid_token`. Soltanto le richieste prive di token vengono trattate come anonime.
- **ID token:** il claim `typ` del payload deve essere `Bearer` (`ExpectedTokenType`). Nella 2.x veniva accettato anche un ID token di Keycloak con il valore `aud` corretto. I token privi del claim `typ` continuano a essere accettati.

### 9.4 Ruoli, scope e claim

- **Ruoli client:** per quanto riguarda i ruoli client, `LoggedUser.Roles` contiene soltanto quelli associati a `Audience` ed `ExpectedAzp`. Nella 2.x venivano aggiunti i ruoli di tutti i client presenti in `resource_access`.
- **Confronti case-sensitive:** l'eliminazione dei ruoli duplicati e i confronti eseguiti da `HasRole`, `HasScope`, `HasGroup` e per `amr` nei DTO distinguono ora tra maiuscole e minuscole.
- **`RequireAnyRole` / `RequireAllRoles`** verificano i ruoli presenti in `LoggedUser.Roles`. Nella 2.x utilizzavano il claim `roles`, che Keycloak non emette, e di conseguenza queste chiamate restituivano sempre HTTP 403.
- **`GetCustomClaim`** legge una chiave di primo livello. Il valore `'address.country'` viene quindi interpretato come nome di un claim, non come percorso JSON. Per accedere a un valore annidato, utilizzare `Context.JWT`.
- **Le risposte 403** riportano soltanto il messaggio "Insufficient permissions" e includono l'header `WWW-Authenticate` con `insufficient_scope`. I ruoli richiesti vengono riportati nel log (`LogW`).
- **Un identity provider irraggiungibile** comporta una risposta HTTP 503 `temporarily_unavailable` con l'header `Retry-After`, anziché HTTP 401 come nella 2.x.
- **Il messaggio del 401** restituito quando il token ricevuto non supera la validazione è "Invalid or expired JWT token".

Prima (2.1), accesso a un claim annidato tramite percorso:

<!-- snippet ver=2.1 kind=body ctx=dmvc_ctx -->
```delphi
var LCountry := Context.GetCustomClaim('address.country', '');
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx -->
```delphi
// 'address' è il nome del claim; il valore annidato si legge dall'oggetto JSON
var LCountry := '';
var LAddress := Context.GetCustomClaim('address', '');
if LAddress <> '' then
begin
  var LJSON := TJSONObject.ParseJSONValue(LAddress);
  try
    if LJSON is TJSONObject then
      LCountry := TJSONObject(LJSON).GetValue<string>('country', '');
  finally
    LJSON.Free;
  end;
end;
```

### 9.5 Token `at+jwt`

Il campo `typ` dell'header degli access token può assumere i valori `JWT` o `at+jwt` (RFC 9068, opzione del client Keycloak "Use 'at+jwt' as access token header type"). Per mantenere il comportamento della 2.x, accettando soltanto `JWT`:

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine -->
```delphi
var LConfig := TIAM4DJWTMiddlewareConfig.Create(
  'https://keycloak.example.com/realms/demo', 'demo_api', '');
LConfig.AllowedHeaderTypes := ['JWT']; // comportamento della 2.x
FEngine.Use(IAM4DJWTBundle(LConfig));
```

### 9.6 Chiavi del contesto

Le chiavi `CONTEXT_KEY_STD_JSON` e `CONTEXT_KEY_KC_JSON` non vengono più valorizzate. Utilizzare al loro posto `Context.JWT` e `Context.Keycloak`. La chiave `JWT_Auth_Status` viene ora sempre impostata e, oltre ad `authenticated` e `not_authenticated`, può assumere i valori `invalid_token` e `unavailable`.

---

## 10. Cosa si guadagna

- **Sicurezza:** validazione completa dell'ID token, verifica di `iss` secondo la RFC 9207, supporto per ES256/384/512 con TMS e TaurusTLS, applicazione effettiva del pinning, restrizioni sull'HTTP in chiaro e sui redirect, oltre a una gestione più sicura della rotazione del JWKS.
- **Nuove opzioni di login:** provider crittografico TaurusTLS/OpenSSL, supporto per Android, iOS e macOS con app redirect e `ASWebAuthenticationSession`, redirect sul loopback `127.0.0.1` (RFC 8252), opzioni configurabili per ogni richiesta, application-initiated action di Keycloak, revoca dei token e generazione dell'URL di logout.
- **Admin API:** gestione degli identity provider (Entra ID, Google, Facebook, SPID, CIE) e delle identità federate, eccezioni specifiche per i diversi errori e riutilizzo delle connessioni tramite un pool di client HTTP.
- **DMVCFramework 3.5:** integrazione tramite filter bundle, supporto per Minimal API e OpenAPI 3, trasformazione dei claim e risposta HTTP 503 quando l'identity provider non è disponibile.
- **Async.Core:** le operazioni possono funzionare senza dipendere dal main thread; è disponibile la modalità `dmInline`, le attese non bloccano i thread del pool e le eccezioni conservano tutte le informazioni originali.
- **Novità della 3.1:** accesso ai dati dell'utente attraverso un unico oggetto (`IIAM4DUser`, disponibile tramite `GetUser` nel client e `Context.IAMUser` in DMVC), `TIAM4DUserInfoClient` per gestire un access token ricevuto da un altro processo, il supporto per access token senza dati personali (DMVC e `TIAM4DUserInfoClient` leggono da UserInfo i dati dell'utente mancanti), `RevokeUserConsent`, personalizzazione dei testi delle pagine di callback, limiti alla dimensione delle risposte HTTP e possibilità di fornire alla libreria un thread pool proprio, da usare in una DLL (`TAsyncCore.ThreadPool`).

Per maggiori informazioni sulle funzionalità della libreria, consultare il [README](../README.it.md).

---

## 11. Dalla 3.0 alla 3.1

Questa sezione descrive le modifiche della 3.1 che possono introdurre incompatibilità con il codice scritto per la 3.0. L'elenco completo è disponibile nel [CHANGELOG](../CHANGELOG.it.md#310---2026-12-12).

### 11.1 Requisiti e search path

- È richiesta la versione definitiva di DMVCFramework 3.5.0 (`3.5.0-silicon`) o una versione successiva. La 3.0 accettava anche la release candidate 3.5.0-silicon-rc10.
- Per `IAM4D_TMS` è richiesto TMS Cryptography Pack 1.5.1 o successivo.
- Per `IAM4D_TAURUSTLS` è richiesto TaurusTLS 1.1.0.61 o successivo. Non è più un submodule del repository: si usa la propria copia, aggiungendo la sua cartella `Source` al search path.
- Le unit relative a DMVCFramework sono state spostate da `src\DMVCMiddleware` a `src\DMVC`, mantenendo invariati i nomi.
- La libreria `src\Lib\DelphiCSPRNG` è stata rimossa: i byte casuali vengono ora generati utilizzando le funzionalità del sistema operativo.

**Cosa fare:** aggiornare il search path dei progetti sostituendo `src\DMVCMiddleware` con `src\DMVC` e rimuovendo `src\Lib\DelphiCSPRNG\src`.

### 11.2 Il login carica l'utente

Il processo di login recupera ora i dati dell'utente prima di salvare i token. Nella modalità predefinita (`ulmAlwaysUserInfo`) viene eseguita una chiamata all'endpoint UserInfo e le informazioni ricevute vengono integrate con quelle dell'ID token (i valori di UserInfo prevalgono). Con `ulmAuto`, UserInfo viene interrogato soltanto se nell'ID token manca una proprietà obbligatoria (per impostazione predefinita username, nome e cognome) o un claim richiesto. Con `ulmTokenOnly` non viene effettuata alcuna chiamata a UserInfo.

Se la chiamata a UserInfo fallisce, il login non viene completato: i nuovi token non vengono salvati, la sessione appena aperta su Keycloak viene chiusa e l'eventuale sessione precedente viene mantenuta.

Durante il login e nelle chiamate a `LoadUser` e `GetUserInfo`, gli errori restituiti da UserInfo sono gestiti tramite eccezioni specifiche:

- HTTP 401: `EIAM4DSessionEndedException`, che deriva da `EIAM4DRefreshTokenExpiredException` e viene quindi intercettata anche da un gestore già predisposto per quest'ultima. `LoadUser` e `GetUserInfo` ripetono la richiesta una sola volta con un access token rinnovato e cancellano la sessione memorizzata solo se anche il nuovo tentativo riceve HTTP 401;
- altri codici HTTP 4xx: `EIAM4DHTTPClientErrorException`;
- HTTP 5xx e 429: `EIAM4DHTTPServerErrorException`, con la proprietà `RetryAfterSeconds`.

Prima (3.0), recupero dei dati dell'utente dall'ID token:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      ShowMessage('Logged in as ' + LClient.GetIDTokenClaims.PreferredUsername);
    end)
  .Run;
```

Dopo (3.1), accesso ai dati dell'utente già recuperati durante il login:

<!-- snippet ver=3.0 kind=body ctx=client,ui uses=IAMClient4D.User -->
```delphi
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      var LUser := LClient.GetUser; // nessuna chiamata di rete: caricato dal login
      if Assigned(LUser) then
        ShowMessage('Logged in as ' + LUser.Username.ValueOrDefault(LUser.Sub));
    end)
  .Run;
```

Per mantenere il comportamento del login della 3.0, senza effettuare la chiamata a UserInfo:

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.User -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('https://keycloak.example.com', 'demo', 'demo_public')
  .WithUserLoadMode(ulmTokenOnly) // l'utente dal solo id_token
  .Build;
```

**Cosa fare:** utilizzare `GetUser` per accedere ai dati dell'utente e `LoadUser` quando è necessario aggiornarli interrogando nuovamente UserInfo. Per evitare chiamate a UserInfo non necessarie durante il login, utilizzare `ulmAuto`; se il login non deve dipendere affatto da UserInfo, utilizzare `ulmTokenOnly`.

### 11.3 DMVC: `LoggedUser.UserName` è sempre lo username

Nella 3.0, `LoggedUser.UserName` conteneva il valore di `preferred_username` oppure, in sua assenza, l'indirizzo email o il subject. Nella 3.1 contiene invece il valore del claim associato allo username in `User.ClaimMap` (`preferred_username` per impostazione predefinita).

Se l'access token non contiene questo claim, per una action protetta i dati dell'utente vengono recuperati da UserInfo dopo l'autorizzazione, anche in modalità `ulmTokenOnly`. Lo username così ottenuto viene assegnato a `UserName`. Se lo username non è presente nemmeno nella risposta di UserInfo, la action restituisce HTTP 403 `insufficient_scope` e viene registrato nel log un warning con il nome del claim mancante.

Prima (3.0), `UserName` poteva contenere anche l'indirizzo email o il subject:

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx -->
```delphi
var LKey := Context.LoggedUser.UserName; // username, e-mail o subject
```

Dopo (3.1), ogni informazione viene recuperata dalla proprietà corrispondente:

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx uses=IAMClient4D.User -->
```delphi
var LUser := Context.IAMUser;
var LEmail := LUser.Email.ValueOrDefault; // '' se assente
var LSubject := LUser.Sub;
```

**Cosa fare:**

- Aggiornare il codice che recuperava l'email o il subject da `UserName`, utilizzando rispettivamente `Context.IAMUser.Email` e `Context.IAMUser.Sub` (oppure `LoggedUser.CustomData['email']` e `['sub']`).
- Per i token machine-to-machine privi di username (emessi da identity provider che non valorizzano `preferred_username`), associare lo username a un claim presente nel token, valorizzare `LoggedUser.UserName` in un claims transformer oppure abilitare `Config.User.UsernameFallbackToSubject`. In quest'ultimo caso, `UserName` assume il valore `sub:` seguito dal subject oppure, in sua assenza, `client:` seguito dall'`azp`.
- Una lista vuota di ruoli richiesti non consente più l'accesso a una action: `Context.RequireAllRoles([])` restituisce HTTP 403, esattamente come `RequireAnyRole([])`, e `HasAllRoles([])` restituisce `False`.

### 11.4 Flusso di login

- Le chiamate a `Logout` e `RevokeTokens`, così come la cancellazione di una sessione in seguito a un refresh o a una richiesta UserInfo rifiutati, non interrompono più un login in corso. Il login può proseguire e completarsi tramite la relativa callback. Per annullarlo esplicitamente, chiamare `CancelAuthorizationFlow`.
- `CompleteAuthorizationFlow` e `CompleteAuthorizationFlowAsync` sono riservati alla modalità di callback esterna (`cbmExternal`). Se utilizzati con il server di callback locale o con l'app redirect, sollevano `EIAM4DException`: in queste modalità è la callback a completare il login avviato da `StartAuthorizationFlowAsync`.
- Nella modalità di callback esterna è necessario chiamare `InitializeAuthorizationFlow` prima di ogni login, quindi utilizzare `GenerateAuthURL`. Una volta terminato il login (con successo, errore o annullamento), `GenerateAuthURL` solleva `EIAM4DException` con il messaggio "not initialized". Nella 3.0 restituiva invece un URL contenente lo state del flusso già terminato, che non poteva più essere completato da una callback.
- Il server di callback locale invia la pagina di risposta prima dello scambio del codice di autorizzazione. Per questo motivo il titolo predefinito è ora "Return to the application", anziché "Authorization Successful". È possibile personalizzare i testi con `WithCallbackPages`.

Prima (3.0), visualizzazione di un nuovo link dopo un tentativo di login fallito:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
ShowMessage(LClient.GenerateAuthURL);
```

Dopo (3.1):

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient.InitializeAuthorizationFlow; // prima di ogni login, anche dopo uno fallito
ShowMessage(LClient.GenerateAuthURL);
```

### 11.5 Interfacce: solo per chi implementa

Come per la 3.0 (vedere la sezione [3.1](#31-nuovi-metodi-solo-per-chi-implementa)), il codice che utilizza le interfacce continua a compilare senza modifiche. È invece necessario adeguare eventuali implementazioni personalizzate:

| Interfaccia | Cambiamento |
|---|---|
| `IIAM4DClient` | Aggiunti `GetUser`, `LoadUser`, `LoadUserAsync` e la proprietà `User` |
| `IIAM4DClientConfigBuilder` | Aggiunti `WithUserLoadMode`, `WithUserClaim`, `WithUserClaimMap`, `WithUserRequiredProperties`, `WithUserRequiredClaims`, `WithUserOptions`, `WithSSLValidator`, `WithConnectionTimeout`, `WithResponseTimeout`, `WithCallbackPages` |
| `IIAM4DUserManager`, `IIAM4DUserManagerAsync` | Aggiunti `RevokeUserConsent`, `RevokeUserConsentAsync` |
| `IIAM4DHttpCallbackServer` | Aggiunto `SetPageTexts` (la proprietà `PageTexts` è ora modificabile) |
| `IIAM4DCallbackHandler` | Rimossi `SetOnAuthorizationComplete` e `SetOnAuthorizationError`, oltre ai metodi protected `NotifyAuthorizationComplete` e `NotifyAuthorizationError` di `TIAM4DCallbackHandlerBase` |
| `IIAM4DTokenStorage` | Se `SaveTokens` solleva un'eccezione, i token precedentemente memorizzati devono rimanere invariati. Il client si basa su questa garanzia per mantenere la sessione precedente |
| `IIAM4DSSLCertificateValidator` | Un validatore personalizzato deve applicare la modalità impostata tramite `SetValidationMode` e restituirla in `GetValidationMode`. Non è consentito condividere la stessa istanza di `TIAM4DSSLCertificateValidator` tra configurazioni con modalità di validazione diverse |

### 11.6 Controlli più severi

I controlli descritti di seguito non richiedono modifiche al codice se la configurazione è già corretta:

- **HTTP in chiaro:** se il base URL dell'Admin API utilizza HTTP in chiaro verso un host diverso dal loopback, alla creazione del manager viene sollevata `EIAM4DInvalidConfigurationException`. Negli ambienti di test è possibile passare `AAllowInsecureHTTP` oppure creare il manager a partire da un `TIAM4DKeycloakClient` configurato con `WithAllowInsecureHTTP`, per l'host del relativo `BaseURL` o issuer. Anche un realm sul loopback che pubblica nel documento di discovery endpoint HTTP in chiaro verso un altro host richiede `WithAllowInsecureHTTP`.
- **JWT e JWKS:** vengono rifiutati i token con nomi duplicati nell'header o nel payload. Una chiave RSA deve dichiarare `kty` con valore `RSA` e utilizzare la codifica base64url canonica per tutti i parametri. Se la chiave di un token non è utilizzabile, viene sollevata `EIAM4DJWKSKeyNotFoundException` anziché `EIAM4DJWTSignatureInvalidException`.
- **Claim:** la lettura dei claim è ora uniforme in tutta la libreria. Un valore `null` equivale a un claim assente, `1` non viene più interpretato come true e una NumericDate (`exp`, `iat`, `auth_time`, ...) deve essere un numero JSON. In DMVC, `GetCustomClaim` restituisce gli oggetti e gli array nella loro rappresentazione JSON compatta.
- **`prompt`:** `WithPrompt` e `WithAuthRequestOptions` accettano esclusivamente i valori `none`, `login`, `consent`, `select_account` e `create`, separati da spazi. Il valore `none` non può essere combinato con altri valori. Un valore non ammesso genera `EArgumentException`.
- **Dimensione delle risposte:** le risposte HTTP sono limitate a 1 MiB per gli endpoint token, UserInfo, revoca e fine sessione, discovery e JWKS, e a 16 MiB per l'Admin API. Il superamento del limite genera `EIAM4DResponseTooLargeException`, `EIAM4DJWKSUnavailableException` nel provider JWKS oppure `EIAM4DDiscoveryFailedException` durante la discovery del client Keycloak.
- **Logout:** se non sono disponibili né un refresh token né un ID token, `Logout` solleva `EIAM4DException`.
- **Messaggi di validazione:** `TIAM4DUserHelper.IsValid` restituisce i messaggi di `TIAM4DUserManagementValidator` (per esempio `Username cannot be empty`).

### 11.7 Provider di storage LockBox3

Il provider LockBox3 utilizza ora AES-256-CBC standard e un nuovo formato dei frame cifrati, incompatibile con quelli delle versioni precedenti. Poiché lo storage AES dei token conserva i frame soltanto in memoria, dopo l'aggiornamento è sufficiente eseguire un nuovo login. Se un'applicazione ha salvato autonomamente un frame altrove, è necessario cifrarlo nuovamente.

### 11.8 Deprecati nella 3.1

| Deprecato | Da usare al suo posto |
|---|---|
| `GetUserInfo` / `GetUserInfoAsync`, `TIAM4DUserInfo`, i campi relativi ai dati dell'utente di `TIAM4DIDTokenClaims` (`PreferredUsername`, `Email`, `Name`) e di `Context.JWT` | `GetUser` / `LoadUser`, `Context.IAMUser`. La deprecazione è per ora segnalata soltanto nella documentazione: la direttiva verrà introdotta in una successiva minor release e la rimozione avverrà in una major release |
| `TIAM4DClientConfig.Create`, `CreateForAuthorizationCode`, `CreateForClientCredentials`, `CreateForPassword` (W1000, rimossi nella 4.0.0) | Utilizzare il builder: `TIAM4DClientConfigBuilder.New.ForAuthorizationCode`, `ForClientCredentials` o `ForPassword`, quindi `Config` per ottenere il record |
| `WithTimeouts` del builder (W1000, rimosso nella 4.0.0) | `WithConnectionTimeout` e `WithResponseTimeout` |
| `cpCustom`, `scpCustom` (le factory sollevano `EArgumentException`; rimossi nella 4.0.0) | Passare direttamente l'istanza del provider: `TIAM4DJWTValidatorFactory.CreateValidator` con un `IIAM4DCryptoProvider`, `TIAM4DAESMemoryTokenStorageRawKey32.Create` con un `IIAM4DStorageCryptoProvider` |
| `TIAM4DJWTMiddleware` (deprecato dalla 3.0.0, rimosso nella 4.0.0) | `IAM4DJWTBundle` |

Anche i simboli già deprecati nella 3.0.0 (le eccezioni che non vengono mai sollevate e le costanti DMVC `CONTEXT_KEY_STD_JSON`, `CONTEXT_KEY_KC_JSON`, `CACHE_KEY` e `KC_CACHE_KEY`) verranno rimossi nella 4.0.0.

---

## 12. Checklist

I punti da 1 a 10 riguardano la migrazione dalla 2.x. I punti da 11 a 16 si applicano a tutte le migrazioni verso la 3.1.

1. Verificare le versioni dei prerequisiti: DMVCFramework 3.5.0 o successiva, Delphi 12 o successiva e Keycloak 25 o successiva. A partire da Keycloak 26.8.2, aggiungere `kc-admin-api` al client utilizzato per l'Admin API.
2. Verificare che gli URL utilizzino `https`, non richiedano redirect e che l'issuer corrisponda all'`issuer` dichiarato nel documento di discovery. Riservare `WithAllowInsecureHTTP` agli ambienti di test.
3. Mantenere sincronizzati gli orologi del client e di Keycloak (la validazione dell'ID token prevede 5 minuti di tolleranza) e verificare che l'endpoint JWKS sia raggiungibile dal client.
4. Nella modalità di callback esterna, passare `iss` a `CompleteAuthorizationFlow`.
5. Gestire l'annullamento del login in `OnFinally`, non in `OnError`.
6. Rivedere i blocchi `except` per gestire `EIAM4DRefreshTokenExpiredException`, `EIAM4DNetwork*` e le eccezioni specifiche dell'Admin API, tenendo conto delle modifiche alle classi base.
7. Utilizzare `UpdateUser` con un record completo (recuperare il profilo, modificarlo e aggiornarlo). Rispettare maiuscole e minuscole nei nomi di ruoli e gruppi e tenere conto che `GetGroups` restituisce l'intera gerarchia.
8. Sostituire `TIAM4DTokenValidator` e rimuovere i riferimenti alle eccezioni e alle chiavi di contesto deprecate.
9. In Async.Core, gestire `EAsyncTimeoutException` e utilizzare `dmInline` o `CheckSynchronize` nelle applicazioni prive di message loop.
10. Per DMVCFramework, utilizzare `IAM4DJWTBundle` configurando `Audience`, gestire il preflight CORS prima del filtro, contrassegnare i documenti pubblici con `[IAM4DPublic]` e leggere le date di `CustomData` in formato ISO 8601 UTC.
11. Aggiornare il search path: utilizzare `src\DMVC` al posto di `src\DMVCMiddleware` e rimuovere `src\Lib\DelphiCSPRNG\src`. Verificare di utilizzare DMVCFramework 3.5.0 (release definitiva) o successiva e, dove servono, TMS 1.5.1 o successivo oppure TaurusTLS 1.1.0.61 o successivo.
12. Per il login, verificare che l'endpoint UserInfo sia raggiungibile oppure configurare `WithUserLoadMode(ulmAuto)` / `ulmTokenOnly`. Recuperare i dati dell'utente tramite `GetUser` e gestire `EIAM4DSessionEndedException`.
13. In DMVCFramework, leggere l'email e il subject da `Context.IAMUser`, non da `LoggedUser.UserName`. Prevedere uno username per i token machine-to-machine (mappa dei claim, claims transformer o `UsernameFallbackToSubject`) e verificare che le liste dei ruoli richiesti non siano vuote.
14. Nella modalità di callback esterna, chiamare `InitializeAuthorizationFlow` prima di ogni `GenerateAuthURL`. Utilizzare `CompleteAuthorizationFlow` soltanto in questa modalità e `CancelAuthorizationFlow` per interrompere un login in corso.
15. Aggiornare le eventuali implementazioni personalizzate delle interfacce elencate nella sezione 11.5.
16. Sostituire le chiamate e i simboli deprecati: `GetUserInfo`, `TIAM4DClientConfig.Create*`, `WithTimeouts`, `cpCustom` / `scpCustom`.
