# Integrazione con DMVCFramework

<!-- Traduzione italiana di docs/reference/DMVC.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](DMVC.md) | **Italiano**

IAMClient4D protegge con JWT le API REST di DelphiMVCFramework tramite un filter bundle. Il bundle valida il bearer token di ogni richiesta, popola `Context.LoggedUser` e i claim tipizzati, risponde con HTTP 401 o 503 quando serve e aggiunge lo schema di autenticazione bearer ai documenti Swagger/OpenAPI.

Le unit dell'integrazione si trovano in `src/DMVC`, nel namespace `IAMClient4D.DMVC.*`. La validazione dei token è affidata a `TIAM4DJWTValidator`, che verifica la firma e i claim `iss`, `aud` ed `exp` e recupera il JWKS (vedere [Security.md](Security.it.md)). Per ottenere i token da un'applicazione client, vedere [Core.md](Core.it.md).

**Requisiti**: i filter bundle e `TMVCUser` richiedono DMVCFramework 3.5.0 o successiva. DMVCFramework non è incluso nella libreria: gli esempi e i test lo trovano tramite la proprietà MSBuild `DMVCDir` (vedere il [README](../../README.it.md)). L'integrazione funziona con gli host di DMVC 3.5: Indy Direct, WebBroker e HTTP.sys. Per l'aggiornamento dalla 2.x, vedere [MIGRATION_3.1.md, sezione 9](../MIGRATION_3.1.it.md#9-dmvcframework).

**Esempio**: [`samples/DMVC/ScientificCalculator`](../../samples/DMVC/ScientificCalculator/README.it.md) mostra la stessa API servita due volte, da un server con controller e da un server Minimal API. Comprende ruoli client, Swagger UI e un client web, e usa l'ambiente Keycloak descritto in [Docker/README.md](../../Docker/README.it.md) (issuer `http://localhost:18180/auth/realms/iamclient4d`, audience `api-server`).

## Indice

- [Unit](#unit)
- [Registrazione dei filtri](#registrazione-dei-filtri)
- [Funzioni dei filtri](#funzioni-dei-filtri)
- [TIAM4DJWTMiddlewareConfig](#tiam4djwtmiddlewareconfig)
- [Authenticator](#authenticator)
- [Le fasi di una richiesta](#le-fasi-di-una-richiesta)
- [Endpoint pubblici](#endpoint-pubblici)
- [Ruoli e scope](#ruoli-e-scope)
- [Helper per i controller](#helper-per-i-controller)
- [L'utente: Context.IAMUser](#lutente-contextiamuser)
- [DTO dei claim](#dto-dei-claim)
- [Trasformazione dei claim](#trasformazione-dei-claim)
- [Swagger / OpenAPI](#swagger--openapi)
- [Chiavi del contesto e utility](#chiavi-del-contesto-e-utility)
- [Log](#log)
- [Middleware deprecato](#middleware-deprecato)
- [Applicazioni web](#applicazioni-web)
- [Test](#test)

## Unit

| Unit | Contenuto |
|------|---------|
| `IAMClient4D.DMVC.Filters` | `IAM4DJWTBundle`, `IAM4DJWTEndpointFilter`, `IAM4DSwaggerSecurityHTTPFilter` |
| `IAMClient4D.DMVC.Authenticator` | `TIAM4DJWTMiddlewareConfig`, `IIAM4DJWTAuthenticator`, `TIAM4DJWTAuthenticator` |
| `IAMClient4D.DMVC.Attributes` | `[IAM4DPublic]` |
| `IAMClient4D.DMVC.User` | `TIAM4DUserProviderConfig`, `IIAM4DUserProvider`: regolano il caricamento di `Context.IAMUser` ed espongono `Invalidate` per la relativa cache UserInfo. L'implementazione del provider si trova in `IAMClient4D.DMVC.User.Internal` e non fa parte dell'API pubblica |
| `IAMClient4D.DMVC.Helpers` | `TIAM4DJWTHelper`, class helper per `TWebContext`: `JWT`, `Keycloak`, `Require*`, claim personalizzati |
| `IAMClient4D.DMVC.DTO` | `TIAM4DJWTClaims`, `TIAM4DKeycloakClaims`, `TIAM4DKeycloakRealmAccess`, `TIAM4DKeycloakClientAccess` |
| `IAMClient4D.DMVC.ClaimsTransformation` | `IIAM4DClaimsTransformer`, `TIAM4DRolesClaimsTransformer` |
| `IAMClient4D.DMVC.Common` | Chiavi del contesto, `BearerChallenge`, `SanitizeLogText`, `CaseInsensitiveComparer` |
| `IAMClient4D.DMVC.Middleware` | `TIAM4DJWTMiddleware`, deprecato |
| `IAMClient4D.DMVC.Internal` | Condivisa dai filtri e dal middleware; non fa parte dell'API pubblica |

## Registrazione dei filtri

### A livello di engine

`FEngine.Use(IAM4DJWTBundle(...))` protegge tutte le action dei controller e tutte le route Minimal API. L'ordine in cui si registrano i filtri dell'engine è importante: il primo filtro registrato è il più esterno.

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine uses=MVCFramework.Filters.OpenAPI,MVCFramework.OpenAPI3 -->
```delphi
var LInfo := Default(TMVCOpenAPIInfo);
LInfo.Title := 'Calculator API';
LInfo.Version := '1.0';

// 1. Prima il CORS: risponde al preflight prima che venga chiesto un token. Il browser legge
//    la challenge (401/403) e Retry-After (503) solo tramite gli header esposti
FEngine.Use(CORSHTTPFilter('http://localhost:8092', False, 'WWW-Authenticate,Retry-After'));

// 2. Controllo del token
FEngine.Use(IAM4DJWTBundle(
  'http://localhost:18180/auth/realms/iamclient4d', // Issuer: discovery OIDC e JWKS
  'api-server'));                                   // Audience: il client ID di questa API

// 3. Il documento dopo il bundle: lo schema bearer viene aggiunto in uscita
FEngine.Use(OpenAPIHTTPFilter(FEngine, LInfo, '/openapi.json'));
```

- Le richieste gestite prima del routing, come il preflight CORS, i documenti Swagger/OpenAPI serviti da `SwaggerHTTPFilter`/`OpenAPIHTTPFilter` e i file statici, non arrivano mai alla validazione del token. L'endpoint filter viene eseguito dopo il routing.
- Le richieste OPTIONS che arrivano a una action vengono autenticate come quelle con qualsiasi altro metodo HTTP. Il preflight deve quindi essere gestito dal filtro CORS.
- Per rendere pubblico un controller o una singola action, contrassegnarli con `[IAM4DPublic]`. Le action in overload (con lo stesso nome di metodo) sono pubbliche solo se tutti gli overload hanno l'attributo. Le route Minimal API coperte dal bundle registrato sull'engine richiedono sempre un token, a meno che non sia attivo `AllowAnonymous`.

### Sui gruppi di route Minimal API

Se alcune route Minimal API devono restare pubbliche, registrare l'endpoint filter soltanto sui gruppi di route protetti. Se i gruppi condividono un authenticator, usano lo stesso validatore e la stessa cache JWKS.

Un bundle registrato su un gruppo di route aggiunge il proprio filtro HTTP all'engine dopo i filtri registrati durante la configurazione dell'engine, e quindi non vede il documento Swagger/OpenAPI. Per includere lo schema bearer nel documento, registrare esplicitamente `IAM4DSwaggerSecurityHTTPFilter()` sull'engine.

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine uses=MVCFramework.MinimalAPI,IAMClient4D.DMVC.Helpers -->
```delphi
var LAuthenticator: IIAM4DJWTAuthenticator := TIAM4DJWTAuthenticator.Create(
  TIAM4DJWTMiddlewareConfig.Create('http://localhost:18180/auth/realms/iamclient4d', 'api-server', ''));

FEngine.Use(IAM4DSwaggerSecurityHTTPFilter()); // schema bearer nel documento

// Gruppo protetto: token (401), poi ruolo (403, filtro DMVC su LoggedUser.Roles)
FEngine.Prefix('/api/math')
  .Use(IAM4DJWTEndpointFilter(LAuthenticator))
  .Use(RequireRoleEndpointFilter('calculator-user'))
  .MapGet<TWebContext>('/whoami',
    function(AContext: TWebContext): IMVCResponse
    begin
      Result := Ok(AContext.JWT.PreferredUsername);
    end);

// Gruppo pubblico: nessun filtro
FEngine.Prefix('/api/public')
  .MapGet('/ping',
    function: IMVCResponse
    begin
      Result := Ok('pong');
    end);
```

`TMVCRouteGroup` è un record e `Use` restituisce un nuovo gruppo: concatenare le chiamate oppure conservare il gruppo restituito. Un bundle si può registrare una sola volta: registrare lo stesso bundle sia sull'engine sia su un gruppo, o registrarlo due volte, solleva `EMVCConfigException` (DMVC). Quando più bundle o endpoint filter condividono un authenticator, il token viene validato una sola volta per richiesta.

## Funzioni dei filtri

Unit `IAMClient4D.DMVC.Filters`.

| Funzione | Restituisce | Note |
|----------|---------|-------|
| `IAM4DJWTBundle(AConfig)` | `IMVCFilterBundle` | Crea un `TIAM4DJWTAuthenticator` dalla configurazione |
| `IAM4DJWTBundle(AIssuer, AAudience, ASSLValidationMode = svmStrict, AExpectedAzp = '')` | `IMVCFilterBundle` | Configurazione ottenuta da `TIAM4DJWTMiddlewareConfig.Create(AIssuer, AAudience, '')` più le due impostazioni |
| `IAM4DJWTBundle(AAuthenticator)` | `IMVCFilterBundle` | Usa un authenticator esistente, che sia un'istanza condivisa o un'implementazione personalizzata. `nil` solleva `EIAM4DInvalidConfigurationException` |
| `IAM4DJWTEndpointFilter(...)` | `TMVCEndpointFilter` | Offre gli stessi tre overload del bundle, con la validazione del token ma senza l'integrazione con Swagger |
| `IAM4DSwaggerSecurityHTTPFilter` | `TMVCHTTPFilter` | Aggiunge lo schema bearer ai documenti Swagger 2.0 / OpenAPI 3. È incluso anche nel bundle |

Il bundle è composto da un filtro HTTP (`IAM4DSwaggerSecurityHTTPFilter`) e da un endpoint filter (`IAM4DJWTEndpointFilter`). L'endpoint filter esegue questi passi:

1. Chiama `AuthenticateRequest` per ogni richiesta, comprese quelle dirette ad action pubbliche: così anche una action pubblica può identificare l'utente quando riceve un token valido.
2. Lascia proseguire le action dei controller contrassegnate con `[IAM4DPublic]`.
3. Negli altri casi chiama `AuthorizeRequest`. Se l'accesso è negato, la risposta 401 o 503 è già stata scritta e il filtro restituisce `nil` senza eseguire la action.
4. Se `LoggedUser.UserName` è ancora vuoto perché il token non contiene lo username, lo recupera da UserInfo (vedere [AuthorizeRequest](#authorizerequest)). Se il caricamento dell'utente fallisce, il filtro restituisce una risposta 401, 403, 500 o 503, con le stesse regole di `Context.IAMUser`, e la action non viene eseguita.

Queste risposte usano `application/json`, anche se la action dichiara un content type diverso tramite `[MVCProduces]`.

## TIAM4DJWTMiddlewareConfig

Definito in `IAMClient4D.DMVC.Authenticator`, con un alias in `IAMClient4D.DMVC.Middleware`. Il record ha un operatore `Initialize`: ogni variabile di questo tipo parte quindi con i valori predefiniti elencati sotto, anche quando una variabile locale viene popolata campo per campo senza chiamare `Create`.

`class function Create(const AIssuer, AAudience, AJWKS_URL: string): TIAM4DJWTMiddlewareConfig` inizializza il record con i valori predefiniti e imposta i tre campi passati.

| Campo | Predefinito | Significato |
|-------|---------|---------|
| `Issuer` | `''`, obbligatorio | `iss` atteso. La discovery e le chiavi di firma vengono recuperate solo per questo issuer |
| `Audience` | `''` | `aud` atteso (il client ID dell'API). Viene usata anche come `realm` nelle challenge di autenticazione e identifica il client i cui ruoli vengono aggiunti a `LoggedUser.Roles` |
| `AudienceValidationEnabled` | `True` | Con `False` vengono accettati i token emessi per qualsiasi client del realm (all'avvio viene registrato un warning) |
| `JWKS_URL` | `''` | Se vuoto, si usa la discovery OIDC a partire da `Issuer`. Se valorizzato, si usa direttamente l'endpoint JWKS dell'issuer, senza discovery |
| `JWKSCacheDurationMinutes` | 60 | TTL della cache JWKS; con valori pari a 0 o inferiori resta il predefinito del provider |
| `ClockSkewSeconds` | 60 | Tolleranza per la differenza tra gli orologi applicata dal validatore quando controlla i timestamp |
| `TokenHeaderName` | `'Authorization'` | Header che contiene il token; un nome vuoto solleva un'eccezione |
| `TokenPrefix` | `'Bearer '` | Prefisso dello schema, confrontato senza distinguere maiuscole e minuscole (RFC 7235). Un header con un altro schema (es. `Basic`) viene trattato come assenza di token |
| `SubjectClaimName` | `'sub'` | Claim memorizzato in `LoggedUser.CustomData['sub']`. Stringhe, numeri e booleani vengono rappresentati come testo. Se il claim manca, è `null`, è una stringa vuota o di soli spazi, un oggetto o un array, si usa `sub`. Serve per `LoggedUser.UserName` solo quando è attivo `User.UsernameFallbackToSubject` (`sub:` seguito dal subject). Deve essere una chiave di primo livello, non un percorso JSON |
| `RolesClaimName` | `'roles'` | Claim di primo livello (un array di stringhe o una singola stringa) i cui ruoli vengono aggiunti a `LoggedUser.Roles`; `''` lo disattiva |
| `AllowAnonymous` | `False` | Lascia proseguire come anonime le richieste senza token. I token che non superano la validazione vengono comunque rifiutati |
| `SSLValidationMode` | `svmStrict` | Validazione TLS per le richieste di discovery, JWKS e UserInfo (solo UserInfo con un validatore JWT personalizzato). Usare `svmAllowSelfSigned` solo negli ambienti di test (viene registrato un warning) |
| `PinnedPublicKeys` | `nil` | Pin SHA-256 della chiave pubblica del certificato dell'identity provider (nel formato accettato da `IIAM4DClient.AddPinnedPublicKeys`), applicati alle richieste di discovery, JWKS e UserInfo. Non si può combinare con `SSLValidator`. Su Linux solleva `ENotSupportedException` |
| `SSLValidator` | `nil` | Validatore dei certificati per le richieste di discovery, JWKS e UserInfo. Con un validatore JWT personalizzato vale solo per UserInfo; se non vengono indicati né un issuer né `User.UserInfoEndpoint`, non viene usato e la sua modalità non viene impostata. La modalità del validatore viene impostata a `SSLValidationMode` e resta tale per tutta la vita dei componenti che lo usano (il provider JWKS dell'authenticator e il client UserInfo del suo `UserProvider`). Riutilizzare lo stesso validatore in una configurazione con una modalità diversa solleva `EIAM4DInvalidConfigurationException`. Usare un validatore per configurazione, condiviso tra i relativi web module. Il validatore viene chiamato solo in `svmAllowSelfSigned`, quando sono configurati dei pin oppure su Android |
| `ExpectedAzp` | `''` | `azp` richiesto (non controllato se vuoto). Anche i ruoli di questo client vengono aggiunti a `LoggedUser.Roles` |
| `RequireAzpWhenMultipleAud` | `True` | Richiede `azp` quando `aud` contiene più valori |
| `HTTPConnectTimeoutMs` | 10000 | Il recupero della discovery e del JWKS avviene nel thread della richiesta |
| `HTTPReceiveTimeoutMs` | 15000 | |
| `ExpectedTokenType` | `'Bearer'` | `typ` atteso nel payload (Keycloak usa `Bearer` per gli access token e `ID` per gli id_token). I token senza `typ` vengono accettati; `''` disattiva il controllo |
| `AllowedHeaderTypes` | `['JWT', 'at+jwt']` | Valori di `typ` accettati nell'header. `at+jwt` è definito dalla RFC 9068 (opzione del client Keycloak: "Use 'at+jwt' as access token header type"). Usare `['at+jwt']` per accettare solo quel tipo oppure `['JWT']` per mantenere il comportamento della 2.x |
| `RejectedTokenWarningIntervalSec` | 10 | Per i token rifiutati registra al massimo un warning per intervallo; gli altri rifiuti vengono registrati a livello debug. Con 0 ogni rifiuto viene registrato come warning |
| `ClaimsTransformer` | `nil` | Vedere [Trasformazione dei claim](#trasformazione-dei-claim) |
| `User` | solo token | `TIAM4DUserProviderConfig`: stabilisce come viene caricato `Context.IAMUser`. Vedere [L'utente](#lutente-contextiamuser) |

Con un validatore personalizzato (`TIAM4DJWTAuthenticator.Create(AValidator, AConfig)`) la configurazione va fatta direttamente sul validatore: `JWKS_URL`, `JWKSCacheDurationMinutes`, `PinnedPublicKeys`, `ExpectedTokenType` e `AllowedHeaderTypes` vengono ignorati, e se si indicano `JWKS_URL` o dei pin viene registrato un warning. In questo caso i timeout HTTP, `SSLValidationMode` e `SSLValidator` valgono solo per l'endpoint UserInfo usato da `Context.IAMUser`.

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine -->
```delphi
var LConfig := TIAM4DJWTMiddlewareConfig.Create(
  'http://localhost:18180/auth/realms/iamclient4d', 'api-server', '');
LConfig.ClockSkewSeconds := 30;
LConfig.AllowedHeaderTypes := ['at+jwt']; // solo access token RFC 9068
LConfig.ExpectedAzp := 'calculator-web';  // solo i token emessi per questo client
FEngine.Use(IAM4DJWTBundle(LConfig));
```

### Errori all'avvio

`EIAM4DInvalidConfigurationException` (unit `IAMClient4D.Exceptions`) viene sollevata alla creazione dell'authenticator, sia diretta sia tramite un bundle o una funzione di filtro, nei casi seguenti:

- `Issuer` è vuoto o contiene solo `/` (solo con il validatore integrato);
- `Issuer` o `User.UserInfoEndpoint` non è un URL `http://` o `https://` valido con un host;
- `TokenHeaderName` è vuoto;
- `Audience` è vuota mentre `AudienceValidationEnabled` è `True` (solo con il validatore integrato);
- sono impostati sia `PinnedPublicKeys` sia `SSLValidator`, oppure un pin ha un formato non valido;
- il validatore rifiuta `AllowedHeaderTypes`;
- `User.UserInfoEndpoint` usa HTTP in chiaro verso un host diverso dal loopback senza `User.AllowInsecureHTTP`, a meno che lo stesso `Issuer` non usi HTTP in chiaro verso un host diverso dal loopback (non contano un issuer HTTPS, un issuer sul loopback o un issuer vuoto con un validatore personalizzato): l'access token viaggerebbe in chiaro;
- `User.LoadMode` non è `ulmTokenOnly` e non sono impostati né `Issuer` né `User.UserInfoEndpoint` (con un validatore personalizzato): non è possibile determinare l'endpoint UserInfo;
- `User.CacheTTLSeconds` è negativo oppure `User.MaxCacheEntries` è minore di 1.

## Authenticator

Definito in `IAMClient4D.DMVC.Authenticator`. L'authenticator è il componente di autenticazione comune al bundle, all'endpoint filter e al middleware deprecato. Se deve essere condiviso tra più filtri, crearne esplicitamente un'istanza.

| Membro | Descrizione |
|--------|-------------|
| `TIAM4DJWTAuthenticator.Create(AConfig)` | `TIAM4DJWTValidator` integrato con un `TIAM4DJWKSProvider` dedicato |
| `TIAM4DJWTAuthenticator.Create(AValidator, AConfig)` | Usa un `IIAM4DJWTValidator` personalizzato. Applica `ClockSkewSeconds` e, se il validatore supporta `IIAM4DJWTValidatorConfigurable`, le impostazioni di audience e `azp` di `AConfig`. Se `ExpectedAzp` è vuoto, un'impostazione `azp` già presente viene mantenuta. `Audience` può essere vuota. Un validatore `nil` solleva un'eccezione |
| `AuthenticateRequest(AContext)` | Valida il bearer token, se presente, e pubblica il risultato (vedere sotto). Non impedisce alla richiesta di proseguire. Viene eseguito una volta per richiesta e per authenticator |
| `AuthorizeRequest(AContext): Boolean` | Applica la politica di autenticazione: restituisce `True` per proseguire, oppure scrive una risposta 401/503 e restituisce `False` |
| `SetExpectedAzp(AValue)` | `''` elimina il controllo di `azp` |
| `SetRequireAzpWhenMultipleAud(AValue)` | |
| `SetAudienceValidationEnabled(AValue)` | Impostare `True` con `Audience` vuota solleva un'eccezione (solo con il validatore integrato) |
| `SetClaimsTransformer(AValue)` | `nil` = nessuno |
| `Config` | Copia della configurazione corrente |
| `UserProvider` | L'`IIAM4DUserProvider` usato da `Context.IAMUser` (disponibile solo sulla classe `TIAM4DJWTAuthenticator`): `Invalidate`, `Clear`, `CacheCount` |

I thread del server chiamano l'authenticator in modo concorrente. I suoi setter non sono thread-safe: va quindi configurato prima che il server inizi a gestire le richieste.

## Le fasi di una richiesta

### AuthenticateRequest

1. Imposta `Context.Data['JWT_Auth_Status']` a `not_authenticated` e `Context.Data['JWT_Realm']` ad `Audience`, poi cancella i claim e i dati dell'utente popolati da un eventuale authenticator precedente.
2. Legge l'header indicato da `TokenHeaderName`. Se non contiene `TokenPrefix`, la richiesta viene trattata come priva di token e l'autenticazione si ferma.
3. Imposta lo stato a `invalid_token` e valida il token. Se la validazione riesce, popola il contesto, chiama il claims transformer e imposta lo stato a `authenticated`.
4. Se la validazione fallisce (token rifiutato, validatore che non restituisce claim o errore imprevisto), lo stato resta `invalid_token`. Diventa `unavailable` se l'identity provider non è raggiungibile durante la discovery o il recupero del JWKS (`EIAM4DJWKSUnavailableException`), oppure se il claims transformer solleva un'eccezione. I claim e i dati di `LoggedUser` eventualmente popolati durante l'autenticazione vengono cancellati.

Se l'autenticazione riesce, vengono popolati questi dati:

| Destinazione | Contenuto |
|--------|---------|
| `LoggedUser.UserName` | Lo username, ricavato dal claim configurato in `User.ClaimMap` (`preferred_username` per impostazione predefinita), mai l'indirizzo email o il semplice subject. Se il token non contiene questo claim, in questa fase lo username resta vuoto (a meno che non sia attivo `User.UsernameFallbackToSubject`: `sub:` seguito dal subject, oppure `client:` seguito da `azp`). Su una route protetta, uno username mancante viene recuperato da UserInfo dopo l'autorizzazione (vedere sotto) |
| `LoggedUser.Realm` | `azp` se presente, altrimenti `Audience` |
| `LoggedUser.LoggedSince` | `iat` (UTC) se presente, altrimenti l'ora UTC corrente |
| `LoggedUser.Roles` | I ruoli del claim `RolesClaimName`, `realm_access.roles` e le voci di `resource_access` relative soltanto ad `Audience` ed `ExpectedAzp`. I duplicati vengono eliminati con confronti case-sensitive |
| `LoggedUser.CustomData` | `sub` (il subject ricavato da `SubjectClaimName`), `email` ed `email_verified` (`True`/`False`), `given_name`, `family_name`, `name`, `iss`, `sid`, `acr`; `exp`, `iat` e `auth_time` in ISO 8601 UTC (`2026-01-01T00:00:00.000Z`); `scopes` e `groups` come valori separati da virgole. Sono inclusi solo i claim presenti |
| `Context.Data` | `JWT_Claims_JSON` (claim) e `JWT_Token` (token grezzo). Vi si accede tramite `Context.JWT` e `Context.Keycloak` |

`LoggedUser` viene svuotato prima di applicare i dati del token: così i dati dell'utente già caricati da una sessione non si mescolano con quelli del token.

### AuthorizeRequest

| Stato | `AllowAnonymous` | Risposta |
|--------|------------------|--------|
| `authenticated` | qualsiasi | Prosegue |
| `not_authenticated` | `True` | Prosegue come anonima |
| `not_authenticated` | `False` | 401, `WWW-Authenticate: Bearer realm="<Audience>"`, messaggio `Missing or invalid Authorization header` |
| `invalid_token` | qualsiasi | 401, `WWW-Authenticate: Bearer realm="<Audience>", error="invalid_token", error_description="Invalid or expired JWT token"` |
| `unavailable` | qualsiasi | 503 `temporarily_unavailable`, con `Retry-After` se fornito dal provider JWKS: indica i secondi che mancano al suo prossimo tentativo, fino a un massimo di `IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS` (30). Se l'intervallo di aggiornamento supera i 30 s, il client può riprovare prima del prossimo tentativo e ricevere un altro 503 con l'attesa residua. Il client può riprovare con lo stesso token |

Il corpo della risposta ha la forma `{"error": "unauthorized" | "temporarily_unavailable", "message": "...", "status": 401 | 503}`. Il parametro `realm` viene omesso quando `Audience` è vuota. Le challenge seguono la RFC 6750: il parametro `error` è presente solo quando è stato inviato un token.

Per le action protette, dopo l'autorizzazione c'è un passo in più. Se `LoggedUser.UserName` è vuoto perché l'access token non contiene lo username (per esempio in un realm Keycloak configurato per tenere i dati personali fuori dagli access token), i dati dell'utente della richiesta vengono recuperati da UserInfo indipendentemente da `LoadMode`, e le richieste successive possono usare la [cache](#lutente-contextiamuser). Lo username recuperato viene assegnato a `LoggedUser.UserName`.

Un caricamento fallito produce le stesse risposte di `Context.IAMUser`, compresi il 401 quando la sessione è terminata e il 503 con `Retry-After` quando previsto. Se lo username manca anche in UserInfo, per esempio perché manca un mapper del client, la risposta è 403 `insufficient_scope` e un warning indica il claim mancante.

Una action protetta ha quindi sempre uno username. Due configurazioni possono però far rifiutare ogni richiesta: una mappa dei claim che disattiva lo username (`WithUsername('')`) e i token per cui lo username non è disponibile in nessuna delle due fonti, come i token machine-to-machine di un identity provider che non valorizza `preferred_username`. Per questo secondo caso ci sono tre alternative:

- Associare lo username a un claim già presente nel token (`User.ClaimMap := TIAM4DUserClaimMap.Default.WithUsername('client_id')`, oppure `'azp'` o `'sub'`).
- Attivare `User.UsernameFallbackToSubject`. Un token senza username riceve allora `sub:` seguito dal subject, oppure `client:` seguito dall'`azp` se il subject non è disponibile. Non viene fatta nessuna richiesta UserInfo apposta per recuperare lo username. In modalità `ulmTokenOnly`, `Context.IAMUser` viene costruito dal token e il suo `Username` resta assente; in `ulmAuto` e `ulmAlwaysUserInfo` può comunque recuperare dati da UserInfo.
- Valorizzare `LoggedUser.UserName` in un [claims transformer](#trasformazione-dei-claim). Il nome fornito viene mantenuto e UserInfo non viene chiamato per recuperarlo.

Le action pubbliche e le richieste anonime non eseguono questa ricerca dello username: per un token senza username, `LoggedUser.UserName` resta vuoto. A parte il controllo dello username appena descritto, le risposte 403 derivano soltanto dai [controlli di ruoli e scope](#ruoli-e-scope).

## Endpoint pubblici

L'attributo `IAM4DPublicAttribute` (unit `IAMClient4D.DMVC.Attributes`) rende pubbliche tutte le action se applicato alla classe di un controller, oppure una sola action se applicato a un metodo.

<!-- snippet ver=3.0 kind=decl ctx=dmvc_ctx uses=IAMClient4D.DMVC.Attributes -->
```delphi
type
  [MVCPath('/api')]
  TInfoController = class(TMVCController)
  public
    [MVCPath('/info')]
    [MVCHTTPMethod([httpGET])]
    [IAM4DPublic]
    function Info: IMVCResponse;
  end;

function TInfoController.Info: IMVCResponse;
begin
  // Un token valido viene comunque letto; uno non valido qui viene ignorato
  if Context.IsAuthenticated then
    Result := OKResponse('Hello ' + Context.JWT.PreferredUsername)
  else
    Result := OKResponse('Hello');
end;
```

- Una action pubblica viene eseguita in ogni caso, con un token mancante, non valido o valido. `Context.IsAuthenticated` è `True` solo se l'autenticazione riesce. Se il claims transformer fallisce, l'utente resta anonimo e `CustomData` è vuoto.
- L'attributo viene letto tramite RTTI e il nome qualificato della classe, e il risultato viene messo in cache per ogni action. Il controller deve quindi essere dichiarato nella sezione interface della sua unit: altrimenti le sue action restano protette e viene registrato un warning.
- Le route Minimal API non supportano questo attributo. Le route pubbliche vanno tenute in gruppi su cui il filtro non è registrato.
- I controller che servono un proprio documento Swagger/OpenAPI devono essere contrassegnati con `[IAM4DPublic]`, perché i percorsi dei documenti non sono esclusi automaticamente dall'autenticazione.

## Ruoli e scope

IAMClient4D non fornisce attributi per ruoli o scope. Gli attributi `[MVCRequiresAuthentication]` e `[MVCRequiresRole]` di DMVC sono elaborati dall'handler di autenticazione basata sui ruoli di DMVC, non dal filtro di IAMClient4D, e con `IAM4DJWTBundle` non hanno alcun effetto. Per applicare le regole di autorizzazione si usano i metodi e i filtri seguenti:

| Controllo | Dove | Legge | Risposta |
|-------|-------|-------|--------|
| `Context.RequireAnyRole`, `RequireAllRoles` | Action, `OnBeforeAction`, endpoint filter | `LoggedUser.Roles` | 403 `insufficient_scope` |
| `Context.RequireScope` | idem | claim `scope` (`scp` se assente) | 403 `insufficient_scope` con `scope="..."` |
| `Context.RequireRealmRole`, `RequireAnyRealmRole` | idem | `realm_access.roles` del token | 403 `insufficient_scope` |
| `Context.RequireGroup` | idem | claim `groups` del token | 403 `insufficient_scope` |
| `RequireRoleEndpointFilter` (DMVC, `MVCFramework.Filters`) | Gruppo Minimal API, dopo il filtro di IAMClient4D | `LoggedUser.Roles` (almeno uno) | 401 se `LoggedUser.IsValid` è false, 403 `Insufficient privileges`, nessuna challenge |

Tutti i confronti sono case-sensitive, coerentemente con le regole di Keycloak sui nomi dei ruoli. `LoggedUser.Roles` contiene un'unica lista di nomi, quindi un ruolo del realm e un ruolo client con lo stesso nome corrispondono a una sola voce. Per distinguerli, usare `Context.Keycloak.RealmAccess.HasRole` o `Context.Keycloak.GetClientAccess('<client>').HasRole`. `RequireRealmRole` e `RequireGroup` leggono entrambi il token firmato, quindi la trasformazione dei claim non ne influenza il risultato.

Per applicare la stessa regola di autorizzazione a un intero controller:

<!-- snippet ver=3.0 kind=decl ctx=dmvc_ctx -->
```delphi
type
  [MVCPath('/api/advanced')]
  TAdvancedController = class(TMVCController)
  protected
    procedure OnBeforeAction(AContext: TWebContext; const AActionName: string;
      var AHandled: Boolean); override;
  end;

procedure TAdvancedController.OnBeforeAction(AContext: TWebContext; const AActionName: string;
  var AHandled: Boolean);
begin
  inherited;
  AContext.RequireAnyRole(['calculator-advanced']); // 401, 503 o 403 come EMVCException
end;
```

L'esempio seguente implementa lo stesso controllo come filtro di un gruppo di route e restituisce la risposta 403 di IAMClient4D (con una challenge e un messaggio generico) al posto di quella di DMVC:

<!-- snippet ver=3.0 kind=decl ctx=dmvc_ctx -->
```delphi
function RequireIAM4DRole(const ARole: string): TMVCEndpointFilter;
begin
  Result :=
    function(const AContext: TWebContext; const ANext: TMVCEndpointFilterNext): IMVCResponse
    begin
      AContext.RequireAnyRole([ARole]);
      Result := ANext();
    end;
end;
```

## Helper per i controller

`TIAM4DJWTHelper` è un class helper per `TWebContext`, definito in `IAMClient4D.DMVC.Helpers`. Ogni richiesta ha il proprio `TWebContext`, quindi non serve alcun lock.

| Metodo | Descrizione |
|--------|-------------|
| `JWT: TIAM4DJWTClaims` | Claim standard; `RawToken` contiene il bearer token. I claim vengono analizzati a ogni chiamata: se servono più volte, conservare il risultato in una variabile locale |
| `Keycloak: TIAM4DKeycloakClaims` | `realm_access`, `resource_access`, `groups`, `allowed-origins`. I claim vengono analizzati a ogni chiamata |
| `IsAuthenticated: Boolean` | Indica se per questa richiesta è stato inviato un token valido che ha superato la validazione |
| `IsPublicEndpoint: Boolean` | `not IsAuthenticated` |
| `GetCustomClaim(AName[, ADefault])` | Restituisce il claim come testo: le stringhe invariate, numeri e booleani nella loro rappresentazione JSON, oggetti e array come JSON compatto. Restituisce `''` o `ADefault` se il claim manca o è `null` |
| `TryGetCustomClaim(AName, out AValue)` | Come `GetCustomClaim`, ma restituisce False quando il claim manca o è `null` |
| `GetCustomClaimAsInteger(AName, ADefault = 0)`, `GetCustomClaimAsBoolean(AName, ADefault = False)` | Integer: un numero con valore intero o una stringa di cifre decimali, entro l'intervallo di `Integer`. Boolean: `true`/`false` o le stringhe "true"/"false" (senza distinguere maiuscole e minuscole). In tutti gli altri casi restituisce il valore predefinito passato |
| `GetCustomClaimAsDateTime(AName)` | Converte i secondi Unix in un `TDateTime` UTC. Accetta un numero JSON (la parte frazionaria viene troncata) o un intero come lo interpreta `TIAM4DUserFactory.ReadInteger` (`Int64`, un numero o una stringa di cifre decimali; i valori negativi rappresentano date precedenti al 1970). Restituisce 0 se il claim manca o non è valido |
| `RequireAuthentication` | Restituisce 401 con una challenge di autenticazione (`invalid_token` se è stato inviato un token), oppure 503 con `Retry-After` quando l'identity provider non è disponibile |
| `RequireAnyRole(ARoles)`, `RequireAllRoles(ARoles)` | Controlla `LoggedUser.Roles`; con un `ARoles` vuoto la risposta è 403 |
| `RequireScope(AScope)` | Include `scope="AScope"` nella challenge di autenticazione |
| `RequireRealmRole(ARole)`, `RequireAnyRealmRole(ARoles)` | Controlla `realm_access.roles` nel token. La trasformazione dei claim non influisce su questi controlli, nemmeno in modalità `rmReplace` (per controllare i ruoli trasformati usare `RequireAnyRole`) |
| `RequireGroup(AGroup)` | Controlla il nome esatto del gruppo così come lo emette il mapper `groups` (es. `/admins` quando sono abilitati i percorsi completi), usando i claim del token |
| `IAMUser: IIAM4DUser` | Restituisce l'utente associato alla richiesta, oppure `nil` se non è autenticato. Vedere [L'utente](#lutente-contextiamuser) |
| `IAMUserProvider` | Restituisce l'`IIAM4DUserProvider` associato all'authenticator della richiesta (`nil` con un `IIAM4DJWTAuthenticator` personalizzato) |

- Il nome di un claim identifica una chiave di primo livello del payload, non un percorso JSON. Per esempio, `'https://app.example.com/tenant'` (Auth0, Okta) viene trattato come chiave letterale.
- I metodi `Require*` sollevano `EMVCException` e lasciano a DMVC la generazione del corpo della risposta. Ognuno inizia chiamando `RequireAuthentication`.
- Una risposta 403 include `WWW-Authenticate: Bearer realm="...", error="insufficient_scope", error_description="Insufficient permissions"` e il messaggio `Insufficient permissions`. Il permesso specifico richiesto viene registrato nel log come warning, ma non viene mai comunicato al client.

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx -->
```delphi
Context.RequireScope('openid');
var LClaims := Context.JWT; // analizzato una sola volta
var LTenant := Context.GetCustomClaim('https://app.example.com/tenant', 'default');
if not Context.Keycloak.GetClientAccess('api-server').HasRole('calculator-advanced') then
  raise EMVCException.Create(HTTP_STATUS.Forbidden, 'Insufficient permissions');
Writeln(LClaims.PreferredUsername, ' ', LTenant, ' ', LClaims.WasMfaUsed);
```

## L'utente: Context.IAMUser

`Context.IAMUser` espone i dati dell'utente tramite la stessa interfaccia `IIAM4DUser` usata dalla libreria client (vedere [Core.md, 7.4](Core.it.md#74-lutente-iiam4duser)). Fornisce `Sub`, `Issuer`, `Key`, i claim standard dell'utente come proprietà, i claim personalizzati tramite `Attributes` e `Roles`.

Lato API, `Sub` viene ricavato dal claim indicato da `SubjectClaimName`, `Issuer` dall'`iss` del token e `Roles` da `LoggedUser.Roles` dopo la trasformazione dei claim. I claim dei ruoli presenti nella mappa dei claim non vengono usati.

I dati dell'utente vengono caricati solo quando una action accede alla proprietà, una volta per richiesta. Le letture successive creano un nuovo oggetto dai claim già caricati, senza altre richieste di rete. Se una action ha bisogno dell'oggetto utente più di una volta, conviene memorizzarlo in una variabile locale.

Il campo `TIAM4DJWTMiddlewareConfig.User` (`TIAM4DUserProviderConfig`, unit `IAMClient4D.DMVC.User`) stabilisce come vengono caricati i dati dell'utente:

| Campo | Predefinito | Significato |
|-------|---------|---------|
| `LoadMode` | `ulmTokenOnly` | `ulmTokenOnly`: usa l'access token senza richieste di rete (`Source` è `usAccessToken`), a meno che manchi lo username indicato da `ClaimMap`: in quel caso usa UserInfo come in `ulmAuto`. `ulmAuto`: usa l'access token quando contiene i claim di `RequiredProperties` e tutti i claim di `RequiredClaims` (con le stesse regole del client), altrimenti usa UserInfo. `ulmAlwaysUserInfo`: usa sempre UserInfo. Come nel client, i claim di UserInfo vengono uniti a quelli dell'access token e prevalgono su di essi (`Source` è `usUserInfo`); identità, `auth_time` e ruoli restano quelli del token |
| `ClaimMap` | nomi OpenID Connect | `TIAM4DUserClaimMap`, come nel client |
| `RequiredProperties` | `[upUsername, upGivenName, upFamilyName]` | Proprietà i cui claim devono essere presenti nell'access token perché `ulmAuto` lo usi; `[]` richiede almeno un claim personale |
| `RequiredClaims` | nessuno | Claim che devono essere presenti nell'access token perché `ulmAuto` lo usi |
| `CacheTTLSeconds` | 300 | Le risposte UserInfo vengono messe in cache per issuer, `Sub` dell'utente, client (`azp`) e scope del token; 0 disattiva la cache. Le richieste concorrenti per la stessa voce condividono un'unica chiamata a UserInfo: le altre ne attendono il risultato. Se l'identity provider fallisce (5xx, 429, rete, timeout, errore di certificato o di configurazione), le richieste in attesa con gli stessi timeout HTTP, `SSLValidationMode` e `SSLValidator` falliscono con lo stesso errore, senza fare un'altra chiamata. Gli altri errori, come 401, 403 o un'altra risposta 4xx, possono dipendere dal token usato per la chiamata, quindi ogni richiesta in attesa fa la propria chiamata |
| `MaxCacheEntries` | 10000 | Quando la cache è piena vengono rimosse prima le voci scadute, poi un ottavo delle voci più vecchie |
| `UserInfoEndpoint` | `''` | Se `''`, si usa lo `userinfo_endpoint` del documento di discovery di `Issuer`. L'`issuer` del documento viene controllato e un issuer HTTPS richiede un endpoint HTTPS. Una discovery fallita viene ritentata dopo 10 s. Un documento di un altro issuer o senza uno `userinfo_endpoint` utilizzabile è un errore di configurazione (500 `server_error`). Un endpoint indicato esplicitamente, o scoperto per un `Issuer` non HTTPS, deve usare HTTPS o HTTP sul loopback, a meno che lo stesso `Issuer` non usi HTTP in chiaro verso un host diverso dal loopback. Un issuer vuoto (con un validatore personalizzato) viene trattato come HTTPS. Negli altri casi, se `AllowInsecureHTTP` non è attivo, un endpoint indicato causa un errore all'avvio e uno scoperto una risposta 500 |
| `AllowInsecureHTTP` | `False` | Solo per sviluppo e test. Consente un `UserInfoEndpoint` in HTTP in chiaro verso un host diverso dal loopback quando `Issuer` usa HTTPS, è sul loopback o è vuoto (validatore personalizzato). Con un issuer sul loopback vale anche per un endpoint scoperto (es. l'indirizzo interno di un container Keycloak). Gli access token viaggiano allora in chiaro e all'avvio viene registrato un warning |
| `UsernameFallbackToSubject` | `False` | Se `True` e il token non ha uno username, imposta `LoggedUser.UserName` a `sub:` seguito dal subject (`SubjectClaimName` o, in sua mancanza, `sub`), oppure a `client:` seguito dall'`azp` se il subject manca (`IAM4D_USERNAME_FALLBACK_SUBJECT_PREFIX`, `IAM4D_USERNAME_FALLBACK_CLIENT_PREFIX`). Questo avviene prima della trasformazione dei claim e non viene fatta nessuna richiesta UserInfo per ottenere lo username. In modalità `ulmTokenOnly`, `Context.IAMUser` viene costruito dal token, con `Username` assente. È pensato per i token client credentials di identity provider che non forniscono `preferred_username`. Il prefisso evita che un client o un subject di nome `admin` venga scambiato per l'utente `admin`: il profilo utente predefinito di Keycloak 26.8 non ammette `:` negli username, ma altri identity provider o un realm senza quel vincolo possono ammetterlo. Il fallback vale anche per il token di una persona senza username (`UserName` diventa `sub:` seguito da `sub`, mentre `Context.IAMUser.Username` può comunque essere recuperato da UserInfo) |

Le richieste UserInfo usano il bearer token della richiesta in arrivo, quindi l'API non ha bisogno di un proprio client secret. Passano per `TIAM4DUserInfoClient` (vedere [Core.md, 7.8](Core.it.md#78-utente-di-un-access-token-ricevuto-da-un-client)), con i timeout e le impostazioni TLS configurati, e riutilizzano le connessioni HTTP. Il `sub` restituito da UserInfo deve corrispondere al subject del token.

Le configurazioni più comuni sono tre:

1. **All'API basta identificare il chiamante.** Usare `ulmTokenOnly` (il predefinito). Se il token contiene lo username non serve nessuna richiesta di rete. Associare i dati dell'applicazione a `Key`.
2. **All'API servono dati personali che il realm tiene fuori dall'access token.** Usare `ulmAuto` o `ulmAlwaysUserInfo` con la cache attiva.
3. **L'API gestisce un proprio registro degli utenti.** Usare `ulmTokenOnly`, identificare gli utenti nel registro con `Issuer` + `Sub` e caricare i ruoli dal database tramite il [claims transformer](#trasformazione-dei-claim).

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine uses=IAMClient4D.User -->
```delphi
var LConfig := TIAM4DJWTMiddlewareConfig.Create(
  'http://localhost:18180/auth/realms/iamclient4d', 'api-server', '');
LConfig.User.LoadMode := ulmAuto;      // UserInfo quando nel token mancano username, nome o cognome
LConfig.User.CacheTTLSeconds := 120;
FEngine.Use(IAM4DJWTBundle(LConfig));
```

<!-- snippet ver=3.0 kind=decl ctx=dmvc_ctx -->
```delphi
type
  [MVCPath('/api')]
  TProfileController = class(TMVCController)
  public
    [MVCPath('/profile')]
    [MVCHTTPMethod([httpGET])]
    function Profile: IMVCResponse;
  end;

function TProfileController.Profile: IMVCResponse;
begin
  var LUser := Context.IAMUser;
  Result := OKResponse(Format('%s <%s> %s', [LUser.FullName.ValueOrDefault,
    LUser.Email.ValueOrDefault, LUser.Attributes['fiscal_code']]));
end;
```

Se il caricamento dei dati dell'utente fallisce, la libreria solleva `EMVCException`. L'eccezione non contiene mai dati personali né il corpo della risposta restituito dall'identity provider:

| UserInfo | Risposta |
|----------|--------|
| 401 (sessione terminata, token revocato) | 401, `WWW-Authenticate` `error="invalid_token"`, `error_description="The session has ended"` |
| `sub` di un altro subject, token senza `sub` (UserInfo non viene chiamato) | 401 `invalid_token` |
| 403 (es. il token non ha lo scope `openid`) | 403 `insufficient_scope` |
| 200 senza lo username, che manca anche nel token (manca un mapper del client) | 403 `insufficient_scope` sulle action protette (`LoggedUser.UserName`); `Context.IAMUser` restituisce l'utente con `Username` assente |
| 429 (rate limiting) | 503 `temporarily_unavailable`, con il relativo valore di `Retry-After` (limitato a `IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS`, 30) |
| Un altro 4xx (es. un endpoint sbagliato), 5xx, redirect, risposta firmata o cifrata (`application/jwt`, non supportata: il log ne indica la causa), rete, discovery | 503 `temporarily_unavailable`, con `Retry-After` quando disponibile (limitato a 30) |
| Un documento di discovery di un altro issuer, senza `userinfo_endpoint`, con uno che non è un URL `http(s)`, con uno `http` per un `Issuer` `https`, oppure con HTTP in chiaro verso un altro host per un `Issuer` sul loopback senza `AllowInsecureHTTP` | 500 `server_error`, senza `Retry-After`: riprovare non può risolvere un errore di configurazione |

UserInfo restituisce i claim in base ai protocol mapper configurati per il client che ha ottenuto il token e agli scope che gli sono stati concessi. La cache tiene quindi una voce separata per ogni client (`azp`) e insieme di scope (`scope`, o `scp` se assente; ordine e duplicati vengono ignorati). Così i token emessi per un altro client, o con meno scope concessi, non ricevono dati recuperati con permessi più ampi.

I dati dell'utente in cache possono restare disponibili fino a `CacheTTLSeconds` dopo il logout. Per invalidarli si usano questi metodi:

- `Context.IAMUserProvider.Invalidate(Issuer, Sub)` rimuove tutte le voci del subject per quell'issuer, per tutti i client e gli scope, per esempio dopo un aggiornamento del profilo. Usare `Issuer` e `Sub` di `Context.IAMUser`, così il subject corrisponde a `SubjectClaimName`.
- `Invalidate(Sub)` rimuove le voci del subject per tutti gli issuer.
- `Clear` rimuove tutte le voci in cache.

Gli authenticator con le stesse impostazioni di `Issuer`, `UserInfoEndpoint`, `CacheTTLSeconds` e `MaxCacheEntries` condividono la stessa cache. Con WebBroker, che crea un web module e un authenticator per ogni richiesta concorrente, una chiamata a `Invalidate` ha quindi effetto su tutti i moduli.

Con un `IIAM4DJWTAuthenticator` personalizzato, `Context.IAMUser` viene costruito dall'access token con la mappa dei claim predefinita.

Gli access token vengono validati offline con le chiavi di firma dell'identity provider. La sessione non viene verificata presso l'identity provider, quindi un token valido continua a essere accettato fino alla scadenza, anche dopo il logout o la revoca della sessione. La token introspection (RFC 7662), che richiede un client confidenziale per l'API, non è supportata. Mantenere breve la durata degli access token.

## DTO dei claim

Definiti in `IAMClient4D.DMVC.DTO`. Sono record e non vanno liberati. I timestamp sono valori `TDateTime` UTC (0 quando il claim manca). I campi stringa accettano stringhe, numeri e booleani JSON, convertendo gli ultimi due in testo. Un valore `null`, una stringa vuota o di soli spazi, un oggetto o un array lasciano il campo vuoto. Gli array di nomi conservano solo gli elementi di tipo stringa.

**`TIAM4DJWTClaims`**

| Campo | Claim |
|-------|-------|
| `Subject`, `Issuer`, `JwtId`, `AuthorizedParty`, `Acr`, `TokenType`, `SessionId` | `sub`, `iss`, `jti`, `azp`, `acr`, `typ`, `sid` |
| `Audience: TArray<string>` | `aud`, stringa o array |
| `ExpirationTime`, `IssuedAtTime`, `NotBeforeTime`, `AuthTime` | `exp`, `iat`, `nbf`, `auth_time` |
| `Email`, `EmailVerified`, `PreferredUsername`, `GivenName`, `FamilyName`, `Name` | Claim standard OIDC |
| `Roles: TArray<string>` | Solo il claim `roles` (non `RolesClaimName`, non i ruoli Keycloak) |
| `Scopes: TArray<string>` | `scope` (stringa separata da spazi o array), altrimenti `scp` (Entra ID) |
| `Amr: TArray<string>` | `amr` (RFC 8176) |
| `RawToken` | Il bearer token (impostato da `Context.JWT`) |

| Metodo | Descrizione |
|--------|-------------|
| `IsExpired`, `IsNotYetValid` | Confronta con l'ora UTC corrente senza tolleranza per la differenza tra gli orologi; restituisce `False` se `exp`/`nbf` è assente |
| `HasRole`, `HasAnyRole`, `HasAllRoles` | Controlla `Roles`; restituisce `False` per una lista vuota |
| `HasScope` | Controlla `Scopes` |
| `HasAuthMethod(AMethod)`, `WasMfaUsed`, `WasPasskeyUsed` | Controlla `Amr`; una passkey corrisponde a `user`, `hwk` o `swk` |
| `ToJSON: TJSONObject` | L'oggetto restituito va liberato dal chiamante. I timestamp sono in ISO 8601 UTC |
| `Empty`, `ParseFromPayload(APayload)` | Class function |

**`TIAM4DKeycloakClaims`**: `RealmAccess: TIAM4DKeycloakRealmAccess` (`Roles`, `HasRole`, `HasAnyRole`), `ResourceAccess: TArray<TIAM4DKeycloakClientAccess>` (`ClientID`, `Roles`, `HasRole`, `HasAnyRole`; i client senza ruoli vengono saltati), `Groups`, `AllowedOrigins`.

| Metodo | Descrizione |
|--------|-------------|
| `GetClientAccess(AClientID)` | Restituisce i ruoli del client indicato, oppure un record vuoto se il client è assente |
| `HasGroup(AGroup)` | Verifica la corrispondenza esatta |
| `GetAllRoles` | Restituisce i ruoli del realm e quelli di tutti i client (a differenza di `LoggedUser.Roles`) |
| `GetAllRoles(AClientID)` | Restituisce i ruoli del realm e quelli del client indicato |
| `ToJSON`, `Empty`, `ParseFromPayload` | Come sopra |

Tutti i confronti `Has*` sono case-sensitive.

## Trasformazione dei claim

Definita in `IAMClient4D.DMVC.ClaimsTransformation`. L'identity provider si occupa dell'autenticazione, mentre l'applicazione può implementare regole di autorizzazione proprie. Un claims transformer arricchisce `LoggedUser` dopo che il token ha superato la validazione, per esempio caricando i ruoli dal database dell'applicazione.

**`IIAM4DClaimsTransformer.Transform(AContext, AClaims, AUser)`**

- Viene chiamato una volta per richiesta, solo quando il token è valido e dopo che `LoggedUser` è stato popolato. `AClaims` è in sola lettura e viene liberato dopo la chiamata.
- Il token in sé non viene modificato. `Context.JWT`, `Context.Keycloak` e `RequireRealmRole`/`RequireGroup` continuano a usare i claim firmati dall'identity provider, mentre `RequireAnyRole`/`RequireAllRoles` e il `RequireRoleEndpointFilter` di DMVC usano `LoggedUser.Roles`.
- Il transformer può essere chiamato in modo concorrente: la sua implementazione deve quindi essere thread-safe.
- Un'eccezione fa rifiutare la richiesta con 503 `temporarily_unavailable` e viene registrata nel log come errore, anche quando `AllowAnonymous` è attivo.

**`TIAM4DRolesClaimsTransformer`** popola `LoggedUser.Roles` con i ruoli restituiti da un loader.

`Create(ALoader, AMode = rmReplace, ACacheTTLSeconds = 60, AMaxCacheEntries = 10000)`

| Parametro | Descrizione |
|-----------|-------------|
| `ALoader: TIAM4DRolesLoader` | `function(const ASubject: string; const AClaims: TJSONObject): TArray<string>`. `ASubject` è `LoggedUser.CustomData['sub']`. Per un utente sconosciuto restituire un array vuoto. Il loader è obbligatorio |
| `AMode` | `rmReplace`: usa solo i ruoli caricati. `rmMerge`: unisce i ruoli del token a quelli caricati |
| `ACacheTTLSeconds` | Le voci della cache hanno come chiave issuer e subject; con 0 il loader viene chiamato a ogni richiesta |
| `AMaxCacheEntries` | Quando la cache è piena vengono rimosse prima le voci scadute, poi un ottavo delle voci più vecchie |

Gli argomenti non validi sollevano `EIAM4DInvalidConfigurationException`. Se il subject manca, il loader non viene chiamato; in modalità `rmReplace` l'utente non riceve ruoli. Dai nomi dei ruoli caricati vengono tolti gli spazi iniziali e finali, le voci vuote vengono rimosse e i duplicati scartati.

Il loader viene eseguito fuori dal lock della cache, quindi più cache miss concorrenti possono chiamarlo più di una volta per lo stesso subject. Va ricordato che un subject è univoco solo all'interno del suo issuer: con più identity provider, ricavare l'issuer dal claim `iss` di `AClaims`.

| Membro | Descrizione |
|--------|-------------|
| `Invalidate(ASubject)` | Invalida il subject per tutti gli issuer |
| `Invalidate(AIssuer, ASubject)` | Invalida il subject solo per l'issuer indicato |
| `Clear` | Rimuove tutte le voci in cache |
| `CacheCount` | Numero di voci in cache, comprese quelle scadute non ancora eliminate |
| `Mode` | |

Se, quando si chiama `Invalidate` o `Clear`, è già in corso un caricamento, i ruoli che restituisce vengono applicati a quella richiesta ma non vengono salvati in cache.

<!-- snippet ver=3.0 kind=body ctx=dmvc_engine uses=IAMClient4D.DMVC.ClaimsTransformation -->
```delphi
var LConfig := TIAM4DJWTMiddlewareConfig.Create(
  'http://localhost:18180/auth/realms/iamclient4d', 'api-server', '');
LConfig.ClaimsTransformer := TIAM4DRolesClaimsTransformer.Create(
  function(const ASubject: string; const AClaims: TJSONObject): TArray<string>
  begin
    // es. SELECT role FROM user_roles WHERE subject = :subject
    Result := ['reports-reader'];
  end,
  TIAM4DRolesMode.rmMerge, 120);
FEngine.Use(IAM4DJWTBundle(LConfig));
```

## Swagger / OpenAPI

`IAM4DSwaggerSecurityHTTPFilter`, incluso nel bundle, viene eseguito dopo i filtri interni. Per una richiesta GET il cui nome di file (l'ultimo segmento del percorso) contiene `swagger`, `openapi` o `api-docs` e termina con `.json`, aggiunge al documento JSON queste voci:

- OpenAPI 3: `components.securitySchemes.bearer` (`type: http`, `scheme: bearer`, `bearerFormat: JWT`);
- Swagger 2.0: `securityDefinitions.bearer` (API key nell'header `Authorization`, valore `Bearer <token>`);
- in entrambi i formati, un requisito `security` globale per `bearer`. Le voci esistenti vengono conservate.

Il documento deve essere generato da un filtro registrato dopo quello di IAMClient4D (`OpenAPIHTTPFilter`, `SwaggerHTTPFilter`) e restituito come testo o come `TMemoryStream`. Le risposte non 2xx (per esempio una route inesistente o un errore di un filtro interno) e quelle compresse restano invariate. Restano invariati anche i documenti che non sono né Swagger 2.0 né OpenAPI 3; in questo caso viene scritto un warning nel log.

Non registrare `CompressionHTTPFilter` tra il filtro di IAMClient4D e il filtro del documento: registrarlo per primo, come filtro più esterno, oppure dopo il filtro del documento.

## Chiavi del contesto e utility

Unit `IAMClient4D.DMVC.Common`.

| Costante | Valore | Contenuto di `Context.Data` |
|----------|-------|---------------------------|
| `CONTEXT_KEY_AUTH_STATUS` | `JWT_Auth_Status` | `AUTH_STATUS_AUTHENTICATED` (`authenticated`), `AUTH_STATUS_NOT_AUTHENTICATED` (`not_authenticated`, nessun token), `AUTH_STATUS_INVALID_TOKEN` (`invalid_token`), `AUTH_STATUS_UNAVAILABLE` (`unavailable`) |
| `CONTEXT_KEY_JWT_CLAIMS` | `JWT_Claims_JSON` | Claim validati, in JSON |
| `CONTEXT_KEY_JWT_TOKEN` | `JWT_Token` | Token grezzo |
| `CONTEXT_KEY_REALM` | `JWT_Realm` | Realm delle challenge (`Audience`) |
| `CONTEXT_KEY_RETRY_AFTER` | `JWT_Retry_After` | Numero di secondi da indicare in `Retry-After` per una risposta 503 |
| `IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS` | `30` | Valore massimo di `Retry-After` per una risposta 503 dell'integrazione DMVC (bundle, filtri, middleware). Le attese più lunghe indicate da UserInfo o dal provider JWKS vengono limitate a 30 |
| `CONTEXT_KEY_USER_PROFILE`, `CONTEXT_KEY_USER_SOURCE` | `__IAM4D_USER_*__` | Il `Context.IAMUser` della richiesta, una volta caricato |
| `CONTEXT_KEY_STD_JSON`, `CONTEXT_KEY_KC_JSON`, `CACHE_KEY`, `KC_CACHE_KEY` | | Deprecate e non più valorizzate; verranno rimosse nella 4.0.0 |

| Routine | Descrizione |
|---------|-------------|
| `BearerChallenge(ARealm, AError, ADescription, AScope = '')` | Costruisce il valore di `WWW-Authenticate` per lo schema Bearer, omettendo i parametri vuoti e limitando i valori ai caratteri ammessi dalla RFC 6750 |
| `SanitizeLogText(AText, AMaxLength = 512)` | Esegue l'escape dei caratteri di controllo (`\r`, `\n`, `\t`, `\xHH`, `\uHHHH`) e limita la lunghezza dell'output, aggiungendo in coda la lunghezza originale |
| `CaseInsensitiveComparer` | `IEqualityComparer<string>` condiviso. Dalla 3.0 non è più usato internamente, ma resta disponibile per il codice delle applicazioni |

## Log

I messaggi di log vengono scritti tramite il logger di DMVC (LoggerPro).

| Evento | Livello |
|-------|-------|
| Authenticator creato (issuer, audience, URL del JWKS, numero di pin) | info |
| Controllo dell'audience disattivato, `svmAllowSelfSigned` | warning all'avvio |
| `AllowAnonymous` attivo | info all'avvio |
| `User.LoadMode` diverso da `ulmTokenOnly`: "Context.IAMUser may call the UserInfo endpoint (cache N s)" | info all'avvio |
| `User.AllowInsecureHTTP` con un `User.UserInfoEndpoint` in HTTP in chiaro verso un host diverso dal loopback | warning all'avvio |
| Token rifiutato | Warning al massimo una volta ogni `RejectedTokenWarningIntervalSec` (con il numero dei rifiuti aggiuntivi), altrimenti debug. Il motivo viene ripulito perché `iss`, `alg` e `kid` provengono dal client |
| Identity provider non disponibile, errore del claims transformer, errore di validazione imprevisto, UserInfo non disponibile (compreso il caso di un altro 4xx) | error |
| UserInfo rifiutato (sessione terminata, altro subject, 403) | debug |
| Username assente sia nell'access token sia in UserInfo | warning, con il solo nome del claim |
| 403 degli helper `Require*` (utente, metodo, percorso, cosa era richiesto) | Warning. L'utente è identificato da `LoggedUser.UserName` (il claim dello username indicato in `User.ClaimMap`). Se il realm associa a questo claim un identificativo personale (es. il codice fiscale), questo comparirà nel log |
| `[IAM4DPublic]` non leggibile (controller nella sezione implementation) | Warning, una volta per action |

## Middleware deprecato

`TIAM4DJWTMiddleware` (unit `IAMClient4D.DMVC.Middleware`) è un middleware DMVC classico. Come gli altri middleware classici di DMVC 3.5, è deprecato (warning del compilatore W1000) e verrà rimosso in IAMClient4D 4.0.0.

Usa lo stesso authenticator: `OnBeforeRouting` esegue l'autenticazione, `OnBeforeControllerAction` applica `[IAM4DPublic]` e `AuthorizeRequest`, e `OnAfterRouting` aggiunge lo schema di autenticazione a Swagger. Protegge solo le action dei controller, perché le route Minimal API non arrivano mai al middleware.

Costruttori disponibili: `Create(AConfig)`, `Create(AIssuer, AAudience, AJWKS_URL, AExpectedAzp = '')`, `Create(AIssuer, AAudience, ASSLValidationMode = svmStrict, AExpectedAzp = '')`, `Create(AValidator, AConfig)`.

I setter `SetExpectedAzp`, `SetRequireAzpWhenMultipleAud`, `SetAudienceValidationEnabled` e `SetClaimsTransformer` devono essere chiamati prima dell'avvio del server. La proprietà `Authenticator` espone l'authenticator, così da poterlo passare a `IAM4DJWTEndpointFilter`.

Per passare al filter bundle, sostituire `FEngine.AddMiddleware(TIAM4DJWTMiddleware.Create(...))` con `FEngine.Use(IAM4DJWTBundle(...))`. I dettagli sono in [MIGRATION_3.1.md, 9.1](../MIGRATION_3.1.it.md#91-dal-middleware-al-filter-bundle).

## Applicazioni web

L'integrazione DMVC è pensata per proteggere API. Un'applicazione web lato server che fa accedere gli utenti con Authorization Code e PKCE usa `IIAM4DClient` della libreria principale, con un'istanza del client per ogni sessione utente (vedere [Core.md](Core.it.md)). Il `WebClient` dell'esempio ScientificCalculator mostra questo approccio: usa il client confidenziale `calculator-web` e chiama l'API con l'access token dell'utente.

## Test

[`tests/DMVC/RuntimeTest`](../../tests/DMVC/RuntimeTest/README.it.md) avvia un vero server DMVC con un validatore fittizio, quindi non serve un identity provider. I test verificano il bundle, l'endpoint filter, il middleware, `[IAM4DPublic]`, gli helper dei controller, le challenge di autenticazione, il log, le risposte 503, la trasformazione dei claim, `Context.IAMUser` con un endpoint UserInfo fittizio (cache e discovery comprese) e l'inserimento dello schema di sicurezza Swagger tramite HTTP. La suite copre Indy Direct e WebBroker su Win32, Win64 e Linux64:

```bat
tests\DMVC\RuntimeTest\run_tests.bat
tests\DMVC\RuntimeTest\run_tests.bat Linux64
```
