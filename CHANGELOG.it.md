# Changelog

<!-- Traduzione italiana di CHANGELOG.md, allineata al commit bdc2dee. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](CHANGELOG.md) | **Italiano**

Questo file documenta tutte le modifiche rilevanti di IAMClient4D.

Il formato segue [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Il progetto adotta il [Semantic Versioning](https://semver.org/spec/v2.0.0.html), con un'eccezione: le minor release possono introdurre modifiche incompatibili. Queste sono elencate nella sezione *Modifiche incompatibili*, mentre la [guida di migrazione](docs/MIGRATION_3.1.it.md) spiega come aggiornare il codice esistente.

## [3.1.0] - 2026-12-12

### In evidenza

- **Un modello unico per l'utente autenticato:** `IIAM4DUser` offre alle applicazioni un modo coerente per accedere alle informazioni dell'utente. Le applicazioni client lo ottengono dall'ID token e dall'endpoint UserInfo (`GetUser`, `LoadUser`), le applicazioni DMVC vi accedono tramite `Context.IAMUser`, a partire dall'access token e da UserInfo, e i servizi che ricevono un access token da un client possono usare `TIAM4DUserInfoClient`. I claim personalizzati mappati in Keycloak, come il codice fiscale fornito da SPID e CIE, sono esposti come attributi.
- **Access token senza dati personali:** un realm può tenere i dati personali fuori dagli access token (protocol mapper con "Add to access token" disattivato). In DMVC lo username viene letto da UserInfo in qualsiasi modalità di caricamento, gli altri dati dell'utente con `ulmAuto` o `ulmAlwaysUserInfo`; fuori da DMVC, `TIAM4DUserInfoClient` fa lo stesso per un access token ricevuto da un client.
- **Supporto per le DLL:** `TAsyncCore.ThreadPool` consente di scaricare la libreria senza che si blocchi e senza lasciare thread residui.
- **Concorrenza migliorata nel client Keycloak:** gestione più affidabile di `Configure` mentre il client è in uso, dei login simultanei, degli errori di salvataggio dei token e della chiusura dell'applicazione.
- **Sicurezza rafforzata:** validazione di `at_hash`, limiti alla dimensione delle risposte per gli endpoint di protocollo, la discovery, il JWKS e l'Admin API, controlli sull'HTTP in chiaro basati sullo schema (anche per l'Admin API), rifiuto dei nomi di membro JSON duplicati nei JWT, AES-256-CBC standard nel provider LockBox3, orologi monotoni per gli intervalli interni e backoff per gli aggiornamenti del JWKS.
- **Organizzazione del codice:** `IAMClient4D.Keycloak.pas` è stato suddiviso in unit più piccole, le unit DMVC sono state spostate in `src\DMVC` ed è stata eliminata la dipendenza da DelphiCSPRNG.

### Modifiche incompatibili

Le voci che seguono descrivono in dettaglio ogni modifica incompatibile. Il capitolo 11 della [guida di migrazione](docs/MIGRATION_3.1.it.md#11-dalla-30-alla-31) riporta anche esempi di codice prima e dopo.

- Requisiti: l'integrazione DMVC richiede ora la release definitiva di DMVCFramework 3.5.0 e `IAM4D_TMS` richiede TMS Cryptography Pack 1.5.1. Aggiornare il search path sostituendo `src\DMVCMiddleware` con `src\DMVC` e rimuovere `src\Lib\DelphiCSPRNG\src`.
- Le implementazioni personalizzate delle interfacce seguenti vanno aggiornate con i nuovi metodi o le nuove proprietà: `IIAM4DClient` (`GetUser`, `LoadUser`, `LoadUserAsync`, `User`), `IIAM4DClientConfigBuilder` (`WithUser*`, `WithSSLValidator`, `WithConnectionTimeout`, `WithResponseTimeout`, `WithCallbackPages`), `IIAM4DUserManager` e `IIAM4DUserManagerAsync` (`RevokeUserConsent`, `RevokeUserConsentAsync`) e `IIAM4DHttpCallbackServer` (`SetPageTexts`). `IIAM4DCallbackHandler` non contiene più `SetOnAuthorizationComplete` né `SetOnAuthorizationError`. Da `TIAM4DCallbackHandlerBase` sono stati inoltre rimossi i metodi protected `NotifyAuthorizationComplete` e `NotifyAuthorizationError`.
- Il login chiama ora UserInfo per impostazione predefinita e fallisce se questa richiesta fallisce. Per lavorare con il solo token, usare `WithUserLoadMode(ulmTokenOnly)`. Una risposta UserInfo con stato 401 durante `GetUserInfo`, `LoadUser` o il login solleva `EIAM4DSessionEndedException`. Con `GetUserInfo` o `LoadUser` il client riprova prima una volta con un access token rinnovato, poi cancella la sessione memorizzata se anche il nuovo tentativo fallisce con 401.
- DMVC: `LoggedUser.UserName` contiene ora lo username, non più l'indirizzo email o il subject. Se il token non contiene uno username, viene interrogato UserInfo; se manca anche lì, la action protetta restituisce 403. Una lista di ruoli vuota viene rifiutata da `RequireAllRoles([])` e `HasAllRoles([])`, così come da `RequireAnyRole([])` e `HasAnyRole([])`.
- Flusso di login: `Logout` e `RevokeTokens` non annullano più un login in corso. `CompleteAuthorizationFlow` è ora riservato alla modalità di callback esterna e `GenerateAuthURL` richiede una chiamata a `InitializeAuthorizationFlow` prima di ogni login. Sono cambiati anche i testi predefiniti delle pagine della callback locale.
- HTTP in chiaro: un base URL dell'Admin API che punta a un host diverso dal loopback richiede `AAllowInsecureHTTP`, tranne quando l'URL usa l'host del `BaseURL` o dell'issuer di un `TIAM4DKeycloakClient` configurato con `AllowInsecureHTTP` e passato a `Create(AClient, ...)` (per i requisiti sullo schema vedere *Modifiche*). Un realm sul loopback il cui documento di discovery pubblica endpoint HTTP in chiaro su un altro host richiede `WithAllowInsecureHTTP`.
- JWT e JWKS: i nomi di membro duplicati nell'header o nel payload vengono rifiutati. Le chiavi RSA devono avere `kty` impostato a `RSA` e ogni parametro della chiave deve usare la codifica base64url canonica. Una chiave inutilizzabile produce `EIAM4DJWKSKeyNotFoundException`. La gestione dei claim è ora uniforme in tutta la libreria: `null` equivale a un claim assente, `1` non rappresenta più true e una NumericDate deve essere un numero JSON.
- Validazione SSL: una stessa istanza di `TIAM4DSSLCertificateValidator` non può essere condivisa tra configurazioni con modalità di validazione diverse. Un validatore personalizzato deve implementare correttamente `SetValidationMode` e restituire la modalità attiva in `GetValidationMode`.
- Storage dei token: se `SaveTokens` solleva un'eccezione, i token memorizzati in precedenza devono restare invariati. Un errore in lettura chiude la sessione.
- Le risposte oltre 1 MiB (endpoint di protocollo, discovery e JWKS) o 16 MiB (Admin API) sollevano `EIAM4DResponseTooLargeException`, `EIAM4DJWKSUnavailableException` (provider JWKS) o `EIAM4DDiscoveryFailedException` (discovery del client Keycloak).
- Chiamare `Logout` senza un refresh token né un ID token solleva ora `EIAM4DException`.
- Il provider di storage LockBox3 usa un nuovo formato dei frame e non può leggere i frame cifrati dalle versioni precedenti.
- `WithAuthRequestOptions` e `WithPrompt` validano ora `prompt`. `TIAM4DUserHelper.IsValid` restituisce i messaggi di validazione prodotti da `TIAM4DUserManagementValidator`.

### Aggiunte

- **`IIAM4DUser`** (unit `IAMClient4D.User`): una rappresentazione unica e immutabile dell'utente autenticato. `Sub`, `Issuer` e `Key` identificano l'account. I claim standard definiti in OpenID Connect Core 5.1 sono disponibili come proprietà opzionali (`Username`, `FullName`, `GivenName`, `FamilyName`, `Email`, `EmailVerified`, `Locale`, `PhoneNumber`, `Address`, ...). I claim personalizzati mappati in Keycloak sono esposti come attributi dinamici (`AttributeNames`, `Attributes[Name]`), per esempio il codice fiscale mappato su `fiscal_code`. L'interfaccia espone anche `Roles`, `AuthTime`, `Source` e i claim grezzi, con supporto per i percorsi annidati. Le informazioni dell'utente restano soltanto in memoria e non vengono mai salvate nello storage dei token.
- **Caricamento dell'utente nel client:** `GetUser` (disponibile anche tramite la proprietà `User`) restituisce l'utente corrente senza richieste di rete. `LoadUser` e `LoadUserAsync` ricaricano esplicitamente le informazioni dell'utente. Durante il login il client carica l'utente prima di salvare i token. Sono disponibili tre modalità di caricamento:
  - `ulmAlwaysUserInfo` (predefinita): esegue una richiesta UserInfo e integra la risposta con i claim dell'ID token. Per i dati personali prevale UserInfo, a meno che il valore sia `null` o una stringa vuota o di soli spazi. I claim di protocollo restano quelli dell'ID token e i claim presenti solo nell'ID token vengono conservati.
  - `ulmAuto`: usa il solo ID token se contiene tutti i dati richiesti (per impostazione predefinita username, nome e cognome, più gli eventuali claim richiesti).
  - `ulmTokenOnly`: usa il solo ID token.

  Un refresh del token conserva l'utente, mentre il logout lo cancella. `LoadUser` interroga di nuovo UserInfo oppure, in modalità token-only, legge l'ID token memorizzato. La configurazione si imposta con i metodi del builder `WithUserLoadMode`, `WithUserClaim`, `WithUserClaimMap`, `WithUserRequiredProperties`, `WithUserRequiredClaims` e `WithUserOptions`, oppure direttamente con `TIAM4DClientConfig.UserOptions`. Ogni proprietà può essere mappata su un claim specifico, anche tramite un percorso annidato (`TIAM4DClaimRef.Path`). Non esiste alcun fallback implicito tra claim.
- `EIAM4DSessionEndedException` (`ecSessionEnded`, 1004), derivata da `EIAM4DRefreshTokenExpiredException`, indica che UserInfo ha restituito HTTP 401.
- **Utente autenticato in DMVC:** `Context.IAMUser` viene popolato dall'access token o da UserInfo. Quando si usa UserInfo, viene inoltrato il bearer token della richiesta e la risposta viene messa in cache con un TTL. La chiave della cache comprende issuer, subject, client (`azp`) e scope del token, perché i claim restituiti dipendono dal client e dagli scope. Le richieste concorrenti per la stessa voce della cache condividono un'unica richiesta UserInfo.

  Il comportamento si configura con `TIAM4DJWTMiddlewareConfig.User`. La modalità predefinita è token-only, anche se un token senza username provoca comunque una richiesta UserInfo (vedere *Modifiche*). Un caricamento fallito produce una delle seguenti risposte HTTP: 401 se UserInfo restituisce 401 (sessione terminata) o un subject diverso; 403 se UserInfo restituisce 403; 500 `server_error` se non è disponibile alcun endpoint UserInfo utilizzabile (errore di configurazione); 503 se il servizio non è disponibile, limita la frequenza delle richieste o restituisce una risposta più grande di 1 MiB (`Retry-After` è limitato a 30 secondi).

  Un `LoadMode` che richiede UserInfo deve specificare `Issuer` oppure `User.UserInfoEndpoint`; in caso contrario la creazione dell'authenticator solleva `EIAM4DInvalidConfigurationException`. `User.AllowInsecureHTTP` (False per impostazione predefinita) consente a un `User.UserInfoEndpoint` esplicito di usare HTTP in chiaro verso un host diverso dal loopback. L'opzione è pensata solo per sviluppo e test e produce un warning all'avvio.

  `Context.IAMUserProvider` e `TIAM4DJWTAuthenticator.UserProvider` permettono di invalidare la cache usando `Issuer` e `Sub` di `Context.IAMUser`. Gli authenticator con la stessa configurazione condividono la cache, quindi una chiamata a `Invalidate` vale per tutti i web module WebBroker.
- **`TIAM4DUserInfoClient`** (unit `IAMClient4D.UserInfo`, interfaccia `IIAM4DUserInfoClient`): recupera l'utente associato a un access token ricevuto da un client, senza bisogno di una sessione, di un client secret o dell'integrazione DMVC. `GetUser(AccessToken, Options)` valida il token con il validatore JWT fornito, poi lo invia a UserInfo come bearer token e integra la risposta con i claim del token. Non viene fatta alcuna richiesta in `ulmTokenOnly`, né in `ulmAuto` quando i dati richiesti sono già presenti nel token. `FetchClaims` restituisce la risposta grezza dopo averne verificato il `sub`. Un secondo costruttore, che riceve solo l'issuer, dà accesso a `FetchClaims`.

  L'endpoint può essere indicato esplicitamente oppure ottenuto con la discovery dell'issuer. L'issuer ottenuto dalla discovery viene verificato e un issuer HTTPS richiede endpoint HTTPS. Per impostazione predefinita l'endpoint deve usare HTTPS o HTTP sul loopback, a meno che l'issuer stesso usi HTTP in chiaro verso un host diverso dal loopback. Un issuer non specificato viene considerato HTTPS. `AAllowInsecureHTTP` (False per impostazione predefinita in entrambi i costruttori, solo per sviluppo e test) ammette un endpoint HTTP non di loopback indicato esplicitamente, oppure uno ottenuto dalla discovery di un issuer sul loopback. Negli altri casi viene sollevata `EIAM4DInvalidConfigurationException` durante la costruzione o la discovery.

  I tentativi di discovery falliti non vengono ripetuti per 10 secondi. In quell'intervallo le chiamate ricevono un 503 (`EIAM4DHTTPServerErrorException`) con i secondi rimanenti in `Retry-After`, oppure la `EIAM4DInvalidConfigurationException` originale se il problema è un errore di configurazione. La discovery non attende un `Retry-After` indicato dal server; se l'header è assente o pari a zero, riprova una volta dopo circa 100 ms. Le risposte di discovery e UserInfo sono limitate a 1 MiB (`IAM4D_METADATA_MAX_RESPONSE_BYTES`, `IAM4D_PROTOCOL_MAX_RESPONSE_BYTES`).

  Il client è thread-safe, non mette in cache le informazioni dell'utente e riusa le connessioni HTTP (fino a 8 client inattivi). Gli errori di UserInfo seguono le stesse convenzioni del client Keycloak: 401 solleva `EIAM4DSessionEndedException`, mentre 429 e 5xx sollevano `EIAM4DHTTPServerErrorException`. I messaggi delle eccezioni non contengono mai il token né il corpo della risposta. Anche lo user provider DMVC usa ora questo client: condivide l'implementazione e riusa le connessioni anziché creare un nuovo client HTTP per ogni richiesta. Un token senza `sub` viene rifiutato con 401 prima della chiamata a UserInfo.
- Il realm di esempio mappa ora l'attributo utente `fiscalNumber` (SPID, CIE) sul claim `fiscal_code`, sia nell'ID token sia in UserInfo, per il client `iam4d-sample-app`. Gli esempi VCL, FMX e uniGUI mostrano `GetUser`, mentre la calcolatrice DMVC usa `Context.IAMUser` in `/api/me`.
- `TIAM4DSSLCertificateValidator.ValidateCertificateInMode` e `TIAM4DHTTPClientSSLHelper.HandlerFor` consentono di validare i certificati in una modalità SSL specifica, con i pin correnti.
- `TIAM4DKeycloakClient.CreateHTTPClientOf` e `HTTPClientGeneration`, esposti anche tramite `TClientBasedAuthProvider`, associano un client HTTP alla generazione della configurazione in cui è stato creato. I pool di connessioni possono usare questa informazione per scartare i client delle configurazioni precedenti. La generazione cambia anche ogni volta che vengono modificati i pin del validatore SSL, persino da parte di un altro componente che condivide lo stesso validatore (`TIAM4DSSLCertificateValidator.PinsVersion`), perché una connessione esistente è stata validata con i pin in vigore in quel momento.

  `TIAM4DKeycloakClient.ReusesHTTPClients` restituisce False mentre è in uso un validatore personalizzato con pin, poiché le modifiche ai suoi pin non sono rilevabili. `TClientBasedAuthProvider.ReusesHTTPClients` segue l'impostazione del client Keycloak e restituisce False per un `IIAM4DClient` che non sia un `TIAM4DKeycloakClient`. L'Admin API non riusa i client HTTP finché questa proprietà vale False.
- `TAsyncCore.ThreadPool` permette alle applicazioni di fornire il thread pool usato da Async.Core e da IAMClient4D per il login, le callback del server locale e gli aggiornamenti del JWKS in background. Il valore predefinito, `nil`, continua a usare `TThreadPool.Default`. Se si usa la libreria in una DLL, assegnare il pool all'avvio e liberarlo prima di `FreeLibrary`, quando tutte le operazioni sono terminate. Altrimenti, durante lo scaricamento, la RTL termina i thread del pool predefinito con `TerminateThread`, lasciandone allocati gli oggetti. `TAsyncCore.RunTask` pianifica il lavoro sul pool configurato. Il test `tests/Async/DllUnload` verifica lo scaricamento della DLL con e senza un pool dedicato.
- `TIAM4DJWKReader` (unit `IAMClient4D.Security.Core`) mette a disposizione dei verificatori personalizzati la stessa gestione del tipo di chiave JWK e dei parametri binari usata dai verificatori di firma integrati. Espone `HasKeyType`, `TryGetBytes` e `IsCanonicalBase64URL`, oltre agli helper per la chiave intera `TryGetRSAPublicKey`, `TryGetECPublicKey`, `ECCoordinateSize` e `IsUsablePublicKey`.
- `TIAM4DJWKSProvider.CachedKeyCount` espone il numero di chiavi in cache, a scopo diagnostico.
- `TAsyncCore.JitterRandom` fornisce il valore casuale usato da `ExponentialJitter`, per i cicli di retry personalizzati. È thread-safe, ha un seed per processo, è indipendente da `RandSeed` e non è adatto a usi crittografici.
- `TIAM4DHTTPClientFactory.EncodeFormBody(Form)` codifica un form come corpo di richiesta `application/x-www-form-urlencoded`, producendo gli stessi byte di `THTTPClient.Post` senza lasciare copie dei valori nella memoria liberata. Spetta al chiamante azzerare il buffer restituito.
- `TIAM4DPlatformUtils.MonotonicMilliseconds` restituisce il tempo in millisecondi letto da un orologio monotono che include il tempo trascorso in sospensione del sistema. Usa `GetTickCount64` su Windows, `CLOCK_BOOTTIME` su Linux e Android e `mach_continuous_time` su macOS e iOS. Va usato per gli intervalli che non devono risentire delle modifiche all'orologio di sistema.
- `TIAM4DPlatformUtils.ReplaceOpenURLHandler(Expected, New)` aggiorna atomicamente `OpenURLHandler` solo se fa ancora riferimento a `Expected`. I componenti possono usarlo per ripristinare un handler installato in precedenza senza sovrascriverne uno registrato dopo.
- `TIAM4DUserFactory.ReadText` (e `ValueText`) e `ReadInteger` si aggiungono a `ReadString`, `ReadBoolean` e `ReadNumericDate` come lettori di claim condivisi da tutta la libreria. I nomi dei claim sono chiavi letterali, non percorsi JSON (`.`, `/` e `[` fanno parte del nome). Un valore `null` equivale a un claim assente. Le stringhe vengono restituite invariate, numeri e booleani come testo JSON, oggetti e array come JSON compatto. Se un nome compare più volte, viene mantenuto il primo valore.
- DMVC: `TIAM4DUserProviderConfig.UsernameFallbackToSubject` (disponibile tramite `TIAM4DJWTMiddlewareConfig.User`, False per impostazione predefinita) offre un fallback opzionale per i token senza username, come i token Client Credentials degli identity provider che non forniscono `preferred_username`. Senza interrogare UserInfo, imposta `LoggedUser.UserName` a `sub:` seguito dal subject (`SubjectClaimName`, o `sub`) oppure, se questo non è disponibile, a `client:` seguito da `azp` (costanti `IAM4D_USERNAME_FALLBACK_SUBJECT_PREFIX` e `IAM4D_USERNAME_FALLBACK_CLIENT_PREFIX`). I prefissi impediscono di scambiare un client o un subject chiamato `admin` per l'utente `admin` (il profilo utente predefinito di Keycloak non ammette `:` negli username). `Context.IAMUser.Username` resta assente. In `ulmTokenOnly`, `Context.IAMUser` viene popolato esclusivamente dal token.
- `TIAM4DKeycloakClient.AllowsInsecureHTTPTo(URL)` restituisce True se la configurazione corrente abilita `AllowInsecureHTTP` e l'host dell'URL coincide con quello del suo `BaseURL` o issuer, purché l'URL configurato corrispondente usi `http`. La configurazione viene letta una sola volta, i nomi host vengono confrontati senza distinguere maiuscole e minuscole e le porte vengono ignorate. Un `BaseURL` o un issuer `https` non autorizza richieste HTTP in chiaro verso quell'host. Dopo un errore di discovery viene considerato solo il `BaseURL` e la configurazione non può fornire un access token. I client dell'Admin API creati a partire dal client Keycloak usano questo metodo per stabilire se il loro base URL rientra in questa abilitazione esplicita.
- Manager degli utenti: `RevokeUserConsent(AUserID, AClientID)` e `RevokeUserConsentAsync` revocano il consenso di un utente per un client, insieme ai relativi token offline, con `DELETE users/{id}/consents/{clientId}`. Va passato il `clientId` logico, non l'ID interno del client. I refresh token revocati vengono poi rifiutati (Keycloak 26.8.2), mentre le sessioni normali restano attive. Se non c'è alcun consenso da revocare, o se l'utente o il client non sono noti, i metodi sollevano `EIAM4DHTTPNotFoundException`. Le implementazioni personalizzate di `IIAM4DUserManager` e `IIAM4DUserManagerAsync` devono aggiungere il nuovo metodo.
- **Pagine personalizzate della callback locale:** per personalizzare i titoli e i messaggi della pagina di callback accettata e della pagina di errore, usare `TIAM4DClientConfig.WithCallbackPages` e `CallbackPages`, oppure il metodo del builder `WithCallbackPages(TIAM4DCallbackPages.Create(SuccessTitle, SuccessMessage, ErrorTitle, ErrorMessage))`. `TIAM4DCallbackPages` è definito in `IAMClient4D.Server.Callback.Core`. I valori sono testo semplice e vengono sottoposti a escape HTML; i valori vuoti mantengono i testi predefiniti. Le API correlate sono `TIAM4DLocalCallbackHandler.SetCallbackPages`, `TIAM4DCallbackPageTexts.WithPages` ed `EscapeHTML`. `IIAM4DHttpCallbackServer.PageTexts` è ora modificabile tramite il metodo thread-safe `SetPageTexts`. Il server Indy costruisce ogni risposta con i testi disponibili al momento dell'arrivo della richiesta. Le implementazioni personalizzate di `IIAM4DHttpCallbackServer` e `IIAM4DClientConfigBuilder` devono aggiungere i rispettivi nuovi metodi.
- `TIAM4DHTTPClientFactory.Execute` e `GetWithRetry` accettano ora `AMaxResponseBytes` (0 per impostazione predefinita, cioè nessun limite). Un corpo di risposta più grande, qualunque sia lo stato HTTP, solleva `EIAM4DResponseTooLargeException` (`ecResponseTooLarge`, 2020; `Endpoint`, `MaxBytes`) e la richiesta non viene mai ripetuta. `TIAM4DHTTPClientFactory.TryParseRetryAfter` interpreta `Retry-After` come secondi decimali. `GetWithRetry` accetta anche `AMaxRetryAfterSeconds` (predefinito `IAM4D_POST_RETRY_AFTER_MAX_SECONDS`, 30), il `Retry-After` più lungo che è disposto ad attendere; con un valore maggiore la risposta viene restituita subito. Il valore 0 disabilita l'attesa per questo header.
- `TIAM4DTokenExpiry` (unit `IAMClient4D.Storage.Core`) espone la logica di scadenza usata dallo storage AES dei token, così che le implementazioni di storage personalizzate possano applicare gli stessi controlli. `IsValid(Expiry, LifetimeSeconds, BufferSeconds)` limita il margine a metà della durata del token e tratta i margini negativi come 0. `AccessLifetimeSeconds` e `RefreshLifetimeSeconds` ricavano le rispettive durate da un valore `TIAM4DTokens`.
- `TIAM4DUserManagementValidator.IsValidUsername` e `IsValidEmail` (unit `IAMClient4D.UserManagement.Validation`) applicano le regole di `ValidateUsername` e `ValidateEmail` senza sollevare eccezioni. Un overload restituisce il messaggio di validazione che altrimenti verrebbe sollevato.
- `TIAM4DClientConfig.IsWellFormedHTTPURL(URL)` restituisce True per gli URL che usano `http://` o `https://` con un host. Lo schema viene confrontato senza distinguere maiuscole e minuscole e gli spazi iniziali e finali vengono eliminati.
- `IAM4D_ADMIN_MAX_RESPONSE_BYTES` (16 MiB) definisce la dimensione massima predefinita delle risposte per il manager degli utenti e quello degli identity provider dell'Admin API di Keycloak (vedere *Sicurezza*). Per cambiare il limite, impostare `MaxResponseBytes` sul manager (`TIAM4DKeycloakAdminBase`), oppure impostarlo a 0 per non avere limiti. Un manager asincrono creato da un manager esistente ne eredita il limite; gli altri costruttori usano il valore predefinito. Il metodo protected `TIAM4DKeycloakAdminBase.AdminExecute` permette alle classi derivate di eseguire una richiesta all'Admin API con un tempo limite sull'intera richiesta e con il limite di risposta configurato.
- `TIAM4DAuthorizedHTTPClient.MaxResponseBytes` (0 per impostazione predefinita, cioè nessun limite) limita la dimensione del corpo della risposta, qualunque sia lo stato. Una risposta troppo grande solleva `EIAM4DResponseTooLargeException`, anche quando è una risposta 401, che in questo caso non viene ripetuta con un token rinnovato. Quando è configurato un limite, le richieste passano per `TIAM4DHTTPClientFactory.Execute`: il `ResponseTimeout` di `HTTPClient` si applica allora all'intera richiesta e gli errori di rete sollevano eccezioni della libreria (`EIAM4DNetworkTimeoutException`, `EIAM4DSSLCertificateException`, `EIAM4DNetworkUnreachableException`) anziché `ENetException`. Senza limite il comportamento non cambia.
- Il metodo del builder `WithSSLValidator(Validator)` e il parametro `ASSLValidator` di `TIAM4DKeycloakClient.Create` permettono a un client di usare per tutte le richieste un validatore di certificati fornito dall'esterno (il valore predefinito, nil, crea ancora un validatore dedicato). Un handler `OnCertificateValidation` registrato prima di `Build` riceve anche gli eventi di validazione dei certificati della discovery. Un `TIAM4DSSLCertificateValidator` può essere condiviso con un provider JWKS o con un client UserInfo che usa la stessa modalità SSL, nel rispetto delle riserve (claim) sulla modalità di validazione (`ClaimValidationMode`, vedere sotto). Sono accettate anche implementazioni personalizzate di `IIAM4DSSLCertificateValidator`: la loro modalità viene impostata a ogni configurazione, ma non è tenuta da una riserva.

  Il client applica la modalità configurata e aggiunge al validatore i pin configurati. I pin aggiunti in seguito, anche da un altro componente che condivide il validatore, valgono dalla richiesta successiva. Con un validatore fornito dall'esterno, la discovery e i download del JWKS usano sempre quel validatore anziché la cache della discovery o un provider JWKS condiviso. Come per gli altri validatori, `THTTPClient` non lo invoca in `svmStrict` senza pin, tranne che su Android. Le implementazioni personalizzate di `IIAM4DClientConfigBuilder` devono aggiungere il nuovo metodo.
- Il builder offre ora metodi separati per il timeout di connessione e quello di risposta: `WithConnectionTimeout(Milliseconds)` e `WithResponseTimeout(Milliseconds)`. Così si evita di scambiare per errore i due valori. Valori pari a zero o negativi sollevano `EArgumentOutOfRangeException` senza modificare la configurazione. Le implementazioni personalizzate di `IIAM4DClientConfigBuilder` devono aggiungere entrambi i metodi.
- `ecAccessTokenHashMismatch` (6021) identifica un ID token il cui `at_hash` non corrisponde all'access token della stessa risposta (vedere *Sicurezza*). `ComputeOIDCTokenHash(AAlg, AValue)` in `IAMClient4D.Security.JWT` calcola l'`at_hash` di un token per un dato `alg`, come previsto da OpenID Connect Core 3.1.3.6.
- `TIAM4DJWKSProvider.Create(AHTTPConfig, ASSLValidator, AHoldSSLMode)` accetta ora `AHoldSSLMode`. Per impostazione predefinita (True) il provider tiene la riserva sulla modalità SSL del validatore (vedere *Modifiche*). Con False, è il chiamante a tenere già la riserva sulla modalità del validatore, che deve coincidere con la modalità di `AHTTPConfig`; in caso contrario il costruttore solleva `EIAM4DInvalidConfigurationException`. Sempre con False, il provider non imposta la modalità del validatore né tiene la riserva su di essa e il suo `SetSSLValidationMode` riguarda soltanto i suoi download.
- `TIAM4DSSLCertificateValidator` offre ora `ClaimValidationMode(Mode)`, che imposta la modalità e tiene la riserva su di essa finché resta in vita la riserva restituita (vedere *Modifiche*); `ChangeClaimedValidationMode(Claim, Mode)`, con cui chi tiene la riserva può cambiare la modalità, a meno che anche un altro componente tenga la riserva sulla stessa modalità; e `ClaimValidationModeOf(Validator, Mode)`, che ottiene una riserva per un `TIAM4DSSLCertificateValidator`. Per le altre implementazioni di `IIAM4DSSLCertificateValidator`, quest'ultimo chiama `SetValidationMode` senza restituire una riserva.
- `TIAM4DUserInfoResponse` (unit `IAMClient4D.User`) centralizza la gestione degli errori delle risposte UserInfo ricevute, condivisa dal client Keycloak e da `TIAM4DUserInfoClient`. Espone `BearerChallengeError`, `RetryAfterSeconds`, `RaiseError` e `CheckContentType`.
- `TIAM4DCallbackHandlerBase.ReplaceOAuthContext(State, Context)` aggiorna il contesto OAuth sotto un unico lock, ma solo se il contesto esistente appartiene ancora al flusso identificato da quello state. Il client lo usa per aggiornare un login in corso. Il metodo protected `TakeOAuthContext(State)` è disponibile per gli handler personalizzati derivati dalla classe base: sotto lo stesso lock, restituisce il contesto corrente e lo cancella se appartiene al flusso identificato dallo state fornito.
- `TIAM4DJSONHelper.TryGetScalar` (unit `IAMClient4D.UserManagement.Helpers`) restituisce come testo una stringa, un numero o un booleano. Restituisce False per nil, `null`, oggetti e array.

### Modifiche

- Client Keycloak: `Logout`, `RevokeTokens` e la pulizia della sessione dopo un refresh o una richiesta UserInfo falliti chiudono ora soltanto la sessione, non un login in corso. Prima fermavano il server di callback e cancellavano state, nonce e verifier PKCE, lasciando la promise del login irrisolta. Ora il login continua ad attendere la propria callback. Per annullarlo esplicitamente, chiamare `CancelAuthorizationFlow`.
- Gli aggiornamenti del JWKS in background usano ora il thread pool della libreria (`TAsyncCore.RunTask`) anziché un thread dedicato. Una DLL che libera il proprio pool prima di essere scaricata attende quindi anche gli aggiornamenti in sospeso.
- I documenti di discovery dei realm sul loopback (`http://localhost...`) sono ora soggetti alle stesse restrizioni sull'HTTP in chiaro del realm stesso. Senza `AllowInsecureHTTP`, gli endpoint su host diversi dal loopback devono usare HTTPS; in caso contrario la configurazione solleva `EIAM4DInvalidConfigurationException`. Il controllo vale anche per i documenti messi in cache da un client con l'abilitazione esplicita attiva. Un realm locale che pubblica un altro nome host in HTTP in chiaro, come il nome host interno di un container, richiede `WithAllowInsecureHTTP`.
- Il login interroga ora UserInfo per impostazione predefinita (`ulmAlwaysUserInfo`). In `ulmAuto` la richiesta viene fatta solo se all'ID token manca una proprietà obbligatoria (per impostazione predefinita username, nome e cognome) o un claim richiesto. Se UserInfo fallisce, il login fallisce senza salvare i token, la sessione Keycloak appena aperta viene chiusa e l'eventuale sessione precedente viene conservata. Anche l'annullamento di un login durante il caricamento delle informazioni dell'utente chiude la nuova sessione.
- Il client Keycloak tiene ora conto delle sessioni SSO condivise quando chiude le sessioni Authorization Code i cui token non sono memorizzati, per esempio dopo un login fallito o annullato o dopo un refresh che non è stato possibile salvare. Un secondo login nello stesso browser può riutilizzare la stessa sessione SSO di Keycloak, anche con `prompt=login`, e chiudere una sessione chiuderebbe anche l'altra. Il client confronta quindi il claim `sid` dell'ID token (per un refresh, l'ID token della sessione da rinnovare). Non chiude la sessione se quella memorizzata ha lo stesso `sid` o se uno dei due ID token non ha `sid`. La chiude invece se gli ID sono diversi, se non c'è alcuna sessione memorizzata o se i token memorizzati appartengono ancora alla sessione da chiudere perché lo storage ha rifiutato di cancellarli. Le sessioni ottenute con il password grant non usano una sessione del browser e vengono sempre chiuse.
- Gli errori di UserInfo durante il login, `LoadUser` e `GetUserInfo` sollevano ora eccezioni specifiche. Un 401 solleva `EIAM4DSessionEndedException` (se c'è una sessione memorizzata, il client riprova una volta con un access token rinnovato prima di cancellarla). Le altre risposte 4xx sollevano `EIAM4DHTTPClientErrorException`; 5xx e 429 sollevano `EIAM4DHTTPServerErrorException`, con `RetryAfterSeconds` ricavato da `Retry-After`. I redirect, gli altri stati inattesi e le risposte firmate o cifrate (`application/jwt`) sollevano `EIAM4DException`. Per le risposte JWT non supportate, il messaggio spiega che il client va configurato per restituire JSON. Un 429, un 5xx transitorio (500, 502, 503, 504) o un errore di connessione vengono ritentati una volta prima di sollevare l'errore; i timeout non vengono ritentati. In questo modo un guasto temporaneo non interrompe il login senza necessità. I messaggi contengono lo stato, l'`error` di `WWW-Authenticate` e la `Location` di un redirect, non il corpo della risposta.
- Le configurazioni DMVC con un validatore personalizzato applicano ora `SSLValidator`, `SSLValidationMode` e i relativi timeout HTTP anche alle richieste UserInfo. I warning all'avvio segnalano `PinnedPublicKeys` (che in questo caso non vengono usati) e, quando viene creato un client UserInfo, `svmAllowSelfSigned` (che accetta qualsiasi certificato per quell'endpoint).
- Un `TIAM4DSSLCertificateValidator` fornito a un `TIAM4DJWKSProvider` o a un `TIAM4DUserInfoClient` (anche tramite l'`SSLValidator` di un authenticator DMVC) mantiene ora l'`SSLValidationMode` del componente per tutta la vita di quest'ultimo. `ClaimValidationMode` restituisce una riserva che viene rilasciata solo da chi la tiene; un componente non può rilasciare la riserva di un altro. La condivisione di un validatore tra configurazioni con modalità diverse solleva ora `EIAM4DInvalidConfigurationException` alla creazione del secondo componente, invece di cambiare silenziosamente la modalità di validazione del primo. Lo stesso vale per `SetSSLValidationMode` su un provider JWKS il cui validatore è sotto la riserva di un altro componente e per `SetValidationMode` su un validatore sotto riserva.

  Il client Keycloak tiene allo stesso modo la riserva sulla modalità del proprio `SSLValidator`. Una configurazione che tenta di cambiare la modalità mentre un altro componente tiene la riserva su di essa viene rifiutata. A configurazione avvenuta, viene rifiutata anche una chiamata a `SSLValidator.SetValidationMode` con una modalità diversa: occorre invece riconfigurare il client. La riserva viene acquisita alla prima configurazione e rilasciata se la configurazione fallisce. I client configurati con la stessa modalità possono condividere un validatore, anche se si consiglia di usarne uno per configurazione.

  Un'implementazione personalizzata di `IIAM4DSSLCertificateValidator` che non sia un `TIAM4DSSLCertificateValidator` deve applicare `SetValidationMode` e restituire la modalità attiva in `GetValidationMode`. Un client la cui modalità configurata è diversa da quella corrente del validatore rifiuta tutti i certificati (vedere *Correzioni*).
- `IAM4D_TMS` richiede ora TMS Cryptography Pack 1.5.1 o successivo. Il provider di storage crea `TAESModes` con il costruttore che accetta un owner (`nil`), come richiesto dalla 1.5.1. Testato con DMVCFramework 3.5.0 e TaurusTLS 1.1.0.61.
- L'esempio FMX `IdentityBrokeringMobile` non ha più come target Android a 32 bit. Il `.deployproj` contiene solo Android64 ed è stato rimosso `build.bat Android`.
- Esempi e test trovano DMVCFramework, TaurusTLS e TMS tramite le proprietà MSBuild `DMVCDir`, `TaurusTLSSource` e `TMSDir`. Per impostazione predefinita puntano alle cartelle del repository `src\Lib\delphimvcframework`, `src\Lib\TaurusTLS\Source` e `src\Lib\TMS`, ignorate da Git. TaurusTLS non è più un submodule: come per DMVCFramework, si usa la propria copia (1.1.0.61 o successiva per `IAM4D_TAURUSTLS`).
- Gli esempi rifiutano ora per impostazione predefinita i certificati autofirmati di Keycloak. Si tenga presente che `svmAllowSelfSigned` non verifica né il nome host né la catena dei certificati. Nell'esempio DMVC ScientificCalculator il valore predefinito di `IAM4D_ALLOW_SELF_SIGNED` è `false` anziché `true`; va impostato esplicitamente in `.env` quando si usa il profilo `tls` in `Docker/`. L'esempio VCL KeycloakClient usa ora la costante `ACCEPT_SELF_SIGNED_CERTIFICATE` (`False`), invece di accettare qualsiasi certificato. L'esempio uniGUI KeycloakWebApp usa la validazione strict sia per il validatore JWT sia per il client.
- DMVC: `LoggedUser.UserName` rappresenta ora lo username, letto dal claim configurato in `User.ClaimMap` (`preferred_username` per impostazione predefinita), e non più l'indirizzo email o il subject. Per gli access token privi di questo claim, come quelli emessi dai realm che tengono i dati personali fuori dagli access token, l'utente viene recuperato da UserInfo dopo l'autorizzazione su una action protetta. Questo vale anche in `ulmTokenOnly` (in tal caso i dati di UserInfo vengono presi dalla cache, se disponibili). Se nemmeno UserInfo contiene uno username, la action restituisce 403 `insufficient_scope` e registra nel log un warning che indica il claim.

  Le action protette richiedono quindi uno username. Una mappa dei claim che lo disabilita (`WithUsername('')`), oppure i token machine-to-machine di un identity provider che non fornisce `preferred_username`, vengono rifiutati se non si configura un'alternativa adeguata. Si può mappare lo username su un claim disponibile, assegnare `LoggedUser.UserName` in un claims transformer oppure abilitare `User.UsernameFallbackToSubject`. Le action pubbliche e le richieste anonime non chiamano UserInfo. Il codice esistente che usava `UserName` per leggere l'indirizzo email o il subject deve ora usare `Context.IAMUser.Email` e `Context.IAMUser.Sub`, oppure continuare a usare `LoggedUser` tramite `CustomData['email']` e `CustomData['sub']`.
- `CompleteAuthorizationFlow` e `CompleteAuthorizationFlowAsync` sono ora disponibili solo nella modalità di callback esterna. Chiamarli con il server di callback locale (`cbmLocalServer`) o con l'app redirect (`cbmAppRedirect`) solleva `EIAM4DException`. Prima scambiavano il codice e salvavano i token senza completare il login avviato da `StartAuthorizationFlowAsync`, lasciandone irrisolta la promise, in esecuzione il server di callback e riutilizzabile lo state. Un login avviato con `StartAuthorizationFlowAsync` deve essere completato dalla sua callback.
- `IIAM4DTokenStorage.SaveTokens` richiede ora esplicitamente che un salvataggio fallito lasci invariati i token memorizzati in precedenza. Il client si basa su questo contratto per conservare la sessione e l'utente precedenti se un nuovo login non riesce a salvare i propri token. Le implementazioni di storage personalizzate che, in caso di errore, cancellano o sovrascrivono in parte la voce esistente vanno aggiornate.
- Il server di callback locale invia la pagina di callback accettata prima dello scambio del codice di autorizzazione, quindi il testo predefinito non dice più "Authorization Successful". Il titolo e l'intestazione sono ora "Return to the application" e il messaggio è "Go back to the application to continue.". L'esito finale del login viene comunicato dall'applicazione. È stata eliminata la precedente indicazione "You can close this browser window and return to the application.". I testi della pagina si possono personalizzare nella configurazione (vedere *Aggiunte*, `WithCallbackPages`).
- `TIAM4DHTTPClientFactory.PostFormUrlEncodedWithRetry` ripete ora una POST solo dopo un 429 o un 503, rispettando `Retry-After` espresso in secondi decimali oppure usando il backoff se l'header è assente. Prima ritentava in caso di errori di rete e di qualsiasi risposta 5xx transitoria, anche se il server poteva aver già elaborato la richiesta, e ignorava `Retry-After`. La risposta viene restituita subito se l'header supera `IAM4D_POST_RETRY_AFTER_MAX_SECONDS` (30), non è espresso in secondi decimali (una data HTTP, o valori come `0x1E`, `$1E` o `+5`, che `TryStrToInt` leggerebbe come numeri) oppure richiede un'attesa più lunga del tempo di `ResponseTimeout` ancora disponibile per la chiamata.
- `TIAM4DHTTPClientFactory.GetWithRetry` gestisce ora le risposte 429 e 5xx transitorie come `PostFormUrlEncodedWithRetry`: rispetta `Retry-After` e restituisce subito la risposta quando l'attesa richiesta non è possibile (l'header non è espresso in secondi decimali, supera i 30 secondi o supererebbe `ResponseTimeout`). Prima ignorava l'header e ritentava dopo 100 ms e 200 ms, con un jitter del ±20%. All'interno della libreria questo metodo è usato da `TIAM4DJWKSProvider`, dalle richieste UserInfo del client Keycloak e dalla discovery in `TIAM4DUserInfoClient`. Il provider JWKS non attende mai un `Retry-After` di un secondo o più: la discovery o l'aggiornamento sollevano subito `EIAM4DJWKSUnavailableException`, invece di bloccare le richieste in attesa di quell'issuer. Senza l'header, ritenta ancora dopo 100 ms e 200 ms.
- `TIAM4DJWKSProvider` applica ora un backoff esponenziale dopo i tentativi falliti di discovery o di aggiornamento del JWKS. Gli errori consecutivi ritardano il tentativo successivo di 1, 2, 4... secondi, oppure del `Retry-After` dell'identity provider se è più lungo. Entrambi sono limitati dall'intervallo di aggiornamento (`SetMinRefreshIntervalSeconds`, 30 secondi per impostazione predefinita). Un intervallo pari a 0 consente un nuovo tentativo alla richiesta successiva. Dopo un timeout si applica comunque l'intervallo intero, perché ogni aggiornamento può bloccare le richieste in attesa fino alla durata del timeout. Un aggiornamento riuscito azzera il backoff.

  In questo periodo le chiavi in cache restano disponibili, anche se scadute. Le richieste senza una chiave in cache sollevano subito `EIAM4DJWKSUnavailableException`, con `RetryAfterSeconds` che indica il tempo che manca al tentativo successivo (all'inizio 1 secondo o il `Retry-After` del server, non l'intero intervallo di aggiornamento; 0 quando l'intervallo è 0). Gli aggiornamenti in background delle chiavi scadute seguono lo stesso backoff. Prima qualsiasi errore bloccava gli aggiornamenti per l'intero intervallo: anche un 503 di un secondo durante il riavvio di Keycloak poteva lasciare senza chiavi per 30 secondi un server appena avviato, o uno che incontrava un nuovo `kid`.
- `RetryAfterSeconds` di `EIAM4DHTTPServerErrorException` (Admin API e UserInfo) accetta ora da `Retry-After` solo secondi decimali. Valori come `0x1E`, `$1E`, `+5` e le date HTTP restituiscono 0.
- DMVC: le risposte 503 del middleware limitano ora `Retry-After` a 30 secondi (nuova costante `IAM4D_DMVC_RETRY_AFTER_MAX_SECONDS`). Se il provider JWKS segnala un ritardo più lungo tramite `RetryAfterSeconds` (limitato dalla sua impostazione `SetMinRefreshIntervalSeconds`), il middleware invia 30. Un client può quindi ritentare prima che il provider faccia un nuovo aggiornamento e ricevere un altro 503 con il ritardo rimanente.
- `TIAM4DClientConfig.WithAuthRequestOptions` e `WithPrompt` del builder validano ora `prompt` in modo coerente con `TIAM4DAuthRequestOptions.WithPrompt`, invece di accettare un testo qualsiasi. I valori ammessi sono `none`, `login`, `consent`, `select_account` e `create`, separati da spazi; `none` deve comparire da solo. I valori non validi sollevano `EArgumentException`. `TIAM4DAuthRequestOptions.WithPrompt` accetta anche `create` (nuova costante `IAM4D_PROMPT_CREATE`, che richiede la pagina di registrazione definita da Initiating User Registration via OpenID Connect 1.0), anche in combinazione con `login`, `consent` o `select_account`. La specifica consiglia di usare `create` da solo, ma lascia al server il significato delle combinazioni.
- I verificatori di firma richiedono ora che le chiavi RS* e PS* abbiano `kty` impostato a `RSA`. Prima questo non veniva controllato, quindi una chiave fornita con `SetManualKey` senza `kty` viene ora rifiutata. I parametri `n`, `e`, `x` e `y` devono essere stringhe JSON in codifica base64url canonica (RFC 7515 2). Vengono rifiutati il padding, i caratteri base64 (`+`, `/`), gli spazi e i bit inutilizzati diversi da zero nell'ultimo carattere. Il decoder precedente li saltava o li scartava, e stringhe diverse potevano così rappresentare la stessa chiave.
- `TIAM4DJWTValidator`, e di conseguenza il middleware DMVC e `TIAM4DUserInfoClient`, rifiuta ora gli header o i payload JWT che contengono nomi duplicati nello stesso oggetto JSON, a qualsiasi livello di annidamento (per esempio due membri `roles` o due `alg`). Solleva `EIAM4DSecurityValidationException` prima della verifica della firma (RFC 7515 4, RFC 7519 4). Prima veniva usato il primo valore. I nomi vengono confrontati distinguendo maiuscole e minuscole: `roles` e `Roles` sono claim distinti.
- `TIAM4DJWKSProvider` limita ora le risposte di discovery e JWKS a 1 MiB (`IAM4D_METADATA_MAX_RESPONSE_BYTES`), qualunque sia lo stato. Una risposta troppo grande solleva `EIAM4DJWKSUnavailableException`, interrompe il download e non viene ritentata. Su macOS, iOS e Android le risposte di errore (stato 300 o superiore) vengono lette fino in fondo, scartandone i byte. Prima non c'era alcun limite di dimensione. La discovery del client Keycloak applica lo stesso limite e, in caso di errore, solleva `EIAM4DDiscoveryFailedException`.
- Client Keycloak: le risposte degli endpoint token, UserInfo, revoca e fine sessione sono ora limitate a 1 MiB (nuova costante `IAM4D_PROTOCOL_MAX_RESPONSE_BYTES`), qualunque sia lo stato. Una risposta troppo grande solleva `EIAM4DResponseTooLargeException`, interrompe il download e non viene ritentata. Prima non c'era alcun limite. Se succede durante un refresh, i token memorizzati vengono conservati, come dopo un errore di rete.
- `TIAM4DJWKSProvider` mette ora in cache solo le chiavi utilizzabili dai verificatori di firma (`TIAM4DJWKReader.IsUsablePublicKey`). Scarta le chiavi RSA con `n` o `e` non validi, comprese quelle sotto `TIAM4DRSAPublicKey.MinModulusBits`, e le chiavi EC con coordinate `x` o `y` non valide o con curve diverse da P-256, P-384 e P-521, così come scarta le chiavi contrassegnate con `"use":"enc"`. Prima una chiave inutilizzabile elencata per prima poteva avere la precedenza su una chiave valida nelle ricerche con o senza `kid`, facendo fallire la validazione del token. Un token la cui chiave è inutilizzabile solleva ora `EIAM4DJWKSKeyNotFoundException` anziché `EIAM4DJWTSignatureInvalidException`.
- `TIAM4DJWTValidator.ClearTokenCache` impedisce anche ai token la cui validazione era già in corso di entrare nella cache dopo che questa è stata svuotata.
- Il provider di storage LockBox3 (`TIAM4DLockBox3StorageCryptoProvider`, `TLB_AES256CBC`) usa ora AES-256-CBC standard con un IV casuale di 16 byte e padding PKCS#7. Il formato del frame è IV (16 byte) || testo cifrato (blocchi interi con da 1 a 16 byte di padding) || tag HMAC-SHA256 (32 byte). Prima l'IV era composto da un seed casuale di 8 byte seguito da 8 byte a zero (64 bit casuali, il formato di LockBox3) e il testo cifrato aveva la stessa lunghezza del testo in chiaro (ciphertext stealing di LockBox3). I frame delle versioni precedenti non possono essere letti. Lo storage AES dei token conserva i frame solo in memoria, ma gli eventuali frame salvati da codice applicativo personalizzato vanno cifrati di nuovo. `TLB_AES256CBC.Decrypt` (parametro `CipherWithIV`) solleva `EAES256RawException` se il padding non è valido o se la lunghezza non arriva ad almeno due blocchi interi. Autenticare sempre prima di decifrare, come fa il provider di storage.
- `TIAM4DJWKSProvider` e `TIAM4DJWTValidator` usano ora un orologio monotono (`TIAM4DPlatformUtils.MonotonicMilliseconds`) anziché l'ora UTC per gli intervalli interni. Questo riguarda il TTL e le finestre di validità residua (stale) delle chiavi, gli intervalli di aggiornamento, il TTL della discovery, l'LRU, la cache negativa, la pulizia della cache, il limite di 300 secondi per i token in cache e il TTL dei jti. I claim `exp`, `nbf` e `iat`, la scadenza dei token in cache e la validità dei certificati usano ancora l'ora UTC. Il tempo trascorso in sospensione del sistema continua a essere conteggiato.
- Altre cache usano ora `TIAM4DPlatformUtils.MonotonicMilliseconds` anziché `TThread.GetTickCount64`, che su Linux e Android si ferma durante la sospensione del sistema. Fra queste ci sono il TTL di `TIAM4DDiscoveryCache`, la cache della trasformazione dei claim DMVC, l'intervallo dei warning DMVC sui token rifiutati (`RejectedTokenWarningIntervalSec`) e l'LRU della cache dei token validati. Su Linux e Android le voci non restano più valide oltre il loro TTL per la durata della sospensione del sistema. Le attese delle richieste in corso (scadenze dei retry HTTP, attesa di un aggiornamento del JWKS e arresto del server di callback) continuano a usare `TThread.GetTickCount64`.
- Tutte le unit leggono ora i claim in modo uniforme tramite `TIAM4DUserFactory`, con le stesse regole di `IIAM4DUser`:
  - `null` equivale a un claim assente: `TIAM4DIDTokenClaims.GetClaim` restituisce '' invece di `null`, `HasClaim` restituisce False e `TryGetCustomClaim` di DMVC restituisce False.
  - Oggetti e array vengono restituiti come JSON compatto da `TIAM4DUserInfo.GetCustomClaims` e da `GetCustomClaim` / `TryGetCustomClaim` di DMVC, invece di un valore vuoto o mancante.
  - `GetCustomClaimAsInteger` di DMVC accetta un numero JSON con valore intero o una stringa di cifre decimali. Un booleano, `1.5` o un valore fuori dall'intervallo di `Integer` restituiscono il valore predefinito.
  - I lettori di booleani (`Context.JWT.EmailVerified`, `GetCustomClaimAsBoolean`, `TIAM4DUserInfo.EmailVerified`) accettano `true`/`false` o le stringhe equivalenti, senza distinzione tra maiuscole e minuscole. `1` e "1" non rappresentano più true.
  - I claim NumericDate (`exp`, `iat`, `nbf`, `auth_time`, `updated_at`) devono essere numeri JSON, con o senza parte frazionaria. Le stringhe non sono più accettate. `GetCustomClaimAsDateTime` continua inoltre ad accettare gli interi come prima, compresi i valori negativi o le stringhe di cifre.
  - Le proprietà stringa (`sub`, `email`, `Context.JWT.Subject`, ...) restituiscono la rappresentazione testuale se il valore è un numero. I claim `scope` e `scp` vengono riconosciuti solo come stringhe o array di stringhe.
- I client dell'Admin API (`TIAM4DKeycloakUserManager`, `TIAM4DKeycloakIdentityProviderManager` e i rispettivi wrapper asincroni) rifiutano ora alla creazione, con `EIAM4DInvalidConfigurationException`, i base URL in HTTP in chiaro verso host diversi dal loopback, in coerenza con le restrizioni sul `BaseURL` del client. Prima il token di amministrazione poteva viaggiare in chiaro a ogni richiesta. Per gli ambienti di test è disponibile il nuovo parametro `AAllowInsecureHTTP` (False per impostazione predefinita) in `Create(AAuthProvider, ...)`, `Create(AAccessToken, ABaseURL, ARealm, AHTTPConfig, ...)` e `Create(AClient, ...)`, oltre che nei costruttori basati sul client e sul token statico di `TIAM4DKeycloakUserManagerAsync` e `TIAM4DKeycloakIdentityProviderManagerAsync`.

  Con `Create(AClient, ...)`, l'impostazione `AllowInsecureHTTP` di un `TIAM4DKeycloakClient` viene letta alla creazione e copre un base URL il cui host coincide con quello del `BaseURL` o dell'issuer del client, purché l'URL corrispondente usi `http`. Sono host ai quali il client invia già credenziali in chiaro. Rientrano in questo caso il base URL predefinito ricavato da un issuer `http` e un `BaseURL` interno come `http://keycloak:8080` quando l'issuer usa un host diverso (`KC_HOSTNAME`). Le porte non vengono confrontate. Un `BaseURL` o un issuer `https` non autorizza l'HTTP in chiaro sullo stesso host e qualsiasi altro host richiede una propria abilitazione esplicita con `AAllowInsecureHTTP`.
- Quando un client dell'Admin API viene creato da un client IAM senza un base URL o un realm espliciti, entrambi vengono ora ricavati dall'ultimo segmento `/realms/` dell'issuer. Usare il primo segmento era sbagliato quando il base URL stesso conteneva `/realms/` nel percorso.
- `GetClients` e `GetGroups` del manager degli utenti recuperano ora il token corrente prima di ogni richiesta (una per client o per pagina di gruppi figli), come già facevano le operazioni batch. Prima una scansione lunga poteva durare più del token iniziale. Anche `GetIdentityProviders` del manager degli identity provider recupera il token prima di ogni pagina.
- `IAMClient4D.Keycloak.pas` è stato suddiviso in unit di implementazione più piccole, usate internamente da `TIAM4DKeycloakClient`:
  - `IAMClient4D.Keycloak.Setup`: snapshot della configurazione usati dalle richieste.
  - `IAMClient4D.Keycloak.IDToken`: validatori e controlli dell'ID token.
  - `IAMClient4D.Keycloak.HTTP`: client HTTP e richieste agli endpoint di Keycloak.
  - `IAMClient4D.Keycloak.Session`: token memorizzati e informazioni dell'utente.
  - `IAMClient4D.Keycloak.AuthURL`: URL per il browser e gestione delle callback.

  Si tratta di una modifica all'organizzazione del codice, che non cambia né l'API pubblica né il comportamento. Tutte le nuove unit si trovano in `src`, che è già nel search path.
- Le unit DMVC sono state spostate da `src\DMVCMiddleware` a `src\DMVC`. I nomi delle unit non cambiano: i progetti DMVCFramework devono solo aggiornare il search path.
- L'integrazione DMVC richiede ora la release definitiva di DMVCFramework 3.5.0 (`3.5.0-silicon`) o successiva, al posto del precedente minimo 3.5.0-silicon-rc10.
- Modalità di callback esterna: `GenerateAuthURL` richiede ora `InitializeAuthorizationFlow` prima di ogni login. Quando un login si completa, fallisce o viene annullato, state, nonce e verifier PKCE vengono cancellati. Una successiva chiamata a `GenerateAuthURL` solleva `EIAM4DException` con il messaggio "not initialized", invece di restituire un URL con lo state del login terminato, che nessuna callback potrebbe completare. Le applicazioni che mostrano di nuovo il link di login dopo un login fallito devono prima chiamare `InitializeAuthorizationFlow`.
- DMVC: le liste di ruoli vuote vengono ora rifiutate in modo uniforme. `Context.RequireAllRoles([])` restituisce 403 `insufficient_scope`, proprio come `RequireAnyRole([])`, e `TIAM4DJWTClaims.HasAllRoles([])` restituisce `False`, proprio come `HasAnyRole([])`. Prima i controlli su tutti i ruoli lasciavano passare qualsiasi utente autenticato, per cui una lista vuota di ruoli richiesti nella configurazione poteva esporre involontariamente una action protetta.
- `TIAM4DUserHelper.HasValidUsername`, `HasValidEmail` e `IsValid` condividono ora le regole di validazione e le espressioni regolari compilate di `TIAM4DUserManagementValidator`, invece di creare una nuova espressione a ogni chiamata. `IsValid(out AErrorMessage)` restituisce i messaggi del validatore (per esempio `Username cannot be empty` invece di `Username is required`). Il messaggio sul formato dello username include ora `@` e `+`, che erano già accettati.

### Deprecati

- `GetUserInfo` / `GetUserInfoAsync`, `TIAM4DUserInfo` e i campi con i dati personali di `TIAM4DIDTokenClaims` (`PreferredUsername`, `Email`, `Name`) e di `Context.JWT` sono deprecati a favore di `GetUser` e `Context.IAMUser`. Per ora la deprecazione è soltanto documentata. La direttiva `deprecated` verrà aggiunta in una minor release successiva, mentre la rimozione è prevista in una major release.
- `TIAM4DClientConfig.Create`, `CreateForAuthorizationCode`, `CreateForClientCredentials` e `CreateForPassword` sono deprecati (warning W1000) e verranno rimossi nella 4.0.0. Questi metodi ricevono fino a 13 parametri posizionali, tra cui valori `Integer` adiacenti (i due timeout seguiti dal margine di scadenza del token) che si possono scambiare per errore senza che il compilatore segnali nulla. Usare `TIAM4DClientConfigBuilder.New.ForAuthorizationCode`, `ForClientCredentials` o `ForPassword`, seguiti dai metodi `With*` necessari e da `Config` per ottenere il record. I metodi originali restano disponibili fino alla 4.0.0.
- Il metodo del builder `WithTimeouts(ConnectionMs, ResponseMs)` è deprecato (warning W1000) e verrà rimosso nella 4.0.0. Al suo posto usare `WithConnectionTimeout` e `WithResponseTimeout`.
- `cpCustom` (`TIAM4DCryptoProviderType`) e `scpCustom` (`TIAM4DStorageCryptoProviderType`) verranno rimossi nella 4.0.0. Già ora le factory sollevano `EArgumentException` per questi valori. Occorre invece passare un'istanza del provider, con gli overload di `TIAM4DJWTValidatorFactory.CreateValidator` che accettano `IIAM4DCryptoProvider` oppure con `TIAM4DAESMemoryTokenStorageRawKey32.Create` e un `IIAM4DStorageCryptoProvider`. Questa deprecazione è soltanto documentata perché Delphi non supporta la direttiva `deprecated` sui singoli valori di un'enumerazione.
- DMVC: `TIAM4DJWTMiddleware`, deprecato dalla 3.0.0, verrà rimosso nella 4.0.0. Il suo warning W1000 dichiara ora esplicitamente che il middleware non protegge le route Minimal API e indica la versione della rimozione. Usare al suo posto `IAM4DJWTBundle`.
- I simboli seguenti, deprecati nella 3.0.0, verranno rimossi nella 4.0.0. I loro warning W1000 indicano ora la versione della rimozione: le eccezioni che non vengono mai sollevate (`EIAM4DAccessTokenExpiredException`, `EIAM4DTokenInvalidException`, `EIAM4DInvalidAuthCodeException`, `EIAM4DPKCEValidationException`, `EIAM4DAuthorizationCancelledException`, `EIAM4DAuthorizationTimeoutException`, `EIAM4DEndpointsNotConfiguredException`, `EIAM4DUnknownRequiredActionException`) e le costanti DMVC `CONTEXT_KEY_STD_JSON`, `CONTEXT_KEY_KC_JSON`, `CACHE_KEY`, `KC_CACHE_KEY`.

### Rimossi

- Rimossi `IIAM4DCallbackHandler.SetOnAuthorizationComplete` e `SetOnAuthorizationError`, insieme a `NotifyAuthorizationComplete` e `NotifyAuthorizationError` di `TIAM4DCallbackHandlerBase`. Il client non ha mai registrato né invocato queste callback: il completamento del login viene comunicato tramite la promise restituita da `StartAuthorizationFlowAsync`.
- Rimossa la dipendenza da DelphiCSPRNG (`src\Lib\DelphiCSPRNG`). `TIAM4DCryptoUtils.GenerateSecureRandomBytes` usa ora le funzionalità native del sistema operativo: su Windows `BCryptGenRandom` con l'RNG preferito dal sistema, su iOS `SecRandomCopyBytes`, su macOS `getentropy`, su Linux `getrandom` (con ripiego su `/dev/urandom` quando il kernel o un filtro seccomp rifiutano la chiamata) e su Android `/dev/urandom`. In caso di errore viene sollevata `EIAM4DCryptoUtilsException` con lo stato di sistema o l'errno, anziché la generica `Exception` sollevata prima su Windows e POSIX. Rimuovere `src\Lib\DelphiCSPRNG\src` dal search path dei progetti.

### Correzioni

- Le richieste form contenenti password, secret o token potevano lasciare copie di questi valori nella memoria liberata. `TIAM4DHTTPClientFactory.PostFormUrlEncodedWithRetry` liberava il corpo codificato senza azzerarlo e lo ricostruiva a ogni tentativo. Ora codifica il corpo una sola volta (con gli stessi byte e lo stesso `Content-Type` di prima) e lo azzera dopo l'ultimo tentativo. Le richieste token, di revoca e di logout del client azzeravano già il proprio corpo, ma la codifica lasciava in memoria stringhe e buffer intermedi, comprese copie di nomi, valori, forme con escape e buffer `TStringBuilder` scartati. Ora entrambi i percorsi usano `EncodeFormBody`. Il corpo applica inoltre l'escape a `@`, `$`, `!`, `'`, `(`, `)` e `~` come `THTTPClient.Post`, senza cambiare i valori decodificati.
- Il backoff dei retry HTTP (`GetWithRetry`, `PostFormUrlEncodedWithRetry`) usa ora `TAsyncCore.JitterRandom` anziché il `Random` globale. Prima, se l'applicazione non chiamava `Randomize`, processi distinti usavano ritardi identici e le istanze riavviate insieme ritentavano in sincronia. La libreria non consuma più la sequenza casuale dell'applicazione. I ritardi restano di 100 ms, 200 ms, 400 ms e così via, con un jitter del ±20%.
- Client Keycloak: `Logout` e i login con password che sostituiscono una sessione esistente inviano ora un logout back-channel ogni volta che c'è un refresh token memorizzato. Prima la richiesta veniva saltata quando il token stava per scadere entro `TokenExpiryBufferSeconds` (120 secondi per impostazione predefinita), benché questo margine sia pensato per le operazioni di refresh. Con un refresh token di 60 secondi, per esempio, la sessione sul server restava aperta fino al suo idle timeout. Il rifiuto da parte di Keycloak di un refresh token scaduto o revocato continua a non essere considerato un errore.
- Lo storage AES dei token limita ora il margine di scadenza (`TokenExpiryBufferSeconds`, `WithTokenExpiryBuffer`) a metà della durata del token. Prima i token con una durata inferiore al doppio del margine venivano considerati scaduti fin da subito. Con il margine predefinito di 120 secondi, un refresh token di 60 secondi faceva sì che `IsAuthenticated` restituisse `False` subito dopo il login e che `GetAccessToken` sollevasse `EIAM4DRefreshTokenExpiredException` invece di eseguire il refresh. Un access token di 60 secondi veniva rinnovato a ogni chiamata a `GetAccessToken`. Il nuovo margine non è mai maggiore del precedente, quindi nessun token scade prima. Le implementazioni di storage personalizzate possono usare lo stesso controllo tramite `TIAM4DTokenExpiry` (unit `IAMClient4D.Storage.Core`).
- Async.Core: corretti diversi problemi allo scaricamento di una DLL dopo l'uso dei timer (`Delay`, attese di `RunWithTimeout` o `RunWithRetry`, token di timeout). Prima il thread dei timer veniva terminato mentre eseguiva ancora il proprio ciclo e a volte lasciava un blocco allocato. Ora esce prima dal ciclo (entro un secondo al massimo) e solo dopo viene terminato. Un processo che termina senza `FreeLibrary` non attende, perché il sistema operativo ha già terminato il thread.

  Lo scaricamento della DLL poteva anche bloccarsi se il thread veniva terminato mentre usciva tenendo il lock dell'heap del processo (circa uno scaricamento su 200), oppure prima che fosse partito, per esempio quando `FreeLibrary` seguiva immediatamente il primo timer o quando il caricamento falliva dopo l'avvio di un timer. In quest'ultimo caso la RTL attendeva all'infinito l'avvio del thread. Ora il thread, dopo il ciclo, si ferma in uno stato di attesa. Il primo timer di una DLL attende l'avvio del thread (fino a un secondo; il secondo intero si attende solo quando il timer viene avviato durante l'inizializzazione della DLL, perché il thread non può partire finché è tenuto il loader lock). Un thread mai partito non viene liberato.
- Quando due login con password vengono eseguiti contemporaneamente sullo stesso client, ognuno chiude ora la sessione Keycloak che ha effettivamente sostituito. Prima entrambi potevano leggere la stessa sessione memorizzata prima che uno dei due salvasse i nuovi token: chiudevano così la stessa sessione e lasciavano aperta la prima delle nuove sessioni fino all'idle timeout del server.
- Client Keycloak: `Configure` può ora sostituire in sicurezza, con un'unica operazione, la configurazione, gli endpoint ottenuti dalla discovery, gli scope e il server di callback mentre il client è in uso. Ogni richiesta usa la configurazione con cui è partita. Prima un altro thread poteva leggere dati di configurazione aggiornati solo in parte e inviare il client ID e il secret di una configurazione a un endpoint di un'altra. Una discovery fallita lascia ora il client non configurato; prima, con chiavi con pin, poteva mantenere i vecchi endpoint e inviare loro le nuove credenziali. Finché la configurazione non è completa, o dopo che è fallita, le richieste di token sollevano `EIAM4DException` ("Client not configured").

  Una richiesta superata da una nuova configurazione fallisce, invece di validare il proprio ID token con il validatore della nuova configurazione. Una richiesta di login o Client Credentials inviata prima di `Configure` non può memorizzare i propri token dopo, anche se il suo ID token è già stato validato. Le richieste successive legate a quel flusso (UserInfo e chiusura della sessione non memorizzata) usano un client HTTP della configurazione originale, così la sessione può essere chiusa anche se la nuova configurazione usa una modalità SSL diversa. I login concorrenti non lasciano più in esecuzione il proprio server di callback.
- La validazione dei certificati con validatori condivisi (client Keycloak e `TIAM4DJWKSProvider`) usa ora la modalità SSL per cui è stato creato ciascun client HTTP. Prima una riconfigurazione o una chiamata a `SetSSLValidationMode` poteva cambiare la modalità del validatore mentre una richiesta era in corso, con il rischio di accettare un certificato autofirmato in una configurazione strict. Un validatore personalizzato che non sia un `TIAM4DSSLCertificateValidator` non può validare in una modalità indicata esplicitamente, quindi un client rifiuta il certificato se la propria modalità è diversa da quella corrente del validatore. I validatori personalizzati devono implementare `SetValidationMode` e restituire la modalità attiva in `GetValidationMode`; un validatore a modalità fissa rifiuta ora i certificati per i client configurati con una modalità diversa.
- I login simultanei sullo stesso client Keycloak vengono ora inizializzati in sequenza. Prima il secondo login poteva sovrascrivere state, nonce e verifier PKCE tra la registrazione del primo login e la creazione del suo contesto, e il login attivo rifiutava allora la propria callback. Registrazione, creazione del contesto, preparazione del server di callback e generazione dell'URL avvengono ora come un'unica sequenza serializzata. `CancelAuthorizationFlow` attende l'eventuale inizializzazione di un login in corso. Anche `Configure` e `ConfigureAsync` attendono prima di cancellare il contesto, e `InitializeAuthorizationFlow` e `GenerateAuthURL` usano la stessa serializzazione.
- Corretta una race condition nel client Keycloak quando un nuovo login parte mentre il precedente si sta completando. Prima il login precedente poteva fermare il server di callback dopo che il nuovo login lo aveva trovato in ascolto e riutilizzato, lasciando irrisolto il nuovo login. Ora il vecchio flusso non esegue l'arresto se è partito un flusso più recente, e i nuovi flussi attendono l'eventuale arresto già in corso. Una callback locale che fallisce non ferma più il server di un flusso più recente. In `TIAM4DIndyHttpCallbackServer`, `Start` e `SetCallbackHandler` attendono ora uno `Stop` in sospeso, che prima poteva cancellare la callback appena assegnata. Anche i thread delle connessioni leggono la callback sotto un lock.
- Le letture concorrenti della sessione Keycloak sono ora coerenti. `IsAuthenticated` verifica presenza e validità dei token sotto un unico lock, senza caricarli. `GetIDTokenClaims` e `GetGrantedScopes` leggono insieme i token memorizzati e la loro validità, evitando di mescolare sessioni diverse quando un altro thread esegue il login o chiama `Logout`. `AuthenticateClient` restituisce il token ottenuto dalla propria richiesta, non quello che risulta memorizzato nel momento in cui termina.
- Il client Keycloak chiude ora la sessione locale se lo storage dei token non riesce a leggerli. Le operazioni che leggono i token (`GetAccessToken` e chi lo chiama, tra cui UserInfo, `LoadUser`, `GetIDTokenClaims`, `GetGrantedScopes`, `GenerateLogoutURL`, `InvalidateAccessToken`, `Logout`, `RevokeTokens`) sollevano l'errore originale dello storage. Anche un login con password che sostituisce quella sessione la cancella e prosegue. I token vengono cancellati, `GetUser` restituisce nil e un `LoadUser` in corso non può memorizzare il proprio risultato. Il tentativo di accesso successivo solleva `EIAM4DRefreshTokenExpiredException`, così l'applicazione può chiedere un nuovo login. Prima le implementazioni di storage personalizzate potevano sollevare lo stesso errore a ogni chiamata; lo storage predefinito cancellava i propri token.

  Anche `IsAuthenticated` chiude ora la sessione e restituisce `False` se `HasTokens` o il controllo di validità sollevano un'eccezione, invece di propagare l'errore dello storage. Il contratto di `IIAM4DTokenStorage`, documentato in `IAMClient4D.Storage.Core` e in `docs/reference/Storage.md`, richiede che le implementazioni sollevino un'eccezione solo quando i dati non possono essere letti. I guasti transitori, come un file bloccato, vanno gestiti con retry interni, perché un errore di lettura propagato fa uscire l'utente dalla sessione.
- I manager dell'Admin API che usano `TClientBasedAuthProvider` scartano ora i client HTTP inattivi dopo la riconfigurazione del client IAM sottostante. Prima potevano continuare a usare i timeout e le impostazioni SSL dei vecchi client, e perfino accettare un certificato autofirmato dopo il passaggio alla validazione strict.
- Un client Keycloak non configurato (prima della configurazione, mentre è in corso o dopo che è fallita) segnala ora "Client not configured" da `GenerateLogoutURL`, UserInfo e `RevokeTokens`, invece di segnalare la mancanza degli endpoint di discovery. `GenerateLogoutURL` controlla inoltre l'endpoint di fine sessione e il redirect post-logout prima di leggere i token memorizzati, così un errore dello storage non nasconde più questi problemi di configurazione.
- Corretta una race condition per cui un refresh (`GetAccessToken`, UserInfo), `Logout` o `RevokeTokens` potevano acquisire la configurazione prima di `Configure`, poi leggere i token di un login eseguito con la nuova configurazione e inviarli ai vecchi endpoint con le vecchie credenziali. `Logout` e `RevokeTokens` potevano anche cancellare quella nuova sessione locale lasciandola attiva sul server. Ora queste chiamate sollevano `EIAM4DException` senza inviare né cancellare i nuovi token. `Logout` e `RevokeTokens` conservano inoltre qualsiasi login memorizzato mentre erano in esecuzione, e l'URL di logout contiene l'ID token della sessione effettivamente chiusa.
- Se `TIAM4DKeycloakClient.Create` fallisce, per esempio perché non è possibile creare la chiave casuale o lo storage predefinito, viene ora propagato l'errore originale del costruttore. Prima il distruttore accedeva a un lock non ancora creato e l'eccezione originale veniva nascosta da un access violation.
- `TIAM4DIndyHttpCallbackServer.Create` propaga ora correttamente `EIAM4DServerCallbackException` per un percorso di redirect vuoto. Prima il distruttore tentava di fermare un server mai creato e sostituiva l'eccezione originale con un access violation.
- `GetUserInfo` confronta ora il subject della risposta con l'ID token associato all'access token inviato nella richiesta. Prima usava l'ID token memorizzato all'arrivo della risposta, quindi un login concorrente di un'altra persona poteva provocare l'errore "its subject (sub) is not the one of the ID Token". Ora il metodo restituisce la risposta relativa alla sessione che aveva interrogato in origine.
- Migliorata la gestione delle risposte di refresh con un ID token non valido. Se l'ID token rappresenta un'identità diversa (issuer, subject, audience o nonce diversi da quelli dell'ID token esistente, oppure `azp` che identifica un altro client), o se il suo `at_hash` non lo lega all'access token della risposta, il client cancella i token memorizzati e chiude la sessione Keycloak con il refresh token di quella risposta (a meno che una sessione memorizzata abbia lo stesso `sid`, come descritto più avanti). Se lo storage rifiuta di cancellare i token, il client abbandona comunque la sessione e la chiude su Keycloak. Viene sollevato l'errore originale dell'ID token, con la classe e il messaggio dell'eccezione dello storage nel suo `Context` (chiave `token_storage_error`, costante `IAM4D_CONTEXT_TOKEN_STORAGE_ERROR`). Prima, con la rotazione dei refresh token, solo l'operazione di refresh conosceva il nuovo token e la sessione sul server restava aperta fino all'idle timeout.

  Se l'ID token ha la stessa identità ma non supera un controllo che può dipendere da differenze di orologio o da chiavi in cache (firma, `kid` sconosciuto, `exp`, `iat`, `nbf`), la sessione viene conservata. I nuovi access token e refresh token vengono salvati con l'ID token precedente e viene sollevato l'errore dell'ID token (`EIAM4DSecurityValidationException`). Prima la sessione veniva cancellata e il refresh token ruotato andava perso. Se non è possibile recuperare le chiavi di firma, la sessione continua a essere conservata senza sollevare errori.
- Se lo storage non riesce a salvare i token rinnovati, o se il salvataggio durante `InvalidateAccessToken` fallisce, il client cancella ora la sessione, la chiude sul server (con il refresh token appena emesso) e solleva l'errore dello storage. Prima i vecchi token restavano memorizzati: con la rotazione, il vecchio refresh token non era più utilizzabile e un access token invalidato poteva ancora essere restituito. Anche una risposta di refresh che arriva dopo `Configure`, dopo un nuovo login o dopo la chiusura della sessione locale provoca la chiusura lato server della sua sessione non memorizzata, come descritto nella voce successiva.
- Il client Keycloak non riusa più i token di una sessione chiusa localmente quando lo storage rifiuta di cancellarli. Questo riguarda gli errori di `ClearTokens` durante `Logout` e `RevokeTokens`, i refresh rifiutati o non salvati, le operazioni `InvalidateAccessToken` non salvate, le letture fallite e gli ID token rinnovati con un'identità diversa.

  `IsAuthenticated` resta `False` e `GetUser` restituisce nil finché non viene salvato un nuovo login. Con il flusso Authorization Code e il password grant, `GetAccessToken` e chi lo chiama sollevano `EIAM4DRefreshTokenExpiredException`. Con Client Credentials, il client richiede un nuovo token per aprire una nuova sessione. Una successiva cancellazione riuscita (`Logout`, `RevokeTokens` o riconfigurazione) consente anche di tornare a leggere lo storage.

  Prima i token rimasti potevano ricomparire alla lettura successiva: `IsAuthenticated` poteva tornare `True` dopo il logout e `GetAccessToken` poteva rinnovare la sessione appena chiusa. I vecchi token restano nello storage finché una cancellazione non riesce; un nuovo client creato con quello storage li cancella per prima cosa.
- Un login che non supera la validazione dell'ID token durante lo scambio del codice o il password grant chiude ora la sessione Keycloak che aveva aperto, usando il refresh token della risposta. Per Authorization Code questa chiusura viene saltata se una sessione memorizzata ha lo stesso `sid` (vedere *Modifiche*). Prima i token venivano scartati, ma la sessione sul server restava aperta fino all'idle timeout.
- Lo storage dei token predefinito (`TIAM4DAESMemoryTokenStorageRawKey32`) conserva ora i token esistenti se un salvataggio fallisce perché il provider crittografico solleva un'eccezione. Prima un salvataggio fallito cancellava la sessione precedente.
- Modalità di callback esterna: `CompleteAuthorizationFlow` non cancella più il contesto del flusso al termine dello scambio del codice. Prima, dopo aver consumato il proprio contesto, poteva cancellarne uno più recente creato da `InitializeAuthorizationFlow`, facendo fallire la callback più recente con "No authorization flow is waiting". Il completamento della callback confronta ora lo state e cancella atomicamente il contesto corrispondente, così non può rimuovere un contesto inizializzato in parallelo. Inoltre una chiamata a `GenerateAuthURL` con un `max_age` diverso non ripristina più un contesto appena consumato da una callback.
- I refresh token senza durata (`refresh_expires_in` pari a 0 o assente, come nei token offline di Keycloak) non hanno ora alcuna scadenza locale. `RefreshTokenExpiry` viene impostato alla nuova costante `IAM4D_NO_TOKEN_EXPIRY` (9999-01-01 UTC) e il token viene usato finché il server non lo rifiuta. Prima questi token scadevano localmente dopo 10 giorni: `IsAuthenticated` restituiva False, `GetAccessToken` richiedeva un nuovo login e `Logout` smetteva di chiudere la sessione sul server. Le implementazioni di storage personalizzate che confrontano `RefreshTokenExpiry` con l'orologio non richiedono modifiche. Per le risposte senza refresh token, `RefreshTokenExpiry` è ora uguale ad `AccessTokenExpiry` invece del valore predefinito di 10 giorni; una sessione Authorization Code o password grant non rinnovabile termina quindi alla scadenza del suo access token.
- Il server di callback locale tratta ora una callback che contiene sia `error` sia `code` come una risposta di errore e restituisce la pagina di errore (400). Prima restituiva la pagina di callback accettata (200), anche se il login era fallito.
- `TIAM4DOAuth2URLParser.ParseQueryString` non provoca più il memory leak della propria lista se un nome o un valore contiene una percent-encoding non valida (`%zz`), per esempio in un app redirect (`scheme:/path`).
- Quando `TIAM4DJWKSProvider` è condiviso da più issuer, il limite della cache conta ora le chiavi anziché le voci di ricerca. Prima una chiave con un `kid` occupava quattro voci, quindi un limite di 100 consentiva solo 25 chiavi. Oltre quel limite un issuer poteva eliminare dalla cache le chiavi di un altro, i cui token venivano allora rifiutati fino all'aggiornamento successivo del JWKS (non prima dell'intervallo di aggiornamento, 30 secondi per impostazione predefinita). `SetMaxCachedKeys` (100 per impostazione predefinita) conta le chiavi effettive di tutti gli issuer, e l'eliminazione di una chiave dalla cache ne rimuove tutte le voci di ricerca, sia con sia senza `kid`.
- Corretta la verifica PS256, PS384 e PS512 nei progetti compilati con il controllo degli intervalli (`{$R+}`). Il provider LockBox3 sollevava `ERangeError`, mentre il provider TMS rifiutava qualsiasi firma perché `EMSA_PSS_Verify` costruiva una maschera di bit che non stava in un byte. TaurusTLS non era interessato. I test crittografici vengono ora compilati con il controllo degli intervalli e dell'overflow attivi.
- Il provider di storage LockBox3 non solleva più `ERangeError` quando decifra un testo in chiaro vuoto nei progetti compilati con il controllo degli intervalli.
- `TLB_AES256CBC.Decrypt` (provider di storage LockBox3) azzera ora i buffer che contengono il testo in chiaro. Prima il testo in chiaro restava in uno stream LockBox3 liberato.
- Quando `TIAM4DJWKSProvider` elimina una chiave dalla cache per via del limite, i token senza `kid` dello stesso issuer usano ora la prima chiave rimasta in cache del loro tipo di chiave, come farebbero dopo un aggiornamento. Prima questi token venivano rifiutati fino al successivo aggiornamento consentito del JWKS, anche se in cache c'erano ancora altre chiavi utilizzabili.
- Corretti i problemi di temporizzazione di `TIAM4DJWKSProvider` dovuti alle correzioni dell'orologio di sistema (NTP o sincronizzazione dell'ora delle macchine virtuali). L'intervallo di aggiornamento, il TTL delle chiavi e l'LRU usavano l'ora UTC, quindi i salti dell'orologio potevano accorciarli o allungarli, provocando due aggiornamenti nello stesso intervallo per un kid sconosciuto oppure il rifiuto o la conservazione errati di una chiave. Questo causava anche errori intermittenti nei test JWT Linux64 sotto WSL.
- `svmAllowSelfSigned` confronta ora le date di validità del certificato con l'ora UTC anziché con l'ora locale. `THTTPClient` riporta queste date in UTC su tutte le piattaforme. Prima i sistemi a est di UTC potevano rifiutare un certificato poco prima della scadenza e accettarlo prima dell'inizio della sua validità, mentre quelli a ovest di UTC potevano accettarlo per ore dopo la scadenza. I messaggi di rifiuto indicano ora esplicitamente UTC.
- Corretta una race condition in `TIAM4DJWTValidator` quando un setter della policy (`SetAllowedAlgs`, `SetExpectedAzp`, `SetClockSkewSeconds`, ...) veniva eseguito durante la validazione di un token. Un token accettato con la policy precedente poteva entrare nella cache dopo che il setter l'aveva svuotata e restare disponibile per un massimo di cinque minuti. I setter modificavano inoltre stringhe e array mentre i validatori li leggevano senza lock. La validazione usa ora uno snapshot della policy preso sotto il lock della cache dei token e mette in cache il risultato solo se nel frattempo non è stato chiamato alcun setter.
- `TIAM4DJWKSProvider` continua ora a usare una chiave scaduta in cache quando non è possibile pianificare un aggiornamento in background, per esempio perché il thread pool è stato chiuso o mancano le risorse. Prima l'errore del thread pool faceva fallire la validazione anche se era disponibile una chiave in cache. Un nuovo aggiornamento viene tentato dopo il backoff previsto per un aggiornamento fallito (vedere *Modifiche*).
- Async.Core: corretti i problemi di chiusura causati da thread che sopravvivono alla unit e accedono, dopo la finalization, alla sua coda dei timer, ai clonatori di eccezioni o al relativo lock. In un EXE la RTL attende i task del pool ancora attivi dopo la finalization delle unit. Prima un task che in quel momento terminava o avviava un timer poteva sollevare un access violation o bloccarsi. Le operazioni interessate erano `Delay`, `CreateCancellationTokenWithTimeout`, l'attesa di un retry in `RunWithRetry`, il completamento di un task di `RunWithTimeout`, `Cancel` su un'operazione con un timer, e `GetException` e `WaitForResult` su un'operazione in errore.

  La finalization attende ora fino a 3 secondi i thread che stanno già eseguendo queste chiamate. Le chiamate successive rilevano che la unit è chiusa: `Delay` e i token di timeout restituiscono un'operazione già `Cancelled`; un tentativo fallito di `RunWithRetry` termina come `Faulted` con il proprio errore originale e senza retry; `RunWithTimeout` esegue il proprio task senza timeout; le eccezioni vengono copiate solo con classe e messaggio; `RegisterExceptionCloner` non fa nulla; `PendingTimerCount` restituisce 0.

  I timer in sospeso continuano a non scattare mai durante la finalization. Ora però un `Delay` (o un token di timeout) e un `RunWithRetry` in attesa di un nuovo tentativo passano allo stato `Cancelled` e rilasciano gli eventuali thread in attesa, senza invocare le callback (`OnCompletion`, `OnCancelled`, `OnError` o i combinatori successivi). Viene rilasciato anche il task di retry associato. Prima un task del pool in attesa indefinita di una di queste operazioni poteva impedire all'applicazione di terminare.

  Se un processo che ospita una DLL termina senza `FreeLibrary` mentre un thread della DLL si trova dentro Async.Core, la finalization non si ferma più su un lock tenuto da quel thread. Prima il sistema operativo poteva terminare il processo in quel punto, saltando il resto della finalization. Ora la finalization, dopo aver atteso il thread, prosegue e lascia allocate le risorse protette da quel lock.
- Le chiamate eseguite durante o dopo la finalization delle unit non accedono più a lock o oggetti già liberati. Questo riguarda le richieste ancora in corso di servizio e i client configurati o liberati da thread che sopravvivono alla unit. Come in Async.Core, la finalization attende fino a 3 secondi le chiamate già in corso. Se una chiamata non termina, gli oggetti protetti e le variabili globali gestite restano allocati: interfacce, stringhe, metodi anonimi ed espressioni regolari mantengono un riferimento che la RTL non rilascia (`TIAM4DUnitGate.Keep`). Le chiamate successive rilevano che la unit è chiusa:
  - `TIAM4DSharedJWKSProviders.Acquire` restituisce nil, come quando la condivisione è disabilitata (il client crea un proprio provider); `Count` restituisce 0 ed `Enabled` restituisce False.
  - `TIAM4DJWKSProvider.GetInstance` solleva `EIAM4DSecurityValidationException`.
  - L'avvio di un callback handler di app redirect (`cbmAppRedirect`) solleva `EIAM4DCallbackHandlerException` e fa fallire subito il login; `TIAM4DAppRedirect.HandleURL` restituisce False.
  - `TIAM4DPlatformUtils.OpenURLHandler` vale nil e i tentativi di impostarlo vengono ignorati.
  - `TIAM4DDiscoveryCache` è disabilitata: non viene memorizzato né trovato nulla e `Count` restituisce 0.
  - I client HTTP creati da `TIAM4DHTTPClientFactory` in `svmAllowSelfSigned` rifiutano qualsiasi certificato anziché invocare un validatore condiviso già liberato.
  - `TIAM4DUserManagementValidator` continua a validare con la propria espressione regolare.
  - `TIAM4DOpenSSL.EnsureLoaded` solleva `EIAM4DOpenSSLException` (vedere la voce successiva).

  Prima la cache della discovery, il validatore e OpenSSL liberavano i propri lock senza azzerarne il riferimento, e la factory dei client HTTP liberava il proprio handler dei certificati: le chiamate successive sollevavano quindi access violation.
- I provider TaurusTLS coordinano ora le operazioni OpenSSL con lo scaricamento della libreria (`GetOpenSSLLoader.Unload` o finalization di TaurusTLS). Prima una verifica di firma, `Encrypt` o `Decrypt` potevano invocare OpenSSL durante `OPENSSL_cleanup` o dopo che le sue librerie erano state liberate. I provider esistenti potevano chiamare funzioni non collegate (`ETaurusTLSLibraryNotLoaded`), `TIAM4DOpenSSL.EnsureLoaded` poteva segnalare per errore un esito positivo e le chiavi in cache potevano essere liberate dopo `OPENSSL_cleanup`. Inoltre i thread sopravvissuti alla unit del provider potevano accedere alla sua cache delle chiavi mentre la finalization la stava liberando.

  Le chiamate OpenSSL di entrambi i provider passano ora per un gate che viene chiuso durante lo scaricamento da un'azione del ciclo di vita di TaurusTLS (`Register_SSLLoaderAction`, chiamata prima di `OPENSSL_cleanup` in entrambi i modelli di linking). L'azione attende fino a 3 secondi le chiamate attive, poi libera le chiavi in cache. Mentre OpenSSL è scaricato, le operazioni dei provider sollevano `EIAM4DOpenSSLException`; `ClearKeyCache` e `KeyCacheCapacity` non fanno nulla. Quando OpenSSL viene ricaricato da TaurusTLS o da `EnsureLoaded` (che ora lo ricarica, come fanno anche un nuovo provider e `VersionNumber`), il gate si riapre e i provider esistenti tornano a funzionare.

  Se una chiamata attiva non termina entro l'attesa, il gate resta chiuso finché è in esecuzione. Le chiavi in cache dell'istanza OpenSSL scaricata non vengono liberate in quel momento, ma vengono scartate senza invocare OpenSSL prima che un caricamento successivo riapra il gate. Se quella chiamata è ancora attiva quando OpenSSL viene ricaricato, il gate resta chiuso. Dopo che è terminata, il primo `EnsureLoaded` (anche tramite un nuovo provider o `VersionNumber`) scarta le vecchie chiavi e riapre il gate. Anche uno scaricamento precedente a quel momento le scarta. Fino ad allora, solo la chiamata rimasta in sospeso può ancora accedere alle chiavi dell'istanza OpenSSL scaricata. Quando le unit dei provider iniziano la finalization, il gate resta chiuso per sempre ed `EnsureLoaded` solleva un'eccezione.

  I nuovi membri di `TIAM4DOpenSSL` usati dai provider sono `EnterCalls`, `TryEnterCalls`, `LeaveCalls`, `CloseCalls` e `SetUnloadHandler`.
- `TIAM4DAppRedirectListener` su iOS con `ilbAuthenticationSession`: l'apertura di una pagina di login da un altro thread mentre sul main thread era in esecuzione `Uninstall` o un altro `Install` poteva leggere da un listener già liberato il precedente handler di apertura degli URL. Ora l'handler conserva una propria copia dell'handler precedente e accede al listener solo dal main thread e solo mentre quel listener è installato. Un nuovo listener allocato allo stesso indirizzo non viene più scambiato per quello vecchio, né nell'handler degli URL su entrambe le piattaforme né nell'elaborazione accodata del launch intent su Android. Il completamento della sessione non dipende dal listener originale e viene consegnato al listener installato nel momento in cui avviene (vedere la voce successiva).
- `TIAM4DAppRedirectListener` su iOS con `ilbAuthenticationSession`: il completion handler di `ASWebAuthenticationSession` era un metodo di istanza, quindi un completamento successivo a `Uninstall` poteva invocare un listener già liberato. Inoltre una callback `OnURL` che chiamava `Uninstall` o avviava un altro login poteva rilasciare la sessione mentre il suo completion handler era ancora in esecuzione.

  Il completamento va ora al listener installato in quel momento, proprio come un redirect da Safari. Il listener riconosce la propria sessione dallo state nell'URL di callback. Se il completamento non fornisce un URL o uno state, la sessione completata viene rilasciata dal login successivo o da `Uninstall`. Il rilascio della sessione, e l'annullamento richiesto dentro il completion handler, vengono rimandati alla main queue finché l'handler non è terminato. Prima ogni login occupava inoltre uno slot della tabella dei blocchi Objective-C della RTL (`TObjCBlocks`) senza rilasciarlo; ora un unico blocco serve tutte le sessioni del processo. Su entrambe le piattaforme, `Uninstall` e un successivo `Install` ripristinano il precedente handler di apertura degli URL solo se è ancora installato l'handler del listener stesso, preservando così gli handler assegnati in seguito.
- DMVC: `[IAM4DPublic]` sulle action con overload viene ora valutato su tutti gli overload con lo stesso nome di metodo. Prima l'attributo del primo overload veniva messo in cache per nome e poteva esporre senza token un overload protetto. Le action con overload sono ora pubbliche solo se tutti gli overload hanno l'attributo.
- `TIAM4DUserInfo.GetCustomClaims` non solleva più `EListError` per i nomi di claim duplicati e non restituisce più '' per oggetti e array. `GetCustomClaim` tratta ora il nome del claim come una chiave letterale anziché come un percorso JSON, così nomi come `https://app.example.com/tenant` e `a.b` vengono letti correttamente.
- `Context.JWT` di DMVC gestisce ora correttamente i valori frazionari di `exp`, `iat`, `nbf` e `auth_time`, ammessi dalla RFC 7519. Prima restituiva 0.
- L'iniezione della security nei documenti Swagger/OpenAPI di DMVC, sia nel middleware sia nel bundle, lascia ora invariate le risposte non 2xx ai percorsi dei documenti. Questo riguarda le route mancanti, le risposte 401 e gli errori dei filtri HTTP interni, che DMVCFramework 3.5.0 restituisce all'interno della catena dei filtri. Prima queste risposte venivano interpretate come documenti e producevano nel log il warning "Swagger security injection skipped".
- `TIAM4DUser.FromJSON` (Admin API) gestisce ora correttamente `enabled` ed `emailVerified` quando il JSON è interpretato con `UseBool` (`TJSONBool` anziché `TJSONTrue`). Prima entrambi venivano letti come False. Uno username, un valore di attributo o una required action `null` non vengono più convertiti nel testo letterale `null` e gli attributi null vengono omessi. `enabled` è True solo se assente o esplicitamente `true`; `null` e gli altri tipi vengono considerati False.
- Manager degli utenti: il recupero degli utenti (`GetUser`, `GetUserByUsername`, `GetUserByEmail` e le ricerche) segue ora le stesse regole di `TIAM4DUser.FromJSON` tramite `TIAM4DJSONHelper.TryGetScalar`. Un valore di attributo o una required action `null` vengono considerati assenti anziché la stringa `null`, e un attributo scalare viene mantenuto come valore singolo invece di essere scartato perché non è un array.
- `TIAM4DUser.Clone` crea ora una copia indipendente di `OtherRequiredActions`. Prima la modifica di un elemento nel clone modificava anche l'originale.
- `TIAM4DAppRedirectListener` su Android consegna ora il launch intent una sola volta, al primo `Install` che lo legge. Prima ogni `Install` consegnava di nuovo il redirect originale, perché il launch intent resta invariato per tutta la vita dell'activity. Anche la riapertura dell'app dalle app recenti poteva consegnarlo di nuovo. Benché `HandleURL` rifiutasse lo state ormai scaduto, `OnURL` riceveva comunque il redirect.

  Prima della consegna, i redirect di login (URL che contengono un parametro `state`) vengono registrati nelle preferenze `IAMClient4D.AppRedirect` dell'app. Viene registrato solo l'hash SHA-256, non l'URL che contiene il codice, e vengono conservati gli ultimi 8 hash. Lo stesso redirect non viene consegnato di nuovo se l'activity viene ricreata nello stesso processo, o ripristinata dalle app recenti anche dopo la terminazione del processo, quando Android fornisce il launch intent originale senza `FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY`. Se le preferenze non sono leggibili, l'URL viene consegnato; `HandleURL` lo rifiuta e `OnURL` riceve `ATaken` False. Gli altri URL con lo stesso schema, come i link fissi dell'applicazione, non vengono registrati e restano consegnabili a ogni avvio. Dopo la finalization della unit, `Install` non fa nulla.
- Manager degli utenti: `GetUserByUsername`, `TryGetUserByUsername`, `GetUserByEmail` e `TryGetUserByEmail` sollevano ora `EIAM4DJSONParseException` se l'utente restituito non è un oggetto JSON, anziché `EInvalidCast`. `CreateUsers` costruisce ora la richiesta di ogni elemento all'interno del blocco di gestione delle eccezioni di quell'elemento.
- Async.Core: quando `RunWithRetry` non riesce a pianificare l'attesa prima di un retry perché non è possibile creare il timer (per esempio per mancanza di thread o di memoria), l'operazione passa ora allo stato `Faulted` con l'eccezione del tentativo originale, come avviene dopo la finalization della unit. Prima l'operazione restava `Running` all'infinito e la sua eccezione non veniva mai liberata.
- `TIAM4DAppRedirectListener` su Android con Custom Tabs e su iOS con `ilbAuthenticationSession`: l'handler di apertura degli URL usava `Synchronize` per attendere il main thread quando veniva chiamato da un thread in background. In fase di chiusura, una volta iniziata la finalization delle unit e quando il main thread non elaborava più la coda, questo poteva causare un blocco indefinito, esteso a qualsiasi finalizer in attesa di quel thread.

  Una volta iniziata la finalization, l'handler non attende più e non apre direttamente un browser: `OpenURL` restituisce False (su iOS viene comunque chiamato l'handler precedente). Prima della finalization l'handler continua ad attendere. Dopo il ritorno di `Application.Run`, un finalizer eseguito prima di quello di questa unit non deve quindi attendere un thread che potrebbe trovarsi dentro `OpenURL`, come un login avviato su un thread in background. Lo stesso vale per una unit dell'applicazione che libera il pool assegnato a `TAsyncCore.ThreadPool`, perché il distruttore del pool attende i propri thread.
- `TIAM4DAppRedirectListener` su Android con Custom Tabs: un handler di apertura degli URL salvato in precedenza poteva continuare ad aprire Custom Tabs dopo `Uninstall`, per esempio quando veniva invocato da un wrapper fornito dall'applicazione. Come su iOS, ora apre una Custom Tab solo finché il suo listener resta installato. Dopo, delega all'handler precedente oppure, se non ne è installato nessuno, apre l'URL con il comportamento predefinito di `TIAM4DPlatformUtils.OpenURL`.
- `TIAM4DKeycloakClient` limita ora a 512 caratteri il testo della risposta incluso nelle eccezioni delle richieste fallite di revoca dei token o di logout back-channel, in coerenza con le altre richieste. Prima una pagina di errore HTML di un proxy poteva riempire l'eccezione e ogni voce di log che la conteneva. Anche un endpoint di fine sessione composto da soli spazi nel documento di discovery viene considerato mancante, quindi il logout salta la richiesta invece di tentare di usare un URL vuoto.
- I segreti del login vengono ora azzerati esplicitamente da `TIAM4DOAuthContext.Clear`, compresi state, nonce e coppia PKCE. La libreria cancella tutte le copie del contesto di login di cui è proprietaria: il contesto del client, i contesti dei callback handler quando vengono sostituiti, consumati o liberati, le copie usate per lo scambio del codice e i propri parametri quando il login si completa, fallisce o viene annullato. Prima la cancellazione delle stringhe Delphi, che hanno un conteggio dei riferimenti, si limitava a rilasciare i riferimenti e lasciava in memoria il verifier PKCE dopo il login. Le applicazioni restano responsabili della cancellazione delle copie ottenute tramite `OAuthContext` o `GetPKCEVerifier`. Di conseguenza una chiamata a `GenerateAuthURL` dopo la fine del login solleva "not initialized", invece di restituire un URL con lo state del login terminato, che nessuna callback potrebbe completare. Chiamare `InitializeAuthorizationFlow` per ogni login.

### Sicurezza

- Il server di callback locale applica ora un timeout di 15 secondi a ogni lettura. Prima una connessione che non inviava dati o si bloccava a metà di una richiesta poteva occupare un thread Indy fino all'arresto del server, perché Indy per impostazione predefinita attende all'infinito. Ogni risposta include inoltre `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'` e `X-Frame-Options: DENY`. L'HTML configurato tramite `TIAM4DCallbackPageTexts` non può più eseguire script né caricare immagini, fogli di stile o font; sono ammessi solo gli stili inline.
- `TIAM4DOAuth2URLParser.ParseOAuth2Callback` non include più il messaggio di errore originale di `TURI` in `EIAM4DOAuth2CallbackException` quando un URL di callback non può essere interpretato. Il messaggio originale poteva contenere l'intero URL, compreso il codice di autorizzazione, e quindi esporlo nei log dell'applicazione, per esempio quando si usa `WithExternalCallback`. Il nuovo messaggio indica solo la classe dell'eccezione. I callback handler integrati usavano già un messaggio di errore fisso per gli URL malformati.
- I controlli sull'HTTP in chiaro usano ora lo schema dell'URI invece di basarsi sul prefisso letterale `http://`. Prima la RTL interpretava le barre rovesciate come barre, quindi URL HTTP malformati come `http:\\host` o `http:/\host` potevano eludere `IsInsecureHTTPURL` e i controlli sugli endpoint di discovery di un realm `https`. Codici di autorizzazione, token e client secret potevano così viaggiare in chiaro senza `AllowInsecureHTTP`. Il `BaseURL` del client Keycloak e dell'Admin API, l'issuer e l'endpoint UserInfo di `TIAM4DUserInfoClient`, gli endpoint ottenuti dalla discovery e il redirect URI post-logout devono ora usare `http://` o `https://` e contenere un host. I valori non validi sollevano `EIAM4DInvalidConfigurationException`, che indica il valore, anche con `AllowInsecureHTTP`. Un `BaseURL` senza schema, o con un altro schema come `ftp://`, fallisce durante la configurazione invece che alla prima richiesta.
- Il manager degli utenti e quello degli identity provider dell'Admin API di Keycloak applicano ora `IAM4D_ADMIN_MAX_RESPONSE_BYTES` (16 MiB) ai corpi delle risposte di qualsiasi stato. Prima una risposta senza limiti da un server o un proxy ostile o difettoso poteva esaurire la memoria del processo. Una risposta troppo grande solleva `EIAM4DResponseTooLargeException` (`Endpoint`, `MaxBytes`), interrompe il download e non viene ritentata. Su macOS, iOS e Android le risposte di errore vengono lette fino in fondo, scartandone i byte. Il limite è più alto di quello di 1 MiB usato per gli endpoint di protocollo perché ruoli, mappature dei ruoli, gruppi e tipi di mapper non sono paginati. Per i realm con elenchi più grandi, aumentare il valore di `MaxResponseBytes` del manager (0 disabilita il limite).
- `TIAM4DKeycloakClient` valida ora il claim `at_hash` dell'ID token, se presente, verificando che corrisponda all'access token della stessa risposta. Prima un ID token poteva essere abbinato a un access token di un'altra risposta. Il controllo si applica allo scambio del codice e ai flussi password, refresh e Client Credentials (OpenID Connect Core 3.1.3.8). Una mancata corrispondenza solleva `EIAM4DSecurityValidationException` con `ecAccessTokenHashMismatch` e i token vengono rifiutati, come per gli altri errori di validazione dell'ID token. Durante un refresh cancella anche la sessione locale e la chiude su Keycloak, come per un ID token di un'altra identità, perché né le differenze di orologio né le chiavi in cache possono spiegare la discrepanza. Gli ID token senza `at_hash` restano accettati, perché nel flusso con codice il claim è opzionale.
- `TIAM4DKeycloakClient.Logout` senza refresh token (flusso Authorization Code) invia ora all'endpoint di fine sessione una POST con un form invece di una GET. Prima l'ID token compariva come `id_token_hint` nell'URL e poteva essere registrato nei log di accesso di Keycloak o dei proxy. Gli stessi parametri (`client_id`, `id_token_hint`) vengono ora inviati nel corpo della richiesta, come previsto da OpenID Connect RP-Initiated Logout 1.0, sezione 2. `GenerateLogoutURL` non cambia, perché il browser ha bisogno di un URL verso cui navigare. Se non sono disponibili né un refresh token né un ID token, per esempio perché uno storage personalizzato ha omesso l'ID token (il login stesso rifiuta una risposta che ne è priva), non viene inviata alcuna richiesta. Prima Keycloak restituiva una pagina di conferma 200 per una richiesta contenente solo `client_id`, e `Logout` segnalava un esito positivo anche se la sessione non era stata chiusa. Ora solleva `EIAM4DException` e cancella i token locali, come per gli altri errori di logout.
- `TIAM4DJWKSProvider` decide ora se installare la propria callback dei certificati prima di ogni discovery o download del JWKS, in base alla modalità SSL e ai pin correnti del validatore. Prima, in `svmStrict` (tranne che su Android), i pin aggiunti dopo la creazione del provider o dopo `SetSSLValidationMode` non venivano verificati se al momento della decisione sulla callback non esisteva alcun pin.
- Le richieste all'Admin API tramite `TClientBasedAuthProvider` scartano ora i client HTTP del pool ogni volta che cambiano i pin di `TIAM4DKeycloakClient` (`HTTPClientGeneration`, vedere *Aggiunte*). Prima i pin aggiunti tramite `AddPinnedPublicKeys` non venivano verificati dai client inattivi riutilizzati dai manager in `svmStrict` (tranne che su Android), perché quei client erano stati creati senza una callback dei certificati.

### Note

- Per impostazione predefinita Keycloak include i ruoli del realm solo nell'access token. Per renderli disponibili tramite `IIAM4DUser.Roles` nelle applicazioni client, abilitare "Add to ID token" sul mapper `realm roles`.
- SPID può fornire il codice fiscale nella forma `TINIT-<code>`. Se il prefisso non serve, va rimosso nel mapper di Keycloak: la libreria conserva il valore così come lo riceve. Il claim è opzionale. Con la modalità di caricamento predefinita viene letto da UserInfo senza ulteriori configurazioni della libreria. In `ulmAuto`, le applicazioni che lo richiedono devono usare `WithUserRequiredClaims(['fiscal_code'])`.
- Il warning 403 prodotto dagli helper DMVC `Require*` include `LoggedUser.UserName`. Se un realm mappa un identificativo personale su `preferred_username`, quell'identificativo comparirà quindi nel log.
- La documentazione descrive ora i requisiti di lock per il codice applicativo invocato dal client Keycloak (`IIAM4DTokenStorage`, `TIAM4DCertificateValidationEvent` e le guide di riferimento Storage, Security e Core in `docs/reference`). Lo storage dei token viene eseguito sotto il lock dei token, talvolta insieme al lock della configurazione, del login o del refresh. `OnCertificateValidation` viene eseguito sotto il lock della configurazione o del refresh e, su macOS e iOS, su un thread `NSURLSession` mentre la richiesta attende. Il codice applicativo non deve attendere il main thread né un altro thread che possa chiamare il client, perché si potrebbe verificare un deadlock. Non deve chiamare `Configure` (che inverte l'ordine dei lock) ed è meglio che non chiami affatto il client. Sullo stesso thread queste chiamate rientrano nell'operazione in corso, perché i lock sono rientranti; da un evento dei certificati su macOS o iOS, invece, vanno in deadlock. La libreria non rileva queste chiamate. `OpenURLHandler`, al contrario, viene eseguito senza tenere alcun lock del client.
- Le versioni del protocollo TLS e le cipher suite dipendono dalla piattaforma, come ora documentato nel README (Requisiti e piattaforme) e in `docs/reference/Security.md`. La libreria non imposta una versione minima di TLS né le cipher suite. Se è richiesto TLS 1.2 o successivo, configurare il sistema operativo. `THTTPClient.SecureProtocols` su un client HTTP personalizzato (`IIAM4DClient.CreateHTTPClient`, `TIAM4DAuthorizedHTTPClient.HTTPClient`) si applica su Windows, macOS e iOS. Nella RTL di Delphi 13 viene ignorato su Linux e non ha effetto su Android.

## [3.0.0] - 2026-11-22

### In evidenza

- **Revisione della sicurezza dell'intera libreria:** gli ID token vengono validati del tutto, viene controllato l'`iss` della risposta di autorizzazione (RFC 9207), i redirect HTTP non vengono seguiti, l'`http://` in chiaro viene rifiutato fuori dal loopback e i pin dei certificati vengono applicati in modalità strict. La validazione di JWT e JWKS segue ora in modo più rigoroso le RFC di riferimento.
- **Applicazioni mobile:** il login supporta ora i redirect con uno schema URI a uso privato (RFC 8252), con le Custom Tabs su Android e `ASWebAuthenticationSession` su iOS.
- **Identity brokering:** le applicazioni possono avviare il login direttamente con `kc_idp_hint` e gestire gli identity provider tramite l'Admin REST API. Builder dedicati supportano Entra ID, account Microsoft, Google, Facebook, LinkedIn, GitHub, GitLab, OIDC generico, SAML e OAuth 2.0, SPID e CIE.
- **DMVCFramework 3.5:** un nuovo filter bundle protegge sia i controller sia le route Minimal API. Sono supportati gli access token con il tipo della RFC 9068 (`at+jwt`).
- **API di sessione:** opzioni per singolo login (`prompt`, `max_age`, `acr_values`, `login_hint`), accesso ai claim dell'ID token e agli scope concessi, revoca dei token (RFC 7009), URL di RP-Initiated Logout, supporto del password grant e un client HTTP per le API protette.
- **Crittografia ed errori:** aggiunti un provider crittografico TaurusTLS (OpenSSL 3.x/4.x) e la verifica delle firme ES256/ES384/ES512. In tutta la libreria sono disponibili eccezioni tipizzate con codici di errore.
- **Piattaforme ed esempi:** sono disponibili build per Win32, Win64, Linux64, Android, Android64 e iOS. Un ambiente Docker condiviso (`Docker/`) supporta tutti gli esempi.

### Modifiche incompatibili

La [guida di migrazione](docs/MIGRATION_3.1.it.md) spiega ogni modifica incompatibile e come aggiornare il codice esistente.

- Requisiti: Delphi 12 o successiva (testata con Delphi 13), DMVCFramework 3.5.0-silicon-rc10 o successiva per l'integrazione DMVC e Keycloak 25 o successiva. Con Keycloak 26.8.2 o successiva, il client dell'Admin API richiede anche il client scope `kc-admin-api`.
- Gli URL `http://` non di loopback vengono rifiutati per `BaseURL` e per le callback esterne, a meno che non siano abilitati esplicitamente con `WithAllowInsecureHTTP` per gli ambienti di test. Un realm `https` con un endpoint `http` nel proprio documento di discovery viene rifiutato.
- Nessuno dei client HTTP della libreria segue i redirect. Una risposta 3xx solleva un errore che riporta l'header `Location`.
- L'`iss` della risposta di autorizzazione deve corrispondere all'issuer ogni volta che il documento di discovery dichiara `authorization_response_iss_parameter_supported`, come fa Keycloak 26.
- Gli ID token vengono validati durante lo scambio del codice, il refresh e le richieste Client Credentials. La validazione riguarda la firma tramite il JWKS, `iss`, `aud`, `azp`, `typ`, `exp`/`iat` con una tolleranza di 300 secondi, il nonce e `auth_time` rispetto a `max_age`. Una differenza di orologio superiore a cinque minuti o un endpoint JWKS irraggiungibile fanno fallire il login.
- La validazione dei JWT confronta ora `alg` in modo esatto, rifiuta le chiavi RSA inferiori a 2048 bit e gli header che contengono `crit`, accetta solo base64url canonico e claim temporali numerici, impone l'`alg` della JWK, ignora le chiavi di cifratura e verifica l'issuer ottenuto dalla discovery.
- TLS: le chiavi pubbliche con pin vengono ora applicate in `svmStrict`, anche per le richieste JWKS. Su Android si tiene conto dell'esito della validazione della piattaforma; su Linux il pinning solleva `ENotSupportedException`. `IIAM4DSSLCertificateValidator.ValidateCertificate` riceve ora l'esito della validazione della piattaforma e `crrStrictModeBypass` è stato rinominato in `crrSystemValidationFailed`.
- Gli errori di rete sollevano ora `EIAM4DNetworkTimeoutException`, `EIAM4DSSLCertificateException` o `EIAM4DNetworkUnreachableException`, anziché le eccezioni `ENetHTTP*` della RTL.
- Un refresh rifiutato con `invalid_grant` solleva `EIAM4DRefreshTokenExpiredException` e cancella i token. Gli altri errori di refresh li conservano.
- Un login annullato termina ora nello stato Cancelled (viene eseguito `OnFinally`, ma non `OnError`). Le risposte di errore OAuth2 sollevano `EIAM4DOAuth2CallbackException`.
- `TIAM4DPlatformUtils.OpenURL` apre solo URL `http` e `https`.
- Admin API: gli errori HTTP sollevano ora eccezioni tipizzate per le risposte 403, 404, 409, per gli altri 4xx e per i 5xx, anziché `EIAM4DInvalidConfigurationException`. Una risorsa mancante solleva un'eccezione 404. `UpdateUser` sostituisce il profilo, cancellando i campi vuoti. I nomi di ruoli e gruppi distinguono tra maiuscole e minuscole, `GetGroups` restituisce l'intera gerarchia e vengono validati le email duplicate, i valori di paginazione e le password temporanee.
- Le gerarchie delle eccezioni sono cambiate: le eccezioni dell'Admin API derivano ora dalle eccezioni HTTP ed `EIAM4DStorageCryptoException` deriva da `EIAM4DException`. Verificare l'ordine dei blocchi `except`.
- Async.Core: `RunWithTimeout` termina ora con `EAsyncTimeoutException`, `dmQueue` accoda sempre le callback tramite `ForceQueue` e un'eccezione sollevata da una callback non modifica più lo stato dell'operazione.
- DMVC: `TIAM4DJWTMiddleware` è deprecato a favore di `IAM4DJWTBundle`, perché il middleware non protegge le route Minimal API. Valori vuoti di `Issuer` o `TokenHeaderName`, oppure un `Audience` vuoto con la validazione dell'audience attiva, sono errori di configurazione. I percorsi OPTIONS e Swagger richiedono ora l'autenticazione e `AllowAnonymous` rifiuta i token non validi. Il `typ` del payload deve essere `Bearer` e i ruoli client vengono presi solo da `Audience`/`ExpectedAzp`. Ruoli, scope, gruppi e nomi dei claim distinguono tra maiuscole e minuscole. `GetCustomClaim` legge le chiavi di primo livello, le date in `LoggedUser.CustomData` sono in ISO 8601 UTC e i valori `CONTEXT_KEY_*_JSON` non vengono più popolati.
- Le implementazioni personalizzate di `IIAM4DClient`, `IIAM4DClientConfigBuilder`, `IIAM4DUserManager`, `IIAM4DUserManagerAsync` e `IIAM4DSSLCertificateValidator` devono implementare i nuovi metodi. `TIAM4DLocalCallbackHandler.SetOnCodeReceived` riceve ora il codice di autorizzazione, lo state e `kc_action_status`.

### Aggiunte

- **Applicazioni mobile:** la nuova modalità di callback `cbmAppRedirect` e `WithAppRedirect(URI)` supportano gli schemi URI a uso privato, con i redirect gestiti da `TIAM4DAppRedirect.HandleURL`. La cartella `src/FMX` fornisce `TIAM4DAppRedirectListener` per gli intent di Android e l'`OpenURL` di iOS, il supporto delle Custom Tabs di Android e il selettore del browser per iOS `TIAM4DIOSLoginBrowser` (`ilbSafari`, `ilbAuthenticationSession`).
- **Opzioni di login:** `TIAM4DAuthRequestOptions` permette alle applicazioni di configurare le singole richieste di login (`acr_values`, `prompt`, `max_age`, `ui_locales`, `login_hint`, `kc_idp_hint` e altri parametri). Tra gli altri metodi aggiunti ci sono `WithPrompt`, `WithMaxAge`, `WithKeycloakAction`, `GetKeycloakActionStatus`, `WithCallbackPort`, `WithLoopbackRedirectHost` (`127.0.0.1`, RFC 8252 8.3) e `WithAppActivation` (Windows). `ForAuthorizationCode` supporta anche un client secret.
- **API di sessione:** i claim dell'ID token si leggono con `GetIDTokenClaims` (`TIAM4DIDTokenClaims`) e gli scope concessi con `GetGrantedScopes` / `HasGrantedScope`. La nuova API offre anche `InvalidateAccessToken`, `RevokeTokens` / `RevokeTokensAsync` (RFC 7009) e il metodo pubblico `GenerateLogoutURL` per l'RP-Initiated Logout.
- **Password grant:** `ForPassword` e `AuthenticatePassword(Async)` supportano l'autenticazione con password, con le eccezioni dedicate `EIAM4DInvalidCredentialsException`, `EIAM4DAccountNotFullySetUpException` ed `EIAM4DAccountDisabledException`.
- **`TIAM4DAuthorizedHTTPClient`**: un client HTTP per chiamare API protette dai token di un `IIAM4DClient`. Rinnova automaticamente i bearer token scaduti, ritenta una volta dopo un 401, richiede HTTPS e non segue i redirect.
- **Cache della discovery:** `TIAM4DDiscoveryCache` mette in cache i documenti di discovery per un'ora, per URL del realm e modalità SSL.
- **`TIAM4DPlatformUtils.OpenURLHandler`**: permette alle applicazioni di sostituire l'handler del browser di sistema, per esempio nei test o quando si usa un browser integrato.
- **Identity brokering:** `WithIdentityProvider` e gli argomenti `AIdpHint` (`kc_idp_hint`, `IAM4D_IDP_HINT_NONE`) permettono di selezionare direttamente un identity provider. `IIAM4DIdentityProviderManager` offre operazioni sincrone e asincrone per provider, mapper, tipi di mapper, `ImportConfig`, metadati SP e paginazione. Sono disponibili builder dedicati per Entra ID, Microsoft, Google, Facebook, LinkedIn, GitHub (compreso Enterprise), GitLab, OIDC generico, SAML 2.0, OAuth 2.0, SPID e CIE. Le loro impostazioni predefinite sicure non possono essere disattivate tramite `WithConfig`.
- **Admin API:** aggiunti `LinkFederatedIdentity` / `UnlinkFederatedIdentity`, `TIAM4DUser.FederationLink` e le eccezioni tipizzate `EIAM4DHTTPNotFoundException` ed `EIAM4DHTTPConflictException`.
- **DMVCFramework 3.5:** introdotti `IAM4DJWTBundle`, `IAM4DJWTEndpointFilter` per i gruppi di route Minimal API, `IAM4DSwaggerSecurityHTTPFilter`, `[IAM4DPublic]` e `IIAM4DJWTAuthenticator`, che può essere condiviso da più filtri. Le informazioni di sicurezza OpenAPI 3 vengono iniettate automaticamente. Un identity provider non disponibile produce un 503 con `Retry-After` (`EIAM4DJWKSUnavailableException`). Le nuove impostazioni di `TIAM4DJWTMiddlewareConfig` comprendono `JWKS_URL`, `PinnedPublicKeys`, `SSLValidator` e `AllowedHeaderTypes`.
- **JWT:** aggiunti `SetAllowedHeaderTypes` (compreso `at+jwt` della RFC 9068), `SetExpectedTokenType`, il supporto ES256/ES384/ES512 (`IAMClient4D.Security.JWT.Verifiers.ECDSA`), `TIAM4DJWKSProvider.SetJWKSUri` e `TIAM4DRSAPublicKey.MinModulusBits`.
- **Provider crittografico TaurusTLS (OpenSSL 3.x/4.x)** (`IAM4D_TAURUSTLS`): supporta la verifica delle firme RS*, PS* ed ES*, lo storage dei token con AES-256-GCM e la cache delle chiavi pubbliche.
- **Storage:** `TIAM4DAESMemoryTokenStorageRawKey32.Create(ACryptoProvider, AAAD)` accetta un provider crittografico personalizzato. Lo scope concesso viene ora memorizzato insieme ai token.
- **Async.Core:** introdotti il dispatch mode `dmInline`, `FromOperation`, `RegisterExceptionCloner` (per copiare le eccezioni con tutti i loro campi), `AShouldRetry` ed `ExponentialJitter` per `RunWithRetry`, `ADispatchMode` sui combinatori e `PendingTimerCount`.
- **HTTP:** `TIAM4DHTTPClientFactory.Execute` esegue una richiesta applicando `ResponseTimeout` all'intera richiesta.
- **Costanti di versione**: `IAM4D_VERSION`, `IAM4D_VERSION_MAJOR`, `IAM4D_VERSION_MINOR`, `IAM4D_VERSION_PATCH`.
- **Esempi:** tutti gli esempi condividono ora un unico ambiente Docker (`Docker/`) che contiene Keycloak 26.8 con le estensioni SPID e CIE, PostgreSQL, i simulatori SPID e CIE e un gateway TLS. Tra i nuovi esempi ci sono `samples/VCL/IdentityBrokering`, `samples/FMX/IdentityBrokering` (Android e iOS) e `samples/DMVC/ScientificCalculator` (server con controller e con Minimal API, più un client web). L'esempio VCL KeycloakClient mostra i claim dell'ID token, gli scope concessi e la revoca dei token. Il client web mostra il logout dal browser.
- **Test:** suite di test console per Win32, Win64 e Linux64 coprono `JWT`, `Crypto`, `TLS`, `HTTPTimeout`, `Async`, `KeycloakClient`, `DMVC/RuntimeTest` e `IdentityProvider` (testato con un'istanza reale di Keycloak).

### Modifiche

- Ogni client usa ora un pool di istanze `THTTPClient`, così le richieste dello stesso client possono essere eseguite in parallelo. `ResponseTimeout` si applica all'intera richiesta.
- `Logout` invia il refresh token all'endpoint di fine sessione con una POST back-channel, cancella sempre i token memorizzati e ripristina gli scope configurati.
- `Build` / `BuildAsync` eseguono la configurazione sul thread chiamante, senza il precedente limite fisso di 30 secondi. Gli errori di configurazione propagano l'eccezione originale.
- `GetUserInfo` rifiuta le risposte il cui `sub` è diverso dal subject dell'ID token. I nomi dei claim in `TIAM4DUserInfo.GetCustomClaims` distinguono ora tra maiuscole e minuscole.
- `state` e `nonce` vengono generati con il CSPRNG. Ogni codice di autorizzazione ricevuto dalla callback può essere scambiato una sola volta e, nella modalità di callback esterna, uno scambio fallito non può essere ripetuto con lo stesso state.
- Ogni aggiornamento del JWKS sostituisce l'intero insieme di chiavi dell'issuer. Un `kid` sconosciuto provoca al massimo un aggiornamento ogni 30 secondi e una chiave in cache resta disponibile mentre viene aggiornata in background.
- I client senza pin condividono un unico provider JWKS per processo.
- I messaggi di errore sono limitati a 512 caratteri e gli URL che vi compaiono non contengono più i parametri della query.
- I codici di errore sono ora più coerenti. Il validatore JWT imposta `ecJWTExpired`, `ecJWTNotYetValid` ed `ecJWTAudienceMismatch`. Un ID token non valido conserva il codice del controllo fallito (`ecTokenInvalid` se non ne è disponibile uno) e un `nonce` errato o mancante produce `ecNonceValidationFailed`.
- Un documento di discovery che non può essere letto a causa di un errore HTTP, di un redirect o di un JSON non valido solleva `EIAM4DDiscoveryFailedException` (`ecDiscoveryFailed`), con il relativo URL.
- Il `typ` dell'header JWT accetta ora `application/jwt`.
- DMVC: i timeout HTTP predefiniti sono di 10 e 15 secondi. I token rifiutati vengono registrati nel log al massimo una volta per `RejectedTokenWarningIntervalSec` e le risposte 403 contengono solo il messaggio "Insufficient permissions".
- `WithScopes`, `WithTimeouts` e i metodi SSL del builder conservano ora `TokenExpiryBufferSeconds`. La chiamata a un altro metodo `For*` azzera le impostazioni del flusso precedente.
- I client HTTP si identificano ora con lo User-Agent `IAMClient4D/3.0.0`.

### Correzioni

- Ripristinate le build Linux64, Android e iOS. La versione 2.1 compilava solo per Windows.
- Corretti i confronti degli hash che distinguevano tra maiuscole e minuscole e facevano rifiutare qualsiasi certificato al pinning in `svmAllowSelfSigned`.
- Corrette le operazioni LockBox3 concorrenti che rifiutavano token validi, oltre allo storage dei token TMS e alla verifica ECDSA, che non funzionavano.
- Login: una risposta di errore del server di autorizzazione non lascia più in sospeso la promise del login, e un secondo login o `ConfigureAsync` non lasciano più in sospeso il primo. `Cancel` ferma ora il server di callback e l'operazione `Stop` del server non si blocca più.
- Le risposte di refresh senza `refresh_token` o `scope` non fanno più perdere la sessione. Una risposta di refresh in ritardo non può più sovrascrivere una sessione più recente.
- Admin API: corretti `GetUserByEmail`, `TryGetUserByEmail` e `IsUserLocked`, che non raggiungevano Keycloak, le required action liberate due volte, i ruoli client assegnati al client del primo ruolo, le ricerche dei gruppi per percorso che non trovavano i sottogruppi e i nomi di ruolo con spazi che non venivano trovati. Le operazioni batch non riusano più un unico token per tutti gli elementi.
- Async.Core: corretti i combinatori che si bloccavano nelle applicazioni console, nei servizi e nei server DMVC; `Delay` e le attese dei retry che occupavano thread del pool; `WhenAll` che non si completava mai quando un'operazione non aveva risultato; un memory leak in `TAsyncTaskCompletionSource`.
- Corretta la conversione in UTC dall'ora locale, che poteva sbagliare di un'ora alla fine dell'ora legale.
- `TIAM4DUser.Create` imposta ora `CreatedTimestamp` in millisecondi anziché in secondi.
- DMVC: corretti le impostazioni `JWKS_URL`, `RolesClaimName` e `SubjectClaimName` ignorate, la scelta errata del claim da parte di `RequireAnyRole` / `RequireAllRoles` (Keycloak non invia quel claim) e `SetExpectedAzp('')`, che non azzerava il valore atteso.

### Sicurezza

- Il server di callback valida ora l'header `Host` per impedire il DNS rebinding, ignora le callback con uno state diverso e serve le pagine con `no-store`.
- I corpi delle richieste form che contengono secret o password vengono azzerati dopo l'invio.
- Un issuer atteso vuoto fa ora fallire la validazione del token senza contattare l'issuer indicato nel token.
- Il controllo di replay sul `jti` e la relativa registrazione vengono ora eseguiti atomicamente. La cache dei token validati non conserva mai un token oltre `iat` più `SetIatMaxAge` né dopo la rimozione della sua chiave di firma.
- `RevokeUserSession` verifica ora che la sessione appartenga all'utente indicato. I segmenti di percorso vuoti, `.` e `..` vengono rifiutati prima di inviare qualsiasi richiesta; prima `UnlockUser('')` sbloccava l'intero realm.
- I builder degli identity provider abilitano per impostazione predefinita PKCE, i controlli della firma e i controlli dell'issuer. Non è consentito considerare attendibili gli indirizzi email quando il provider non li verifica (nOAuth).
- LockBox3 usa ora il CSPRNG per il seed dell'IV.
- La copia della chiave di storage tenuta dal builder viene azzerata dopo la creazione dello storage.

### Deprecati

- I simboli seguenti sono deprecati (warning W1000) e verranno rimossi in una major release successiva: `TIAM4DJWTMiddleware`, `CONTEXT_KEY_STD_JSON`, `CONTEXT_KEY_KC_JSON` e le eccezioni che non vengono mai sollevate (`EIAM4DAccessTokenExpiredException`, `EIAM4DInvalidAuthCodeException`, `EIAM4DPKCEValidationException`, `EIAM4DAuthorizationTimeoutException`, `EIAM4DEndpointsNotConfiguredException`, `EIAM4DUnknownRequiredActionException`, `EIAM4DTokenInvalidException`, `EIAM4DAuthorizationCancelledException`).

### Rimossi

- Rimossa `IAMClient4D.Common.TokenValidator` (`TIAM4DTokenValidator`, `IAM4D_DEFAULT_TOKEN_EXPIRATION_BUFFER_SECONDS`), perché ora la scadenza viene controllata dallo storage dei token.
- Rimosse le costanti inutilizzate `IAM4D_OAUTH2_CALLBACK_PORT_MIN` / `IAM4D_OAUTH2_CALLBACK_PORT_MAX`.
- Rimosso `TValidatedTokenCacheEntry`, un record interno reso pubblico per errore.
- Rimossi `IEventWrapper` / `TEventWrapper`, helper interni di `Async.Core`.
- Il metodo protected `TAsyncOperationController<T>.SetResult` è stato sostituito da `TrySetResult`.

## [2.1.0] - 2026-03-21

### Aggiunte

- **Helper pubblico per gli schemi URI**
  - Aggiunto `TIAM4DPlatformUtils.TryGetURIScheme`, che valida ed estrae lo schema di un URI senza dipendere dalle proprietà di `TURI`, che variano tra le versioni di Delphi.

- **Risoluzione ricorsiva dei percorsi dei gruppi nella gestione degli utenti**
  - I gruppi annidati di Keycloak vengono ora risolti tramite `subGroups`, quindi le API basate sul percorso funzionano correttamente con i gruppi gerarchici.
  - La modifica riguarda la ricerca, le operazioni di appartenenza e l'elenco degli utenti per percorso del gruppo.

- **Flag esplicito per la validazione dell'audience dei JWT**
  - Aggiunta `IIAM4DJWTValidatorConfigurable` per le impostazioni avanzate del validatore, senza modificare in modo incompatibile l'interfaccia di base del validatore.
  - La validazione dell'audience (`aud`) può ora essere disabilitata esplicitamente, mantenendo il valore predefinito sicuro (`True`).
  - L'opzione è pensata per profili di access token JWT legacy o personalizzati, e non è l'impostazione consigliata per gli ID token OIDC.

### Modifiche

- **Comportamento dell'apertura degli URI sulla piattaforma**
  - `TIAM4DPlatformUtils.OpenURL` apre ora gli URI generici tramite l'handler predefinito del sistema, invece di ammettere solo HTTP(S).
  - Gli schemi pericolosi come `file:`, `javascript:` e `data:` continuano a essere rifiutati.
  - Il flusso Authorization Code per desktop continua a richiedere esplicitamente URL di autorizzazione `http` / `https`.

#### Pulizia dell'API di gestione degli utenti (modifica incompatibile)

- **Pulizia incompatibile dei DTO per i ruoli client**
  - `TIAM4DRole.ContainerID` contiene ora l'UUID interno del client Keycloak (`containerId`).
  - `TIAM4DRole.ClientID` contiene ora il `clientId` logico di Keycloak.
  - `TIAM4DRole.ClientName` è stato rimosso.
  - Le API helper per i ruoli client, la mappatura JSON e gli esempi del README sono stati aggiornati alla nuova semantica.

- **Ridenominazione incompatibile degli helper specifici per client**
  - `AssignClientRoleByName` / `AssignClientRoleByNameAsync` -> `AssignClientRoleByClientID` / `AssignClientRoleByClientIDAsync`
  - `RemoveClientRoleByName` / `RemoveClientRoleByNameAsync` -> `RemoveClientRoleByClientID` / `RemoveClientRoleByClientIDAsync`
  - `GetClientRolesByName` / `GetClientRolesByNameAsync` -> `GetClientRolesByClientID` / `GetClientRolesByClientIDAsync`
  - `GetUserClientRolesByName` / `GetUserClientRolesByNameAsync` -> `GetUserClientRolesByClientID` / `GetUserClientRolesByClientIDAsync`
  - `RemoveClientRolesFromUserByName` / `RemoveClientRolesFromUserByNameAsync` -> `RemoveClientRolesFromUserByClientID` / `RemoveClientRolesFromUserByClientIDAsync`
  - `HasClientRoleByName` / `HasClientRoleByNameAsync` -> `HasClientRoleByClientID` / `HasClientRoleByClientIDAsync`
  - `GetClients(const AClientName)` / `GetClientsAsync(const AClientName)` -> `GetClientByClientID` / `GetClientByClientIDAsync`
  - `GetUserClientRolesByClientID` restituisce ora ruoli con `ContainerID` e `ClientID` entrambi valorizzati.

#### Scelta del provider crittografico (modifica incompatibile)

- **Scelta del provider in fase di compilazione**: LockBox3 e TMS si escludono ora a vicenda in fase di compilazione
  - Predefinito: LockBox3 (senza define).
  - Con `{$DEFINE IAM4D_TMS}`: solo TMS, LockBox3 escluso.

- **Enumerazioni semplificate**:
  - `TIAM4DCryptoProviderType`: ora `cpDefault`, `cpCustom` (rimossi `cpLockBox3`, `cpTMS`).
  - `TIAM4DStorageCryptoProviderType`: ora `scpDefault`, `scpCustom` (rimossi `scpLockBox3`, `scpTMS`).

- **Factory aggiornate**:
  - `TIAM4DCryptoProviderFactory.CreateProvider` usa automaticamente il provider compilato.
  - Nuovo metodo `GetDefaultProviderName` per identificare il provider attivo.

#### Guida alla migrazione

| API v2.0.0 | API attuale |
|------------|-------------|
| `CreateProvider(cpLockBox3)` | `CreateProvider(cpDefault)` oppure `CreateProvider()` |
| `CreateProvider(cpTMS)` | `CreateProvider(cpDefault)` (con la define `IAM4D_TMS`) |
| `scpLockBox3` | `scpDefault` |
| `scpTMS` | `scpDefault` (con la define `IAM4D_TMS`) |

#### Rafforzamento dei flussi OAuth2 / OIDC

- **Allineamento dell'avvio del builder**
  - Il pinning dei certificati viene ora applicato prima delle richieste di discovery e configurazione, sia nei flussi sincroni sia in quelli asincroni del builder.
  - Al termine, il builder propaga ora gli errori della configurazione asincrona invece di restituire client configurati solo in parte.

- **Gestione uniforme dei token in UTC**
  - Le scadenze dei token vengono ora memorizzate e validate in modo uniforme in UTC nel codice del serializzatore, dello storage e del validatore.

- **Generazione degli URL più sicura**
  - Gli URL di autorizzazione e di logout usano ora una percent-encoding corretta per i parametri della query, invece di `DelimitedText`.

- **Stato delle richieste HTTP isolato**
  - Le richieste UserInfo inviano ora `Authorization` come header della singola richiesta, invece di modificare il `THTTPClient` condiviso.
  - Le chiamate al token endpoint ripristinano il `ContentType` precedente dopo l'invio dei form.

- **Comportamento della cache del middleware DMVC**
  - I claim in cache conservano e riusano ora il payload JWT grezzo, invece di interpretare di nuovo il JSON dei DTO come se fosse il payload originale del token.
  - La configurazione del provider JWKS è ora isolata per ogni istanza del middleware.
  - La configurazione del middleware espone ora un flag esplicito per la validazione dell'audience e lo propaga ai validatori compatibili.

- **Pulizia del flusso di autorizzazione**
  - Il flusso Authorization Code per desktop annulla ora lo stato del listener e il contesto OAuth se l'apertura del browser o la generazione dell'URL falliscono.
  - L'annullamento del flusso di autorizzazione cancella anche il contesto OAuth in memoria.

- **Quoting nell'apertura del browser su POSIX**
  - Su macOS e Linux l'URL di destinazione viene ora racchiuso tra virgolette in modo sicuro prima di invocare `open` / `xdg-open`.

### Correzioni

- **Deadlock dello storage dei token AES in memoria**
  - Corretto un deadlock causato dal rientro in un lock durante la cancellazione di blob di token non validi o non decifrabili.
  - Il caricamento dei token non chiama più la logica pubblica di cancellazione mentre tiene già i lock interni dello storage.

- **Bug di fuso orario nelle scadenze dei token**
  - Corretti i controlli di validità degli access token e dei refresh token che confrontavano scadenze in UTC con l'ora locale.

- **Validazione dei JWT e cache del JWKS**
  - Corretto l'ordine della validazione dell'issuer, così i valori `iss` non attendibili vengono rifiutati prima del recupero della discovery o del JWKS.
  - Corretto un aggiramento della protezione dal replay per cui i token in cache saltavano il controllo di riuso del `jti`.
  - `ClearCache()` svuota ora la cache negativa dei `kid`, come documentato.
  - Le chiavi JWKS impostate manualmente prevalgono ora correttamente sui precedenti esiti negativi della cache.

- **Robustezza del server di callback**
  - Corrette le dereferenziazioni di callback nil nel server di callback Indy per le richieste non IAM, alla radice e 404.
  - Corretta la gestione degli errori di autenticazione DMVC quando `RawWebResponse` non è assegnato.

- **Correttezza delle richieste OAuth / HTTP**
  - Corretta la generazione di un header `Authorization: Bearer` malformato nelle richieste UserInfo. Grazie a **LACH Christophe**.
  - Corretti gli header bearer obsoleti che passavano da una richiesta all'altra sul `THTTPClient` condiviso.

- **Comportamento della gestione degli utenti**
  - Corretta la ricerca dei gruppi per percorso per i gruppi annidati.
  - Corretti `GetUsersInGroupByPath`, l'aggiunta e la rimozione dell'appartenenza per percorso e le relative API sui percorsi dei gruppi gerarchici.
  - `GetClients` e `GetClientByClientID` non nascondono più gli errori di caricamento dei ruoli restituendo silenziosamente dati dei client incompleti.
  - `GetUsersCount` solleva ora un'eccezione per le risposte non numeriche non valide, invece di restituire silenziosamente `0`.
  - `TIAM4DRoleHelper.ToJSON` emette ora sempre `containerId` per i ruoli client.

- **Coerenza degli helper JWT di DMVC**
  - Corretti i percorsi con esito positivo della cache, così i metodi helper ricostruiscono i DTO JWT/Keycloak dal payload originale dei claim in cache.

- **Validazione nelle utility crittografiche**
  - `GenerateSecureRandomBytes()` valida ora `ACount` prima di allocare il buffer del risultato, così i valori non validi sollevano l'eccezione documentata.

- **Semantica di retry e annullamento in Async**
  - `RunWithRetry` propaga ora subito `EAsyncCancelException` invece di ritentare un lavoro annullato.
  - Gli errori dell'ultimo retry sollevano ora di nuovo l'eccezione originale invece di incapsularla in una generica `EAsyncException`.

- **Rientranza della callback del validatore SSL**
  - `OnCertificateValidation` viene ora invocato dopo il rilascio del lock interno del validatore, evitando deadlock causati dalla callback durante la validazione TLS.

- **Durata della notifica degli errori della callback locale**
  - Corretto l'inoltro delle eccezioni nel callback handler locale, per evitare una proprietà non valida dell'eccezione e il rischio di use-after-free nei percorsi di errore.

- **Casi limite nel calcolo degli hash**
  - Gli helper per gli hash dei provider TMS e LockBox3 e del verificatore JWT RSA calcolano ora i digest con un unico percorso di codice condiviso per ogni chiamata.
  - I buffer di input vuoti vengono gestiti correttamente, senza dereferenziare `AData[0]` / `AMessage[0]`.
  - Gli algoritmi di hash non supportati falliscono ora allo stesso modo in tutti i provider, invece di restituire silenziosamente risultati vuoti.

### Sicurezza

- **Oscuramento dei dati sensibili negli errori OAuth**
  - Gli errori di mancata corrispondenza di state e nonce non espongono più nei messaggi delle eccezioni i valori segreti di correlazione.

- **Confini di fiducia per JWT e rete**
  - Impediti i recuperi in uscita della discovery o del JWKS guidati dall'issuer prima della validazione dell'issuer atteso.
  - Ripristinati i controlli di replay sul `jti` anche quando la validazione del token viene servita dalla cache.

- **Copertura del pinning dei certificati all'avvio**
  - Le richieste HTTPS iniziali di discovery e configurazione sono ora coperte dal pinning delle chiavi pubbliche configurato.

- **Protezione dalla shell injection**
  - Il codice che apre il browser su POSIX è stato reso robusto contro i metacaratteri della shell negli URL di autorizzazione.

---

## [2.0.0] - 2026-01-07

Questa release offre una libreria client Delphi per l'integrazione con Keycloak e OAuth2/OpenID Connect, con funzionalità di sicurezza per le applicazioni enterprise.

### Aggiunte

#### Factory per la validazione dei JWT

- **`TIAM4DJWTValidatorFactory`** (`IAMClient4D.Security.JWT.Factory.pas`)
  - Classe factory per creare istanze di `IIAM4DJWTValidator`.
  - Restituisce riferimenti a interfacce, per la gestione automatica della durata degli oggetti.
  - 11 overload di `CreateValidator` coprono tutti i casi d'uso comuni.
  - Supporta provider crittografici intercambiabili (LockBox3, TMS, personalizzati).

#### Sistema dei provider crittografici

- **`TIAM4DCryptoProviderFactory`** (`IAMClient4D.Security.Crypto.Factory.pas`)
  - Factory per creare istanze di `IIAM4DCryptoProvider`.
  - Scelta della libreria crittografica in fase di compilazione (LockBox3 come predefinita, TMS con la define `IAM4D_TMS`).

- **`TIAM4DCryptoProviderType`** (`IAMClient4D.Security.Crypto.Interfaces.pas`)
  - Enumerazione: `cpDefault`, `cpCustom`.
  - `cpDefault` usa automaticamente il provider compilato.

- **Supporto di TMS Cryptography Pack** (`IAMClient4D.Security.Crypto.TMS.pas`)
  - Provider opzionale, abilitato con `{$DEFINE IAM4D_TMS}` in `IAMClient4D.Config.inc`.
  - Supporto ECDSA: ES256, ES384, ES512 (non disponibile in LockBox3).
  - RSA PKCS#1 v1.5: RS256, RS384, RS512.
  - RSA-PSS: PS256, PS384, PS512.
  - Usa operazioni a tempo costante per la sicurezza.
  - Se TMS non è disponibile, viene compilato come stub vuoto.

- **File include di configurazione** (`IAMClient4D.Config.inc`)
  - Simboli di compilazione condizionale centralizzati.
  - Abilitazione e disabilitazione semplici delle funzionalità opzionali.

#### Provider crittografici dello storage intercambiabili

- **`IIAM4DStorageCryptoProvider`** (`IAMClient4D.Storage.Crypto.Interfaces.pas`)
  - Interfaccia che astrae la cifratura dello storage.
  - Enumerazione `TIAM4DStorageCryptoProviderType`: `scpDefault`, `scpCustom`.

- **`TIAM4DStorageCryptoProviderFactory`** (`IAMClient4D.Storage.Crypto.Factory.pas`)
  - Factory per creare istanze dei provider crittografici dello storage.

- **Provider di storage LockBox3** (`IAMClient4D.Storage.Crypto.LockBox3.pas`)
  - AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC).
  - Provider predefinito, sempre disponibile.
  - Formato del frame: [IV 16B][Ciphertext][HMAC Tag 32B].

- **Provider di storage TMS** (`IAMClient4D.Storage.Crypto.TMS.pas`)
  - AES-256-GCM (Authenticated Encryption with Associated Data).
  - Richiede la define `IAM4D_TMS`.
  - Formato del frame: [Nonce 12B][Ciphertext][Tag 16B].
  - Se TMS non è disponibile, viene compilato come stub vuoto.

#### API sincrona per i contesti server

La libreria offre ora un'API sincrona completa per le applicazioni server, tra cui DMVCFramework e le applicazioni web, in cui il codice è già eseguito su worker thread. Si evita così il costo inutile di pianificare altro lavoro asincrono.

**Operazioni principali** (`IAMClient4D.Core.pas`):
- `GetAccessToken`: restituisce un token valido, rinnovandolo automaticamente se necessario
- `AuthenticateClient`: esegue l'autenticazione con il flusso Client Credentials
- `CompleteAuthorizationFlow(ACode, AState)`: completa il flusso Authorization Code
- `GetUserInfo`: recupera le informazioni dell'utente dall'endpoint UserInfo
- `Logout`: esegue il logout e cancella i token memorizzati

**Gestione degli utenti** (`IAMClient4D.UserManagement.Keycloak.pas`):

| Categoria | Metodi |
|----------|---------|
| **Utenti** | `CreateUser`, `GetUser`, `GetUserByUsername`, `GetUserByEmail`, `UpdateUser`, `DeleteUser`, `SearchUsers` |
| **Password** | `SetPassword`, `SendPasswordResetEmail`, `SendVerifyEmail` |
| **Ruoli** | `GetRealmRoles`, `GetUserRoles`, `AssignRolesToUser`, `RemoveRolesFromUser`, `AssignRoleByName`, `RemoveRoleByName` |
| **Ruoli client** | `GetClientRolesByClientID`, `AssignClientRoleByClientID`, `RemoveClientRoleByClientID`, `HasClientRoleByClientID` |
| **Gruppi** | `GetGroups`, `GetUserGroups`, `AddUserToGroupByPath`, `RemoveUserFromGroupByPath`, `IsMemberOfGroup` |
| **Sessioni** | `GetUserSessions`, `LogoutUser`, `RevokeUserSession`, `GetUserSessionCount` |
| **Stato** | `EnableUser`, `DisableUser`, `UnlockUser`, `IsUserLocked`, `IsUserFederated` |
| **Interrogazioni** | `HasRole`, `GetRoleByName`, `GetGroupByPath`, `GetUsersWithRole`, `GetUsersInGroupByPath` |

**Esempio d'uso** (controller DMVCFramework):
```pascal
procedure TMyController.CreateUserEndpoint;
var
  LUser: TIAM4DUser;
begin
  // Già in un worker thread: si usa direttamente l'API sincrona
  LUser := TIAM4DUser.Create('john.doe', 'john@example.com', 'John', 'Doe');
  try
    var LUserID := FUserManager.CreateUser(LUser);  // Chiamata sincrona
    FUserManager.AssignRoleByName(LUserID, 'user'); // Chiamata sincrona
    Render(201, TJSONObject.Create.AddPair('id', LUserID));
  except
    on E: EIAM4DUserManagementException do
      Render(E.HttpStatusCode, E.Message);
  end;
end;
```

### Algoritmi supportati da ciascun provider

| Algoritmo | LockBox3 | TMS |
|-----------|----------|-----|
| RS256/384/512 | Sì | Sì |
| PS256/384/512 | Sì | Sì |
| ES256/384/512 | No | Sì |
| AES-256-CBC | Sì | Sì |
| AES-256-GCM | No | Sì |

### Confronto della cifratura dello storage

| Caratteristica | LockBox3 (CBC+HMAC) | TMS (GCM) |
|---------|---------------------|-----------|
| Algoritmo | AES-256-CBC + HMAC-SHA256 | AES-256-GCM |
| Autenticazione | Encrypt-then-MAC | AEAD nativo |
| Dimensione IV/nonce | 16 byte | 12 byte |
| Dimensione del tag | 32 byte (HMAC) | 16 byte |
| Prestazioni | Due passaggi | Un solo passaggio |
| Disponibilità | Sempre | Richiede `IAM4D_TMS` |

---

### Correzioni di sicurezza

#### Critiche

- **Validazione del nonce dell'ID token**: corretta una vulnerabilità per cui il nonce veniva estratto dall'ID token senza verificarne la firma. La libreria usa ora `TIAM4DJWTValidator` per verificare la firma del JWT prima di estrarre i claim.
  - File: `IAMClient4D.Keycloak.pas`

- **Supporto RSA-PSS**: implementata la verifica completa delle firme RSA-PSS (PS256, PS384, PS512) secondo la RFC 8017.
  - Nuovo file: `IAMClient4D.Security.JWT.Verifiers.RSAPSS.pas`
  - Usa le API CNG di Windows su Windows e un'implementazione in Pascal puro sulle altre piattaforme.

- **Timing attack su RSA**: eliminato il percorso ottimizzato per gli esponenti piccoli nella verifica RSA, per prevenire attacchi side-channel basati sui tempi.
  - File: `IAMClient4D.Security.JWT.Verifiers.RSA.pas`

- **Ottimizzazione del compilatore su SecureZero**: corretto `SecureZero()` perché usi uno schema di scrittura volatile che impedisce l'eliminazione delle scritture inutili (dead-store elimination) su tutte le piattaforme.
  - File: `IAMClient4D.Common.SecureMemory.pas`

#### Priorità alta

- **Azzeramento dei token in memoria**: aggiunto al record `TIAM4DTokens` il metodo `Clear()`, che cancella in modo sicuro i token dalla memoria.
- **Documentazione del validatore SSL**: aggiunta una documentazione completa che chiarisce la differenza tra validatore SSL singleton e per istanza.
- **Commento sul threading delle callback**: corretto un commento fuorviante sull'esecuzione nel main thread delle callback asincrone.
- **Aggiornamento della cache del JWKS**: aggiunto l'aggiornamento automatico della cache del JWKS quando la verifica della firma fallisce, per gestire la rotazione delle chiavi.

#### Priorità media

- **Refactoring del builder pattern**: eliminata la duplicazione del codice nei metodi `With*()`.
- **Mappatura delle eccezioni HTTP**: gli errori HTTP sollevano ora tipi di eccezione specifici (`EIAM4DHTTPClientErrorException` per i 4xx, `EIAM4DHTTPServerErrorException` per i 5xx).
- **Documentazione di Sleep()**: documentate le conseguenze del `Sleep()` bloccante nei metodi di retry.
- **Validazione di jti/iat nei JWT**: aggiunte la prevenzione opzionale del replay tramite il JWT ID e la validazione dell'età del token.
- **Confronto di stringhe a tempo costante**: aggiunto `SecureStringEquals()` per confrontare stringhe in tempo costante.
- **Segregazione delle interfacce**: `IIAM4DClient` è stata suddivisa in interfacce specializzate, mantenendo la compatibilità con il codice esistente.

#### Priorità bassa

- **Timeout del flusso di autorizzazione**: aggiunto un timeout configurabile (predefinito: 5 minuti).
- **Documentazione del formato dello state**: aggiunta la documentazione del formato dello state, esadecimale di 32 caratteri.
- **Correzione delle collisioni di hash**: aggiunto un controllo nella cache dei claim per rilevare le collisioni di hash.

---

[3.1.0]: https://github.com/claudio-piffer/IAMClient4D/compare/v3.0.0...HEAD
[3.0.0]: https://github.com/claudio-piffer/IAMClient4D/compare/v2.1.0...v3.0.0
[2.1.0]: https://github.com/claudio-piffer/IAMClient4D/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/claudio-piffer/IAMClient4D/releases/tag/v2.0.0
