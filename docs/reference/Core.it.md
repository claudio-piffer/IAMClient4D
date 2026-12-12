# Guida di riferimento al client

<!-- Traduzione italiana di docs/reference/Core.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](Core.md) | **Italiano**

Questa guida descrive il client OAuth 2.0 e OpenID Connect di IAMClient4D 3.1: `IIAM4DClient` e la sua implementazione per Keycloak, la configurazione del client, il builder della configurazione, i flussi di login e la gestione della callback. Descrive inoltre `TIAM4DAuthorizedHTTPClient`, il livello HTTP sottostante, le utilità comuni per le applicazioni, la gerarchia delle eccezioni e i codici di errore.

Per la validazione dei JWT, il JWKS e il TLS vedere [Security.md](Security.it.md). Lo storage dei token è trattato in [Storage.md](Storage.it.md), l'Admin API di Keycloak in [AdminAPI.md](AdminAPI.it.md), gli identity provider in [IdentityBrokering.md](IdentityBrokering.it.md), le promise e i dispatch mode in [AsyncCore.md](AsyncCore.it.md). Per l'aggiornamento dalla 2.x vedere [MIGRATION_3.1.md](../MIGRATION_3.1.it.md).

Gli esempi di questo documento usano l'ambiente Keycloak di esempio descritto in [Docker/README.md](../../Docker/README.it.md), con `http://localhost:18180/auth` come base URL e `iamclient4d` come realm.

## Indice

1. [Unit](#1-unit)
2. [Creare un client](#2-creare-un-client)
3. [TIAM4DClientConfig](#3-tiam4dclientconfig)
4. [Flussi di login](#4-flussi-di-login)
5. [Opzioni della richiesta di autorizzazione](#5-opzioni-della-richiesta-di-autorizzazione)
6. [IIAM4DClient](#6-iiam4dclient)
7. [Token, claim e dati dell'utente](#7-token-claim-e-dati-dellutente)
8. [Chiudere una sessione](#8-chiudere-una-sessione)
9. [Gestione della callback](#9-gestione-della-callback)
10. [TIAM4DAuthorizedHTTPClient](#10-tiam4dauthorizedhttpclient)
11. [Livello HTTP e discovery](#11-livello-http-e-discovery)
12. [Utilità comuni](#12-utilità-comuni)
13. [Eccezioni e codici di errore](#13-eccezioni-e-codici-di-errore)

## 1. Unit

| Unit | Contenuto |
|------|---------|
| `IAMClient4D.Core` | `IIAM4DClient`, `TIAM4DClientConfig`, `TIAM4DAuthRequestOptions`, `TIAM4DTokens`, `TIAM4DIDTokenClaims`, `TIAM4DUserInfo`, `TIAM4DWellKnownEndpoints`, `TIAM4DHTTPClientFactory`, `TIAM4DHTTPClientConfig`, le enumerazioni e le costanti `IAM4D_PROMPT_*`, `IAM4D_MAX_AGE_*`, `IAM4D_KC_ACTION_*` |
| `IAMClient4D.User` | `IIAM4DUser`, `TIAM4DUserOptions`, `TIAM4DUserClaimMap`, `TIAM4DClaimRef`, `TIAM4DOptional<T>`, `TIAM4DUserAddress`, `TIAM4DUserFactory`, `TIAM4DUserInfoResponse`, `TIAM4DUserLoadMode`, `TIAM4DUserSource`, `TIAM4DUserProperty` |
| `IAMClient4D.UserInfo` | `TIAM4DUserInfoClient` (`IIAM4DUserInfoClient`): recupera l'utente associato a un access token ricevuto da un client. Vedere la sezione [7.8](#78-utente-di-un-access-token-ricevuto-da-un-client) |
| `IAMClient4D.Config.Builder` | `TIAM4DClientConfigBuilder` (`IIAM4DClientConfigBuilder`) |
| `IAMClient4D.Keycloak` | `TIAM4DKeycloakClient`, l'implementazione di `IIAM4DClient` |
| `IAMClient4D.Keycloak.Setup`, `.IDToken`, `.HTTP`, `.Session`, `.AuthURL` | interne a `TIAM4DKeycloakClient`; non fanno parte dell'API pubblica |
| `IAMClient4D.AuthorizedHTTP` | `TIAM4DAuthorizedHTTPClient` |
| `IAMClient4D.Callback.Handler`, `.Local`, `.External`, `.AppRedirect` | callback handler; `TIAM4DAppRedirect` (punto d'ingresso del redirect su mobile) |
| `IAMClient4D.Server.Callback.Core`, `.IndyHttpServer` | il server HTTP di callback locale (Indy) |
| `IAMClient4D.Common.OAuth2URLParser` | `TIAM4DOAuth2URLParser`, `TIAM4DOAuth2CallbackResult` |
| `IAMClient4D.Common.PlatformUtils` | `TIAM4DPlatformUtils` (`OpenURL`, `OpenURLHandler`) |
| `IAMClient4D.Common.Constants` | costanti del protocollo e di Keycloak, `IAM4D_VERSION*`, `IAM4D_ACR_*`, `IAM4D_AMR_*` |
| `IAMClient4D.Discovery.Cache` | `TIAM4DDiscoveryCache` |
| `IAMClient4D.Common.UnitGate` | `TIAM4DUnitGate`: regola l'accesso agli oggetti globali di una unit e si chiude durante la finalization della unit (lo usano le unit della libreria con stato globale) |
| `IAMClient4D.Exceptions` | `EIAM4DException`, le sue discendenti, `TIAM4DErrorCode` |
| `src/FMX/IAMClient4D.FMX.AppRedirect` | `TIAM4DAppRedirectListener` (FMX, Android e iOS) |

## 2. Creare un client

### TIAM4DClientConfigBuilder

`TIAM4DClientConfigBuilder.New`, definito in `IAMClient4D.Config.Builder`, restituisce un `IIAM4DClientConfigBuilder`. Si sceglie prima il grant type con `ForAuthorizationCode`, `ForClientCredentials` o `ForPassword`, poi si concatenano i metodi `With*` necessari e si termina con `Build` o `BuildAsync`.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
  .WithScopes(['openid', 'profile', 'email'])
  .BuildAsync
  .OnSuccess(
    procedure(const AClient: IIAM4DClient)
    begin
      LClient := AClient;
      ShowMessage('Discovery done: ' + LClient.Issuer);
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      ShowMessage('Configuration failed: ' + AException.Message);
    end)
  .Run;
```

Il builder supporta questi grant type:

| Metodo | Grant | Note |
|--------|-------|-------|
| `ForAuthorizationCode(BaseURL, Realm, ClientID, ClientSecret = '')` | Authorization Code con PKCE | Secret vuoto: client pubblico (consigliato per le applicazioni desktop e mobile) |
| `ForClientCredentials(BaseURL, Realm, ClientID, ClientSecret)` | Client Credentials | Secret vuoto: `EArgumentException` |
| `ForPassword(BaseURL, Realm, ClientID, ClientSecret = '')` | Resource Owner Password Credentials | Il client Keycloak deve avere "Direct access grants" |

`BaseURL` è l'URL di Keycloak senza il suffisso `/realms/...`. Il client scarica il documento di discovery da `BaseURL/realms/Realm/.well-known/openid-configuration`. Se `BaseURL`, `Realm` o `ClientID` sono vuoti, il builder solleva `EArgumentException`. Una nuova chiamata a un metodo `For*` avvia una nuova configurazione e riporta la modalità di callback al server locale, ma conserva lo storage e le chiavi con pin.

Sono disponibili le opzioni seguenti. I metodi contrassegnati con *AC* valgono solo per i client Authorization Code e sollevano `EInvalidOpException` se usati con un client Client Credentials o password. Tutti i metodi, tranne le opzioni dello storage, `WithPinnedPublicKeys` e `WithSSLValidator`, richiedono una chiamata precedente a un metodo `For*`; in caso contrario sollevano `EArgumentException`.

| Metodo | Predefinito | Effetto |
|--------|---------|--------|
| `WithScopes(Scopes)` | nessuno | Scope richiesti al login (nell'URL di autorizzazione per Authorization Code, nella richiesta del token per gli altri grant). I grant Authorization Code e password includono automaticamente `openid`; Client Credentials invia `scope` solo se configurato esplicitamente |
| `WithExternalCallback(URL)` *AC* | | Sceglie la modalità di callback `cbmExternal`, per le applicazioni web, con `URL` come redirect URI. Un URL vuoto solleva `EArgumentException`; un URL non HTTP(S) solleva `EIAM4DCallbackHandlerException` al `Build` |
| `WithAppRedirect(URI)` *AC* | | Sceglie la modalità di callback `cbmAppRedirect`, per le applicazioni mobile, con uno schema URI a uso privato come `com.example.app:/oauth2callback`. Un URI non valido (sezione [9.3](#93-app-redirect-mobile)) solleva `EArgumentException` |
| `WithStrictSSL` | sì | Certificati validati dalla piattaforma |
| `WithAllowSelfSignedSSL` | | Certificati autofirmati accettati (test): vedere [Security.md](Security.it.md) |
| `WithPinnedPublicKeys(Hashes)` | nessuno | Pinning delle chiavi pubbliche su ogni richiesta del client, JWKS compreso, in entrambe le modalità SSL. Su Linux `Build` solleva `ENotSupportedException`. Formato degli hash: [Security.md](Security.it.md) |
| `WithSSLValidator(Validator)` | validatore di proprietà del client | Fornisce il validatore dei certificati (`IIAM4DSSLCertificateValidator`) per tutte le richieste del client. Così, per esempio, un gestore `OnCertificateValidation` può osservare la richiesta di discovery eseguita da `Build`, oppure il validatore può essere condiviso con altri componenti che usano la stessa modalità SSL. Il client imposta la modalità di validazione e aggiunge le chiavi configurate con `WithPinnedPublicKeys`. I documenti di discovery e le chiavi vengono sempre scaricati attraverso il validatore fornito, mai presi dalle cache condivise con altri client. In `svmStrict` senza pin, `THTTPClient` si affida alla sola validazione della piattaforma e non chiama il validatore (tranne su Android). Un validatore nil solleva `EArgumentNilException`; un validatore su cui un altro componente tiene la riserva (claim) di una modalità diversa solleva `EIAM4DInvalidConfigurationException` al `Build` |
| `WithConnectionTimeout(Ms)` | 30000 | Risoluzione del nome e connessione, sezione [11.2](#112-timeout). 0 o meno: `EArgumentOutOfRangeException` |
| `WithResponseTimeout(Ms)` | 60000 | L'intera richiesta, sezione [11.2](#112-timeout). 0 o meno: `EArgumentOutOfRangeException` |
| `WithTimeouts(ConnectionMs, ResponseMs)` | | Deprecato perché i suoi due argomenti `Integer` si possono scambiare per errore. Ne è prevista la rimozione nella 4.0.0; al suo posto usare i due metodi precedenti. Entrambi i valori vengono validati prima di assegnarne uno |
| `WithTokenExpiryBuffer(Seconds)` | 120 | Considera scaduti l'access token e il refresh token questo numero di secondi prima della scadenza effettiva, con un massimo pari a metà della durata del token. Un token che dura meno del doppio del margine è quindi utilizzabile per la prima metà della sua durata. I valori negativi sollevano `EArgumentOutOfRangeException`. Vale per lo storage AES creato dal builder, non per uno storage personalizzato |
| `WithAcrValues(Values)` *AC* | nessuno | `acr_values` di ogni login |
| `WithIdentityProvider(Alias)` *AC* | nessuno | `kc_idp_hint` di ogni login: Keycloak reindirizza direttamente a quell'identity provider ([IdentityBrokering.md](IdentityBrokering.it.md)) |
| `WithPrompt(Prompt)` *AC* | nessuno | Imposta `prompt` per ogni login, per esempio `IAM4D_PROMPT_LOGIN`. Accetta i valori `none`, `login`, `consent`, `select_account` e `create`, separati da spazi. Il valore `none` deve comparire da solo; `create` si può combinare con gli altri (vedere `IAM4D_PROMPT_CREATE`). Gli altri valori sollevano `EArgumentException` |
| `WithMaxAge(Seconds)` *AC* | non inviato | `max_age` di ogni login; 0 impone una nuova autenticazione. L'`auth_time` dell'id_token viene confrontato con questo valore. Negativo: `EArgumentOutOfRangeException` |
| `WithKeycloakAction(Action)` *AC* | nessuno | `kc_action` di ogni login, per esempio `IAM4D_KC_ACTION_UPDATE_PASSWORD`; l'esito è in `KeycloakActionStatus` |
| `WithCallbackPort(Port)` *AC* | 0 | Porta del server di callback locale; 0: porta libera scelta dal sistema. Fuori da 0..65535: `EArgumentOutOfRangeException` |
| `WithAppActivation(Value)` *AC* | `aaNone` | Regola l'attivazione dell'applicazione quando il browser raggiunge il server di callback locale: `aaFlash` fa lampeggiare il pulsante sulla barra delle applicazioni, `aaForeground` porta la finestra in primo piano. Solo Windows |
| `WithLoopbackRedirectHost(Value)` *AC* | `lrhLocalhost` | Sceglie l'host del redirect URI locale: `http://localhost:port/...` oppure, con `lrhLoopbackIP`, `http://127.0.0.1:port/...` (RFC 8252 8.3). I redirect URI registrati in Keycloak devono usare lo stesso host |
| `WithCallbackPages(Pages)` *AC* | testi predefiniti | Personalizza titoli e messaggi delle pagine del server di callback locale, quella di callback accettata e quella di errore (`TIAM4DCallbackPages`, unit `IAMClient4D.Server.Callback.Core`). Vedere la sezione [9.2](#92-server-di-callback-locale-desktop) |
| `WithAllowInsecureHTTP(Value = True)` | False | Accetta `http://` verso un host diverso dal loopback per `BaseURL` e per l'URL di redirect esterno. Solo per gli ambienti di test |
| `WithUserLoadMode(Mode)` | `ulmAlwaysUserInfo` | Stabilisce come vengono recuperati i dati dell'utente durante il login. Vedere la sezione [7.4](#74-lutente-iiam4duser) |
| `WithUserClaim(Property, Claim)` | nomi OpenID Connect | Associa una proprietà standard dell'utente a un claim, per esempio `WithUserClaim(upUsername, 'upn')`; `''` disattiva la proprietà |
| `WithUserClaimMap(Map)` | `TIAM4DUserClaimMap.Default` | L'intera mappa dei claim |
| `WithUserRequiredProperties(Properties)` | `[upUsername, upGivenName, upFamilyName]` | Indica le proprietà i cui claim devono essere presenti nell'ID token perché `ulmAuto` lo usi senza una richiesta a UserInfo. Con `[]` serve almeno un claim personale |
| `WithUserRequiredClaims(Claims)` | nessuno | Indica altri claim che devono essere presenti nell'ID token perché `ulmAuto` lo usi, per esempio `['fiscal_code']` in un'applicazione integrata con SPID |
| `WithUserOptions(Options)` | `TIAM4DUserOptions.Default` | Modalità di caricamento, mappa dei claim, proprietà e claim obbligatori in un'unica chiamata |
| `WithIAMClient4DAESStorage` | sì | Storage dei token in memoria con AES-256, chiave casuale di 32 byte |
| `WithIAMClient4DAESStorage(Key32, AAD = nil)` | | Usa lo stesso storage con la chiave fornita (una chiave di lunghezza diversa da 32 byte solleva `EArgumentException`). Se l'AAD è vuoto si usa `IAMClient4D/v1`. Vedere [Storage.md](Storage.it.md) |
| `WithCustomStorage(Storage)` | | Usa un'implementazione personalizzata di `IIAM4DTokenStorage` (nil solleva `EArgumentNilException`) |

Quando la configurazione è pronta, si usa uno di questi metodi:

| Metodo | Effetto |
|--------|--------|
| `Build: IIAM4DClient` | Crea il client ed esegue la discovery sul thread chiamante. Se chiamato dal main thread, l'interfaccia utente resta in attesa finché la discovery non termina |
| `BuildAsync: IAsyncPromise<IIAM4DClient>` | Svolge lo stesso lavoro in un task in background; `OnSuccess` riceve il client configurato |
| `Config: TIAM4DClientConfig` | Restituisce la configurazione costruita fino a quel momento, da usare con `TIAM4DKeycloakClient.Configure` o `TIAM4DHTTPClientFactory.CreateHTTPClient`. Non esegue la validazione di `Build` e non comprende la modalità di callback, lo storage, le chiavi con pin né il validatore |

Entrambi i metodi di build validano la configurazione del builder prima di creare il client. Se manca la chiamata a `For*` viene sollevata `EArgumentException`; se la modalità esterna o app redirect non ha il relativo URL viene sollevata `EInvalidOpException`.

La configurazione successiva del client può sollevare queste eccezioni:

- `EIAM4DInvalidConfigurationException` se si usa HTTP in chiaro fuori dall'interfaccia di loopback senza `WithAllowInsecureHTTP`, se il documento di discovery di un realm `https://` pubblica un endpoint `http://`, oppure se il documento di discovery di un realm qualsiasi pubblica un endpoint HTTP non di loopback senza `WithAllowInsecureHTTP`.
- `EIAM4DNetworkTimeoutException`, `EIAM4DNetworkUnreachableException` o `EIAM4DSSLCertificateException` in caso di errore di rete o TLS durante la discovery.
- `EIAM4DDiscoveryFailedException` (`ecDiscoveryFailed`, messaggio `OIDC discovery failed for <URL>: ...`) se la risposta della discovery ha uno stato diverso da 200/201 o non contiene JSON.

Sia `Build` sia `BuildAsync` attendono la fine della discovery, entro i timeout applicati alla richiesta stessa.

Il builder non è thread-safe: occorre un'istanza separata per ogni thread. Il distruttore cancella dalla memoria la chiave dello storage e l'AAD.

### Senza il builder

`TIAM4DKeycloakClient` (unit `IAMClient4D.Keycloak`):

| Membro | Effetto |
|--------|--------|
| `Create(CallbackMode = cbmLocalServer, Storage = nil, SSLValidator = nil)` | Se lo storage è nil, crea uno storage AES con una chiave casuale e un margine di scadenza di 120 s. Se il validatore è nil, ne crea uno di proprietà del client; altrimenti il validatore fornito si comporta come descritto per `WithSSLValidator`. Il client tiene la riserva sulla modalità di validazione scelta dalla sua prima configurazione e la rilascia se una configurazione fallisce |
| `ConfigureAsync(Config)` | Metodo dell'interfaccia: configurazione e discovery in un task |
| `Configure(Config)` | Lo stesso, sul thread chiamante |
| `SSLValidator` | Espone il validatore dei certificati del client per eventi e diagnostica, compreso un validatore passato a `Create` ([Security.md](Security.it.md)). Le modifiche ai suoi pin, anche quelle fatte da un altro componente che lo condivide, hanno effetto alla richiesta successiva del client. Se il client possiede un validatore che all'inizio non aveva pin, le chiavi dell'ID token continuano ad arrivare dal provider condiviso fino alla configurazione successiva. Per cambiare i pin e ricreare il validatore dell'ID token si usano i metodi `AddPinnedPublicKeys` e `ClearPinnedPublicKeys` del client. Il client tiene la riserva sulla modalità SSL configurata per tutta la sua vita: un altro componente non può acquisire il validatore in una modalità diversa e il client non può cambiare modalità mentre è un altro componente a tenere la riserva. In entrambi i casi viene sollevata `EIAM4DInvalidConfigurationException`, come quando si chiama `SetValidationMode` con una modalità diversa; al suo posto occorre riconfigurare il client. Prima della prima configurazione o dopo una configurazione fallita nessuna riserva è tenuta sulla modalità, quindi un componente che nel frattempo acquisisce il validatore in una modalità diversa fa fallire la configurazione successiva |
| `CreateHTTPClientOf(out Generation)` | Come `CreateHTTPClient`, ma restituisce anche la generazione della configurazione, letta sotto lo stesso lock. I pool di client HTTP devono riutilizzare un client solo finché `HTTPClientGeneration` resta invariato |
| `HTTPClientGeneration` | Identifica la generazione corrente dei client HTTP. Cambia a ogni riconfigurazione del client e a ogni modifica dei pin di `SSLValidator`, comprese quelle fatte da un altro componente che lo condivide |
| `ReusesHTTPClients` | False quando `SSLValidator` è un'implementazione personalizzata con pin. Poiché le modifiche a quei pin non si possono rilevare, i client HTTP creati da `CreateHTTPClientOf` non vanno riutilizzati |
| `AllowsInsecureHTTPTo(URL)` | True quando la configurazione corrente abilita `AllowInsecureHTTP` e l'URL corrisponde all'host del `BaseURL` o dell'issuer in HTTP in chiaro (il confronto dell'host non distingue maiuscole e minuscole; la porta è ignorata). False prima della prima configurazione. Dopo una discovery fallita si considera solo l'host di `BaseURL`. I client dell'Admin API creati da questo client usano il risultato come abilitazione esplicita all'HTTP in chiaro per il proprio base URL |

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.Keycloak,IAMClient4D.Config.Builder -->
```delphi
LClient := TIAM4DKeycloakClient.Create(cbmLocalServer, nil);
LClient.ConfigureAsync(
  TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
    .WithScopes(['openid', 'profile'])
    .Config)
  .Run
  .WaitForCompletion(INFINITE, True);
```

`ConfigureAsync` e `Configure` verificano prima l'uso dell'HTTP in chiaro, come descritto sopra, e controllano se un altro componente che condivide `SSLValidator` tiene la riserva su una `SSLValidationMode` diversa. Se uno dei due controlli fallisce, la configurazione corrente resta invariata. Altrimenti il client sostituisce la configurazione, cancella i token memorizzati, ferma il server di callback, annulla l'eventuale login in attesa, esegue la discovery e crea il validatore dell'ID token.

## 3. TIAM4DClientConfig

`TIAM4DClientConfig`, definito in `IAMClient4D.Core`, è un record immutabile. Lo compila il builder, il cui metodo `Config` lo restituisce per l'uso con `ConfigureAsync`.

I metodi factory seguenti sono deprecati e verranno rimossi nella 4.0.0. I loro parametri posizionali si possono facilmente passare nell'ordine sbagliato senza che il compilatore segnali errori: i due parametri di timeout sono valori `Integer` adiacenti, e lo stesso vale per il margine di scadenza dei token nei grant Client Credentials e password. Al loro posto usare il metodo corrispondente del builder: `TIAM4DClientConfigBuilder.New.ForAuthorizationCode`, `ForClientCredentials` o `ForPassword`, seguito dai metodi `With*` necessari e infine da `Config`.

| Factory (deprecato) | Grant |
|---------|-------|
| `Create(BaseURL, Realm, ClientID, GrantType = gtAuthorizationCode, Scopes = nil, ClientSecret = '', SSLValidationMode = svmStrict, ConnectionTimeout = 30000, ResponseTimeout = 60000, ExternalCallbackURL = '', TokenExpiryBufferSeconds = 120, AcrValues = nil, IdpHint = '')` | qualsiasi |
| `CreateForAuthorizationCode(BaseURL, Realm, ClientID, Scopes, SSLValidationMode, ConnectionTimeout, ResponseTimeout, ExternalCallbackURL, TokenExpiryBufferSeconds, AcrValues, IdpHint)` | `gtAuthorizationCode`, senza secret |
| `CreateForClientCredentials(BaseURL, Realm, ClientID, ClientSecret, Scopes, SSLValidationMode, ConnectionTimeout, ResponseTimeout, TokenExpiryBufferSeconds)` | `gtClientCredentials` |
| `CreateForPassword(BaseURL, Realm, ClientID, ClientSecret = '', Scopes, SSLValidationMode, ConnectionTimeout, ResponseTimeout, TokenExpiryBufferSeconds)` | `gtPassword` |

Gli altri parametri hanno gli stessi valori predefiniti di `Create`. Con `BaseURL`, `Realm` o `ClientID` vuoti, con un secret vuoto per Client Credentials o con un margine di scadenza negativo, `Create` solleva `EArgumentException`. A differenza del builder, non valida i timeout.

I metodi seguenti restituiscono una copia del record con il valore richiesto modificato: `WithAuthRequestOptions(Prompt, MaxAge)` (solleva `EArgumentException` se `MaxAge` è minore di `IAM4D_MAX_AGE_NONE` o se `Prompt` viene rifiutato da `TIAM4DAuthRequestOptions.WithPrompt`), `WithKeycloakAction(Action)`, `WithCallbackPort(Port)` (solleva `EArgumentOutOfRangeException` fuori da 0..65535), `WithAppActivation(Value)`, `WithLoopbackRedirectHost(Value)`, `WithAllowInsecureHTTP(Value)`, `WithUserOptions(Options)` e `WithCallbackPages(Pages)`.

| Proprietà | Predefinito | Significato |
|----------|---------|---------|
| `BaseURL`, `Realm`, `ClientID`, `ClientSecret` | | URL di Keycloak, realm, client |
| `GrantType` | | `gtAuthorizationCode`, `gtClientCredentials`, `gtPassword` (il builder rifiuta `gtUnknown`) |
| `Scopes` | nil | Scope richiesti |
| `SSLValidationMode` | `svmStrict` | `svmStrict` o `svmAllowSelfSigned` |
| `ConnectionTimeout`, `ResponseTimeout` | 30000, 60000 | Millisecondi, sezione [11.2](#112-timeout) |
| `ExternalCallbackURL` | '' | Redirect URI di `cbmExternal` e `cbmAppRedirect` |
| `TokenExpiryBufferSeconds` | 120 (`IAM4D_TOKEN_EXPIRATION_BUFFER_SECONDS`) | Usato dallo storage creato dal builder, al massimo metà della durata di ogni token |
| `AcrValues` | nil | `acr_values` |
| `IdpHint` | '' | `kc_idp_hint` |
| `Prompt` | '' | `prompt`; vuoto: non inviato |
| `MaxAge` | `IAM4D_MAX_AGE_NONE` (-1) | `max_age`; -1: non inviato |
| `KeycloakAction` | '' | `kc_action` |
| `CallbackPort` | 0 | Porta del server di callback locale |
| `AppActivation` | `aaNone` | Sezione [9.2](#92-server-di-callback-locale-desktop) |
| `LoopbackRedirectHost` | `lrhLocalhost` | Sezione [9.2](#92-server-di-callback-locale-desktop) |
| `AllowInsecureHTTP` | False | HTTP in chiaro accettato fuori dal loopback |
| `UserOptions` | `TIAM4DUserOptions.Default` | Come il login carica l'utente: sezione [7.4](#74-lutente-iiam4duser) |
| `CallbackPages` | vuoto (testi predefiniti) | Pagine del server di callback locale (`TIAM4DCallbackPages`): sezione [9.2](#92-server-di-callback-locale-desktop) |

La class function `IsInsecureHTTPURL(URL)` restituisce True per un URL HTTP il cui host non è un indirizzo di loopback (`localhost`, `127.0.0.0/8`, `[::1]`). Restituisce True anche per gli URL HTTP che non usano il prefisso letterale `http://`, come `http:\\host`, che la RTL invia in HTTP in chiaro. Senza `AllowInsecureHTTP` questi URL vengono rifiutati: dal client durante la configurazione, se usati come `BaseURL` o `ExternalCallbackURL`, e da `GenerateLogoutURL`, se usati come redirect URI post-logout.

`IsWellFormedHTTPURL(URL)` restituisce True per gli URL che usano `http://` o `https://` e hanno un host. Un `BaseURL` non valido viene rifiutato durante la configurazione anche quando `AllowInsecureHTTP` è attivo.

`TIAM4DHTTPClientConfig` contiene i timeout e la modalità di validazione SSL di un client HTTP. Per costruirlo si usa `Default` (30000, 60000, `svmStrict`), `Create(ConnectionTimeout, ResponseTimeout, SSLValidationMode)` oppure `FromClientConfig(Config)`.

## 4. Flussi di login

| Flusso | Builder | Avvio | Completamento |
|------|---------|-------|----------|
| Authorization Code, desktop | `ForAuthorizationCode` | `StartAuthorizationFlowAsync` | automatico (server di callback locale) |
| Authorization Code, mobile | `ForAuthorizationCode` + `WithAppRedirect` | `StartAuthorizationFlowAsync` | automatico, dopo `TIAM4DAppRedirect.HandleURL` |
| Authorization Code, applicazione web | `ForAuthorizationCode` + `WithExternalCallback` | `InitializeAuthorizationFlow` + `GenerateAuthURL` | `CompleteAuthorizationFlow(Async)` |
| Client Credentials | `ForClientCredentials` | `AuthenticateClient(Async)` | |
| Password grant | `ForPassword` | `AuthenticatePassword(Async)` | |

Ogni login Authorization Code usa PKCE (`S256`) e genera sia `state` sia `nonce` da 128 bit casuali forniti dal CSPRNG della libreria. Include inoltre lo scope `openid`. L'eventuale ID token restituito dal token endpoint viene validato prima di salvare i token, come descritto nella sezione [7.6](#76-validazione-dellid_token).

### 4.1 Desktop: server di callback locale

`StartAuthorizationFlowAsync` avvia il server di callback locale, apre l'URL di autorizzazione con `TIAM4DPlatformUtils.OpenURL` e restituisce una promise che si completa quando il browser torna all'applicazione con il redirect. In caso di successo, `OnSuccess` riceve l'access token.

<!-- snippet ver=3.0 kind=decl ctx=client,ui -->
```delphi
var
  FLogin: IAsyncOperation<string>;

procedure SignIn;
begin
  FLogin := LClient.StartAuthorizationFlowAsync
    .OnSuccess(
      procedure(const AAccessToken: string)
      begin
        ShowMessage('Logged in as ' + LClient.GetIDTokenClaims.PreferredUsername);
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
        FLogin := nil;
      end)
    .Run;
end;

procedure CancelSignIn;
begin
  // L'utente ha chiuso il browser: il flusso aspetterebbe all'infinito
  if Assigned(FLogin) then
    FLogin.Cancel;
end;
```

- Il flusso di login parte appena si chiama `StartAuthorizationFlowAsync`, prima di `Run`. Gli errori di questa fase vengono sollevati direttamente dal metodo: `EIAM4DException` se il client non è un client Authorization Code, usa la modalità di callback esterna o non riesce ad aprire il browser; `EIAM4DCallbackHandlerException` se il server di callback non riesce ad avviarsi (per esempio perché la porta è occupata).
- La promise attende che il browser raggiunga il server di callback. Il login si annulla chiamando `Cancel` sull'operazione restituita da `Run` oppure chiamando `CancelAuthorizationFlow`. In questo caso viene eseguita `OnFinally`, ma non `OnError`.
- Un annullamento durante lo scambio del codice scarta i token. Se però i token sono già stati salvati, il login si completa normalmente.
- Una nuova chiamata a `StartAuthorizationFlowAsync` annulla il login precedente ancora in attesa. Anche la riconfigurazione o la distruzione del client lo annullano. Il distruttore attende la fine di un eventuale scambio del codice ancora in corso.
- `OnError` riceve `EIAM4DOAuth2CallbackException` se Keycloak restituisce una risposta di errore con lo `state` corrispondente (per esempio `error=access_denied` o `login_required` con `prompt=none`), con `error` ed `error_description` in `Context`. Un `iss` errato provoca `EIAM4DCallbackHandlerException`, un ID token non valido `EIAM4DSecurityValidationException` e un errore del token endpoint `EIAM4DException`.
- Gli oggetti usati dalle callback, come i form, devono restare in vita finché l'operazione è in attesa. Prima di distruggerli occorre annullare l'operazione e lasciare che venga eseguita `OnFinally`.

Per impostazione predefinita la libreria non pone limiti di tempo al login: il flusso attende che il browser torni. Per imporre una scadenza si collega all'operazione un token di timeout ([AsyncCore.md](AsyncCore.it.md#timeout-e-ritardi)). Quando il token scade, il login viene annullato esattamente come se fosse stato chiamato `Cancel`.

<!-- snippet ver=3.0 kind=decl ctx=client,ui -->
```delphi
var
  FLogin: IAsyncOperation<string>;

procedure SignInWithin(ATimeoutMs: Cardinal);
begin
  // dmInline: il token annulla il login da un thread del pool, senza attendere il main thread
  var LTimeout := TAsyncCore.CreateCancellationTokenWithTimeout(ATimeoutMs, TAsyncCallbackDispatchMode.dmInline);
  FLogin := LClient.StartAuthorizationFlowAsync
    .OnSuccess(
      procedure(const AAccessToken: string)
      begin
        ShowMessage('Logged in as ' + LClient.GetIDTokenClaims.PreferredUsername);
      end)
    .OnFinally(
      procedure
      begin
        // Completed: il tempo è scaduto; Cancelled o Pending: il login è terminato in altro modo
        if LTimeout.State = TAsyncOperationState.Completed then
          ShowMessage('Login timed out');
        // Libera il timer di un login terminato prima
        LTimeout.Cancel;
        FLogin := nil;
      end)
    .Run;
  TAsyncCore.LinkCancellationToken(FLogin, LTimeout);
end;
```

- Il timeout copre l'intero login, scambio del codice compreso. Se scade durante lo scambio, i token vengono scartati come per qualsiasi altro annullamento. Per l'autenticazione conviene lasciare all'utente diversi minuti, non pochi secondi.
- Lo stesso meccanismo funziona con l'app redirect sui dispositivi mobile. Non c'è un server locale da fermare: viene invece cancellato il contesto del login in attesa.

Overload: `StartAuthorizationFlowAsync(IdpHint = '')`, `StartAuthorizationFlowAsync(IdpHint, LoginHint)`, `StartAuthorizationFlowAsync(Options)` (sezione [5](#5-opzioni-della-richiesta-di-autorizzazione)). Server di callback: sezione [9.2](#92-server-di-callback-locale-desktop).

### 4.2 Mobile: app redirect

Con `WithAppRedirect(URI)`, l'authorization server reindirizza il browser verso uno schema URI a uso privato (RFC 8252 7.1), che il sistema operativo inoltra all'applicazione. Non viene avviato alcun server di callback locale. `StartAuthorizationFlowAsync`, `Cancel` e `CancelAuthorizationFlow` si comportano esattamente come sulle piattaforme desktop.

L'applicazione deve inoltrare a `TIAM4DAppRedirect.HandleURL` ogni URL ricevuto attraverso il proprio schema. Nelle applicazioni FMX per Android e iOS se ne occupa automaticamente `TIAM4DAppRedirectListener` (`src/FMX/IAMClient4D.FMX.AppRedirect.pas`), che apre anche la pagina di login in una Custom Tab su Android, oppure in Safari o in una `ASWebAuthenticationSession` su iOS. I dettagli sono nella sezione [9.3](#93-app-redirect-mobile).

### 4.3 Applicazione web: callback esterna

Con `WithExternalCallback(URL)`, il redirect arriva direttamente al server web. Occorre un client separato per ogni sessione utente, perché ogni client gestisce un solo login in attesa alla volta.

<!-- snippet ver=3.0 kind=decl ctx=client uses=IAMClient4D.Common.OAuth2URLParser -->
```delphi
procedure CreateWebClient;
begin
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-unigui')
    .WithExternalCallback('http://localhost:8077/?oauthcallback=keycloak')
    .Build;
end;

// Richiesta di login: reindirizzare il browser all'URL restituito
function BeginLogin: string;
begin
  LClient.InitializeAuthorizationFlow;
  Result := LClient.GenerateAuthURL;
end;

// Richiesta di callback: ACallbackURL è l'URL completo arrivato al server web
procedure HandleCallback(const ACallbackURL: string);
var
  LResult: TIAM4DOAuth2CallbackResult;
begin
  LResult := TIAM4DOAuth2URLParser.ParseOAuth2Callback(ACallbackURL);
  if LResult.IsError then
    raise TIAM4DOAuth2URLParser.CreateErrorException(LResult);
  LClient.CompleteAuthorizationFlow(LResult.Code, LResult.State, LResult.Iss);
end;
```

| Metodo | Effetto |
|--------|--------|
| `InitializeAuthorizationFlow` | Genera un nuovo `state`, un nuovo `nonce` e un nuovo verifier PKCE, sostituendo l'eventuale login in attesa di questo client. Disponibile solo nella modalità di callback esterna (altrimenti `EIAM4DException`) |
| `InitializeAuthorizationFlow(Options)` | Inizializza il flusso con opzioni specifiche di questo login. Una chiamata successiva a `GenerateAuthURL` senza argomenti usa quelle opzioni |
| `GenerateAuthURL(LoginHint = '', IdpHint = '')` | Costruisce l'URL di autorizzazione con le opzioni passate a `InitializeAuthorizationFlow` e con questi hint. Solleva `EIAM4DException` se chiamato prima di `InitializeAuthorizationFlow` o dopo che il login è stato completato, è fallito o è stato annullato (state, nonce e verifier PKCE sono stati cancellati) |
| `GenerateAuthURL(Options)` | Costruisce l'URL di autorizzazione con le opzioni fornite; il suo `max_age` sostituisce il valore usato per inizializzare il flusso |
| `CompleteAuthorizationFlow(Code, State, Iss = '')` | Verifica `state` e `iss`, scambia il codice con il verifier PKCE, valida l'id_token, salva i token e restituisce l'access token. Solo modalità esterna (altrimenti `EIAM4DException`) |
| `CompleteAuthorizationFlowAsync(Code, State, Iss = '')` | Svolge lo stesso lavoro in un task in background |

- Il login in attesa viene consumato in modo atomico tramite il suo `state`: se la stessa callback arriva due volte, il codice viene scambiato una sola volta. La seconda chiamata non trova alcun login in attesa e solleva `EIAM4DException`.
- Uno `state` vuoto, un valore che non è lungo 32 caratteri esadecimali o un valore che non corrisponde al login in attesa sollevano `EIAM4DStateMismatchException`. Il login originale resta in attesa.
- `Iss` (RFC 9207): passare il parametro `iss` ricevuto nella callback. Un issuer che non corrisponde solleva `EIAM4DCallbackHandlerException`, a protezione dagli attacchi di mix-up. Nella modalità di callback esterna un issuer vuoto non viene controllato.
- Le risposte di errore (`error`, `error_description`) e `kc_action_status` arrivano al server web, che le analizza con `TIAM4DOAuth2URLParser` (sezione [9.5](#95-tiam4doauth2urlparser)). In questa modalità `KeycloakActionStatus` resta vuoto.
- Ogni login in attesa va legato al browser che lo ha avviato (per esempio con un cookie HttpOnly che contiene lo `state`, controllato alla callback) e i login in attesa devono scadere. Vedere `samples/uniGUI/KeycloakWebApp` e il client web in `samples/DMVC/ScientificCalculator`.

### 4.4 Client Credentials

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForClientCredentials('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-service',
    'iam4d-test-only-secret')
  .Build;
LClient.AuthenticateClient;
ShowMessage(LClient.GetAccessToken);
```

`AuthenticateClient` richiede e salva un access token, inviando il parametro scope solo se configurato. Questo grant non ha refresh token, quindi alla scadenza dell'access token `GetAccessToken` ne richiede uno nuovo. Se la richiesta fallisce, i token memorizzati vengono cancellati e l'errore viene sollevato. `IsAuthenticated` restituisce True finché l'access token resta valido. La chiamata a `GetUserInfo` solleva `EIAM4DException`. Se viene richiesto lo scope `openid` e viene emesso un ID token, quel token viene validato.

### 4.5 Password grant

Il grant Resource Owner Password Credentials (RFC 6749 4.3) è deprecato dalla RFC 9700. L'applicazione gestisce direttamente la password dell'utente, e il login non può usare identity provider tramite brokering, MFA o required action. Questo flusso è pensato solo per client first-party attendibili e per form di login legacy. Sul client Keycloak va abilitato "Direct access grants". Nessuno dei client del realm di esempio ha questa opzione abilitata; `my-trusted-app` nell'esempio seguente è un segnaposto.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForPassword('http://localhost:18180/auth', 'iamclient4d', 'my-trusted-app')
  .Build;
try
  LClient.AuthenticatePassword('demo', 'demo');
except
  on E: EIAM4DInvalidCredentialsException do
    ShowMessage('Wrong username or password');
  on E: EIAM4DAccountNotFullySetUpException do
    ShowMessage('A required action is pending, e.g. a temporary password');
  on E: EIAM4DAccountDisabledException do
    ShowMessage('Account disabled');
end;
```

| Eccezione | Quando |
|-----------|------|
| `EIAM4DInvalidCredentialsException` | Username o password errati, oppure username vuoto. Viene sollevata anche per gli account bloccati dalla brute force detection: Keycloak 26 restituisce "Invalid user credentials" anche se la password è corretta |
| `EIAM4DAccountNotFullySetUpException` | Credenziali corrette, ma con una required action in sospeso (per esempio `UPDATE_PASSWORD`) |
| `EIAM4DAccountDisabledException` | Account disabilitato (Keycloak lo segnala solo se la password è corretta) |
| `EIAM4DException` | Il client non è un client password; un altro errore del token endpoint (per esempio direct access grants disabilitati) |

Lo scope `openid` viene sempre richiesto. La gestione della sessione funziona come con Authorization Code: `GetAccessToken` rinnova il token, `GetUserInfo` recupera i dati dell'utente e `Logout` chiude la sessione su Keycloak. Un nuovo login su un client che ha già una sessione chiude prima quella sessione su Keycloak, ignorando gli eventuali errori di questa operazione. Il form della richiesta che contiene la password viene cancellato dalla memoria dopo l'uso.

## 5. Opzioni della richiesta di autorizzazione

I valori inviati con ogni login Authorization Code provengono dalla configurazione del client, tramite i metodi del builder `WithPrompt`, `WithMaxAge`, `WithAcrValues`, `WithIdentityProvider` e `WithKeycloakAction`. `TIAM4DAuthRequestOptions`, definito in `IAMClient4D.Core`, permette di modificare queste impostazioni per un singolo login. Un'applicazione può così, per esempio, richiedere un'autenticazione più forte o più recente prima di un'operazione delicata, senza creare un client separato.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
// Autenticazione recente al livello "gold" (mappatura ACR-LoA del realm) prima di un pagamento
LClient.StartAuthorizationFlowAsync(
  TIAM4DAuthRequestOptions.Create
    .WithAcrValues(['gold'])
    .WithMaxAge(0)
    .WithLoginHint('demo'))
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      // È l'applicazione a decidere se il livello raggiunto è sufficiente
      if LClient.GetIDTokenClaims.Acr <> 'gold' then
        ShowMessage('Stronger authentication required');
    end)
  .Run;
```

`TIAM4DAuthRequestOptions.Create` conserva tutti i valori configurati. Una variabile locale dichiarata senza chiamare `Create` si comporta allo stesso modo, grazie all'operatore `Initialize` del record. Ogni metodo `With*` restituisce una copia delle opzioni; i valori non validi sollevano `EArgumentException`.

| Metodo | Parametro | Effetto |
|--------|-----------|--------|
| `WithLoginHint(Value)` | `login_hint` | Username o e-mail già compilati nella pagina di login; vuoto: non inviato |
| `WithIdpHint(Value)` | `kc_idp_hint` | Sostituisce `Config.IdpHint`. Un valore vuoto mantiene l'hint configurato; `IAM4D_IDP_HINT_NONE` lo omette e lascia che Keycloak mostri la propria pagina di login |
| `WithAcrValues(Values)` | `acr_values` | Sostituisce i valori configurati, in ordine di preferenza. Valori vuoti, spazi o caratteri di controllo sollevano `EArgumentException` |
| `WithPrompt(Value)` | `prompt` | Accetta i valori `none`, `login`, `consent`, `select_account` e `create`, separati da spazi. Il valore `none` deve comparire da solo; `create` si può combinare con gli altri. Un valore vuoto mantiene il prompt configurato. Gli altri valori sollevano `EArgumentException` |
| `WithMaxAge(Seconds)` | `max_age` | 0: nuova autenticazione; `IAM4D_MAX_AGE_NONE` non invia nulla; `IAM4D_MAX_AGE_CONFIGURED` (predefinito) mantiene il valore configurato. Sotto -2: `EArgumentException` |
| `WithUILocales(Locales)` | `ui_locales` | Tag BCP 47 in ordine di preferenza. Stessi controlli di `WithAcrValues` |
| `WithParameter(Name, Value)` | qualsiasi | Aggiunge un parametro extra, per esempio uno letto da un authenticator di Keycloak. I nomi possono contenere lettere, cifre, `_`, `-` e `.`. Se si imposta di nuovo lo stesso nome (il confronto distingue maiuscole e minuscole), il valore viene sostituito. I nomi riservati sollevano `EArgumentException` |
| `IsReservedParameter(Name)` | | True per i nomi impostati dal client o da un'opzione dedicata, confrontati senza distinguere maiuscole e minuscole: `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `login_hint`, `kc_idp_hint`, `acr_values`, `prompt`, `max_age`, `ui_locales`, `kc_action`, `response_mode`, `request`, `request_uri`, `client_secret` |

Il parametro `kc_action` si può impostare solo nella configurazione del client; non esiste un'opzione per il singolo login.

Le opzioni si passano a `StartAuthorizationFlowAsync(Options)`, `InitializeAuthorizationFlow(Options)` o `GenerateAuthURL(Options)`. Gli overload `StartAuthorizationFlowAsync(IdpHint, LoginHint)` e `GenerateAuthURL(LoginHint, IdpHint)` sono una scorciatoia comoda per impostare solo i due hint.

Il client non si limita a inviare `max_age` all'authorization server: lo verifica. Se è stato richiesto `max_age`, un ID token senza `auth_time`, o con un `auth_time` che precede l'inizio del flusso di più di `max_age` secondi, viene rifiutato con `EIAM4DSecurityValidationException` (`ErrorCode = ecTokenInvalid`, chiavi di `Context` `max_age` e `auth_time`) e i token vengono scartati. La differenza tollerata tra gli orologi è `IAM4D_AUTH_TIME_CLOCK_SKEW_SECONDS` (300 s). Il client non valida `acr`: per stabilire se il livello di autenticazione è sufficiente, l'applicazione può esaminare `GetIDTokenClaims.Acr`.

Costanti (unit `IAMClient4D.Core`):

| Costante | Valore | Uso |
|----------|-------|-----|
| `IAM4D_PROMPT_NONE` | `none` | Nessuna pagina; senza una sessione attiva il login fallisce con `error=login_required` |
| `IAM4D_PROMPT_LOGIN` | `login` | Chiede le credenziali anche quando esiste una sessione SSO attiva |
| `IAM4D_PROMPT_CONSENT` | `consent` | Chiede di nuovo il consenso |
| `IAM4D_PROMPT_SELECT_ACCOUNT` | `select_account` | Scelta dell'account |
| `IAM4D_PROMPT_CREATE` | `create` | Apre la pagina di registrazione, se il server la supporta (Initiating User Registration via OpenID Connect 1.0). Si può combinare anche con `login`, `consent` e `select_account`: la sezione 4 della specifica raccomanda, senza imporlo, di inviarlo da solo. Il significato della combinazione lo stabilisce il server |
| `IAM4D_MAX_AGE_NONE` | -1 | Nessun `max_age` |
| `IAM4D_MAX_AGE_CONFIGURED` | -2 | Opzioni: il `max_age` configurato |
| `IAM4D_IDP_HINT_NONE` | `/none` | Nessun `kc_idp_hint` per questo login, anche con `Config.IdpHint` |
| `IAM4D_KC_ACTION_UPDATE_PASSWORD` | `UPDATE_PASSWORD` | `kc_action`: dopo il login Keycloak chiede una nuova password |
| `IAM4D_KC_ACTION_STATUS_SUCCESS`, `_CANCELLED`, `_ERROR` | `success`, `cancelled`, `error` | Valori di `KeycloakActionStatus` |
| `IAM4D_AUTH_TIME_CLOCK_SKEW_SECONDS` | 300 | Tolleranza sugli orologi nei controlli dell'id_token |
| `IAM4D_TOKEN_EXPIRATION_BUFFER_SECONDS` | 120 | Margine di scadenza predefinito dei token |

`IAM4D_ACR_PASSKEY`, `IAM4D_ACR_2FA`, `IAM4D_ACR_1FA` (`urn:keycloak:acr:...`) e i valori `IAM4D_AMR_*` della RFC 8176 si trovano in `IAMClient4D.Common.Constants`.

Con `kc_action`, Keycloak restituisce un codice di autorizzazione anche se l'utente annulla l'action richiesta. Il login quindi riesce, e `KeycloakActionStatus` indica l'esito dell'action. `KeycloakActionStatus` viene valorizzato per i flussi completati tramite il server di callback locale o l'app redirect, e resta vuoto quando non è stato richiesto alcun `kc_action` o mentre un flusso è in corso. Poiché proviene da un parametro di redirect non firmato, il valore va considerato come l'esito dichiarato dall'utente: ogni decisione rilevante per la sicurezza va verificata sul server tramite l'Admin API.

## 6. IIAM4DClient

`IIAM4DClient` è definita in `IAMClient4D.Core` e implementata da `TIAM4DKeycloakClient`. I metodi asincroni restituiscono una promise che parte alla chiamata di `Run`, con le callback eseguite per impostazione predefinita sul main thread ([AsyncCore.md](AsyncCore.it.md)). Ogni task mantiene un riferimento al client finché non termina. `Cancel` ferma solo i flussi di login (`StartAuthorizationFlowAsync`); gli altri task non controllano l'annullamento e arrivano fino in fondo, entro `ResponseTimeout`. Le eccezioni arrivano a `OnError`, mentre `WaitForResult` rilancia una copia che conserva `ErrorCode` e `Context`.

| Asincrono | Sincrono | Grant | Effetto |
|-------|------|-------|--------|
| `ConfigureAsync(Config)` | (`TIAM4DKeycloakClient.Configure`) | qualsiasi | Sezione [2, Senza il builder](#senza-il-builder) |
| `StartAuthorizationFlowAsync(...)` | | AC | Sezione [4.1](#41-desktop-server-di-callback-locale) |
| | `InitializeAuthorizationFlow(...)`, `GenerateAuthURL(...)` | AC | Sezione [4.3](#43-applicazione-web-callback-esterna) |
| `CompleteAuthorizationFlowAsync(Code, State, Iss)` | `CompleteAuthorizationFlow` | AC | Sezione [4.3](#43-applicazione-web-callback-esterna) |
| `AuthenticateClientAsync` | `AuthenticateClient` | CC | Sezione [4.4](#44-client-credentials) |
| `AuthenticatePasswordAsync(User, Password)` | `AuthenticatePassword` | password | Sezione [4.5](#45-password-grant) |
| `GetAccessTokenAsync` | `GetAccessToken` | qualsiasi | Access token valido, rinnovato quando serve: sezione [7.1](#71-access-token) |
| | `InvalidateAccessToken(Token)` | qualsiasi | Sezione [7.1](#71-access-token) |
| | `GetUser` | AC, password | L'utente caricato dal login, senza accesso alla rete: sezione [7.4](#74-lutente-iiam4duser) |
| `LoadUserAsync` | `LoadUser` | AC, password | Ricarica l'utente: sezione [7.4](#74-lutente-iiam4duser) |
| `GetUserInfoAsync` | `GetUserInfo` | AC, password | Legacy: sezione [7.5](#75-userinfo) |
| `LogoutAsync` | `Logout` | qualsiasi | Sezione [8](#8-chiudere-una-sessione) |
| `RevokeTokensAsync` | `RevokeTokens` | qualsiasi | Sezione [8](#8-chiudere-una-sessione) |
| | `GenerateLogoutURL(PostLogoutRedirectURI, State)` | AC | Sezione [8](#8-chiudere-una-sessione) |
| | `CancelAuthorizationFlow` | AC | Ferma il server di callback; il login in attesa termina come annullato |

AC: Authorization Code; CC: Client Credentials.

| Membro | Significato |
|--------|---------|
| `IsAuthenticated` | AC e password: token memorizzati e refresh token valido (con il margine di scadenza, al massimo metà della sua durata); CC: access token valido |
| `Issuer`, `JWKSUri` | Dal documento di discovery |
| `RedirectURI` | Redirect URI del callback handler; '' per gli altri grant. Con la porta 0 è noto solo dopo l'avvio del server di callback |
| `KeycloakActionStatus` | Sezione [5](#5-opzioni-della-richiesta-di-autorizzazione) |
| `User` | Proprietà che legge `GetUser`: sezione [7.4](#74-lutente-iiam4duser) |
| `GetIDTokenClaims` | Sezione [7.3](#73-claim-dellid-token) |
| `GetGrantedScopes`, `HasGrantedScope(Scope)` | Sezione [7.2](#72-scope-concessi) |
| `CreateHTTPClient` | Un nuovo `THTTPClient` (lo libera il chiamante) con la modalità SSL, le chiavi con pin e i timeout del client; i redirect non vengono seguiti |
| `AddPinnedPublicKeys(Hashes)`, `ClearPinnedPublicKeys` | Pinning: [Security.md](Security.it.md). `ENotSupportedException` su Linux |

**Thread safety (`TIAM4DKeycloakClient`).** Le chiamate da più thread possono essere eseguite in parallelo: ogni richiesta prende in prestito un client HTTP da un pool che conserva fino a 4 client inattivi.

Può essere in corso un solo refresh alla volta. Le chiamate concorrenti a `GetAccessToken` attendono quel refresh e ricevono il token che ne risulta. `Logout` e `RevokeTokens` attendono un eventuale refresh in corso, e nessun refresh può salvare token dopo che uno dei due metodi ha chiuso la sessione. Un refresh che si sovrappone a un login o a una nuova configurazione scarta i propri token.

I token vengono inviati solo agli endpoint della configurazione con cui sono stati salvati. Se un refresh, un `Logout`, un `RevokeTokens` o una chiamata a UserInfo ha letto una configurazione precedente prima che venissero salvati una nuova configurazione e il relativo login, la chiamata solleva `EIAM4DException` senza inviare né cancellare i nuovi token. In quel caso basta ripetere la chiamata. `Logout` e `RevokeTokens` cancellano solo la sessione che hanno chiuso: un login salvato dopo che hanno letto la sessione viene conservato. Non annullano un login in corso: il server di callback resta in ascolto e la sua callback può ancora completare il login. Per annullarlo esplicitamente si usa `CancelAuthorizationFlow`.

Ogni client gestisce un solo login in attesa alla volta. Gli avvii di login concorrenti vengono serializzati e ogni nuovo login sostituisce e annulla il precedente. La riconfigurazione cancella il contesto del login (state, nonce e verifier PKCE) dopo che l'eventuale avvio di login in corso è terminato. Anche `InitializeAuthorizationFlow` e `GenerateAuthURL` accedono a quel contesto nella stessa sequenza serializzata. Il browser viene aperto dopo, fuori da questa sequenza. Per questo `Configure` e `CancelAuthorizationFlow` non attendono l'apertura del browser, neppure quando un `OpenURLHandler` sta aspettando il main thread.

Anche le modifiche alla configurazione (`Configure`, `ConfigureAsync`) e ai pin (`AddPinnedPublicKeys`, `ClearPinnedPublicKeys`) vengono serializzate. Una modifica dei pin attende la fine di un'eventuale configurazione in corso, discovery compresa. La riconfigurazione sostituisce insieme la configurazione, gli endpoint ottenuti dalla discovery, gli scope e il server di callback. Ogni richiesta usa la configurazione e gli endpoint con cui è partita, così le credenziali di una configurazione non possono finire a un endpoint di un'altra. Mentre la configurazione è in corso, e dopo una configurazione fallita, il client è considerato non configurato: le richieste di token e `GenerateAuthURL` sollevano `EIAM4DException`.

Una validazione dell'ID token conserva il validatore con cui è partita, compresi issuer, audience e provider delle chiavi. Gli eventuali pin aggiunti nel frattempo hanno effetto alla validazione successiva. Se una richiesta viene superata da una nuova configurazione, solleva `EIAM4DException` invece di validare il proprio ID token con il validatore della nuova configurazione. Di conseguenza un login non salva i propri token, nemmeno un login Client Credentials, e un login avviato durante la riconfigurazione ferma il proprio server di callback. Le richieste successive legate all'operazione superata, compresa quella che chiude una sessione i cui token non sono stati salvati, usano un client HTTP della configurazione originale.

Ogni client HTTP valida i certificati con la modalità SSL per cui è stato creato, anche se una configurazione successiva cambia la modalità del validatore condiviso.

La tabella seguente indica quali lock del client risultano acquisiti mentre viene eseguito il codice dell'applicazione. Tutti questi lock sono rientranti.

| Codice | Lock del client acquisiti | Regole |
|------|--------------------------|-------|
| Storage dei token (`IIAM4DTokenStorage`, `WithCustomStorage`) | sempre il lock dei token; in più il lock della configurazione (`ClearTokens` in `Configure`), il lock di un login che si sta completando (il salvataggio di un login `StartAuthorizationFlowAsync`, su un worker thread) oppure il lock del refresh (refresh, `Logout`, `RevokeTokens`) | [Storage.md](Storage.it.md#come-il-client-usa-lo-storage) |
| `OnCertificateValidation` del validatore del client (`SSLValidator`) | il lock della configurazione (discovery in `Configure`) oppure il lock del refresh (refresh, `Logout`, `RevokeTokens`); nessuno per le altre richieste. Su macOS e iOS viene eseguito su un thread di `NSURLSession` mentre il thread della richiesta attende | [Security.md](Security.it.md#iiam4dsslcertificatevalidator) |
| `OpenURLHandler` | nessuno | sezione [12.1](#121-tiam4dplatformutils) |
| Callback delle promise (`OnSuccess`, `OnError`, `OnFinally`) | nessuno: vengono eseguite in un task, con il dispatch indicato dalla promise | [AsyncCore.md](AsyncCore.it.md) |

Il codice dell'applicazione eseguito mentre è acquisito un lock non deve attendere il main thread (con `TThread.Synchronize` o con una chiamata accodata di cui attende il completamento), né un altro thread che potrebbe chiamare il client. Se l'altro thread sta aspettando di acquisire lo stesso lock, si ha un deadlock. Anche chiamare `Configure` da quel codice non è sicuro, perché inverte l'ordine di acquisizione dei lock.

In generale conviene non chiamare il client da queste callback. Una chiamata sullo stesso thread non si blocca, ma rientra in un'operazione già in corso. Su macOS e iOS l'evento del certificato viene eseguito su un thread separato, quindi una chiamata del genere va in deadlock. La libreria non rileva queste situazioni. Il lavoro va invece passato in modo asincrono a un altro thread, senza attenderlo, per esempio con `TThread.Queue`.

## 7. Token, claim e dati dell'utente

### 7.1 Access token

`GetAccessToken` restituisce l'access token memorizzato finché resta valido, tenendo conto del margine di scadenza. Quando serve un rinnovo, il comportamento dipende dal grant type:

| Grant | Rinnovo | Errore |
|-------|---------|---------|
| AC, password | Grant Refresh Token | `EIAM4DRefreshTokenExpiredException`: refresh token scaduto, oppure rifiutato da Keycloak (`invalid_grant`: sessione chiusa, token revocato; `Context['error_description']` riporta il motivo), anche quando non è stato fatto il login. Token cancellati: serve un nuovo login |
| | | Errore di rete, timeout, 5xx: `EIAM4DNetworkTimeoutException`, `EIAM4DNetworkUnreachableException`, `EIAM4DException`. Token conservati: una chiamata successiva può rinnovarli |
| | | id_token rinnovato non valido: `EIAM4DSecurityValidationException`, token cancellati |
| CC | Nuova richiesta Client Credentials | Viene sollevato l'errore, token cancellati |

Se la risposta del refresh non contiene il refresh token, l'ID token o lo scope, viene mantenuto il valore precedente corrispondente. Se le chiavi di firma non sono disponibili, i nuovi token vengono salvati insieme all'ID token precedente. Se durante il refresh un altro login sostituisce la sessione, il client restituisce l'access token della nuova sessione oppure solleva `EIAM4DException` per indicare che la chiamata va ripetuta.

`InvalidateAccessToken(Token)` segna `Token` come scaduto, ma solo se è ancora l'access token memorizzato. La chiamata successiva a `GetAccessToken` lo rinnova. È utile quando un'API risponde 401 a un token che localmente non è ancora scaduto, per esempio per una revoca, una rotazione delle chiavi o una differenza tra gli orologi.

Se nel frattempo è stato salvato un altro token, con un rinnovo o un nuovo login, quel token resta invariato. In questo modo più risposte 401 concorrenti provocano un solo rinnovo. La sessione e il refresh token vengono conservati. `TIAM4DAuthorizedHTTPClient` chiama questo metodo prima di ripetere una richiesta.

### 7.2 Scope concessi

`GetGrantedScopes` restituisce lo `scope` fornito nella risposta del token (RFC 6749 5.1) oppure, se il server lo ha omesso, gli scope richiesti. Se il client non è autenticato, restituisce un risultato vuoto. `HasGrantedScope(Scope)` usa un confronto che distingue maiuscole e minuscole (RFC 6749 3.3). Poiché il server può concedere meno scope di quelli richiesti, prima di chiamare un'API che li richiede conviene verificare che gli scope necessari siano stati concessi.

### 7.3 Claim dell'ID token

`GetIDTokenClaims: TIAM4DIDTokenClaims` legge l'ID token salvato dopo il login o dopo l'ultimo refresh. Il token è stato validato in quel momento e non viene validato di nuovo. Il record restituito è vuoto (`IsEmpty`) se non è disponibile alcun ID token, per esempio quando il client non è autenticato o usa Client Credentials senza `openid`.

| Campo | Claim |
|-------|-------|
| `Subject`, `Issuer`, `AuthorizedParty`, `SessionID` | `sub`, `iss`, `azp`, `sid` |
| `Audience`, `Amr` | `aud`, `amr` (array di stringhe) |
| `Acr` | `acr` |
| `AuthTime`, `IssuedAt`, `ExpiresAt` | `auth_time`, `iat`, `exp` (secondi Unix, 0 se assenti) |
| `PreferredUsername`, `Email`, `Name` | `preferred_username`, `email`, `name` |

Il record offre `HasClaim(Name)` (True se il claim è presente e non è `null`), `GetClaim(Name)` (il valore stringa, oppure il testo JSON per gli altri tipi; '' se assente o `null`) e `JSON` (il payload). I nomi dei claim sono trattati come chiavi letterali, mai come percorsi JSON.

`TIAM4DIDTokenClaims.FromIDToken(Token)` decodifica un ID token senza verificarlo. Un valore che non è una JWS compact serialization con un oggetto JSON come payload solleva `EIAM4DException`.

### 7.4 L'utente (IIAM4DUser)

Durante il login il client carica una sola volta i dati dell'utente, prima di salvare i token. `GetUser` restituisce l'oggetto risultante senza richieste di rete e si può chiamare da qualsiasi thread. Le applicazioni dovrebbero leggere i dati personali dell'utente solo da questo oggetto, qualunque sia la loro provenienza.

<!-- snippet ver=3.0 kind=body ctx=client,form uses=IAMClient4D.User -->
```delphi
var
  LUser: IIAM4DUser;
begin
  LUser := LClient.GetUser; // nil: login non effettuato
  if Assigned(LUser) then
  begin
    Caption := LUser.Username.ValueOrDefault(LUser.Sub);
    if LUser.Email.HasValue then
      EmailLabel.Caption := LUser.Email.Value;
    // Un claim personalizzato mappato in Keycloak: un attributo dinamico
    FiscalCodeLabel.Caption := LUser.Attributes['fiscal_code']; // '' se assente
  end;
end;
```

La provenienza dei dati dell'utente è stabilita da `TIAM4DUserLoadMode`, configurato con il metodo `WithUserLoadMode` del builder:

| Modalità | Provenienza |
|------|--------|
| `ulmAlwaysUserInfo` (predefinita) | Chiama una volta l'endpoint UserInfo con l'access token ottenuto al login e integra la risposta nei claim dell'ID token (vedere sotto) |
| `ulmAuto` | Usa solo l'ID token se contiene i claim di tutte le proprietà obbligatorie (`WithUserRequiredProperties`, predefinito `[upUsername, upGivenName, upFamilyName]`) e tutti i claim aggiuntivi indicati con `WithUserRequiredClaims`. Le proprietà obbligatorie vengono risolte attraverso la mappa dei claim: con `WithUserClaim(upUsername, 'upn')`, per esempio, il claim obbligatorio diventa `upn`. Le proprietà disattivate nella mappa vengono saltate. Altrimenti si comporta come `ulmAlwaysUserInfo`. Con `[]` e senza claim aggiuntivi obbligatori, l'ID token deve contenere almeno un claim personale (`email_verified`, `phone_number_verified` e `updated_at` non contano) |
| `ulmTokenOnly` | Usa solo l'ID token, senza richieste di rete. I claim assenti dal token restano assenti |

Il comportamento predefinito segue OpenID Connect Core 5.4: i claim richiesti con gli scope `profile`, `email`, `address` e `phone` vengono restituiti dall'endpoint UserInfo, mentre è l'identity provider a decidere se includerli anche nell'ID token. Il token da solo non può indicare quali altri claim siano disponibili solo da UserInfo. Con la modalità predefinita, un claim personalizzato mappato solo su UserInfo, come `fiscal_code`, viene recuperato senza doverlo dichiarare in anticipo. `ulmAuto` evita la richiesta in più quando si sa che l'ID token contiene tutte le informazioni necessarie.

La risposta di UserInfo viene integrata nei claim dell'ID token da `TIAM4DUserFactory.MergeClaims`, con queste regole:

- Il `sub` della risposta di UserInfo deve corrispondere al subject dell'ID token.
- I claim di protocollo (`iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `acr`, `amr`, `azp`, `sid`, `realm_access`, `resource_access`, ...) mantengono i valori dell'ID token, firmato e validato.
- I claim personali e personalizzati di UserInfo sostituiscono per intero i claim corrispondenti dell'ID token, oggetti e array compresi. Se un valore di UserInfo è `null` o una stringa vuota o di soli spazi, resta il valore dell'ID token.
- I claim presenti solo nell'ID token vengono conservati.

Il `Source` dell'oggetto utente risultante è `usUserInfo`.

Il client legge i claim solo dall'ID token, che è validato e destinato al client stesso; l'access token è trattato come opaco. Le proprietà `Sub`, `Issuer`, `AuthTime` e `Roles` provengono sempre dall'ID token.

`IIAM4DUser` è immutabile e risiede solo in memoria. Non viene mai salvato nello storage dei token.

| Membro | Significato |
|--------|---------|
| `Sub`, `Issuer`, `Key` | Identificano l'account. `Key` è `Issuer + #0 + Sub`. Per associare i dati dell'applicazione a un account si usa questa chiave, non `Username` o un altro attributo |
| `Username`, `FullName`, `GivenName`, `FamilyName`, `MiddleName`, `Nickname`, `Profile`, `Picture`, `Website`, `Email`, `Gender`, `Birthdate`, `Zoneinfo`, `Locale`, `PhoneNumber` | `TIAM4DOptional<string>`: i claim standard di OpenID Connect Core 5.1 (`preferred_username`, `name`, ...) |
| `EmailVerified`, `PhoneNumberVerified` | `TIAM4DOptional<Boolean>` (accettati anche `true`/`false` come stringhe) |
| `Address` | `TIAM4DOptional<TIAM4DUserAddress>`: `Formatted`, `StreetAddress`, `Locality`, `Region`, `PostalCode`, `Country` |
| `UpdatedAt`, `AuthTime` | `TIAM4DOptional<Int64>`, secondi Unix |
| `Roles`, `HasRole(Role)` | I ruoli della mappa (predefinito `realm_access.roles`); il confronto distingue maiuscole e minuscole |
| `AttributeNames`, `Attributes[Name]`, `HasAttribute`, `GetAttribute`, `TryGetAttribute` | Espongono i claim personalizzati: tutti gli altri claim di primo livello della sorgente, esclusi i claim standard e di protocollo (`iss`, `aud`, `exp`, `sid`, `scope`, `realm_access`, ...) e quelli usati dalla mappa. I valori stringa vengono restituiti così come sono; gli altri valori sono rappresentati come testo JSON. `Attributes[Name]` restituisce '' quando l'attributo è assente |
| `HasClaim`, `GetClaim`, `TryGetClaim`, `ClaimsJSON` | Qualsiasi claim della sorgente, compresi quelli annidati |
| `Source` | `usIDToken`, oppure `usUserInfo` (UserInfo integrato sopra l'id_token) |

`TIAM4DOptional<T>` rappresenta un valore che può mancare. Le sue class function sono `Some(Value)` e `None`; una variabile non assegnata è assente per impostazione predefinita. `HasValue` verifica se c'è un valore, `Value` lo restituisce (`EIAM4DException` se assente), `ValueOrDefault` restituisce `Default(T)` quando è assente, `ValueOrDefault(Default)` permette di indicare un valore di fallback e `TryGetValue(out Value)` verifica e restituisce il valore in un'unica chiamata. Un claim che manca nella sorgente è rappresentato come assente, non come stringa vuota.

La mappa dei claim (`TIAM4DUserClaimMap`, configurata con i metodi `WithUserClaim` e `WithUserClaimMap` del builder) stabilisce quale claim fornisce ogni proprietà standard e quali claim contengono i ruoli. I nomi predefiniti seguono OpenID Connect. La stessa mappa vale sia per l'ID token sia per UserInfo, senza ripiegare su altri nomi di claim: se il claim mappato manca, la relativa proprietà resta assente. Una stringa identifica un singolo claim di primo livello, anche quando contiene dei punti (per esempio `https://app.example.com/tenant`). Per accedere a un claim annidato se ne indica il percorso come sequenza di segmenti:

<!-- snippet ver=3.0 kind=body ctx=client,builder -->
```delphi
LBuilder
  .WithUserClaim(upUsername, 'upn')
  .WithUserClaimMap(TIAM4DUserClaimMap.Default
    .WithRoles([TIAM4DClaimRef.Path(['realm_access', 'roles']),
                TIAM4DClaimRef.Path(['resource_access', 'my-app', 'roles'])]));
```

I record seguenti sono definiti in `IAMClient4D.User`. I loro metodi `With*` restituiscono una copia, e una variabile dichiarata senza assegnazione viene inizializzata con i valori predefiniti.

| Record | Membri |
|--------|---------|
| `TIAM4DClaimRef` | `Name(Name)` e la conversione implicita da `string` identificano un singolo claim di primo livello (`''` significa nessun claim). `Path(Segments)` identifica un claim in oggetti annidati, a partire dal segmento più esterno (un segmento vuoto solleva `EArgumentException`). Offre anche `IsEmpty`, `Find(Claims)` (cerca il valore in un `TJSONObject` e restituisce nil se è assente o `null`), `Segments` e `ToString` (unisce i segmenti con `.`, solo per la visualizzazione). I nomi dei claim distinguono maiuscole e minuscole |
| `TIAM4DUserClaimMap` | `Default`; `StandardClaim(Property)` (class function): il nome OpenID Connect di una proprietà; `WithClaim(Property, Claim)` (un riferimento vuoto disattiva la proprietà), `WithUsername(Claim)`, `WithRoles(Claims)` (claim con un array di stringhe o una sola stringa, uniti nell'ordine dato; `[]`: nessuno); `Claims[Property]` (proprietà default), `Roles` |
| `TIAM4DUserOptions` | `Default`; `WithLoadMode(Mode)`, `WithClaimMap(Map)`, `WithClaim(Property, Claim)`, `WithRequiredProperties(Properties)`, `WithRequiredClaims(Claims)`; proprietà `LoadMode`, `ClaimMap`, `RequiredProperties`, `RequiredClaims`. `UseToken(Claims)`: True quando l'utente viene costruito solo dai claim del token (`ulmTokenOnly`, oppure `ulmAuto` con i dati richiesti) |

Gli attributi personalizzati non richiedono alcuna mappatura aggiuntiva in IAMClient4D. Un claim mappato in Keycloak sull'ID token o su UserInfo è disponibile tramite `Attributes`.

Il codice fiscale italiano ne è un esempio. SPID e CIE valorizzano l'attributo utente `fiscalNumber`, che un protocol mapper del client può esporre come `fiscal_code` (vedere il realm di esempio in [Docker/README.md](../../Docker/README.it.md)). L'attributo è facoltativo: se l'utente non ha un codice fiscale, l'attributo corrispondente è semplicemente assente.

Con la modalità predefinita `ulmAlwaysUserInfo`, il claim viene recuperato dall'ID token o da UserInfo senza alcuna configurazione aggiuntiva. In modalità `ulmAuto`, un'applicazione che ha bisogno del codice fiscale dovrebbe dichiararlo con `WithUserRequiredClaims(['fiscal_code'])`. Se manca nel token, il client chiama UserInfo. Se manca anche in UserInfo, l'attributo resta assente e l'applicazione decide come procedere. Alcuni mapper SPID di Keycloak mantengono il prefisso `TINIT-`; se necessario va rimosso nel mapper, perché la libreria conserva il valore esattamente come lo riceve.

Il ciclo di vita dell'oggetto utente è legato alla sessione in questo modo:

| Evento | Utente |
|-------|------|
| Login (callback locale, app redirect, callback esterna, password grant, nuova autenticazione con `prompt=login` o `max_age`) | Ricaricato e sempre sostituito. L'oggetto utente è pronto quando il login si completa |
| Refresh dei token | Conservato senza richieste a UserInfo (si controlla che il `sub` non sia cambiato) |
| `LoadUser`, `LoadUserAsync` | Ricarica e restituisce l'utente, per esempio dopo una modifica del profilo. Chiama UserInfo anche in modalità `ulmAuto`; in modalità `ulmTokenOnly` legge invece l'ID token memorizzato |
| `Logout`, `RevokeTokens`, refresh rifiutato, nuova configurazione | `GetUser` restituisce nil |
| Client Credentials, una risposta del token senza id_token | nil |

Che `IsAuthenticated` restituisca True non significa necessariamente che sia disponibile un oggetto utente. Se un identity provider non restituisce un ID token, `GetUser` e `LoadUser` restituiscono nil, perché non c'è un'identità validata a cui legare i dati personali dell'utente. Keycloak restituisce sempre un ID token in questi flussi, dato che `openid` viene sempre richiesto.

Una sessione non sopravvive al riavvio dell'applicazione: il client svuota il proprio storage dei token quando viene creato e configurato ([Storage.md](Storage.it.md#come-il-client-usa-lo-storage)). Dopo un riavvio non sono disponibili né la sessione precedente né il suo oggetto utente.

Se la richiesta a UserInfo fallisce durante il login, fallisce anche il login. I suoi token non vengono salvati, il client tenta, per quanto possibile, di chiudere la sessione che ha aperto su Keycloak e l'eventuale sessione precedente viene mantenuta. La stessa pulizia della sessione avviene se il login viene annullato mentre si caricano i dati dell'utente o se il suo ID token non supera la validazione.

Le eccezioni seguenti valgono per le richieste a UserInfo fatte durante il login o tramite `LoadUser` e `GetUserInfo`. I messaggi di errore riportano lo stato HTTP e il valore `error` di `WWW-Authenticate`, ma mai il corpo della risposta.

| Risposta | Eccezione |
|--------|-----------|
| 401 | `EIAM4DSessionEndedException` (`ecSessionEnded`), sottoclasse di `EIAM4DRefreshTokenExpiredException`: la intercettano quindi anche i gestori esistenti che chiedono un nuovo login. Se è memorizzata una sessione, il client rinnova l'access token e ripete la richiesta una volta; un secondo 401 cancella la sessione |
| Altri 4xx (per esempio 403 `insufficient_scope`) | `EIAM4DHTTPClientErrorException` |
| 5xx o 429 | `EIAM4DHTTPServerErrorException` (`RetryAfterSeconds`). Un 429 o un 5xx transitorio (500, 502, 503, 504 e i 5xx sconosciuti, ma non 501, 505-508, 510 o 511) provoca un tentativo in più tramite `GetWithRetry` (sezione [11.1](#111-tiam4dhttpclientfactory)), così il login può superare i guasti temporanei. Il nuovo tentativo avviene dopo un backoff di circa 100 ms, oppure dopo il ritardo in secondi di `Retry-After` se più lungo. L'errore viene sollevato subito se `Retry-After` è una data HTTP o supera i 30 s, oppure se il ritardo supererebbe il `ResponseTimeout` rimanente |
| Un redirect (non seguito: il messaggio riporta il suo `Location`), qualsiasi stato diverso da 200, una risposta firmata o cifrata (`application/jwt`, non supportata) | `EIAM4DException` |
| Un `sub` diverso da quello dell'id_token | `EIAM4DSecurityValidationException` (`ecTokenInvalid`) |
| Rete | `EIAM4DNetworkTimeoutException`, `EIAM4DNetworkUnreachableException` (dopo un secondo tentativo; un timeout non viene ritentato), `EIAM4DSSLCertificateException` |

Per impostazione predefinita Keycloak include i ruoli del realm solo nell'access token. Per renderli disponibili nel client tramite `Roles`, abilitare "Add to ID token" sul mapper `realm roles` nel client scope `roles`. L'oggetto utente è tenuto in chiaro nella memoria del processo, mentre i token sono cifrati dallo storage AES.

### 7.5 UserInfo

Questa è l'API legacy. Nel codice nuovo, per accedere ai dati personali dell'utente si usa `GetUser` (sezione [7.4](#74-lutente-iiam4duser)). `GetUserInfo` e `TIAM4DUserInfo` restano disponibili per le applicazioni esistenti.

`GetUserInfo` chiama l'endpoint UserInfo con l'access token, rinnovandolo prima se necessario. Con Client Credentials solleva `EIAM4DException`. La gestione degli errori è la stessa di `LoadUser` (sezione [7.4](#74-lutente-iiam4duser)), compresa la verifica del `sub` di UserInfo rispetto all'ID token.

`TIAM4DUserInfo` espone questi campi: `Sub`, `PreferredUsername`, `Name`, `GivenName`, `FamilyName`, `Email`, `EmailVerified`, `PhoneNumber`, `PhoneNumberVerified`, `Picture`, `UpdatedAt` e `RawJSON`.

`GetCustomClaims` restituisce un nuovo `TDictionary<string, string>` con i claim rimanenti; il chiamante deve liberarlo. Oggetti e array vengono restituiti come JSON compatto, i claim `null` vengono omessi e, quando un nome compare più volte, si conserva il primo valore. `GetCustomClaim(Name)` applica le stesse regole a un singolo claim identificato dal suo nome esatto, compresi nomi come `https://app.example.com/tenant`. Il nome non viene mai interpretato come percorso JSON.

### 7.6 Validazione dell'id_token

Ogni ID token restituito dal token endpoint viene validato prima di salvare qualsiasi token. Il client verifica la firma con le chiavi del `jwks_uri` pubblicato nel documento di discovery, poi controlla questi claim:

- `iss` deve corrispondere all'issuer ottenuto dalla discovery.
- `aud` deve contenere il client ID. Il claim `azp` è obbligatorio quando sono presenti più audience e, se presente, deve sempre corrispondere al client ID.
- `exp` e `iat` devono essere validi; `iat` non deve essere nel futuro né più vecchio di 300 s più il timeout di risposta in secondi, contato come almeno 60.
- `typ` deve essere `ID`.

È tollerata una differenza tra gli orologi (clock skew) di 300 s. Se `at_hash` è presente, deve corrispondere all'hash dell'access token restituito nella stessa risposta (OpenID Connect Core 3.1.3.8: SHA-2 della dimensione corrispondente ad `alg`, metà sinistra dell'hash, codificata in base64url). L'assenza di `at_hash` è accettata, come la specifica consente per il flusso Authorization Code.

Durante lo scambio del codice il client controlla anche `nonce` e, se è stato richiesto `max_age`, `auth_time`. Durante il refresh verifica che `sub` e `aud` corrispondano a quelli stabiliti al login, e così anche `nonce` se presente.

Un controllo fallito solleva `EIAM4DSecurityValidationException` con il codice di errore corrispondente (`ecJWTSignatureInvalid`, `ecJWKSKeyNotFound`, `ecJWTIssuerMismatch`, `ecJWTAudienceMismatch`, `ecJWTExpired`, `ecJWTNotYetValid`, `ecNonceValidationFailed`, `ecAccessTokenHashMismatch`; `ecTokenInvalid` per gli altri controlli). Se non è possibile recuperare le chiavi di firma, il client solleva `EIAM4DJWKSUnavailableException` (`ecDiscoveryFailed`). Per maggiori dettagli sul validatore e sul JWKS vedere [Security.md](Security.it.md).

### 7.7 TIAM4DTokens

Questo record rappresenta i token conservati nello storage. I suoi campi sono `AccessToken`, `RefreshToken`, `IDToken`, `ExpiresIn`, `RefreshExpiresIn` (secondi, come restituiti dal token endpoint), `AccessTokenExpiry`, `RefreshTokenExpiry` (entrambi in UTC) e `Scope`.

Se `refresh_expires_in` è zero o assente, come accade con gli offline token di Keycloak, `RefreshTokenExpiry` viene impostato a `IAM4D_NO_TOKEN_EXPIRY` (9999-01-01). In questo caso non c'è una scadenza locale e il refresh token resta utilizzabile finché il server non lo rifiuta. Se non viene restituito alcun refresh token, la sua scadenza viene invece impostata ad `AccessTokenExpiry`.

`FromJSONObject` e `ToJSONObject` si occupano della serializzazione. Il record non è thread-safe. Per i dettagli sullo storage dei token vedere [Storage.md](Storage.it.md).

### 7.8 Utente di un access token ricevuto da un client

Un server può ricevere un access token appartenente a una sessione che non gestisce, per esempio quando un client desktop o mobile chiama un'API protetta da bearer token. Per recuperare l'identità associata a quel token si usa `TIAM4DUserInfoClient` (unit `IAMClient4D.UserInfo`, interfaccia `IIAM4DUserInfoClient`).

Non servono sessioni locali, refresh token, client secret né l'integrazione con DMVC. Un validatore JWT valida l'access token offline, e i dati personali dell'utente vengono recuperati chiamando l'endpoint UserInfo con quel token come bearer token. È particolarmente utile quando l'access token di proposito non contiene dati personali (per esempio quando i protocol mapper di Keycloak hanno "Add to access token" disattivato) e solo l'ID token e UserInfo espongono lo username, i nomi o claim personalizzati come il codice fiscale.

```delphi
uses
  IAMClient4D.Core, IAMClient4D.User, IAMClient4D.Security.Core, IAMClient4D.Security.JWT,
  IAMClient4D.UserInfo;

var
  LHTTP: TIAM4DHTTPClientConfig;
  LJWT: TIAM4DJWTValidator;
  LValidator: IIAM4DJWTValidator;
  LUserInfo: IIAM4DUserInfoClient;   // uno per issuer, condiviso dai thread
  LUser: IIAM4DUser;
begin
  LHTTP := TIAM4DHTTPClientConfig.Create(10000, 15000);
  LJWT := TIAM4DJWTValidator.Create(AIssuer, '', LHTTP);
  LValidator := LJWT;                // lo possiede l'interfaccia
  // Access token di Keycloak: aud "account", il client in azp, typ Bearer
  LJWT.SetAudienceValidationEnabled(False);
  LJWT.SetExpectedAzp('desktop-app');
  LJWT.SetExpectedTokenType('Bearer');
  LUserInfo := TIAM4DUserInfoClient.Create(LValidator, LHTTP);
  ...
  // Username da preferred_username (predefinito); un altro claim: .WithClaim(upUsername, 'name')
  LUser := LUserInfo.GetUser(AAccessToken, TIAM4DUserOptions.Default);
  // LUser.Username, LUser.GivenName, LUser.Attributes['identity_provider'], LUser.Roles
end;
```

| Metodo | Cosa fa |
|--------|--------------|
| `GetUser(AccessToken, Options)` | Valida prima l'access token. In modalità `ulmTokenOnly`, oppure in `ulmAuto` quando i dati richiesti sono presenti, usa solo i claim del token (`Source` è `usAccessToken`, senza richieste di rete). Altrimenti chiama UserInfo una volta e integra la risposta nei claim del token (`usUserInfo`, `TIAM4DUserFactory.MergeClaims`). Identità, `auth_time`, ruoli e gli altri claim di protocollo mantengono i valori del token. I claim presenti solo nel token, per esempio quelli mappati solo sull'access token, vengono conservati |
| `FetchClaims(AccessToken, ExpectedSubject)` | Restituisce la risposta grezza di UserInfo come nuovo `TJSONObject`, che il chiamante deve liberare. Controlla il `sub` restituito, ma non valida il token |

Il costruttore riceve un validatore JWT (obbligatorio; il suo `ExpectedIssuer` identifica l'issuer), un `TIAM4DHTTPClientConfig`, un `IIAM4DSSLCertificateValidator` facoltativo per il pinning dei certificati e un endpoint UserInfo facoltativo.

Un validatore dei certificati eventualmente fornito è condiviso con il chiamante. La sua modalità viene impostata alla `SSLValidationMode` della configurazione HTTP, e il client tiene la riserva su questa modalità per tutta la sua vita. Un componente che prova a usare lo stesso validatore in una modalità diversa solleva `EIAM4DInvalidConfigurationException` (vedere `IIAM4DSSLCertificateValidator` in [Security.md](Security.it.md)).

Un secondo costruttore accetta l'issuer al posto del validatore, così il client può essere usato anche da chi valida già per conto proprio gli access token. In questo caso è disponibile solo `FetchClaims`; la chiamata a `GetUser` solleva `EIAM4DInvalidConfigurationException`. Il provider dell'utente di DMVC usa questo costruttore.

Se non viene fornito un endpoint, il client scarica il documento di discovery dell'issuer alla prima chiamata. L'`issuer` del documento deve corrispondere a quello atteso, e il documento deve contenere `userinfo_endpoint`. Per un issuer `https`, anche l'endpoint ottenuto dalla discovery deve usare `https`. Una configurazione di discovery non valida solleva `EIAM4DInvalidConfigurationException`, che non si risolve ripetendo la richiesta.

Un endpoint fornito esplicitamente deve usare HTTPS o HTTP sul loopback (per esempio un proxy locale), a meno che l'issuer stesso non usi HTTP in chiaro fuori dall'interfaccia di loopback. Un issuer vuoto è trattato come issuer `https`. La stessa restrizione vale per un endpoint ottenuto dalla discovery di un issuer sul loopback. In caso contrario viene sollevata `EIAM4DInvalidConfigurationException`, per evitare che l'access token venga inviato in chiaro. L'ultimo parametro del costruttore, `AAllowInsecureHTTP` (predefinito `False`), consente un endpoint del genere negli ambienti di sviluppo o di test.

La discovery non attende il ritardo di `Retry-After`, perché bloccherebbe tutte le chiamate concorrenti in attesa della discovery. Una risposta 429 o 5xx con un `Retry-After` di almeno un secondo, o con una data HTTP, fallisce subito. Se l'header è assente o vale 0, la richiesta viene ripetuta una volta dopo circa 100 ms (backoff con jitter del 20%). Dopo una discovery fallita, per 10 secondi non vengono fatte altre richieste di discovery. In quell'intervallo le chiamate sollevano `EIAM4DHTTPServerErrorException` con stato 503 (`RetryAfterSeconds` contiene il tempo rimanente), oppure la stessa `EIAM4DInvalidConfigurationException` se l'errore era di configurazione. I redirect non vengono seguiti.

Le istanze sono thread-safe. Ogni richiesta prende in prestito un client HTTP da un pool che conserva fino a 8 client inattivi, così le connessioni a Keycloak possono essere riutilizzate. Un client la cui richiesta fallisce a livello di rete non torna nel pool. Conviene creare e conservare un'istanza per ogni issuer.

La classe non tiene in cache i dati dell'utente. Ogni chiamata a `GetUser` che ha bisogno di UserInfo esegue una richiesta, che indica anche se la sessione Keycloak associata al token è ancora attiva. Un'applicazione che valida molti token dello stesso utente può tenere in cache l'oggetto utente per un breve periodo. Per conservare il controllo legato alla sessione, la chiave della cache deve essere il `sid` o il token stesso, non il `sub`.

Quando si usa questa classe vanno tenuti presenti alcuni punti:

- UserInfo accetta access token emessi per qualsiasi client del realm e restituisce i claim secondo i protocol mapper di quel client. Per controllare il client si usa `SetExpectedAzp` sul validatore, e per rifiutare gli ID token `SetExpectedTokenType('Bearer')`. `GetUser` valida il token prima di qualsiasi richiesta di rete.
- Una risposta 401 indica che il token non è più utilizzabile, non necessariamente che l'utente ha fatto logout. Keycloak rifiuta anche i token scaduti o revocati, e in questo controllo non applica alcuna tolleranza sugli orologi (verificato con un server reale: 200 dieci secondi prima di `exp`, 401 `invalid_token` cinque secondi dopo la scadenza). Di conseguenza un validatore configurato con un clock skew di 60 s può accettare un token fino a un minuto dopo che UserInfo ha cominciato a rifiutarlo. Per distinguere un token scaduto da una sessione chiusa, confrontare `exp` con l'ora corrente e chiedere al chiamante un token nuovo.
- Keycloak restituisce 403 `insufficient_scope` se il token non ha lo scope `openid`. Un client che ha `openid` tra i suoi scope predefiniti lo riceve sempre: in un test con il password grant il token lo conteneva anche quando la richiesta indicava solo `profile`.
- I messaggi di errore riportano lo stato HTTP e il valore `error` di `WWW-Authenticate`, ma mai il token, i claim o il corpo della risposta. L'oggetto utente contiene dati personali (username, nomi, email e attributi personalizzati), quindi non va scritto nei log.

Errori:

| Caso | Eccezione |
|------|-----------|
| Token o subject vuoti, nessun validatore | `EArgumentException` |
| Né issuer né endpoint passati al costruttore; `GetUser` chiamato su un client creato senza validatore; documento di discovery con un issuer diverso, senza `userinfo_endpoint`, con un endpoint che non è un URL `http://` o `https://`, con un endpoint non HTTPS per un issuer `https`, oppure con un endpoint in HTTP in chiaro fuori dall'interfaccia di loopback senza `AAllowInsecureHTTP` | `EIAM4DInvalidConfigurationException` |
| Token rifiutato dal validatore (firma, issuer, validità temporale, `azp`, `typ`), `sub` mancante, oppure un `sub` di UserInfo che non corrisponde al token | `EIAM4DSecurityValidationException` o una sottoclasse (`ecTokenInvalid` negli ultimi due casi). Se il token viene rifiutato non viene inviata alcuna richiesta |
| UserInfo 401 | `EIAM4DSessionEndedException` (`ecSessionEnded`, `Context['error']`); nel processo non cambia nient'altro |
| UserInfo 403 e gli altri 4xx tranne 429 | `EIAM4DHTTPClientErrorException` (`StatusCode`, `Context['error']`) |
| UserInfo 5xx o 429 | `EIAM4DHTTPServerErrorException` (`StatusCode`, `RetryAfterSeconds`) |
| Redirect, qualsiasi stato diverso da 200, una risposta firmata o cifrata (`application/jwt`, non supportata), oppure una risposta di discovery con uno stato diverso da 200 | `EIAM4DException` |
| Rete | `EIAM4DNetworkTimeoutException`, `EIAM4DNetworkUnreachableException`, `EIAM4DSSLCertificateException` |

Il middleware DMVC usa un proprio provider dell'utente per caricare l'utente associato a una richiesta (cache e `Context.IAMUser` compresi). Quel provider chiama l'endpoint UserInfo attraverso questa classe. Vedere [DMVC.md](DMVC.it.md).

## 8. Chiudere una sessione

| | `Logout` | `RevokeTokens` | `GenerateLogoutURL` |
|--|----------|----------------|---------------------|
| Chiude | L'intera sessione utente di Keycloak | La sessione mantenuta da questo client (RFC 7009). Con Keycloak chiude anche la sessione utente, se nessun altro client la usa | La sessione associata al cookie del browser |
| Richiesta | POST back-channel del refresh token all'end session endpoint. Senza refresh token (AC), invia in POST un form con `client_id` e `id_token_hint` (RP-Initiated Logout), così l'ID token non compare negli URL registrati nei log di server e proxy. Se manca anche l'ID token, solleva `EIAM4DException` senza inviare richieste, perché Keycloak si limiterebbe a chiedere conferma all'utente | Invia in POST il refresh token, poi l'access token, al revocation endpoint | Nessuna richiesta diretta; il browser viene reindirizzato all'endpoint |
| Token | Cancellati e scope configurati ripristinati, anche se la richiesta fallisce | Cancellati dopo il tentativo di revoca, anche se fallisce | Conservati |
| Per | Desktop, mobile, password grant | Qualsiasi client; chiude anche una sessione offline (`offline_access`) | Applicazioni web |

**`Logout`.** Quando è memorizzato un refresh token, il client lo invia senza controllarne la scadenza locale (`TokenExpiryBufferSeconds` serve per le operazioni di refresh). Una sessione già chiusa, o un refresh token rifiutato da Keycloak perché scaduto o revocato, non è considerato un errore. Con Client Credentials il client cancella i token senza richieste di rete. Se Keycloak non è raggiungibile o restituisce un errore, il metodo solleva `EIAM4DException` (o un'eccezione di rete), ma cancella comunque i token. Il logout non annulla un login in corso: il suo server di callback resta in ascolto. Per annullare il login si usa `CancelAuthorizationFlow`.

**`RevokeTokens`.** Se il documento di discovery non pubblica un `revocation_endpoint`, il metodo solleva `EIAM4DException` senza inviare richieste né cancellare i token. Per chiudere la sessione si può comunque usare `Logout`. Un token sconosciuto al server non è considerato un errore (RFC 7009 2.2), e lo stesso vale per `unsupported_token_type`. L'access token viene revocato anche se la revoca del refresh token fallisce; in quel caso viene sollevato il primo errore. UserInfo e l'introspection rifiutano un access token revocato, ma un'API che valida i JWT in locale continua ad accettarlo fino alla scadenza.

**`GenerateLogoutURL(PostLogoutRedirectURI = '', State = '')`.** Implementa l'RP-Initiated Logout di OpenID Connect costruendo l'URL di fine sessione con `client_id` e, se ci sono ancora token memorizzati, `id_token_hint`. L'URL va generato prima di chiamare `Logout` o `RevokeTokens`, altrimenti Keycloak chiede conferma all'utente. Keycloak reindirizza poi il browser a `PostLogoutRedirectURI`, che deve essere registrato come post-logout redirect URI valido per il client, passando anche `State`. Se non è disponibile un end session endpoint, il metodo solleva `EIAM4DException`. Un redirect URI non HTTP(S), oppure un URI in HTTP in chiaro fuori dall'interfaccia di loopback senza `AllowInsecureHTTP`, solleva `EIAM4DInvalidConfigurationException`.

## 9. Gestione della callback

### 9.1 Modalità

La modalità di callback è rappresentata da `TIAM4DCallbackMode` (unit `IAMClient4D.Core`) e si sceglie tramite il builder della configurazione:

| Modalità | Builder | Redirect URI | Handler |
|------|---------|--------------|---------|
| `cbmLocalServer` | predefinita | `http://localhost:<port>/oauth2callback` (`lrhLocalhost`) oppure `http://127.0.0.1:<port>/oauth2callback` (`lrhLoopbackIP`) | `TIAM4DLocalCallbackHandler` |
| `cbmAppRedirect` | `WithAppRedirect(URI)` | l'URI a uso privato indicato | `TIAM4DAppRedirectCallbackHandler` |
| `cbmExternal` | `WithExternalCallback(URL)` | l'URL indicato | `TIAM4DExternalCallbackHandler` |

Il client crea e gestisce internamente il callback handler; il codice dell'applicazione non ha bisogno di chiamarlo direttamente. Il percorso di callback predefinito è `IAM4D_OAUTH2_CALLBACK_DEFAULT_PATH` (`/oauth2callback`). Il redirect URI va registrato nel client Keycloak. Per esempio, il client di esempio `iam4d-sample-app` accetta `http://localhost/oauth2callback` e `http://127.0.0.1/oauth2callback` su qualsiasi porta (RFC 8252).

`TIAM4DLocalCallbackHandler` e `TIAM4DAppRedirectCallbackHandler` ereditano da `TIAM4DRedirectCallbackHandlerBase`, che elabora l'URL di redirect. Se la callback (che contenga un codice o un errore) non corrisponde allo `state` del flusso, o non si riesce ad analizzarla, viene ignorata e il login resta in attesa.

Per una callback con lo `state` corrispondente, l'handler valida prima `iss` (RFC 9207). Un issuer che non corrisponde, oppure un issuer mancante quando la discovery pubblica `authorization_response_iss_parameter_supported`, provoca `EIAM4DCallbackHandlerException`. Superato questo controllo, una risposta di errore completa il login con `EIAM4DOAuth2CallbackException`, mentre un codice passa allo scambio del token.

`SetOnCodeReceived` accetta un `TProc<string, string, string>` che riceve il codice, lo state e `kc_action_status`. Per i callback handler personalizzati vedere [MIGRATION_3.1.md](../MIGRATION_3.1.it.md).

### 9.2 Server di callback locale (desktop)

Unit `IAMClient4D.Callback.Handler.Local`, server Indy di `IAMClient4D.Server.Callback.IndyHttpServer`.

- Il server resta in ascolto su `127.0.0.1`, sulla porta `CallbackPort` oppure su una porta libera se questa vale 0. Rimane attivo dall'inizio del flusso fino al completamento, al fallimento o all'annullamento, e si ferma con `Logout`, `RevokeTokens`, la riconfigurazione o la distruzione del client.
- Un header `Host` diverso da `localhost`, `127.0.0.1` o `[::1]` viene rifiutato con HTTP 400, a protezione dal DNS rebinding.
- Una callback con uno `state` errato o mancante riceve una pagina di errore (400), ma il login resta in attesa, perché qualsiasi pagina web può accedere all'URL di loopback. Una callback ripetuta con lo stesso `state`, per esempio dopo il ricaricamento della pagina, viene ignorata. Il codice viene scambiato una sola volta.
- I valori della richiesta mostrati nelle pagine di callback vengono sottoposti a escape HTML.
- Ogni risposta include `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'` e `X-Frame-Options: DENY`, insieme a `Cache-Control: no-store`, `Referrer-Policy: no-referrer` e `X-Content-Type-Options: nosniff`. Le pagine non possono eseguire script, caricare risorse esterne né essere incorporate in frame. L'HTML fornito tramite `TIAM4DCallbackPageTexts` è soggetto alla stessa policy e può usare solo stili inline.
- Ogni lettura dalla connessione ha un timeout di 15 s. Le connessioni che non inviano dati, come le preconnessioni dei browser, vengono chiuse. Se una richiesta smette di inviare header, il server risponde con quelli già ricevuti.
- La pagina mostrata dopo una callback accettata viene inviata prima dello scambio del codice. Per impostazione predefinita titolo e messaggio sono "Return to the application" e "Go back to the application to continue." L'esito effettivo del login lo comunica l'applicazione, non la pagina. Con `WithCallbackPages(TIAM4DCallbackPages.Create(SuccessTitle, SuccessMessage, ErrorTitle, ErrorMessage))` si personalizzano il titolo (sia il titolo della pagina sia l'intestazione) e il messaggio della pagina di callback accettata e di quella di errore. La pagina di errore mostra l'errore sotto il messaggio. Tutti i valori forniti sono testo semplice e vengono sottoposti a escape HTML; i valori vuoti mantengono quelli predefiniti.
- La proprietà `PageTexts` di un server di callback (`IIAM4DHttpCallbackServer`, implementazioni personalizzate comprese) espone il testo di ogni pagina come `TIAM4DCallbackPageTexts`. I suoi metodi di accesso, `GetPageTexts` e `SetPageTexts`, sono thread-safe; la pagina successiva usa il testo aggiornato. I campi del record contengono HTML che viene inserito nelle pagine così com'è. `CreateDefault` restituisce i testi predefiniti in inglese, e `WithPages(Pages)` restituisce una copia a cui sono applicati, dopo l'escape, i valori non vuoti di un `TIAM4DCallbackPages`. La class function `EscapeHTML(Text)` esegue l'escape di `&`, `<`, `>`, `"` e `'` per l'uso nel contenuto HTML e nei valori degli attributi.
- Su Windows, `AppActivation` (`TIAM4DAppActivation`) stabilisce cosa succede dopo una callback del flusso corrente: con `aaNone` è l'utente a tornare all'applicazione, `aaFlash` fa lampeggiare il pulsante sulla barra delle applicazioni senza prendere il focus, e `aaForeground` porta la finestra in primo piano (ripiegando sul lampeggio del pulsante se Windows lo rifiuta). La finestra scelta è la prima finestra top-level del processo che sia visibile, senza owner e non di tipo tool.
- `LoopbackRedirectHost` (`TIAM4DLoopbackRedirectHost`) cambia solo l'host nel redirect URI. In entrambi i casi il server resta in ascolto su `127.0.0.1`. Con `lrhLoopbackIP` si evitano la risoluzione del nome e i problemi con i browser che provano prima `::1` (RFC 8252 8.3).

### 9.3 App redirect (mobile)

Unit `IAMClient4D.Callback.Handler.AppRedirect` (senza dipendenze da FMX).

`TIAM4DAppRedirectCallbackHandler.IsValidRedirectURI(URI, out Error)` verifica se l'URI è valido per un app redirect. L'URI deve usare uno schema in minuscolo basato sul nome di dominio rovesciato, con almeno un punto, senza etichette vuote, che inizi con una lettera e contenga solo i caratteri `a-z 0-9 + - .`. Lo schema deve essere seguito da `:/` o `://` e da un percorso, senza query string né fragment. Gli schemi `http` e `https` vengono rifiutati. Keycloak accetta `com.example.app:/oauth2callback` così com'è scritto.

`TIAM4DAppRedirect` (thread-safe):

| Metodo | Effetto |
|--------|--------|
| `HandleURL(URL): Boolean` | Restituisce True se l'URL corrisponde al redirect URI di un login in attesa (lo schema è confrontato senza distinguere maiuscole e minuscole) e al suo `state`. La callback viene elaborata una sola volta, in background. Restituisce False, senza toccare il login in attesa, per un URI diverso, uno `state` contraffatto, un URL malformato o quando non c'è alcun login in attesa. I client che usano lo stesso redirect URI si distinguono dal loro `state` |
| `IsWaiting: Boolean` | True finché un login attende il redirect |

<!-- snippet ver=3.0 kind=decl uses=IAMClient4D.Callback.Handler.AppRedirect -->
```delphi
// Chiamata dal codice che riceve gli URL dello schema dell'app (intent, evento OpenURL)
procedure OnAppURL(const AURL: string);
begin
  if not TIAM4DAppRedirect.HandleURL(AURL) then
    Writeln('Not the redirect of a pending login: ignored');
end;
```

Il contesto del login in attesa non viene salvato. Se il sistema operativo termina l'applicazione mentre il browser è aperto, al riavvio dell'applicazione il redirect non troverà alcun login in attesa. Un'altra applicazione può registrare lo stesso schema URI, ma senza il verifier PKCE non può scambiare il codice di autorizzazione (RFC 8252 8.1).

`TIAM4DAppRedirectListener`, definito in `IAMClient4D.FMX.AppRedirect` sotto `src/FMX`, va configurato sul main thread:

| Metodo | Effetto |
|--------|--------|
| `Install(OnURL = nil, UseCustomTabs = True, IOSLoginBrowser = ilbSafari)` | Inoltra a `HandleURL` gli URL consegnati dal sistema operativo (`OnURL` riceve ogni URL e l'indicazione se è stato gestito). Su Android usa un intent filter per lo schema e apre la pagina di login in una Custom Tab (`browser-1.8.0.dex.jar`), ripiegando sul browser. Su iOS usa `TApplicationEvent.OpenURL` e apre la pagina in Safari oppure, con `ilbAuthenticationSession`, in una `ASWebAuthenticationSession`. Sostituisce `TIAM4DPlatformUtils.OpenURLHandler`. Sulle altre piattaforme non ha effetto |
| `Uninstall` | Smette di ascoltare e ripristina il gestore di URL precedente, purché sia ancora installato quello del listener. Un gestore assegnato dopo `Install` resta invariato. Su iOS annulla anche la sessione di autenticazione di un login in corso |
| `OpenInCustomTab(URL): Boolean` | Android: apre un URL in una Custom Tab; False sulle altre piattaforme |

Su Android l'activity principale va configurata con `android:launchMode="singleTask"` e con un intent filter `VIEW`/`DEFAULT`/`BROWSABLE` per lo schema URI. Su iOS lo schema va registrato in `CFBundleURLTypes`. Per un'applicazione completa vedere `samples/FMX/IdentityBrokering`.

Quando viene chiamato da un thread in background, il gestore di URL del listener per le Custom Tab e per `ilbAuthenticationSession` attende il main thread. Dopo la finalization della unit il gestore non attende più e non apre più nulla da sé: `OpenURL` restituisce False (su iOS viene comunque chiamato il gestore installato in precedenza).

Prima della finalization della unit, però, questa attesa può proseguire anche dopo che `Application.Run` è terminato e il main thread ha smesso di elaborare la coda. Il codice di finalization eseguito prima di quello di questa unit, come una unit dell'applicazione o una unit che libera il pool assegnato a `TAsyncCore.ThreadPool`, non deve quindi attendere un thread che potrebbe essere bloccato dentro `OpenURL`, per esempio un login avviato da un thread in background.

### 9.4 Callback esterna (applicazioni web)

Il callback handler esterno è definito in `IAMClient4D.Callback.Handler.External`. Non viene avviato alcun server locale; l'URL di redirect deve essere un URL `http(s)` del server web, altrimenti viene sollevata `EIAM4DCallbackHandlerException`. L'handler conserva il contesto di un login in attesa, che il client consuma tramite lo `state` ricevuto nella callback. Il flusso e le regole di validazione sono descritti nella sezione [4.3](#43-applicazione-web-callback-esterna).

### 9.5 TIAM4DOAuth2URLParser

Questa classe, definita in `IAMClient4D.Common.OAuth2URLParser`, espone class method thread-safe.

| Metodo | Effetto |
|--------|--------|
| `ParseOAuth2Callback(URL): TIAM4DOAuth2CallbackResult` | Estrae `Code`, `State`, `Error`, `ErrorDescription`, `KeycloakActionStatus` (`kc_action_status`) e `Iss` da un URL di callback, compreso un URI a uso privato senza authority (`com.example.app:/path?...`). Un URL non valido solleva `EIAM4DOAuth2CallbackException`; il messaggio riporta la classe dell'errore di analisi sottostante, ma mai l'URL, che contiene il codice |
| `ExtractCodeAndState(URL, out Code, out State)` | Risposta di errore, oppure codice o state mancanti: `EIAM4DOAuth2CallbackException` |
| `CreateErrorException(Result)` | `EIAM4DOAuth2CallbackException` per una risposta di errore, con le chiavi di `Context` `error` ed `error_description` (se presenti) |
| `ParseQueryString(Query): TStringList` | Coppie nome-valore decodificate; il chiamante libera la lista |
| `HasOAuth2Error(Params)`, `GetOAuth2ErrorMessage(Params)` | Sulla lista restituita da `ParseQueryString` |

`TIAM4DOAuth2CallbackResult.IsSuccess` restituisce True quando è presente un codice e non c'è alcun errore. `IsError` restituisce True quando è presente un errore.

## 10. TIAM4DAuthorizedHTTPClient

Questa classe, definita in `IAMClient4D.AuthorizedHTTP`, incapsula un client HTTP e invia automaticamente come bearer token l'access token di un `IIAM4DClient`.

<!-- snippet ver=3.0 kind=body ctx=client,ui uses=IAMClient4D.AuthorizedHTTP -->
```delphi
var LAPI := TIAM4DAuthorizedHTTPClient.Create(LClient);
try
  var LResponse := LAPI.Get('http://localhost:8090/api/elementary/power?base=2&exponent=10');
  ShowMessage(Format('%d %s', [LResponse.StatusCode, LResponse.ContentAsString]));
finally
  LAPI.Free;
end;
```

| Membro | Effetto |
|--------|--------|
| `Create(Client, HTTPClient = nil, OwnsHTTPClient = True)` | Se `HTTPClient` è nil, crea un nuovo `THTTPClient` con i timeout della RTL. Un client HTTP fornito viene liberato alla distruzione di questo oggetto se `OwnsHTTPClient` è True. Un `Client` nil solleva `EArgumentNilException` |
| `Execute(Method, URL, Body = nil, Headers = nil)` | Richiesta con `Authorization: Bearer <token>` |
| `Get`, `Delete(URL, Headers)` | |
| `Post`, `Put`, `Patch(URL, Body: TStream, Headers)` | |
| `Post`, `Put`, `Patch(URL, Content, ContentType, Headers)` | `Content` inviato in UTF-8 con quel `Content-Type` |
| `RetryOnUnauthorized` | True per impostazione predefinita. Ripete una volta la richiesta che ha ricevuto 401, dopo aver chiamato `InvalidateAccessToken` e ottenuto un token rinnovato. Se anche il nuovo tentativo riceve 401, quella risposta viene restituita al chiamante |
| `AllowInsecureHTTP` | Predefinito False: il bearer non viene inviato su `http://` fuori dal loopback (`EIAM4DInvalidConfigurationException`) |
| `HTTPClient` | Il `THTTPClient` usato: TLS, proxy e timeout si configurano lì |
| `MaxResponseBytes` | Predefinito 0 (nessun limite): le richieste usano direttamente `THTTPClient.Execute` e ne propagano le eccezioni. Un valore positivo limita il corpo della risposta qualunque sia lo stato HTTP; un corpo più grande solleva `EIAM4DResponseTooLargeException` (`Endpoint`, `MaxBytes`), anche per una risposta 401, che in questo caso non viene ritentata. Con un limite configurato, le richieste usano `TIAM4DHTTPClientFactory.Execute`, che applica `HTTPClient.ResponseTimeout` all'intera richiesta e traduce gli errori di rete in `EIAM4DNetworkTimeoutException`, `EIAM4DSSLCertificateException` o `EIAM4DNetworkUnreachableException` (sezione [11.1](#111-tiam4dhttpclientfactory)) |
| `Client` | L'`IIAM4DClient` |

- Ogni richiesta ottiene il proprio token tramite `GetAccessToken` e ne propaga gli eventuali errori. `EIAM4DRefreshTokenExpiredException` indica che serve un nuovo login.
- Un URL non HTTP(S), o un header `Authorization` passato in `Headers`, solleva `EArgumentException`.
- I redirect non vengono mai seguiti (`HandleRedirects` viene impostato a False prima di ogni richiesta). Una risposta 3xx viene restituita al chiamante, così il token non viene inoltrato alla destinazione del redirect.
- Il `THTTPClient` sottostante è distinto da quello usato da `IIAM4DClient`. Le chiavi con pin di Keycloak quindi non valgono per l'API chiamata.
- Quando una richiesta viene ripetuta, il suo stream del corpo viene riletto dalla posizione originale. Lo stream deve quindi consentire il riposizionamento (seek).
- La classe non è thread-safe. Occorre un'istanza per ogni thread; più istanze possono condividere lo stesso `IIAM4DClient`.

## 11. Livello HTTP e discovery

### 11.1 TIAM4DHTTPClientFactory

Questa factory, definita in `IAMClient4D.Core`, gestisce tutte le richieste HTTP del client.

| Metodo | Effetto |
|--------|--------|
| `CreateHTTPClient` (overload: nessun parametro, `TIAM4DHTTPClientConfig`, `TIAM4DClientConfig`, `TIAM4DClientConfig` + `TIAM4DHTTPClientSSLHelper`) | Crea un `THTTPClient` con i timeout configurati, `SendTimeout = ResponseTimeout`, i redirect disattivati e la validazione dei certificati secondo la modalità SSL. Il chiamante deve liberarlo |
| `Execute(Client, Method, URL, Source = nil, Headers = nil, MaxResponseBytes = 0)` | Esegue una richiesta con `Client.ResponseTimeout` come scadenza complessiva su Windows e Linux (sezione [11.2](#112-timeout)). Un `MaxResponseBytes` positivo limita il corpo della risposta qualunque sia lo stato HTTP |
| `GetWithRetry(Client, URL, Headers, MaxRetries = 3, MaxResponseBytes = 0, MaxRetryAfterSeconds = IAM4D_POST_RETRY_AFTER_MAX_SECONDS)` | Esegue una GET con backoff esponenziale e jitter (100 ms, 200 ms, ...), oppure attende secondo `Retry-After` con le stesse regole di `PostFormUrlEncodedWithRetry`, fino a `MaxRetryAfterSeconds`. Con 0 si disattivano i nuovi tentativi che richiedono un'attesa `Retry-After`, come fa il provider JWKS |
| `PostFormUrlEncodedWithRetry(Client, URL, Form, Headers, MaxRetries = 3)` | Invia un form in POST, ripetendolo solo dopo un 429 o un 503, secondo `Retry-After` o, se l'header manca, secondo il backoff. Errori di rete, timeout e altri stati HTTP non vengono ritentati. Usa lo stesso corpo e lo stesso `Content-Type` di `THTTPClient.Post(URL, Form)`, codificando il corpo una sola volta e cancellandolo dalla memoria dopo l'ultimo tentativo. `Form` resta invariato |
| `EncodeFormBody(Form)` | Codifica le righe `name=value` di `Form` come corpo `application/x-www-form-urlencoded`, producendo gli stessi byte di `THTTPClient.Post(URL, Form)`. Non lascia copie dei valori nella memoria liberata. Se i byte restituiti contengono un segreto, vanno cancellati con `SecureZero` |
| `TryParseRetryAfter(Value, out Seconds)` | Analizza la forma delay-seconds di `Retry-After`, accettando solo cifre decimali (gli spazi iniziali e finali vengono ignorati). Restituisce False per le date HTTP, per i valori con segno o per valori come `0x1E` |

`Execute` traduce gli errori di rete in eccezioni della libreria, invece di esporre le istanze grezze di `ENetException`. Solleva `EIAM4DNetworkTimeoutException` quando la scadenza viene superata, `EIAM4DSSLCertificateException` quando un certificato viene rifiutato ed `EIAM4DNetworkUnreachableException` per gli altri errori di rete, compresi connessione rifiutata, risoluzione del nome fallita e connessione interrotta.

Quando `MaxResponseBytes` è impostato, un corpo della risposta che supera il limite solleva `EIAM4DResponseTooLargeException` e il download si interrompe. Per una risposta 2xx il cui `Content-Length` supera il limite, il download si interrompe prima di leggere il corpo. Su macOS, iOS e Android le risposte con stato 300 o superiore vengono lette fino in fondo e i loro byte scartati.

`GetWithRetry` ritenta in caso di errori di rete, risposte 429 e risposte 5xx transitorie (500, 502, 503, 504 e i 5xx sconosciuti, ma non 501, 505-508, 510 o 511). Non ritenta per le altre risposte 4xx, i timeout, gli errori di certificato o i corpi della risposta troppo grandi. Dopo l'ultimo tentativo, una risposta 429/5xx viene restituita al chiamante, mentre un errore di rete viene sollevato come eccezione. `PostFormUrlEncodedWithRetry` non invia mai di nuovo una POST dopo un errore di rete: solleva invece l'errore. Questi metodi sono thread-safe.

Per una risposta che consente un nuovo tentativo, sia `GetWithRetry` sia `PostFormUrlEncodedWithRetry` usano il ritardo in secondi indicato da `Retry-After`, ma non attendono mai meno del backoff calcolato. La risposta viene restituita subito, senza ritentare, se si verifica una di queste condizioni:

- `Retry-After` non è espresso in secondi decimali, per esempio perché contiene una data HTTP.
- Il valore supera `IAM4D_POST_RETRY_AFTER_MAX_SECONDS` (30 s), oppure `MaxRetryAfterSeconds` per `GetWithRetry`.
- Il ritardo supererebbe il `ResponseTimeout` rimanente, misurato dall'inizio della chiamata, quando è configurato un timeout positivo.

I documenti di discovery e le risposte JWKS sono limitati da `IAM4D_METADATA_MAX_RESPONSE_BYTES` (1 MiB). Le risposte degli endpoint token, UserInfo, revoca e fine sessione usano `IAM4D_PROTOCOL_MAX_RESPONSE_BYTES` (1 MiB). Per l'Admin API di Keycloak (manager degli utenti e degli identity provider) il limite predefinito è `IAM4D_ADMIN_MAX_RESPONSE_BYTES` (16 MiB), perché ruoli, role mapping, gruppi e tipi di mapper non sono paginati. Questo limite si può modificare con la proprietà `MaxResponseBytes` di un manager ([AdminAPI.md](AdminAPI.it.md)). `TIAM4DAuthorizedHTTPClient` non impone limiti di dimensione, a meno che non sia impostata la sua proprietà `MaxResponseBytes`.

Per eseguire richieste proprie con le impostazioni HTTP del client e la stessa scadenza complessiva:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
var LHTTP := LClient.CreateHTTPClient;
try
  var LResponse := TIAM4DHTTPClientFactory.Execute(LHTTP, 'GET',
    'http://localhost:18180/auth/realms/iamclient4d/.well-known/openid-configuration');
  ShowMessage(LResponse.StatusCode.ToString);
finally
  LHTTP.Free;
end;
```

### 11.2 Timeout

`ConnectionTimeout` e `ResponseTimeout` sono espressi in millisecondi, con valori predefiniti di 30000 e 60000. Si configurano con i metodi del builder `WithConnectionTimeout` e `WithResponseTimeout` e valgono per tutte le richieste del client: discovery, token, UserInfo, logout, revoca e JWKS.

- `ConnectionTimeout` limita il tempo impiegato per risolvere il nome dell'host e stabilire la connessione.
- Su Windows e Linux, `ResponseTimeout` limita l'intera richiesta: connessione, invio, attesa della risposta e sua lettura. Vale anche come timeout di invio. Il suo superamento solleva `EIAM4DNetworkTimeoutException` (`ErrorCode = ecNetworkTimeout`, `Endpoint` senza query string, `TimeoutMs`); il provider JWKS segnala l'errore come `EIAM4DJWKSUnavailableException`.
- Un `ResponseTimeout` di 0 o meno disattiva la scadenza complessiva.
- Su Windows, `THTTPClient` (WinHTTP) applica i timeout alle singole operazioni di rete. Una risposta che arriva a piccoli pezzi potrebbe quindi proseguire all'infinito: per questo `Execute` usa un timer della timer queue di sistema che annulla la richiesta alla scadenza. Su Linux, libcurl applica `ResponseTimeout` all'intero trasferimento.
- Su macOS, iOS e Android non c'è una scadenza complessiva della richiesta. `THTTPClient` applica `ResponseTimeout` all'intervallo senza dati su macOS e iOS, oppure alle singole letture su Android. Una risposta che continua a inviare dati a piccoli pezzi non viene quindi interrotta.

### 11.3 Discovery

Il client scarica `BaseURL/realms/Realm/.well-known/openid-configuration` e legge questi campi in `TIAM4DWellKnownEndpoints`: `AuthorizationEndpoint`, `TokenEndpoint`, `UserInfoEndpoint`, `EndSessionEndpoint`, `RevocationEndpoint` (vuoto se non pubblicato), `JWKSUri`, `Issuer` e `AuthorizationResponseIssParameterSupported` (RFC 9207). Se un realm `https://` pubblica un endpoint `http://`, il client lo rifiuta con `EIAM4DInvalidConfigurationException`.

`TIAM4DDiscoveryCache` (unit `IAMClient4D.Discovery.Cache`) è una cache thread-safe, condivisa a livello di processo, dei risultati di discovery riusciti, con chiave data dall'URL del realm e dalla modalità di validazione SSL. Un host che crea un client separato per ogni login evita così di scaricare ripetutamente lo stesso documento di discovery.

| Membro | Effetto |
|--------|--------|
| `Enabled` | True per impostazione predefinita. Con False la cache viene svuotata e ogni client deve scaricare il documento di discovery |
| `TimeToLiveSeconds` | Durata di una voce della cache. Predefinito 3600 (`DEFAULT_TIME_TO_LIVE_SECONDS`); deve essere maggiore di 0 |
| `Clear` | Rimuove tutte le voci della cache, per esempio dopo lo spostamento di un realm |
| `Count` | Numero di voci nella cache, comprese quelle scadute |

I risultati di discovery falliti non vengono messi in cache. Un client configurato con chiavi con pin scarica sempre il proprio documento di discovery. Un client che usa la validazione strict dei certificati non riutilizza mai un documento scaricato da un client che accetta certificati autofirmati.

## 12. Utilità comuni

### 12.1 TIAM4DPlatformUtils

Unit `IAMClient4D.Common.PlatformUtils`.

| Membro | Effetto |
|--------|--------|
| `OpenURL(URL): Boolean` | Apre un URL HTTP o HTTPS con il gestore predefinito della piattaforma (Windows `ShellExecute`, macOS `open`, Linux `xdg-open`, iOS `openURL:options:completionHandler:`, Android `ACTION_VIEW`), oppure con `OpenURLHandler` se assegnato. Restituisce False, senza sollevare eccezioni, se lo schema non è supportato, se l'URL è vuoto o non valido o se il gestore fallisce |
| `OpenURLHandler` | `TIAM4DOpenURLHandler = reference to function(const AURL: string): Boolean`. Quando è assegnato, `OpenURL` usa questo gestore al posto di quello di sistema. Assegnando nil (il valore predefinito) si ripristina il gestore di sistema |
| `ReplaceOpenURLHandler(Expected, New): Boolean` | Assegna `New` in modo atomico solo se `OpenURLHandler` contiene ancora lo stesso riferimento di `Expected`. Altrimenti, o dopo la finalization della unit, restituisce False. Permette a un componente di ripristinare il gestore che aveva sostituito |
| `TryGetURIScheme(URL, out Scheme): Boolean` | Schema in minuscolo, se presente e valido (una lettera, poi lettere, cifre, `+ - .`) |
| `ActivateApplication(Mode)` | Sezione [9.2](#92-server-di-callback-locale-desktop) (`AppActivation`); non solleva mai eccezioni |
| `MonotonicMilliseconds: Int64` | Restituisce i millisecondi di un orologio monotono che comprende il tempo trascorso in sospensione del sistema. Serve a misurare intervalli come i TTL delle cache e i ritardi tra i tentativi, indipendentemente dall'orologio di sistema. Usa `GetTickCount64` su Windows, `CLOCK_BOOTTIME` su Linux e Android e `mach_continuous_time` su macOS e iOS. Thread-safe |

`OpenURLHandler` vale per tutto il processo e va assegnato prima del primo login. `OpenURL` controlla lo schema URI prima di chiamare il gestore, quindi gli arrivano solo URL `http` e `https`. Il gestore viene eseguito sul thread che chiama `OpenURL`. Se solleva un'eccezione, `OpenURL` restituisce False. La lettura e l'assegnazione del gestore sono thread-safe.

`StartAuthorizationFlowAsync` chiama il gestore senza tenere alcun lock del client, quindi il gestore può attendere il main thread (come richiesto da FMX su Android e iOS) e chiamare il client. Usi tipici sono i test che non aprono un browser, i browser incorporati e la visualizzazione dell'URL di autorizzazione su una macchina senza interfaccia grafica. Se `OpenURL` restituisce False, `StartAuthorizationFlowAsync` solleva `EIAM4DException`.

<!-- snippet ver=3.0 kind=body uses=IAMClient4D.Common.PlatformUtils -->
```delphi
// Macchina senza interfaccia grafica: mostrare l'URL invece di aprire un browser
TIAM4DPlatformUtils.OpenURLHandler :=
  function(const AURL: string): Boolean
  begin
    Writeln('Open this URL in a browser: ', AURL);
    Result := True;
  end;
```

### 12.2 Costanti

`IAMClient4D.Common.Constants` definisce i nomi del protocollo usati dalla libreria (`IAM4D_OAUTH2_PARAM_*`, `IAM4D_OIDC_METADATA_*`, ...). Anche le costanti seguenti sono utili nel codice delle applicazioni:

| Costante | Valore |
|----------|-------|
| `IAM4D_VERSION`, `IAM4D_VERSION_MAJOR`, `_MINOR`, `_PATCH` | `3.1.0`, 3, 1, 0 |
| `IAM4D_ACR_PASSKEY`, `IAM4D_ACR_2FA`, `IAM4D_ACR_1FA` | `urn:keycloak:acr:passkey`, `urn:keycloak:acr:2fa`, `urn:keycloak:acr:1fa` |
| `IAM4D_AMR_PASSWORD`, `_OTP`, `_HARDWARE_KEY`, `_MFA`, ... | Valori della RFC 8176 (`pwd`, `otp`, `hwk`, `mfa`, ...) per `TIAM4DIDTokenClaims.Amr` |
| `IAM4D_OAUTH2_SCOPE_OPENID` | `openid` |
| `IAM4D_OAUTH2_CALLBACK_DEFAULT_PATH` | `/oauth2callback` |
| `IAM4D_OAUTH2_ERROR`, `IAM4D_OAUTH2_ERROR_DESCRIPTION` | `error`, `error_description` (anche chiavi di `Context`) |
| `IAM4D_KEYCLOAK_PARAM_IDP_HINT`, `IAM4D_KEYCLOAK_PARAM_KC_ACTION`, `IAM4D_KEYCLOAK_PARAM_KC_ACTION_STATUS` | `kc_idp_hint`, `kc_action`, `kc_action_status` |

Le costanti del login (`IAM4D_PROMPT_*`, `IAM4D_MAX_AGE_*`, `IAM4D_IDP_HINT_NONE`, `IAM4D_KC_ACTION_*`) si trovano in `IAMClient4D.Core`: sezione [5](#5-opzioni-della-richiesta-di-autorizzazione).

### 12.3 Altre unit comuni

Le unit pubbliche seguenti sono usate internamente dalla libreria, ma raramente servono direttamente alle applicazioni.

| Unit | Contenuto |
|------|---------|
| `IAMClient4D.Common.CryptoUtils` | `TIAM4DCryptoUtils.GenerateSecureRandomBytes(Count)` (CSPRNG, per esempio per una chiave dello storage), `HMAC_SHA256` |
| `IAMClient4D.Common.SecureMemory` | `SecureEquals`, `SecureStringEquals` (a tempo costante), `SecureZero`, `SecureZeroString`, `SecureZeroStrings` |
| `IAMClient4D.Common.PKCEGenerator` | `TIAM4DPKCEGenerator` (verifier RFC 7636 e challenge `S256`) |
| `IAMClient4D.Common.JSONUtils` | `TIAM4DJSONUtils` (`SafeParse*` sollevano `EIAM4DJSONParseException`, `TryParse*`) |
| `IAMClient4D.Common.CryptoHashUtils` | `TIAM4DPublicKeyHashUtils` (hash delle chiavi pubbliche per il pinning: [Security.md](Security.it.md)) |
| `IAMClient4D.Common.TokenSerializer` | `TIAM4DTokenSerializer` (`TIAM4DTokens` in JSON e in byte: [Storage.md](Storage.it.md)) |
| `IAMClient4D.Common.Security` | `TIAM4DSSLValidationMode`, validatore dei certificati: [Security.md](Security.it.md) |

## 13. Eccezioni e codici di errore

Unit `IAMClient4D.Exceptions`, salvo dove indicato diversamente.

### 13.1 EIAM4DException

`EIAM4DException` è la classe base delle eccezioni della libreria. Fa eccezione `EIAM4DCryptoNotSupportedException`, definita in `IAMClient4D.Security.Crypto.Interfaces`, che deriva direttamente da `Exception`.

| Membro | Significato |
|--------|---------|
| `ErrorCode: TIAM4DErrorCode` | Codice di errore leggibile dai programmi. Per distinguere i casi di errore va usato questo, non `Message` |
| `Context: TDictionary<string, string>` | Dettagli aggiuntivi non sensibili, come `status_code`, `endpoint` ed `error_description`. Creato al primo uso; non contiene mai token né password |
| `WithContext(Key, Value)` | Aggiunge una voce al contesto e restituisce l'eccezione |
| `Clone` | Crea una copia indipendente, che conserva classe dell'eccezione, messaggio, codice di errore, contesto e campi. È registrato presso Async.Core, così `OnError` e `WaitForResult` ricevono tutti i campi dell'eccezione |
| `Create(Message, ErrorCode = ecUnknown)`, `CreateFmt(...)` | Costruttori |

### 13.2 Classi

| Classe | Classe base | ErrorCode | Sollevata da, dati |
|-------|--------|-----------|-----------------|
| `EIAM4DException` | `Exception` | `ecUnknown` | Errori generici del client: grant o modalità di callback errati, una chiamata fuori sequenza, una risposta di errore del token endpoint, dell'endpoint di logout o di quello di revoca (`<operation> failed: <status> - <body>`; per un 3xx il messaggio riporta il `Location` non seguito), un endpoint mancante |
| `EIAM4DSecurityValidationException` | `EIAM4DException` | validatore JWT: `ecJWTExpired`, `ecJWTNotYetValid`, `ecJWTAudienceMismatch` o `ecUnknown`; client: il codice del validatore per l'id_token (`ecTokenInvalid` se non ce n'è uno), `ecNonceValidationFailed`, `ecAccessTokenHashMismatch`, `ecTokenInvalid` | id_token, `nonce`, `at_hash`, `auth_time`, `sub` di UserInfo; validazione dei JWT ([Security.md](Security.it.md)) |
| `EIAM4DStateMismatchException` | `EIAM4DSecurityValidationException` | `ecStateMismatch` | `CompleteAuthorizationFlow`: `state` mancante, malformato o errato |
| `EIAM4DJWTSignatureInvalidException` | `EIAM4DSecurityValidationException` | `ecJWTSignatureInvalid` | Validatore JWT; `Context` `key_id`, `algorithm` |
| `EIAM4DJWTIssuerMismatchException` | `EIAM4DSecurityValidationException` | `ecJWTIssuerMismatch` | Validatore JWT; `Context` `expected_issuer`, `actual_issuer` |
| `EIAM4DJWKSKeyNotFoundException` | `EIAM4DSecurityValidationException` | `ecJWKSKeyNotFound` | Provider JWKS: nessuna chiave per il `kid` |
| `EIAM4DJWKSUnavailableException` (unit `IAMClient4D.Security.JWT.JWKS`) | `EIAM4DSecurityValidationException` | `ecDiscoveryFailed` | Chiavi dell'issuer non ottenibili; `RetryAfterSeconds` |
| `EIAM4DRefreshTokenExpiredException` | `EIAM4DException` | `ecRefreshTokenExpired` | `GetAccessToken`: sezione [7.1](#71-access-token); `Context['error_description']` |
| `EIAM4DSessionEndedException` | `EIAM4DRefreshTokenExpiredException` | `ecSessionEnded` | UserInfo 401 (login, `LoadUser`, `GetUserInfo`: sezione [7.4](#74-lutente-iiam4duser); `TIAM4DUserInfoClient`: sezione [7.8](#78-utente-di-un-access-token-ricevuto-da-un-client)); `Context['error']`. La classe antenata serve ai gestori di un'applicazione client; un server, dove non c'è alcun refresh token, intercetta questa classe |
| `EIAM4DInvalidCredentialsException` | `EIAM4DException` | `ecInvalidCredentials` | `AuthenticatePassword` |
| `EIAM4DAccountNotFullySetUpException` | `EIAM4DException` | `ecAccountNotFullySetUp` | `AuthenticatePassword` |
| `EIAM4DAccountDisabledException` | `EIAM4DException` | `ecAccountDisabled` | `AuthenticatePassword` |
| `EIAM4DNetworkTimeoutException` | `EIAM4DException` | `ecNetworkTimeout` | Qualsiasi richiesta: `Endpoint`, `TimeoutMs`; `Context` `endpoint`, `timeout_ms` |
| `EIAM4DNetworkUnreachableException` | `EIAM4DException` | `ecNetworkUnreachable` | Qualsiasi richiesta: connessione rifiutata, nome non risolto, connessione interrotta; `Context` `host` |
| `EIAM4DSSLCertificateException` | `EIAM4DException` | `ecSSLCertificateError` | Certificato rifiutato: `CertificateIssue` |
| `EIAM4DResponseTooLargeException` | `EIAM4DException` | `ecResponseTooLarge` | `TIAM4DHTTPClientFactory.Execute` con un limite di dimensione: `Endpoint`, `MaxBytes`. Una discovery del client troppo grande: `EIAM4DDiscoveryFailedException`; del provider JWKS: `EIAM4DJWKSUnavailableException`. Una risposta troppo grande degli endpoint token, UserInfo, revoca o fine sessione (`IAM4D_PROTOCOL_MAX_RESPONSE_BYTES`), una risposta dell'Admin API (`MaxResponseBytes` del manager, predefinito `IAM4D_ADMIN_MAX_RESPONSE_BYTES`) o una risposta di `TIAM4DAuthorizedHTTPClient` oltre il suo `MaxResponseBytes`: questa eccezione |
| `EIAM4DInvalidConfigurationException` | `EIAM4DException` | `ecInvalidConfiguration` | HTTP in chiaro rifiutato (configurazione, endpoint della discovery, URI post-logout, `TIAM4DAuthorizedHTTPClient`); impostazioni non valide in altre parti della libreria |
| `EIAM4DCallbackHandlerException` | `EIAM4DException` | `ecUnknown` | Callback handler: server non avviato, redirect URI non valido, `iss` errato |
| `EIAM4DOAuth2CallbackException` | `EIAM4DException` | `ecUnknown` | Risposta di errore dell'authorization server (`Context` `error`, `error_description`); URL di callback non analizzabile |
| `EIAM4DServerCallbackException` | `EIAM4DException` | `ecUnknown` | Server di callback locale |
| `EIAM4DHTTPClientErrorException` | `EIAM4DException` | `ecHTTPClientError` | Admin API 4xx: `StatusCode`, `ResponseBody` ([AdminAPI.md](AdminAPI.it.md)); UserInfo 4xx diverso da 401 (`ResponseBody` vuoto) |
| `EIAM4DInsufficientPermissionsException` | `EIAM4DHTTPClientErrorException` | `ecInsufficientPermissions` | Admin API 403 |
| `EIAM4DHTTPNotFoundException` | `EIAM4DHTTPClientErrorException` | `ecHTTPClientError` | Admin API 404 |
| `EIAM4DUserNotFoundException` | `EIAM4DHTTPNotFoundException` | `ecUserNotFound` | Admin API: `UserIdentifier` |
| `EIAM4DRoleNotFoundException` | `EIAM4DHTTPNotFoundException` | `ecRoleNotFound` | Admin API |
| `EIAM4DGroupNotFoundException` | `EIAM4DHTTPNotFoundException` | `ecGroupNotFound` | Admin API |
| `EIAM4DHTTPConflictException` | `EIAM4DHTTPClientErrorException` | `ecHTTPClientError` | Admin API 409 |
| `EIAM4DUserAlreadyExistsException` | `EIAM4DHTTPConflictException` | `ecUserAlreadyExists` | `CreateUser`: `ConflictingField`, `Value` |
| `EIAM4DHTTPServerErrorException` | `EIAM4DException` | `ecHTTPServerError` | Admin API 5xx: `StatusCode`, `ResponseBody`, `RetryAfterSeconds`; UserInfo 5xx (`ResponseBody` vuoto) |
| `EIAM4DInvalidUserDataException` | `EIAM4DException` | `ecInvalidUserData` | Admin API: validazione dei dati dell'utente |
| `EIAM4DStorageException` | `EIAM4DException` | `ecUnknown` | Storage AES dei token: argomenti non validi ([Storage.md](Storage.it.md)) |
| `EIAM4DStorageCryptoException` (unit `IAMClient4D.Storage.Crypto.Interfaces`) | `EIAM4DException` | `ecUnknown` | Provider crittografico dello storage: `ProviderName` |
| `EIAM4DStorageEncryptionException` | `EIAM4DStorageCryptoException` | `ecStorageEncryptionFailed` | Cifratura dei token |
| `EIAM4DStorageDecryptionException` | `EIAM4DStorageCryptoException` | `ecStorageDecryptionFailed` | Decifratura o autenticazione dei token memorizzati |
| `EIAM4DOpenSSLException` (unit `IAMClient4D.Crypto.TaurusTLS.Common`) | `EIAM4DException` | `ecCryptoProviderUnavailable` | OpenSSL assente o precedente alla 3.0 (provider TaurusTLS) |
| `EIAM4DJSONParseException` | `EIAM4DException` | `ecUnknown` | JSON non valido in una risposta |
| `EIAM4DCryptoUtilsException` | `EIAM4DException` | `ecUnknown` | Generatore casuale, PKCE |
| `EAES256RawException` | `EIAM4DException` | `ecUnknown` | AES-256-CBC + HMAC (LockBox3) |
| `EIAM4DDiscoveryFailedException` | `EIAM4DException` | `ecDiscoveryFailed` | `Build`, `ConfigureAsync`: non è possibile leggere il documento di discovery (errore HTTP o redirect, JSON non valido); il messaggio riporta l'URL |

Le eccezioni deprecate non vengono mai sollevate. Se referenziate generano il warning W1000 e verranno rimosse nella 4.0.0: `EIAM4DAccessTokenExpiredException` (`ecAccessTokenExpired`), `EIAM4DInvalidAuthCodeException` (`ecInvalidAuthorizationCode`; uno scambio del codice rifiutato solleva `EIAM4DException`), `EIAM4DPKCEValidationException` (`ecPKCEValidationFailed`), `EIAM4DAuthorizationTimeoutException` (`ecAuthorizationTimeout`), `EIAM4DEndpointsNotConfiguredException` (`ecEndpointsNotConfigured`), `EIAM4DUnknownRequiredActionException` (`ecInvalidUserData`), `EIAM4DTokenInvalidException` (`ecTokenInvalid`) ed `EIAM4DAuthorizationCancelledException` (`ecAuthorizationCancelled`; un login annullato termina come annullato, senza sollevare eccezioni).

I gestori `except` vanno ordinati dalla classe di eccezione più specifica alla più generica. Un gestore per `EIAM4DHTTPClientErrorException` intercetta anche gli errori 403, 404 e 409, mentre un gestore per `EIAM4DSecurityValidationException` intercetta anche `EIAM4DStateMismatchException` ed `EIAM4DJWKSUnavailableException`.

Le eccezioni della RTL sollevate per argomenti non validi (`EArgumentException`, `EArgumentOutOfRangeException`, `EArgumentNilException`, `EInvalidOpException` ed `ENotSupportedException`) non derivano da `EIAM4DException`. Per le eccezioni di Async.Core, come `EAsyncTimeoutException`, vedere [AsyncCore.md](AsyncCore.it.md).

### 13.3 Codici di errore

La tabella seguente elenca i valori di `TIAM4DErrorCode` per intervallo. "Non assegnato" significa che al momento nessuna classe di eccezione della libreria solleva un'eccezione con quel codice.

| Intervallo | Codice | Valore | Classe |
|-------|------|-------|-------|
| | `ecUnknown` | 0 | generica |
| Autenticazione 1000-1999 | `ecAccessTokenExpired` | 1001 | classe deprecata |
| | `ecRefreshTokenExpired` | 1002 | `EIAM4DRefreshTokenExpiredException` |
| | `ecTokenInvalid` | 1003 | `EIAM4DSecurityValidationException` (client) |
| | `ecSessionEnded` | 1004 | `EIAM4DSessionEndedException` |
| | `ecInvalidCredentials` | 1010 | `EIAM4DInvalidCredentialsException` |
| | `ecAccountNotFullySetUp` | 1011 | `EIAM4DAccountNotFullySetUpException` |
| | `ecAccountDisabled` | 1012 | `EIAM4DAccountDisabledException` |
| | `ecInvalidAuthorizationCode` | 1020 | classe deprecata |
| | `ecPKCEValidationFailed` | 1021 | classe deprecata |
| | `ecStateMismatch` | 1022 | `EIAM4DStateMismatchException` |
| | `ecAuthorizationCancelled` | 1030 | classe deprecata |
| | `ecAuthorizationTimeout` | 1031 | classe deprecata |
| | `ecInsufficientPermissions` | 1040 | `EIAM4DInsufficientPermissionsException` |
| Rete 2000-2999 | `ecNetworkTimeout` | 2001 | `EIAM4DNetworkTimeoutException` |
| | `ecNetworkUnreachable` | 2002 | `EIAM4DNetworkUnreachableException` (anche per le connessioni rifiutate) |
| | `ecConnectionRefused` | 2003 | non assegnato |
| | `ecSSLCertificateError` | 2010 | `EIAM4DSSLCertificateException` |
| | `ecResponseTooLarge` | 2020 | `EIAM4DResponseTooLargeException` |
| | `ecHTTPClientError` | 2100 | `EIAM4DHTTPClientErrorException`, `EIAM4DHTTPNotFoundException`, `EIAM4DHTTPConflictException` |
| | `ecHTTPServerError` | 2200 | `EIAM4DHTTPServerErrorException` |
| Gestione degli utenti 3000-3999 | `ecUserNotFound` | 3001 | `EIAM4DUserNotFoundException` |
| | `ecUserAlreadyExists` | 3002 | `EIAM4DUserAlreadyExistsException` |
| | `ecInvalidUserData` | 3010 | `EIAM4DInvalidUserDataException` |
| | `ecRoleNotFound` | 3020 | `EIAM4DRoleNotFoundException` |
| | `ecGroupNotFound` | 3030 | `EIAM4DGroupNotFoundException` |
| Configurazione 4000-4999 | `ecInvalidConfiguration` | 4001 | `EIAM4DInvalidConfigurationException` |
| | `ecEndpointsNotConfigured` | 4002 | classe deprecata |
| | `ecDiscoveryFailed` | 4003 | `EIAM4DDiscoveryFailedException`, `EIAM4DJWKSUnavailableException` |
| | `ecCryptoProviderUnavailable` | 4004 | `EIAM4DOpenSSLException` |
| Storage 5000-5999 | `ecStorageNotInitialized` | 5001 | non assegnato |
| | `ecStorageEncryptionFailed` | 5002 | `EIAM4DStorageEncryptionException` |
| | `ecStorageDecryptionFailed` | 5003 | `EIAM4DStorageDecryptionException` |
| Sicurezza 6000-6999 | `ecJWTSignatureInvalid` | 6001 | `EIAM4DJWTSignatureInvalidException` |
| | `ecJWTIssuerMismatch` | 6002 | `EIAM4DJWTIssuerMismatchException` |
| | `ecJWTAudienceMismatch` | 6003 | `EIAM4DSecurityValidationException` (validatore JWT, id_token) |
| | `ecJWTExpired` | 6004 | `EIAM4DSecurityValidationException` (validatore JWT, id_token) |
| | `ecJWTNotYetValid` | 6005 | `EIAM4DSecurityValidationException` (validatore JWT, id_token) |
| | `ecJWKSKeyNotFound` | 6010 | `EIAM4DJWKSKeyNotFoundException` |
| | `ecNonceValidationFailed` | 6020 | `EIAM4DSecurityValidationException` (`nonce` dell'id_token) |
| | `ecAccessTokenHashMismatch` | 6021 | `EIAM4DSecurityValidationException` (`at_hash` dell'id_token) |

### 13.4 Gestione

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
try
  ShowMessage(LClient.GetUserInfo.PreferredUsername);
except
  on E: EIAM4DRefreshTokenExpiredException do
    ShowMessage('Session over, log in again'); // token cancellati
  on E: EIAM4DException do
    case E.ErrorCode of
      ecNetworkTimeout, ecNetworkUnreachable:
        ShowMessage('Keycloak unreachable, retry later'); // token conservati
      ecSSLCertificateError:
        ShowMessage('Certificate refused: ' + E.Message);
    else
      ShowMessage(Format('[%d] %s', [Ord(E.ErrorCode), E.Message]));
    end;
end;
```

- Ritentare gli errori di rete un numero limitato di volte, aumentando il ritardo tra un tentativo e l'altro. Lasciare a `GetAccessToken` il rinnovo degli access token scaduti: solo `EIAM4DRefreshTokenExpiredException` indica che serve un nuovo login.
- Registrare nei log `ErrorCode`, `Message` e `Context`, insieme a `StatusCode` e `ResponseBody` per gli errori HTTP. Non registrare mai i token.
- Nel codice asincrono eseguire la pulizia in `OnFinally`: viene eseguita anche quando un login è annullato, mentre `OnError` no.
