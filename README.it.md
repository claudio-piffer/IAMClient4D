<!-- Traduzione italiana di README.md, allineata al commit 55335c1. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

<div align="center">

![Logo di IAMClient4D](images/IAMClient4D_logo.png)

### Client OAuth 2.0 e OpenID Connect per Delphi, pensato per Keycloak

Aggiunge l'autenticazione ad applicazioni desktop e mobile, applicazioni web lato server e servizi. Protegge le API REST con la validazione dei JWT e DMVCFramework e gestisce utenti, ruoli e identity provider tramite l'Admin REST API di Keycloak.

[Avvio rapido](#avvio-rapido-in-5-minuti) • [Scenari](#scenari) • [Riferimenti](docs/reference/) • [Migrazione alla 3.1](docs/MIGRATION_3.1.it.md) • [Changelog](CHANGELOG.it.md)

[English](README.md) | **Italiano**

</div>

---

## Indice

- [Che cos'è](#che-cosè)
- [Requisiti e piattaforme](#requisiti-e-piattaforme)
- [Avvio rapido in 5 minuti](#avvio-rapido-in-5-minuti)
- [Scenari](#scenari)
  - [Applicazione desktop](#applicazione-desktop)
  - [Applicazione mobile (Android, iOS)](#applicazione-mobile-android-ios)
  - [Applicazione web lato server](#applicazione-web-lato-server)
  - [API REST con DMVCFramework](#api-rest-con-dmvcframework)
  - [Chiamare un'API protetta](#chiamare-unapi-protetta)
  - [Da servizio a servizio](#da-servizio-a-servizio)
  - [Admin API di Keycloak](#admin-api-di-keycloak)
  - [Identity brokering](#identity-brokering)
- [Sicurezza](#sicurezza)
- [Errori](#errori)
- [Migrazione](#migrazione)
- [Documentazione di riferimento](#documentazione-di-riferimento)
- [Licenza, contributi, roadmap](#licenza-contributi-roadmap)

---

## Che cos'è

IAMClient4D è una libreria Delphi per integrare OAuth 2.0 e OpenID Connect nelle applicazioni, con Keycloak come identity provider di riferimento. Copre sia l'autenticazione lato client sia l'autorizzazione lato server, oltre all'amministrazione di Keycloak.

- **Lato client:** login degli utenti con il flusso Authorization Code e PKCE attraverso il browser di sistema. La libreria supporta un server di callback locale su desktop, uno schema URI a uso privato su mobile e una callback esterna per i server web. Sono supportati anche Client Credentials e il password grant, insieme al refresh e alla revoca dei token e al logout. Le informazioni sull'utente, provenienti dall'ID token e dall'endpoint UserInfo, sono raccolte in un unico oggetto, ma i claim dell'ID token sono accessibili anche direttamente. I token sono conservati cifrati in memoria.
- **Lato server:** validazione della firma dei JWT con il JWKS e controllo dei claim del token, compresi gli access token `at+jwt`. Il filter bundle per DMVCFramework 3.5 protegge sia le action dei controller sia le route Minimal API e mette a disposizione helper per verificare ruoli, scope e gruppi.
- **Amministrazione:** gestione di utenti, credenziali, ruoli di realm e di client, gruppi, sessioni e identity provider tramite l'Admin REST API di Keycloak. Builder dedicati semplificano la configurazione di Entra ID, Google, Facebook, GitHub, SAML, SPID, CIE e altri provider.
- **Async.Core:** una libreria di promise autonoma, alla base di tutti i metodi `...Async` di IAMClient4D, con `OnSuccess`, `OnError`, `OnFinally` e `Run`.

La maggior parte delle operazioni di rete esposte da `IIAM4DClient` e dai manager dell'Admin API sono disponibili sia in versione sincrona sia in versione asincrona. Il login interattivo e `ConfigureAsync` sono asincroni; la classe concreta `TIAM4DKeycloakClient` offre anche un metodo sincrono `Configure`. `TIAM4DAuthorizedHTTPClient` e `TIAM4DUserInfoClient` sono sincroni. Gli errori vengono segnalati con eccezioni tipizzate che includono un codice di errore.

## Requisiti e piattaforme

| Componente | Requisiti |
|---|---|
| Delphi | 12 o successiva. Test effettuati con Delphi 13; `IAMClient4D.Config.inc` impedisce la compilazione con le versioni precedenti. |
| Keycloak | 25 o successiva. Test effettuati con le versioni 25.0, 26.7 e 26.8. A partire dalla 26.8.2, l'Admin API richiede il client scope `kc-admin-api` (vedere [KeycloakSetup.md](docs/reference/KeycloakSetup.it.md#client-per-ladmin-rest-api)). |
| DMVCFramework | 3.5.0 o successiva, necessaria solo per l'integrazione con DMVC e non inclusa. |
| Provider crittografico | LockBox3 (incluso e usato come predefinito), TaurusTLS con OpenSSL 3.x/4.x (`IAM4D_TAURUSTLS`, testato con TaurusTLS 1.1) oppure TMS Cryptography Pack 1.5.1 o successivo (`IAM4D_TMS`, commerciale). ES256/384/512 richiedono TaurusTLS o TMS. |
| TLS | Le versioni del protocollo e le cipher suite dipendono dalla piattaforma (WinHTTP su Windows, libcurl su Linux, `NSURLSession` su macOS e iOS, `HttpsURLConnection` su Android). La libreria non impone una versione minima di TLS. Per richiedere TLS 1.2 o successivo, configurare il sistema operativo come descritto in [Security.md](docs/reference/Security.it.md#versioni-tls-e-cipher-suite). |

| Piattaforma | Stato |
|---|---|
| Windows a 32 e 64 bit | Testato con le suite di test e con gli esempi VCL e FMX |
| Linux a 64 bit | Testato con le suite di test e con i server DMVC |
| Android a 64 bit | Testato su un dispositivo fisico (esempio FMX IdentityBrokering) |
| Android a 32 bit | Compilazione verificata |
| iOS | Testato su un dispositivo fisico |
| macOS (ARM 64) | Verificata solo la compilazione |

### Installazione

Clonare il repository insieme al suo submodule con `git clone --recurse-submodules <repository URL>`. Il submodule contiene TaurusTLS (`src\Lib\TaurusTLS`), necessario solo se si usa il provider OpenSSL.

IAMClient4D non richiede un package Delphi: basta aggiungere al search path del progetto le cartelle indicate di seguito, a seconda dell'uso. Tutti i percorsi sono relativi alla radice del repository e i file `.dproj` degli esempi usano la stessa configurazione.

| Uso | Search path |
|---|---|
| Ogni progetto | `src`; `src\Lib\LockBox3\ciphers`; `src\Lib\LockBox3\cryptography`; `src\Lib\LockBox3\hashes`; `src\Lib\LockBox3\library surface`; `src\Lib\LockBox3\RSA`; `src\Lib\LockBox3\utilities` |
| Server DMVCFramework | in più `src\DMVC`; `<DMVC>\sources`; `<DMVC>\lib\loggerpro`; `<DMVC>\lib\swagdoc\Source`; `<DMVC>\lib\dmustache` (`<DMVC>` = il proprio clone di DMVCFramework) |
| Applicazioni Android e iOS | in più `src\FMX` |
| Provider OpenSSL (`IAM4D_TAURUSTLS`) | in più la cartella `Source` di TaurusTLS ([Security.md](docs/reference/Security.it.md)) |
| Provider TMS (`IAM4D_TMS`) | in più i sorgenti di TMS Cryptography Pack |

I file `.dproj` degli esempi e dei test individuano le dipendenze di terze parti tramite tre proprietà MSBuild: `DMVCDir` (la cartella radice di DMVCFramework), `TaurusTLSSource` (la cartella `Source` di TaurusTLS) e `TMSDir` (i sorgenti di TMS Cryptography Pack).

Per impostazione predefinita puntano a `src\Lib\delphimvcframework` (dove clonare DMVCFramework), a `src\Lib\TaurusTLS\Source` (il submodule) e a `src\Lib\TMS` (dove copiare i sorgenti TMS). Le cartelle di DMVCFramework e di TMS sono ignorate da Git. Per usare un percorso diverso, passare a MSBuild la proprietà corrispondente (ad esempio `/p:DMVCDir=...`) oppure definire una variabile d'ambiente con lo stesso nome. Nell'IDE di Delphi le variabili d'ambiente si impostano in Tools > Options > Environment Variables.

[LockBox3](https://github.com/TurboPack/LockBox3) è incluso con la sua licenza originale MPL 2.0 (vedere `src\Lib\LockBox3`). Contiene una patch, quindi va usata la copia fornita in questo repository. [TaurusTLS](https://github.com/TaurusTLS-Developers/TaurusTLS) è disponibile come submodule opzionale in `src\Lib\TaurusTLS`. [DelphiMVCFramework](https://github.com/danieleteti/delphimvcframework) (Apache 2.0) e il TMS Cryptography Pack, che è commerciale, non sono inclusi.

## Avvio rapido in 5 minuti

1. **Avviare Keycloak** con l'ambiente Docker Compose di esempio. Su Windows si può usare Docker Desktop oppure Docker in esecuzione dentro WSL:

   ```bat
   Docker\start.cmd
   ```

   Keycloak risponde all'indirizzo `http://localhost:18180/auth`. Il realm `iamclient4d` è già configurato con i client e gli utenti che servono a tutti gli esempi. Si può accedere come `demo` / `demo` (`realm-admin`), `student` / `Student#2026` oppure `scientist` / `Scientist#2026`. In [Docker/README.md](Docker/README.it.md) si trovano le impostazioni delle porte, i profili disponibili (`brokering` per SPID e CIE, `tls` per HTTPS) e i suggerimenti per la risoluzione dei problemi.

2. **Eseguire l'esempio VCL**: aprire `samples/VCL/KeycloakClient/KeycloakClient.dproj` in Delphi e compilarlo per Win32 o Win64. Le impostazioni di connessione sono già pronte per l'ambiente di esempio. Il pulsante *Login* apre il browser, dove si accede come `demo` / `demo`. L'applicazione mostra i claim dell'ID token, gli scope concessi e l'access token. Si possono provare anche *Access token* (`GetAccessTokenAsync`, che rinnova il token quando serve), *User info*, *Revoke* e *Logout*, oltre all'Admin API e al flusso Client Credentials. Per provare Client Credentials con `iam4d-sample-service`, inserire `iam4d-test-only-secret` come client secret.

3. **Aggiungere lo stesso login al proprio codice.** L'esempio seguente si collega allo stesso realm:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
  .BuildAsync
  .OnSuccess(
    procedure(const AClient: IIAM4DClient)
    begin
      LClient := AClient; // conservare il client: rilasciarlo annulla il login
      LClient.StartAuthorizationFlowAsync
        .OnSuccess(
          procedure(const AAccessToken: string)
          begin
            var LUser := LClient.GetUser; // nil se la sessione non c'è più (ad es. un logout nel frattempo)
            if Assigned(LUser) then
              ShowMessage('Signed in as ' + LUser.Username.ValueOrDefault(LUser.Sub));
          end)
        .OnError(
          procedure(const E: Exception)
          begin
            ShowMessage(E.ClassName + ': ' + E.Message);
          end)
        .Run;
    end)
  .Run;
```

`BuildAsync` scarica il documento di discovery del realm (`/.well-known/openid-configuration`) in un thread in background. Il login apre poi il browser di sistema e avvia un server di callback locale in ascolto su `http://localhost:<random port>/oauth2callback`. Per impostazione predefinita l'HTTP in chiaro è accettato solo per gli indirizzi di loopback: per collegarsi a un'istanza remota di Keycloak occorre HTTPS. Per preparare un proprio ambiente Keycloak, vedere [KeycloakSetup.md](docs/reference/KeycloakSetup.it.md).

Il repository contiene anche i seguenti progetti di esempio, che mostrano diversi modi di integrare IAMClient4D:

| Esempio | Cosa mostra |
|---|---|
| [`samples/VCL/KeycloakClient`](samples/VCL/KeycloakClient) | Autenticazione desktop, gestione della sessione, Admin API e Client Credentials |
| [`samples/VCL/IdentityBrokering`](samples/VCL/IdentityBrokering/README.it.md) | Autenticazione tramite SPID, CIE e altri provider, con la configurazione dei provider attraverso l'Admin API |
| [`samples/FMX/IdentityBrokering`](samples/FMX/IdentityBrokering/README.it.md) | Gli stessi scenari di identity brokering su Android e iOS, con uno schema URI a uso privato per la callback |
| [`samples/DMVC/ScientificCalculator`](samples/DMVC/ScientificCalculator/README.it.md) | Un'API REST con controller e route Minimal API, con i ruoli presi dal token, e un client web lato server con login e logout |
| [`samples/uniGUI/KeycloakWebApp`](samples/uniGUI/KeycloakWebApp) | Un'applicazione web uniGUI che usa la modalità di callback esterna |

---

## Scenari

Gli esempi seguenti usano, dove possibile, l'ambiente Keycloak di esempio. Per adattarli alla propria applicazione basta sostituire URL, realm e impostazioni del client con i propri. La documentazione completa dell'API è in [docs/reference](docs/reference/).

### Applicazione desktop

Le applicazioni desktop usano il flusso Authorization Code con PKCE: aprono il browser di sistema e ricevono la risposta di autorizzazione tramite un server di callback locale (RFC 8252). In Keycloak occorre configurare un client pubblico e registrare `http://localhost/oauth2callback` come redirect URI. Quando confronta un redirect URI di loopback, Keycloak ignora la porta.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
  .WithScopes(['openid', 'profile', 'email'])
  .Build;

// Run restituisce l'operazione: Cancel chiude un login rimasto aperto nel browser
var LLogin := LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      ShowMessage('Scopes: ' + string.Join(' ', LClient.GetGrantedScopes));
    end)
  .OnError(
    procedure(const E: Exception)
    begin
      ShowMessage(E.Message);
    end)
  .Run;
```

- **Annullamento:** per annullare un login in corso, chiamare `Cancel` sull'operazione restituita da `Run` oppure usare `CancelAuthorizationFlow`. Viene chiamato `OnFinally`, ma non `OnError`.
- **Timeout:** per impostazione predefinita il login non ha timeout. Per impostarne uno si usa `TAsyncCore.CreateCancellationTokenWithTimeout` insieme a `LinkCancellationToken`: allo scadere del tempo indicato l'operazione viene annullata. Vedere [Core.md, 4.1](docs/reference/Core.it.md#41-desktop-server-di-callback-locale).
- **Gestione della sessione:** `GetAccessToken` restituisce un access token valido e lo rinnova automaticamente quando sta per scadere. Per esaminare la sessione ci sono `GetIDTokenClaims` e `GetGrantedScopes`. `RevokeTokens` (RFC 7009) chiude la sessione del client corrente, mentre `Logout` chiude l'intera sessione Keycloak. Se il refresh token viene rifiutato, la libreria solleva `EIAM4DRefreshTokenExpiredException` per indicare che l'utente deve accedere di nuovo.
- **Informazioni sull'utente:** `GetUser` restituisce l'oggetto `IIAM4DUser` caricato durante il login, senza altre richieste di rete. L'oggetto espone `Sub`, `Issuer`, i ruoli, i claim standard (`Username`, `Email`, `GivenName`, `Locale`, `PhoneNumber` e così via) come proprietà opzionali e, tramite `Attributes`, gli eventuali claim personalizzati mappati in Keycloak (come `fiscal_code`).

  Per impostazione predefinita, durante il login la libreria esegue una richiesta a UserInfo e ne integra la risposta con i claim dell'ID token (i valori di UserInfo prevalgono). Con `ulmAuto` si usa il solo ID token, se contiene già le informazioni richieste. Il comportamento si configura con `WithUserLoadMode`, `WithUserClaim`, `WithUserRequiredProperties` e `WithUserRequiredClaims`. L'oggetto utente viene mantenuto dopo i refresh dei token e cancellato al logout; per ricaricarlo si usa `LoadUserAsync`. `GetUserInfo` resta disponibile per il codice esistente. Vedere [Core.md, 7.4](docs/reference/Core.it.md#74-lutente-iiam4duser).
- **Opzioni per singolo login:** `TIAM4DAuthRequestOptions` serve quando un determinato login richiede un'autenticazione più forte o una sessione di autenticazione più recente, senza dover creare un nuovo client:

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient.StartAuthorizationFlowAsync(TIAM4DAuthRequestOptions.Create
    .WithPrompt(IAM4D_PROMPT_LOGIN) // chiede di nuovo le credenziali
    .WithMaxAge(0)                  // auth_time verificato rispetto alla richiesta
    .WithLoginHint('scientist'))
  .Run;
```

  `WithPrompt`, `WithMaxAge` e `WithAcrValues` sono disponibili anche sul builder, dove valgono per ogni login eseguito dal client. `WithKeycloakAction`, che serve ad esempio ad aprire la pagina di cambio password, è disponibile solo sul builder; l'esito si legge con `GetKeycloakActionStatus`.
- **Uso con i form:** conservare il client in un campo, non bloccare il main thread in attesa di un'operazione e non distruggere un form mentre una delle sue operazioni è ancora in corso. Gli esempi VCL tengono traccia delle operazioni in corso con `samples/VCL/Common/Samples.PendingOperations.pas`.
- **Gestione personalizzata del browser:** `TIAM4DPlatformUtils.OpenURLHandler` permette di sostituire il gestore predefinito che apre il browser di sistema, ad esempio per usare un browser incorporato o durante i test.

Per maggiori informazioni, vedere [Core.md](docs/reference/Core.it.md).

### Applicazione mobile (Android, iOS)

Sui dispositivi mobili il server di autorizzazione reindirizza il browser verso uno schema URI a uso privato (RFC 8252, sezione 7.1), che il sistema operativo riporta all'applicazione. In Keycloak va registrato il redirect URI esatto (`it.iam4d.identitybrokering:/oauth2callback` nel realm di esempio).

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('https://keycloak.example.com', 'iamclient4d', 'iam4d-sample-app')
  .WithAppRedirect('it.iam4d.identitybrokering:/oauth2callback')
  .Build;
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      // login eseguito: il redirect ha riaperto l'app
    end)
  .Run;
```

All'avvio dell'applicazione va chiamato una sola volta `TIAM4DAppRedirectListener.Install` (unit `IAMClient4D.FMX.AppRedirect` in `src\FMX`). Il listener inoltra a `TIAM4DAppRedirect.HandleURL` gli URL ricevuti dal sistema operativo. Apre inoltre la pagina di login in una Custom Tab su Android e, su iOS, in Safari o in una `ASWebAuthenticationSession` (`ilbAuthenticationSession`).

- **Android:** impostare `android:launchMode="singleTask"` sull'activity principale e aggiungere in `AndroidManifest.template.xml` un intent filter `VIEW` / `DEFAULT` / `BROWSABLE` con `<data android:scheme="..."/>`.
- **iOS:** registrare lo schema in `CFBundleURLTypes` nel file `info.plist.TemplateiOS.xml`.
- Se il sistema operativo termina l'applicazione durante il login, l'operazione in corso va persa e l'utente deve accedere di nuovo. PKCE impedisce a un'altra applicazione che registra lo stesso schema URI di scambiare il codice di autorizzazione.

Per ulteriori dettagli e un esempio completo e funzionante, vedere [Core.md](docs/reference/Core.it.md) e [`samples/FMX/IdentityBrokering`](samples/FMX/IdentityBrokering/README.it.md).

### Applicazione web lato server

Nelle applicazioni web lato server è il server web a gestire direttamente la callback di autorizzazione, tramite `WithExternalCallback`. Per ogni login in attesa e per ogni sessione va conservata un'istanza distinta del client. Un client confidenziale usa il proprio client secret in aggiunta a PKCE.

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
// Richiesta di login: reindirizzare il browser all'URL, conservare LClient associato al suo state
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'calculator-web',
    'calculator-web-test-only-secret')
  .WithExternalCallback('http://localhost:8092/auth/callback')
  .Build;
LClient.InitializeAuthorizationFlow;
var LAuthorizationURL := LClient.GenerateAuthURL;

// Callback: code, state e iss della query string. Vengono verificati state, iss (RFC 9207),
// scambio del codice e id_token; uno state si può completare una sola volta
var LAccessToken := LClient.CompleteAuthorizationFlow('<code>', '<state>', '<iss>');

// Logout: il browser va all'URL di logout, che lo riporta al post logout redirect URI
var LLogoutURL := LClient.GenerateLogoutURL('http://localhost:8092/');
LClient.Logout;
```

L'esempio [`samples/DMVC/ScientificCalculator`](samples/DMVC/ScientificCalculator/README.it.md) include un client web lato server completo, realizzato con htmx, con cookie di sessione, protezione CSRF e gestione dei login scaduti.

### API REST con DMVCFramework

`IAM4DJWTBundle` valida i bearer token in arrivo: verifica la firma con il JWKS dell'issuer e controlla `iss`, `aud`, `exp` e il tipo di token. Popola `Context.LoggedUser` e protegge sia le action dei controller sia le route Minimal API. Registra inoltre lo schema di autenticazione bearer in Swagger. Il bundle va registrato prima dei controller e prima di `SwaggerHTTPFilter`:

<!-- snippet ver=3.0 kind=decl ctx=dmvc_engine -->
```delphi
procedure ConfigureEngine(const AEngine: TMVCEngine);
begin
  AEngine.Use(IAM4DJWTBundle(
    'http://localhost:18180/auth/realms/iamclient4d', // issuer
    'api-server'));                                   // audience attesa
end;
```

Una volta registrato il bundle, da una action del controller si accede direttamente all'utente autenticato e se ne verificano i ruoli:

<!-- snippet ver=3.0 kind=body ctx=dmvc_ctx -->
```delphi
Context.RequireAnyRole(['calculator-user']); // altrimenti 403 "Insufficient permissions"
var LUser := Context.IAMUser; // Sub, Issuer, claim standard, Attributes, Roles
var LAdvanced := Context.Keycloak.GetClientAccess('api-server').HasRole('calculator-advanced');
```

- Per consentire le richieste anonime si applica `[IAM4DPublic]` a un controller o a una action. Per le Minimal API, `IAM4DJWTEndpointFilter` protegge un gruppo di route.
- Gli access token non devono per forza contenere dati personali: le informazioni dell'utente che mancano vengono lette da UserInfo con il bearer token della richiesta (vedere i due punti successivi). Fuori da DMVC, `TIAM4DUserInfoClient` fa lo stesso.
- Per impostazione predefinita `Context.IAMUser` viene popolato dall'access token. Con `Config.User.LoadMode := ulmAuto`, quando mancano informazioni obbligatorie sull'utente viene eseguita una richiesta a UserInfo con il bearer token ricevuto. Con `ulmAlwaysUserInfo` le informazioni sull'utente vengono sempre caricate tramite UserInfo. La risposta viene integrata con i claim del token (i valori di UserInfo prevalgono) e messa in cache per issuer, subject, client e scope.
- `LoggedUser.UserName` contiene sempre lo username (`preferred_username` per impostazione predefinita), mai l'indirizzo email o il solo subject. Se il token non contiene uno username, viene interrogato UserInfo, qualunque sia la modalità di caricamento. Se lo username manca anche lì, le action protette restituiscono HTTP 403. Per i token machine-to-machine privi di username, mappare un claim diverso oppure abilitare `Config.User.UsernameFallbackToSubject` (`UserName` diventa allora `sub:` seguito dal subject, oppure `client:` seguito dall'`azp`). Vedere [DMVC.md](docs/reference/DMVC.it.md#authorizerequest).
- Ruoli, scope, gruppi e nomi dei claim distinguono tra maiuscole e minuscole. I ruoli di client vengono presi dal client identificato da `Audience` (e da `ExpectedAzp`).
- Gli access token `at+jwt` della RFC 9068 sono supportati. Se l'identity provider non è raggiungibile, l'API restituisce HTTP 503 con un header `Retry-After`.
- Con `TIAM4DJWTMiddlewareConfig` si personalizzano impostazioni come l'URL del JWKS, le chiavi con pin, il clock skew e i nomi dei claim. `TIAM4DJWTMiddleware` è deprecato perché non protegge le route Minimal API.

Per la guida completa all'integrazione con DMVCFramework, vedere [DMVC.md](docs/reference/DMVC.it.md).

Senza DMVCFramework, i token si possono validare in modo autonomo con `TIAM4DJWTValidator` (vedere [Security.md](docs/reference/Security.it.md)). `TIAM4DUserInfoClient`, inoltre, può validare un access token ricevuto da un client e recuperare l'utente associato chiamando UserInfo con quel token. Vedere [Core.md, 7.8](docs/reference/Core.it.md#78-utente-di-un-access-token-ricevuto-da-un-client).

### Chiamare un'API protetta

`TIAM4DAuthorizedHTTPClient` semplifica le chiamate alle API protette: invia automaticamente l'access token del client come bearer token, lo rinnova quando scade e, se il server risponde HTTP 401, ripete la richiesta una volta. Per sicurezza invia i token solo su HTTPS (salvo verso gli indirizzi di loopback) e non segue mai i redirect.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.AuthorizedHTTP -->
```delphi
var LApi := TIAM4DAuthorizedHTTPClient.Create(LClient);
try
  var LResponse := LApi.Get('http://localhost:8090/api/elementary/power?base=2&exponent=10');
  Writeln(LResponse.StatusCode, ' ', LResponse.ContentAsString);
finally
  LApi.Free;
end;
```

Ogni thread deve usare un'istanza propria. TLS, proxy e timeout si configurano tramite la proprietà `HTTPClient`. Per maggiori informazioni, vedere [Core.md](docs/reference/Core.it.md).

### Da servizio a servizio

Per la comunicazione da servizio a servizio si usa il flusso Client Credentials: il servizio si autentica con il proprio client secret, senza coinvolgere un utente.

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForClientCredentials('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-service',
    'iam4d-test-only-secret')
  .Build;
var LAccessToken := LClient.AuthenticateClient; // poi GetAccessToken chiede un nuovo token quando scade
```

Il password grant (`ForPassword`, `AuthenticatePassword`) è disponibile per client fidati o legacy. Richiede che *Direct access grants* sia abilitato su un client dedicato e non supporta gli identity provider in brokering, l'MFA né le required action. La RFC 9700 lo depreca. Gli errori di autenticazione vengono segnalati con eccezioni tipizzate, tra cui `EIAM4DInvalidCredentialsException`, `EIAM4DAccountNotFullySetUpException` e `EIAM4DAccountDisabledException`.

### Admin API di Keycloak

`TIAM4DKeycloakUserManager` dà accesso all'Admin REST API di Keycloak con l'access token di un client. Ci si può autenticare come un utente che ha i ruoli `realm-management` adeguati (l'utente di esempio `demo` ha `realm-admin`) oppure usare un service account.

<!-- snippet ver=3.0 kind=body ctx=client,umgr -->
```delphi
LUserManager := TIAM4DKeycloakUserManager.Create(LClient); // base URL e realm del client

var LUser := TIAM4DUser.Create('john.doe', 'john.doe@example.com', 'John', 'Doe');
var LUserID := LUserManager.CreateUser(LUser);
LUserManager.AssignClientRoleByClientID(LUserID, 'api-server', 'calculator-user');
LUserManager.SendVerifyEmail(LUserID); // richiede SMTP nel realm (quello di esempio non lo ha)
```

Il manager gestisce utenti, credenziali, required action, ruoli di realm e di client, gruppi, sessioni, identità federate e operazioni batch. Ogni metodo ha una controparte asincrona in `IIAM4DUserManagerAsync`. Gli errori HTTP vengono segnalati con eccezioni tipizzate come `EIAM4DUserNotFoundException`, `EIAM4DUserAlreadyExistsException` e `EIAM4DInsufficientPermissionsException`.

A partire da Keycloak 26.8.2, per accedere all'Admin API il client ha bisogno dello scope `kc-admin-api`. Per i dettagli, vedere [AdminAPI.md](docs/reference/AdminAPI.it.md).

### Identity brokering

Con l'identity brokering, Keycloak delega l'autenticazione a un identity provider esterno (Entra ID, Google, SPID, CIE e altri) e poi emette i propri token. L'applicazione continua così a usare Keycloak senza cambiare la propria logica di autenticazione. Per saltare la pagina di login di Keycloak e andare direttamente a un determinato provider, se ne passa l'alias come `kc_idp_hint`:

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient.StartAuthorizationFlowAsync('spid-test') // provider SPID del realm di esempio (profilo brokering)
  .Run;
```

Gli identity provider si possono anche configurare da codice tramite `IIAM4DIdentityProviderManager`. I builder dedicati semplificano la configurazione mantenendo impostazioni predefinite sicure, tra cui PKCE, validazione della firma e controllo dell'issuer:

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Builders,IAMClient4D.IdentityProvider.Keycloak -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(TIAM4DEntraIdPBuilder.New('entra')
  .WithTenant('<tenant ID>')
  .WithClient('<application ID>', '<client secret>')
  .Build);
```

Sono disponibili builder per Entra ID, account Microsoft, Google, Facebook, LinkedIn, GitHub, GitLab, provider OpenID Connect generici, OAuth 2.0 e SAML 2.0, oltre che per SPID e CIE. La libreria supporta anche i mapper degli identity provider, l'importazione dei metadati e i metadati SAML del service provider. Per maggiori informazioni, vedere [IdentityBrokering.md](docs/reference/IdentityBrokering.it.md).

---

## Sicurezza

Per impostazione predefinita IAMClient4D esegue i seguenti controlli di sicurezza:

- **Login:** la libreria usa PKCE con S256 e genera `state` e `nonce` con un generatore di numeri casuali crittograficamente sicuro (CSPRNG). Valida il parametro `iss` della risposta di autorizzazione (RFC 9207) e garantisce che un codice di autorizzazione venga scambiato una sola volta. Il server di callback locale valida anche l'header `Host`.
- **Validazione dell'ID token:** la libreria verifica la firma con il JWKS e controlla `iss`, `aud`, `azp`, `typ`, `exp` e `iat` (con una tolleranza di 300 secondi), `nonce`, `auth_time` rispetto a `max_age` e, se presente, `at_hash` rispetto all'access token. I controlli vengono eseguiti, a seconda dei casi, al login, durante il refresh e nel flusso Client Credentials. Quando si recuperano i dati di UserInfo (durante il login, tramite `LoadUser` o `GetUserInfo`, oppure in DMVC), il subject deve corrispondere al `sub` del token.
- **Validazione dei JWT:** sono accettati solo i nomi esatti degli algoritmi presenti in una allow-list (`none` e gli algoritmi HMAC non sono supportati). Le chiavi RSA devono essere di almeno 2048 bit. Vengono rifiutati i token che contengono `crit`, nomi di membri JSON duplicati nell'header o nel payload, codifiche base64url non canoniche o claim temporali non numerici. Con `SetJtiValidation` si può attivare il rilevamento facoltativo dei replay tramite `jti`. Il JWKS viene aggiornato per intero e un `kid` sconosciuto provoca, per impostazione predefinita, al massimo un aggiornamento ogni 30 secondi.
- **Sicurezza del trasporto:** per impostazione predefinita l'HTTP in chiaro viene rifiutato al di fuori degli indirizzi di loopback. I redirect non vengono mai seguiti e i certificati sono validati dal sistema. Le chiavi pubbliche con pin vengono verificate in entrambe le modalità di validazione, a ogni richiesta, JWKS compreso; in modalità strict il certificato deve superare anche la validazione di sistema. I corpi delle risposte sono limitati a 1 MiB per gli endpoint del protocollo, la discovery e il JWKS, e a 16 MiB per l'Admin API.
- **Token e segreti:** i token sono conservati in memoria con cifratura AES-256 (CBC con HMAC per LockBox3, GCM per TaurusTLS e TMS). I corpi delle richieste che contengono segreti o password vengono azzerati dopo l'invio e i messaggi di errore non riportano le query string.

Nella configurazione dell'applicazione e dell'identity provider, si consiglia di seguire queste pratiche:

1. Usare HTTPS con certificati validi. Abilitare `WithAllowSelfSignedSSL` e `WithAllowInsecureHTTP` solo negli ambienti di test.
2. Per le applicazioni desktop e mobile, usare client pubblici con PKCE. Disabilitare *Direct access grants* sui client che non ne hanno bisogno.
3. Concedere solo gli scope e i ruoli di cui l'applicazione ha bisogno e usare un client separato per l'Admin API.
4. Tenere i client secret fuori dal codice sorgente e ruotarli regolarmente.
5. Non scrivere mai nei log token, password o segreti.

Per ulteriori dettagli, vedere [Security.md](docs/reference/Security.it.md) e [Storage.md](docs/reference/Storage.it.md).

## Errori

Tutti gli errori della libreria sono rappresentati da `EIAM4DException` e includono un `ErrorCode` (`TIAM4DErrorCode`). Le sottoclassi specifiche permettono all'applicazione di distinguere gli errori che richiedono reazioni diverse: una sessione scaduta, ad esempio, deve invitare l'utente ad accedere di nuovo, mentre un timeout di rete può essere segnalato a parte:

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
try
  var LAccessToken := LClient.GetAccessToken;
except
  on E: EIAM4DRefreshTokenExpiredException do
    ShowMessage('Session expired: sign in again');
  on E: EIAM4DNetworkTimeoutException do
    ShowMessage('Keycloak did not answer in time');
  on E: EIAM4DException do
    ShowMessage(Format('Error %d: %s', [Ord(E.ErrorCode), E.Message]));
end;
```

| Eccezione | Quando viene sollevata |
|---|---|
| `EIAM4DRefreshTokenExpiredException` | Il refresh token è stato rifiutato. I token memorizzati vengono cancellati e l'utente deve accedere di nuovo. |
| `EIAM4DSessionEndedException` (sottoclasse di `EIAM4DRefreshTokenExpiredException`) | UserInfo ha restituito HTTP 401 perché la sessione presso l'identity provider è terminata. |
| `EIAM4DOAuth2CallbackException` | Il server di autorizzazione ha restituito un errore (`access_denied`, `login_required` e così via). |
| `EIAM4DSecurityValidationException` e sottoclassi | Un token o lo `state` della callback non ha superato la validazione. |
| `EIAM4DCallbackHandlerException` | L'`iss` della risposta di autorizzazione non corrisponde all'issuer del client, oppure manca quando il documento di discovery dichiara `authorization_response_iss_parameter_supported` (RFC 9207). |
| `EIAM4DNetworkTimeoutException`, `EIAM4DNetworkUnreachableException`, `EIAM4DSSLCertificateException` | Si è verificato un errore di rete o TLS. |
| `EIAM4DHTTPClientErrorException`, `EIAM4DHTTPServerErrorException` e sottoclassi | L'Admin API ha restituito un errore (403, 404, 409, altre risposte 4xx o 5xx), oppure UserInfo ha restituito una risposta 4xx o 5xx. |
| `EIAM4DInvalidConfigurationException` | La configurazione è stata rifiutata, ad esempio perché usa `http://` verso un host remoto senza un'abilitazione esplicita, oppure perché un realm `https` pubblica un endpoint `http` nel proprio documento di discovery. |
| `EIAM4DDiscoveryFailedException` | Non è stato possibile scaricare o leggere il documento di discovery del realm, ad esempio per un URL o un realm errato, oppure per una pagina inattesa restituita da un proxy. |

L'annullamento di un login non è considerato un errore: viene chiamato `OnFinally`, ma non `OnError`. Nell'API asincrona, `OnError` riceve l'oggetto eccezione originale, con tutti i suoi campi. La gerarchia completa delle eccezioni e i codici di errore sono descritti in [Core.md](docs/reference/Core.it.md).

## Migrazione

**Aggiornamento dalla 2.x:** la versione 3.0 ha introdotto diversi cambiamenti di comportamento, soprattutto per applicare controlli di sicurezza più severi. L'HTTP in chiaro verso host remoti viene rifiutato se non è consentito esplicitamente, i redirect non vengono più seguiti, gli ID token vengono validati completamente, gli errori di rete e dell'Admin API usano eccezioni tipizzate e i controlli sui ruoli in DMVC distinguono tra maiuscole e minuscole. Inoltre `TIAM4DJWTMiddleware` è stato deprecato. La [guida di migrazione](docs/MIGRATION_3.1.it.md) spiega ogni modifica con esempi di codice prima e dopo; il [CHANGELOG](CHANGELOG.it.md) contiene l'elenco completo.

**Aggiornamento dalla 3.0 alla 3.1:** l'integrazione con DMVC richiede ora DMVCFramework 3.5.0 e il provider TMS richiede TMS Cryptography Pack 1.5.1. Le unit DMVC sono state spostate in `src\DMVC` e `src\Lib\DelphiCSPRNG\src` va tolto dal search path del progetto. Il login chiama ora UserInfo per impostazione predefinita; per basarsi sul solo token si usa `WithUserLoadMode(ulmTokenOnly)`. In DMVC, `LoggedUser.UserName` contiene ora lo username e interfacce come `IIAM4DClient` e `IIAM4DClientConfigBuilder` hanno nuovi metodi.

Il capitolo 11 della [guida di migrazione](docs/MIGRATION_3.1.it.md#11-dalla-30-alla-31) spiega come adattare il codice, con esempi delle API vecchie e nuove. La sezione *Modifiche incompatibili* del [CHANGELOG](CHANGELOG.it.md#310---2026-12-12) elenca tutte le modifiche incompatibili.

## Documentazione di riferimento

| Documento | Contenuto |
|---|---|
| [Core.md](docs/reference/Core.it.md) | builder, flussi, modalità di callback, sessione, logout e revoca, cache della discovery, client HTTP, eccezioni |
| [Security.md](docs/reference/Security.it.md) | validatore JWT, JWKS, modalità SSL e pinning, provider crittografici |
| [Storage.md](docs/reference/Storage.it.md) | storage cifrato dei token, storage personalizzato |
| [AdminAPI.md](docs/reference/AdminAPI.it.md) | utenti, ruoli, gruppi, sessioni tramite l'Admin REST API |
| [IdentityBrokering.md](docs/reference/IdentityBrokering.it.md) | `kc_idp_hint`, gestione e builder dei provider, SPID e CIE |
| [DMVC.md](docs/reference/DMVC.it.md) | filter bundle, Minimal API, helper, configurazione |
| [AsyncCore.md](docs/reference/AsyncCore.it.md) | promise, dispatch mode, combinatori, retry |
| [KeycloakSetup.md](docs/reference/KeycloakSetup.it.md) | realm, client per ogni scenario, utenti e ruoli |

Le istruzioni per eseguire le suite di test console su Win32, Win64 e Linux64, compresa una suite che usa un'istanza reale di Keycloak, sono in [tests/README.md](tests/README.it.md).

---

## Licenza, contributi, roadmap

**Licenza:** IAMClient4D è distribuito con la Apache License 2.0. Per i dettagli, vedere [LICENSE](LICENSE). Copyright (c) 2018-2026 Claudio Piffer. Le librerie incluse mantengono le rispettive licenze.

**Contributi:** issue e pull request sono benvenute. Nel segnalare un problema, indicare le versioni di Delphi, di Keycloak e della piattaforma, un esempio minimo riproducibile e gli eventuali log utili, privati di token e segreti. Chi propone una pull request è invitato a seguire lo stile di codice esistente, a documentare l'API pubblica con commenti `///` e ad aggiungere i test alla suite appropriata in `tests/`.

**Collaboratori:** Claudio Piffer (autore), con [Claude Code](https://claude.com/claude-code) di Anthropic come AI pair programmer a supporto di revisioni del codice e della sicurezza, test, esempi e documentazione.

**Roadmap:** le aree di sviluppo previste comprendono:

- Storage persistente della sessione.
- Evitare la decifratura sotto un lock esclusivo in `GetAccessToken`.
- Supporto per Device Authorization Grant, `private_key_jwt`, token introspection, issuer multipli, Token Exchange e DPoP.
- Una versione asincrona di `TIAM4DAuthorizedHTTPClient`.

**Ringraziamenti:** grazie ai progetti e alle librerie che contribuiscono a rendere possibile IAMClient4D: [Keycloak](https://www.keycloak.org/), [DMVCFramework](https://github.com/danieleteti/delphimvcframework) di Daniele Teti, [LockBox3](https://github.com/TurboPack/LockBox3), [TaurusTLS](https://github.com/TaurusTLS-Developers/TaurusTLS), [italia/spid-keycloak-provider](https://github.com/italia/spid-keycloak-provider) e [keycloak-cieid-provider](https://github.com/lscorcia/keycloak-cieid-provider).

**Supporto:** per segnalare un problema o porre una domanda sono disponibili [GitHub Issues](https://github.com/claudio-piffer/IAMClient4D/issues) e [GitHub Discussions](https://github.com/claudio-piffer/IAMClient4D/discussions); in alternativa si può [contattare l'autore](mailto:claudio.piffer@gmail.com).

> Questa documentazione è stata preparata con l'assistenza dell'AI (Claude Code) e verificata sul codice sorgente. Ogni blocco di codice Delphi compila con Delphi 13. Chi trova un errore è pregato di aprire una issue.
