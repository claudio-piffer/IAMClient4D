# Calcolatrice scientifica (esempi DMVCFramework)

<!-- Traduzione italiana di samples/DMVC/ScientificCalculator/README.md, allineata al commit 2291ad7. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](README.md) | **Italiano**

Due server REST con la stessa API, una calcolatrice scientifica protetta da IAMClient4D e Keycloak, e un client web per entrambi:

| Progetto | Stile | Porta predefinita |
|---------|-------|--------------|
| `ControllersServer/CalculatorControllersServer.dproj` | Controller DMVC | 8090 |
| `MinimalAPIServer/CalculatorMinimalAPIServer.dproj` | Minimal API DMVC (gruppi di route, endpoint filter) | 8091 |
| `WebClient/CalculatorWebClient.dproj` | Applicazione web DMVC: viste TemplatePro, htmx, Bootstrap | 8092 |

Tutti e tre sono applicazioni console per RAD Studio 13, Win32 e Win64, compilate in `samples/bin/DMVC/<Platform>/<Config>`. I server si limitano a validare gli access token: al loro interno non avviene alcun login, è un client a ottenere il token da Keycloak e a inviarlo come `Authorization: Bearer <token>`. Il [client web](#client-web) è uno di questi client: esegue il login dell'utente e chiama i server.

## Architettura

La matematica, i casi d'uso e l'infrastruttura sono condivisi; tra i due server cambia solo il livello di presentazione.

```
Core/
  Domain/          math rules, the expression parser, domain errors; depends on nothing
  Application/     use cases (ICalculatorService), DTOs, ports (ICalculationHistory, IClock), TCaller
  Infrastructure/  in-memory history (50 calculations per user, lost on restart), system clock
Shared/            composition root and presentation helpers used by both servers
ControllersServer/Presentation/   controllers
MinimalAPIServer/Presentation/    route groups
```

Le dipendenze puntano verso l'interno: Domain <- Application <- Infrastructure / Presentation. I casi d'uso conoscono il chiamante solo come `TCaller` (subject e nome utente), mai il token o DMVC; la cronologia è indicizzata per subject del token, così ogni utente vede solo i propri calcoli.

`Shared` contiene:

- `Calculator.Presentation.Composition`: l'unica unit che conosce tutti i livelli. Registra `ICalculatorService` nel service container di DMVC (singleton, con cronologia e orologio iniettati) e configura ciò che i due engine condividono: mappatura degli errori, CORS, filtri JWT di IAMClient4D, documento OpenAPI e Swagger UI.
- `Calculator.Presentation.Settings`: la configurazione (più avanti) e la descrizione pubblica `GET /api/info`.
- `Calculator.Presentation.Security`: i nomi dei ruoli e il passaggio dall'utente di IAMClient4D (`AContext.IAMUser`: l'access token, oppure UserInfo quando nel token mancano username, nome o cognome) a `TCaller` e al profilo di `/api/me`.
- `Calculator.Presentation.Errors`: gli errori di dominio diventano `422` problem+json.
- `Calculator.Presentation.Requests`: il corpo delle statistiche, interpretato a mano (vedere le [note su DMVC](#note-su-dmvc-350)).
- `Calculator.Presentation.SwaggerUI`: pagina Swagger UI da una CDN con versione fissata, verificata con Subresource Integrity.

### Sicurezza nei due server

Entrambi usano i filtri DMVC di IAMClient4D (`IAMClient4D.DMVC.Filters`), con un unico authenticator che verifica issuer, audience, firma (tramite il JWKS del realm) e scadenza. Lo schema bearer viene aggiunto al documento OpenAPI da un filtro registrato prima di `OpenAPIHTTPFilter`.

- **Controller**: `AEngine.Use(IAM4DJWTBundle(Authenticator))` richiede un token valido su ogni action, tranne quelle delle classi `[IAM4DPublic]` (`TPublicController`). L'`OnBeforeAction` di ogni controller chiama `AContext.RequireAnyRole([...])`.
- **Minimal API**: un bundle sull'engine controllerebbe ogni route, anche quelle pubbliche, quindi il token viene controllato sui gruppi: il gruppo pubblico non ha filtri; ogni gruppo protetto ha gli endpoint filter `IAM4DJWTEndpointFilter(Authenticator)` (401 senza un token valido; un unico authenticator per tutti i gruppi, così la cache del JWKS è condivisa) e un filtro dei ruoli che chiama `RequireAnyRole` (403). `IAM4DSwaggerSecurityHTTPFilter()` aggiunge lo schema bearer al documento.

Token mancante o non valido: `401` con `WWW-Authenticate: Bearer realm="api-server"` (più `error="invalid_token"` quando è stato inviato un token). Token valido senza il ruolo: `403` problem+json con `WWW-Authenticate: Bearer ..., error="insufficient_scope"`.

## Client web

`WebClient/` è un'applicazione web renderizzata lato server che esegue il login dell'utente con Keycloak e chiama l'uno o l'altro server, scelto dalla barra di navigazione. È un **BFF** (backend for frontend): i token restano nel processo Delphi, il browser riceve solo un cookie di sessione opaco.

```
Browser --htmx--> CalculatorWebClient (8092) --Bearer--> Controllers (8090) or Minimal API (8091)
   |                     |
   +---- sign-in ---> Keycloak <--- code exchange, refresh, logout (IAMClient4D)
```

- **Login**: authorization code con PKCE (S256) per il client confidenziale `calculator-web`, tramite `TIAM4DClientConfigBuilder.ForAuthorizationCode(...).WithExternalCallback(...)`. `/login` manda il browser a Keycloak con un cookie `calcweb_login` di breve durata (lo `state`, percorso `/auth/callback`); `/auth/callback` lo controlla, scambia il codice con il client secret e crea una nuova sessione (nuovo id, nessuna session fixation).
- **Sessione**: uno store in memoria indicizzato dal cookie `calcweb_session` (HttpOnly, SameSite=Lax, Secure su https), 30 minuti di inattività. `GetAccessToken` di IAMClient4D rinnova l'access token quando scade; quando anche il refresh token non è più disponibile, la pagina rimanda l'utente al login. Il logout chiude la sessione Keycloak con un logout back-channel, poi manda il browser all'end session endpoint di Keycloak (`GenerateLogoutURL`, RP-Initiated Logout con `id_token_hint`, generato prima che `Logout` cancelli i token), che cancella i cookie di Keycloak e torna a `CALC_WEB_PUBLIC_URL/` (la post-logout redirect URI del client).
- **Pagine**: Home (`/api/info` di entrambi i server, le costanti pubbliche), Calculator, Keypad (una calcolatrice con tasti: `=` invia il display a `POST /api/expressions/evaluate`; i tasti di statistica ed equazioni accettano una lista come `2; 4; 7` e sono disabilitati senza `calculator-advanced`), Advanced (statistiche ed equazioni di secondo grado con grafici Chart.js), History, Profile (`/api/me` accanto ai claim del token). Ogni form è una richiesta htmx che restituisce un frammento HTML con la chiamata (metodo, percorso, codice di stato, tempo) e il risultato o il problem+json dell'API. Con `student` i form avanzati mostrano il `403` dell'API.
- **Sicurezza**: `CSRFHTTPFilter` (il token, un HMAC dell'id di sessione, viene inviato da htmx in `X-CSRF-Token`), una Content-Security-Policy senza `unsafe-inline` né `unsafe-eval` (tutto il comportamento della pagina è in `www/js/app.js`), `X-Frame-Options: DENY`, `Cache-Control: no-store` sulle pagine, solo percorsi locali accettati come pagina di destinazione dopo il login.
- **Lingue**: inglese e italiano. I testi sono in `i18n/en.json` e `i18n/it.json` (un oggetto per pagina o area, ad esempio `home.welcome`); `LanguageHTTPFilter` (`Calculator.Web.Texts`) sceglie la lingua di ogni richiesta (il selettore IT/EN nella barra di navigazione, memorizzato per un anno nel cookie `calcweb_lang`, altrimenti `Accept-Language`, altrimenti inglese) e inserisce il catalogo nei dati della vista come `t`, anche per la pagina di errore. I template scrivono `{{:t.home.welcome|replace,"{name}",display_name}}`; le chiavi che terminano con `_html` contengono markup e vengono scritte così come sono (`{{:t.x_html$}}`), con segnaposto riempiti solo da valori di questo server, mai da dati dell'utente. `app.js` legge i propri testi dal meta `app-texts` del layout e formatta le date nella lingua della pagina. I due file devono avere le stesse chiavi, altrimenti il client web non si avvia. I numeri mantengono il punto decimale in entrambe le lingue; i messaggi dell'API (problem+json, descrizioni delle costanti) restano come li inviano i server.
- **Librerie** (jsDelivr, con versione fissata e Subresource Integrity): Bootstrap 5.3.9, Bootstrap Icons 1.13.2, htmx 2.0.11, Chart.js 4.6.1. Font di sistema, niente Google Fonts.

```
WebClient/
  Infrastructure/  settings, session store (an IAMClient4D client per session), API client (view models)
  Presentation/    controllers, engine (filters, view engine), number parsing and formatting, texts
  templates/       TemplatePro views; the build copies them with www/ and i18n/ into CalculatorWeb/ next to the exe
  www/             app.css, app.js, theme.js, favicon (served on /static)
  i18n/            en.json, it.json: the texts of the pages
```

Avviare entrambi i server, poi il client web con `CALC_WEB_CLIENT_SECRET` impostato (vedere [Configurazione](#configurazione)), e aprire `http://localhost:8092`.

## Endpoint e ruoli

I ruoli sono ruoli client del client `api-server` (l'audience).

| Metodo e percorso | Ruolo | |
|-----------------|------|-|
| `GET /api/info` | nessuno | dove ottenere un token, ruoli controllati |
| `GET /api/constants` | nessuno | costanti matematiche |
| `GET /api/elementary/power?base=&exponent=` | `calculator-user` | |
| `GET /api/elementary/root?value=&degree=2` | `calculator-user` | anche radici dispari di numeri negativi |
| `GET /api/elementary/log?value=&base=10` | `calculator-user` | |
| `GET /api/elementary/factorial/{n}` | `calculator-user` | 0 <= n <= 170 |
| `GET /api/trigonometry/{fn}?value=&unit=deg` | `calculator-user` | `sin cos tan asin acos atan`, `unit` `deg` o `rad` |
| `POST /api/expressions/evaluate` | `calculator-user` | corpo `{"expression": "2 * sin(30) + sqrt(16)", "unit": "deg"}`: numeri con il punto decimale (`1.5E3`), `+ - * / ^`, parentesi, `!` postfisso, moltiplicazione implicita (`2pi`), costanti `pi e tau phi`, funzioni `sin cos tan asin acos atan sqrt cbrt ln log abs exp`; al massimo 256 caratteri, interpretata dal dominio (nessun eval) |
| `GET /api/number-theory/prime/{n}` | `calculator-user` | primalità e fattori, 2 <= n <= 10^12 |
| `GET /api/number-theory/combinatorics?n=&k=` | `calculator-user` | C(n,k) e P(n,k), n <= 1000 |
| `POST /api/statistics/describe` | `calculator-advanced` | corpo `{"values": [1, 2.5, 4], "sample": false}` |
| `POST /api/equations/quadratic` | `calculator-advanced` | corpo `{"a": 1, "b": -3, "c": 2}`, radici reali o complesse |
| `GET /api/me` | qualsiasi utente | l'utente e i ruoli visti dall'API |
| `GET /api/history` | qualsiasi utente | i propri ultimi calcoli, dal più recente |
| `DELETE /api/history` | qualsiasi utente | cancella la propria cronologia |

Ogni endpoint protetto legge il chiamante come persona (`Context.IAMUser`): un token che non appartiene a una persona, come un token client credentials, riceve `403` (UserInfo lo rifiuta: non ha lo scope `openid`).

Le risposte positive sono racchiuse in `{"data": ...}`:

```json
{"data":{"operation":"power","expression":"2^10","value":1024.0}}
```

Errori: `400` parametro o corpo mancante o malformato, `401`/`403` come sopra, `422` problem+json per un errore di dominio (`factorial: n must be between 0 and 170`, `a = 0` in un'equazione di secondo grado, statistiche vuote, funzione trigonometrica sconosciuta). I timestamp (`performedAt`, `expiresAt`) sono stringhe ISO 8601 in UTC, ad esempio `2026-11-14T10:37:50.000Z`.

Il documento OpenAPI 3 è su `/openapi.json`, Swagger UI su `/swagger` (`/` reindirizza lì).

## Keycloak

L'ambiente di esempio di [`Docker/`](../../../Docker/README.it.md) contiene tutto ciò che serve agli esempi, nel realm `iamclient4d`:

```bat
Docker\start.cmd      & rem Linux/macOS: Docker/start.sh; Keycloak on http://localhost:18180/auth
```

- ruoli client `calculator-user` e `calculator-advanced` di `api-server`, l'audience richiesta dai server;
- utenti `student` / `Student#2026` (`calculator-user`) e `scientist` / `Scientist#2026` (entrambi i ruoli);
- il client confidenziale `calculator-web` del client web: solo standard flow, PKCE S256, redirect URI `http://localhost:8092/auth/callback`, post-logout redirect URI `http://localhost:8092/`, secret `calculator-web-test-only-secret`;
- i token di `calculator-web` e di `iam4d-sample-app` riportano l'audience `api-server` (un audience mapper su ciascun client).

I client secret sono valori di esempio, pubblici insieme al repository: non vanno mai riutilizzati fuori da questo Keycloak locale. Per un client web su un altro host o su un'altra porta, modificare la redirect URI e la post-logout redirect URI di `calculator-web` in modo che corrispondano a `CALC_WEB_PUBLIC_URL`.

I tre programmi usano per impostazione predefinita questo Keycloak; al client web serve solo il suo secret, in un `.env` accanto agli eseguibili (vedere [Configurazione](#configurazione)):

```ini
CALC_WEB_CLIENT_SECRET=calculator-web-test-only-secret
```

## Configurazione

Variabili d'ambiente, oppure un file `.env` accanto all'eseguibile (dotEnv di DMVC). Il file prevale sull'ambiente.

| Variabile | Predefinito | |
|----------|---------|-|
| `IAM4D_ISSUER` | `http://localhost:18180/auth/realms/iamclient4d` (il Keycloak di `Docker/`) | URL del realm, l'`iss` dei token: con il profilo `tls` di `Docker/`, `https://<DOMAIN_NAME>:<GATEWAY_PORT>/auth/realms/iamclient4d` |
| `IAM4D_AUDIENCE` | `api-server` | `aud` richiesto, e il client di cui si controllano i ruoli |
| `IAM4D_ALLOW_SELF_SIGNED` | `false` | `true` accetta il certificato autofirmato del gateway di `Docker/` (profilo `tls`): qualsiasi certificato entro le sue date, senza controllare nome host e catena. Solo per quel gateway di test, mai in produzione |
| `CALC_CORS_ORIGINS` | `*` | origini CORS ammesse, separate da virgola |
| `CALC_CONTROLLERS_PORT` | `8090` | porta del server a controller |
| `CALC_MINIMAL_PORT` | `8091` | porta del server Minimal API |

Il client web legge anche `IAM4D_ISSUER`, `IAM4D_AUDIENCE` e `IAM4D_ALLOW_SELF_SIGNED` (Keycloak, e il client di cui mostra i ruoli), e inoltre:

| Variabile | Predefinito | |
|----------|---------|-|
| `CALC_WEB_CLIENT_SECRET` | nessuno, obbligatorio | secret di `calculator-web` |
| `CALC_WEB_CLIENT_ID` | `calculator-web` | client confidenziale del client web |
| `CALC_WEB_PORT` | `8092` | porta del client web |
| `CALC_WEB_PUBLIC_URL` | `http://localhost:<CALC_WEB_PORT>` | URL usato dal browser; `<url>/auth/callback` è la redirect URI. Con `https` i cookie sono `Secure` e viene inviato HSTS |
| `CALC_CONTROLLERS_URL` | `http://localhost:8090` | il server a controller |
| `CALC_MINIMAL_URL` | `http://localhost:8091` | il server Minimal API |
| `CALC_WEB_SESSION_IDLE_MINUTES` | `30` | tempo di inattività prima che una sessione termini |
| `CALC_WEB_ROOT` | `CalculatorWeb` accanto all'exe | cartella con `templates`, `www` e `i18n` |

Esempio di `.env` in `samples/bin/DMVC/Win64/Debug` (un solo file per i tre programmi), con il profilo `tls` di `Docker/`:

```ini
IAM4D_ISSUER=https://192.168.1.100:24443/auth/realms/iamclient4d
IAM4D_ALLOW_SELF_SIGNED=true
CALC_CORS_ORIGINS=http://localhost:5173
CALC_WEB_CLIENT_SECRET=calculator-web-test-only-secret
```

L'issuer deve essere l'URL che i client usano per raggiungere Keycloak: Keycloak lo scrive in `iss`, e un token ottenuto tramite un altro nome host o un'altra porta viene rifiutato.

## Ottenere un token e usare Swagger UI

**Utenti** `student` e `scientist`: il modo più semplice è il [client web](#client-web), la cui pagina Profile mostra i claim del token. Altrimenti si può eseguire il login da un client IAMClient4D, ad esempio `samples/VCL/KeycloakClient`, configurato per impostazione predefinita su questo Keycloak (base URL `http://localhost:18180/auth`, realm `iamclient4d`, client pubblico `iam4d-sample-app`, authorization code con PKCE): dopo il login mostra l'access token.

**Swagger UI**: aprire `http://localhost:8090/swagger` (o 8091), *Authorize*, incollare l'access token senza il prefisso `Bearer ` (lo schema è HTTP bearer, lo aggiunge Swagger UI), poi *Try it out*. Nel realm i token durano 5 minuti: incollarne uno nuovo quando le chiamate iniziano a rispondere `401`.

## Note su DMVC 3.5.0

Gli esempi aggirano alcuni problemi di DMVCFramework 3.5.0 (trovati nella 3.5.0-silicon-rc10 e ancora presenti nella release):

- **`TArray<Double>` da interi JSON**: il binder del corpo costruisce un array di interi per `[1, 2, 3]` (typecast non valido) e rifiuta `[1, 2.5]` ("types in the array must be homogeneous"). `POST /api/statistics/describe` interpreta il proprio corpo a mano (`Calculator.Presentation.Requests`); un input malformato produce un `400`.
- **Leak nel binding dei record delle Minimal API**: un record di query associato da `MapGet<TRecord, ...>` provoca, a ogni richiesta, il leak di una stringa per ogni campo gestito. I record di query non hanno campi stringa; `unit` dell'endpoint di trigonometria viene letto dalla richiesta nell'handler.
- **Parametro di query obbligatorio mancante in un controller**: `[MVCFromQueryString]` senza un valore predefinito solleva una `EMVCException` senza codice di stato (`500`). `Calculator.Presentation.Errors` la riconosce dal messaggio e risponde `400` problem+json indicando il parametro. Anche il server Minimal API risponde `400`, ma il dettaglio non indica il parametro ("Invalid Float value for param [<value>]").
- **Formato degli errori dei controller**: DMVC scrive un proprio JSON per gli errori di un controller; `Calculator.Presentation.Errors` scrive i `400` e i `403` come problem+json, come le Minimal API.
- **Timestamp di `Ok(obj)`**: il serializer in streaming scrive un `TDateTime` come ora locale con l'offset locale e ignora `gLocalTimeStampAsUTC`, quindi un valore UTC risulta sfasato di una o più ore. I DTO riportano i timestamp come stringhe ISO 8601 in UTC (`DateToISO8601(..., True)`), il che evita anche l'ora locale ambigua alla fine dell'ora legale.
- Il binder del corpo delle Minimal API usa una propria istanza del serializer: i serializer di tipo registrati sull'engine non si applicano ai corpi delle Minimal API.
- **Cookie senza `Expires`**: un `TCookie` lasciato con `Expires = 0` esce come `Expires=Thu, 28-Dec-1899 ...` anche con Indy Direct, e il browser lo scarta subito. Il client web imposta sempre una data: il timeout del login per `calcweb_login`, una data lontana per `calcweb_session` (è lo store a decidere quando una sessione termina).

Il client web imposta `attributesToSettle` di htmx a `["class","width","height"]`: per impostazione predefinita htmx copia l'attributo `style` con `setAttribute` quando esegue il settle di un elemento, e la Content-Security-Policy lo blocca.
