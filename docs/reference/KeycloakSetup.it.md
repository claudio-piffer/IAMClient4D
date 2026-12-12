# Configurazione di Keycloak

<!-- Traduzione italiana di docs/reference/KeycloakSetup.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](KeycloakSetup.md) | **Italiano**

Questa guida spiega come configurare una propria istanza di Keycloak da usare con IAMClient4D: la configurazione del realm, le impostazioni dei client per i diversi scenari applicativi e la creazione di utenti e ruoli.

Per provare la libreria prima di configurare una propria istanza, conviene partire dall'ambiente di esempio in [`Docker/`](../../Docker/README.it.md). Il suo realm `iamclient4d` contiene già i client e gli utenti descritti in questa guida, con due eccezioni:

- Un client per il password grant (`ForPassword`): nessuno dei client di esempio ha *Direct access grants* abilitato.
- Un service account per l'[Admin REST API](#client-per-ladmin-rest-api): `iam4d-sample-service` non ha ruoli di `realm-management`. L'esempio chiama invece l'Admin API come utente `demo`, autenticato tramite `iam4d-sample-app`.

Entrambi si possono configurare come descritto nelle sezioni corrispondenti più avanti. Come riferimento funzionante è disponibile anche la configurazione esportata del realm (`Docker/config/keycloak/realm/realm.json`).

La configurazione è stata testata con Keycloak 25.0, 26.7 e 26.8. Le istruzioni usano le etichette della console di amministrazione di Keycloak 26.

## Indice

- [Amministratore](#amministratore)
- [Realm](#realm)
- [Client](#client)
- [Audience e ruoli dell'API](#audience-e-ruoli-dellapi)
- [Utenti e ruoli](#utenti-e-ruoli)
- [Verificare la configurazione](#verificare-la-configurazione)

## Amministratore

Al primo avvio Keycloak 26 crea un amministratore temporaneo con `KC_BOOTSTRAP_ADMIN_USERNAME` e `KC_BOOTSTRAP_ADMIN_PASSWORD`. La console di amministrazione mostra un avviso finché non viene creato un account di amministratore permanente.

1. Nel realm `master`, andare in *Users* > *Add user*. Inserire username e indirizzo email, abilitare *Email verified* e fare clic su *Create*.
2. Andare in *Credentials* > *Set password* e impostare una password con *Temporary* disabilitato.
3. Andare in *Role mapping* > *Assign role* > *Realm roles* e assegnare il ruolo `admin`.
4. Uscire e rientrare con il nuovo account di amministratore. Fatto questo, eliminare o disabilitare l'amministratore temporaneo.

## Realm

Selezionare *Create realm* e inserire un nome, per esempio `myrealm`. L'URL dell'issuer di questo realm è `<base URL>/realms/myrealm`. Se Keycloak è configurato con un percorso relativo, il percorso va incluso nel base URL. È il caso dell'ambiente di esempio, che usa `/auth`: il base URL è quindi `http://localhost:18180/auth`.

Nella configurazione del builder di IAMClient4D, il base URL e il nome del realm si passano separatamente, non come URL completo dell'issuer.

Quando si accede a Keycloak attraverso la rete, usare HTTPS. Per impostazione predefinita la libreria rifiuta gli URL `http://` che puntano a host diversi dal loopback. L'HTTP in chiaro si può consentire esplicitamente con `WithAllowInsecureHTTP`, ma questa opzione è pensata solo per gli ambienti di test. La libreria rifiuta anche qualsiasi endpoint `http` pubblicato nel documento di discovery di un realm `https`.

## Client

Andare in *Clients* > *Create client* e selezionare *OpenID Connect* come tipo di client. Creare un client distinto per ogni tipo di applicazione, con le impostazioni seguenti:

| Applicazione | Client authentication | Authentication flow | Redirect URI | Builder |
|---|---|---|---|---|
| Applicazione desktop (server di callback locale) | off (pubblico) | Standard flow | `http://localhost/oauth2callback`, `http://127.0.0.1/oauth2callback` | `ForAuthorizationCode` |
| Applicazione mobile (schema URI a uso privato) | off (pubblico) | Standard flow | `com.example.app:/oauth2callback` | `ForAuthorizationCode` + `WithAppRedirect` |
| Applicazione web lato server | on (confidenziale) | Standard flow | `https://app.example.com/auth/callback` | `ForAuthorizationCode` con un client secret + `WithExternalCallback` |
| Da servizio a servizio | on (confidenziale) | Service accounts roles | nessuno | `ForClientCredentials` |
| Username e password | off oppure on | Direct access grants | nessuno | `ForPassword` |

Per ogni client che usa lo Standard flow, andare in *Advanced* > *Advanced settings* e impostare *Proof Key for Code Exchange Code Challenge Method* a `S256`. IAMClient4D usa sempre PKCE con S256; imporre questo requisito anche in Keycloak fa sì che i client che non lo usano vengano rifiutati.

Altre note di configurazione:

- **Redirect URI sul loopback.** Il server di callback locale resta in ascolto sul percorso `/oauth2callback`, su una porta scelta dal sistema operativo. Keycloak ignora la porta nel confronto dei redirect URI di loopback (RFC 8252, sezione 7.3), quindi l'URI va registrato senza porta. Con `WithLoopbackRedirectHost(lrhLoopbackIP)` si sceglie `127.0.0.1` al posto di `localhost`. Se il server richiede che corrisponda anche la porta, configurare una porta fissa con `WithCallbackPort`.
- **Redirect URI dopo il logout.** Se un'applicazione web reindirizza il browser all'URL restituito da `GenerateLogoutURL(APostLogoutRedirectURI)`, il redirect URI post-logout va registrato in *Valid post logout redirect URIs*. Il valore `+` riusa i redirect URI configurati.
- **Direct access grants.** Abilitarli solo su un client dedicato. Il password grant non può autenticare tramite un identity provider in brokering, completare l'autenticazione a più fattori (MFA) né gestire le required action.
- **Access token `at+jwt`.** Abilitare *Advanced* > *Use "at+jwt" as access token header type* (attributo `access.token.header.type.rfc9068`) perché Keycloak emetta access token RFC 9068. I filtri DMVC accettano questo tipo di token per impostazione predefinita. Se si usa direttamente `TIAM4DJWTValidator`, configurarlo con `SetAllowedHeaderTypes(['JWT', 'at+jwt'])` (vedere [Security.md](Security.it.md)).
- **Token offline.** Richiedere lo scope `offline_access` con `WithScopes`. L'utente deve avere anche il ruolo di realm `offline_access`, che nei realm appena creati è un ruolo predefinito. Sia `RevokeTokens` sia `Logout` chiudono la sessione offline.

### Client per l'Admin REST API

Le applicazioni che gestiscono utenti, ruoli o identity provider (vedere [AdminAPI.md](AdminAPI.it.md) e [IdentityBrokering.md](IdentityBrokering.it.md)) autenticano le richieste all'Admin REST API con un access token ottenuto in uno di due modi:

- **Service account:** abilitare *Service accounts roles* sul client e assegnare al service account i ruoli client di `realm-management` necessari: `view-users` / `query-users` per le operazioni di lettura, `manage-users` per la gestione degli utenti, `manage-identity-providers` per la gestione degli identity provider, oppure `realm-admin` per l'accesso amministrativo completo.
- **Utente autenticato:** assegnare gli stessi ruoli amministrativi all'account dell'utente, poi accedere tramite un client.

Con Keycloak 26.8.2 o successivo, l'access token deve contenere anche l'audience fornita dal client scope `kc-admin-api`. Per impostazione predefinita questo scope è assegnato solo ad `admin-cli` e `security-admin-console`.

Per aggiungerlo al proprio client, andare in *Clients*, selezionare il client e aprire *Client scopes* > *Add client scope*. Selezionare `kc-admin-api` e aggiungerlo come scope *Default*. Senza questa audience, ogni richiesta all'Admin API restituisce HTTP 401.

## Audience e ruoli dell'API

Quando una REST API valida gli access token con i filtri DMVC (vedere [DMVC.md](DMVC.it.md)) o con `TIAM4DJWTValidator`, viene controllata l'audience del token. L'API va rappresentata con un client Keycloak a sé, per esempio `api-server`, senza alcun flusso di autenticazione abilitato. I ruoli richiesti dall'API, come `calculator-user` e `calculator-advanced`, si definiscono su quel client.

Ogni client che chiama l'API deve includere il client ID dell'API nell'audience dei propri access token. Per configurarlo, andare in *Clients*, selezionare il client chiamante e aprire *Client scopes* > lo scope dedicato > *Configure a new mapper* > *Audience*. Impostare *Included Client Audience* a `api-server` e abilitare *Add to access token*.

L'access token risultante contiene `api-server` nel claim `aud` e, in `resource_access`, i ruoli client dell'utente per `api-server`.

## Utenti e ruoli

Per creare un utente, andare in *Users* > *Add user*, poi aprire *Credentials* > *Set password*. Per un utente di test lasciare *Temporary* disabilitato: se l'opzione è abilitata, Keycloak chiede all'utente di cambiare la password al primo login. Con il password grant questo caso viene segnalato con `EIAM4DAccountNotFullySetUpException`.

Per assegnare all'utente i ruoli client dell'API, andare in *Role mapping* > *Assign role* > *Client roles*.

Il realm di esempio comprende tre utenti: `demo` con `realm-admin`, `student` con `calculator-user` e `scientist` con `calculator-user` e `calculator-advanced`. Le loro password sono documentate in [`Docker/README.md`](../../Docker/README.it.md).

## Verificare la configurazione

Per verificare che realm e client siano configurati correttamente, provare il seguente esempio di login desktop, che usa il client pubblico descritto nella prima riga della tabella di configurazione dei client:

<!-- snippet ver=3.0 kind=body ctx=client,ui uses=IAMClient4D.User -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('https://keycloak.example.com', 'myrealm', 'my-desktop-app')
  .Build;
LClient.StartAuthorizationFlowAsync
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      var LUser := LClient.GetUser; // caricato dal login, nessuna chiamata di rete
      if Assigned(LUser) then
        ShowMessage('Signed in as ' + LUser.Username.ValueOrDefault(LUser.Sub));
    end)
  .OnError(
    procedure(const E: Exception)
    begin
      ShowMessage(E.ClassName + ': ' + E.Message);
    end)
  .Run;
```

Il browser apre la pagina di login di Keycloak. Quando l'utente ha effettuato l'accesso, IAMClient4D valida la callback e l'ID token e la promise si completa. In caso di errore, consultare [Core.md](Core.it.md) per i dettagli sulle eccezioni oppure la sezione sulla risoluzione dei problemi in [`Docker/README.md`](../../Docker/README.it.md).
