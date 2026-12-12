# Identity brokering (esempio VCL)

<!-- Traduzione italiana di samples/VCL/IdentityBrokering/README.md, allineata al commit 2291ad7. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](README.md) | **Italiano**

Demo VCL dell'identity brokering di IAMClient4D: login diretto con Microsoft Entra ID, un account Microsoft personale, Google, Facebook, SPID o CIE ID attraverso Keycloak (`kc_idp_hint`), e gli identity provider configurati dall'applicazione tramite l'Admin REST API di Keycloak. Win32 e Win64, RAD Studio 13.

## Keycloak

```bat
Docker\start.cmd brokering   & rem Keycloak 26.8.2 + SPID/CIE extensions, http://localhost:18180/auth
Docker\stop.cmd              & rem stop; the providers created from the sample stay until delete-volumes.cmd
```

L'ambiente di esempio di [`Docker/`](../../../Docker/README.it.md) (Linux/macOS: `start.sh`, `stop.sh`), con l'identity provider demo SPID e il simulatore CIE (profilo `brokering`). I valori predefiniti dell'esempio corrispondono al suo realm: base URL `http://localhost:18180/auth`, realm `iamclient4d`, client `iam4d-sample-app` (pubblico, PKCE, callback locale su qualsiasi porta di loopback: redirect URI `http://localhost/oauth2callback` e `http://127.0.0.1/oauth2callback`, porta ignorata come previsto dalla RFC 8252, e `it.iam4d.identitybrokering:/oauth2callback` per la [versione mobile](../../FMX/IdentityBrokering/README.it.md)), utente `demo` / `demo` con `realm-admin`.

## Scheda "Login"

| Pulsante | `kc_idp_hint` |
|--------|---------------|
| Sign in with Entra ID | `entra` (account aziendali e degli istituti di istruzione) |
| Microsoft account | `microsoft` (account Microsoft personali) |
| Sign in with Google | `google` |
| Sign in with Facebook | `facebook` |
| Sign in with SPID | `spid-<name>` dell'identity provider SPID scelto nel menu (registro AgID e provider SPID del realm; con il segno di spunta quelli presenti nel realm); *Other alias...*, sempre presente (anche quando il registro AgID non è leggibile), propone `spid-test` |
| Sign in with CIE | `cie` |
| Keycloak login page | nessuno: pagina di login di Keycloak |

`StartAuthorizationFlowAsync(Alias)` apre il browser e attende la callback. Dopo il login l'esempio mostra user info e access token (claim decodificati per la visualizzazione, non verificati); **Sign out** esegue il logout. **Cancel login** termina un login ancora in attesa del browser; chiudendo il form il login viene annullato e il form si chiude quando tutte le operazioni in corso sono terminate.

## Scheda "IdP administration"

Usa la sessione della scheda "Login": accedere prima dalla pagina di Keycloak come `demo` / `demo` (servono i ruoli realm-management `view-identity-providers` e `manage-identity-providers`). La scheda compare dopo il login solo quando l'access token ha `view-identity-providers` o `manage-identity-providers` in `resource_access.realm-management` (li inserisce anche `realm-admin`); per mostrare la scheda il token viene letto, non verificato: è l'Admin REST API a controllare il permesso a ogni chiamata. Tutte le chiamate sono asincrone (`IIAM4DIdentityProviderManagerAsync`).

- **Realm identity providers**: elenco ed eliminazione.
- **Microsoft Entra ID**: tenant, application (client) ID e secret (`TIAM4DEntraIdPBuilder`); un secret vuoto su un provider esistente mantiene quello memorizzato, purché tenant e client ID non cambino (Keycloak 26.8.1+ richiede di nuovo il secret quando cambiano il token URL o il client ID). *Prompt* (`WithPrompt`) viene inviato a Entra ID a ogni login: se non è impostato, una sessione Entra ID ancora aperta nel browser esegue di nuovo l'accesso senza chiedere nulla, anche dopo **Sign out** (back-channel, chiude solo la sessione Keycloak); `select_account` mostra la scelta dell'account, `login` chiede le credenziali. Il form non viene caricato da Keycloak: salvando con *Not set* si rimuove il prompt memorizzato.
- **Google**: client ID e secret di un client OAuth di tipo *Web application* (`TIAM4DGoogleIdPBuilder`: PKCE), hosted domain facoltativi (Google Workspace, separati da virgola; `*` qualsiasi account Workspace, nessun account personale) e *Trust email*.
- **Facebook**: app ID e secret di un'app Meta con Facebook Login (`TIAM4DFacebookIdPBuilder`); trust email resta disattivato, perché Meta non dichiara che l'email sia verificata.
- **Generic OIDC**: URL di discovery (lo importa Keycloak: deve essere raggiungibile da Keycloak), alias (predefinito `oidc`), client ID e secret di un client confidenziale presso il provider (`TIAM4DOidcIdPBuilder`: PKCE, firma e issuer controllati). Nessun pulsante di login: accedere dalla pagina di login di Keycloak (pulsante del provider), oppure con l'alias nel campo *Identity provider* di `samples/VCL/KeycloakClient`.
- **Other providers**: tipo di provider *Microsoft account* (`TIAM4DMicrosoftIdPBuilder`, tenant predefinito `consumers`; trust email solo con un directory ID), *LinkedIn* (`TIAM4DLinkedInIdPBuilder`), *GitHub* (`TIAM4DGitHubIdPBuilder`, URL web e API di GitHub Enterprise facoltativi; trust email disabilitato), *GitLab.com* (`TIAM4DGitLabIdPBuilder`) o *Any OAuth 2.0 provider* (`TIAM4DOAuth2IdPBuilder`: URL di authorization, token e user info, scope, campi del profilo `id,login,email`); alias (predefinito per tipo, segue il tipo finché non viene modificato), client ID e secret, hide on login, trust email. Nessun pulsante di login tranne *Microsoft account*: accedere dalla pagina di login di Keycloak o con l'alias come `kc_idp_hint`.
- **SPID**: **Load AgID registry** legge `IAM4D_SPID_REGISTRY_URL`; scelto l'identity provider, Keycloak ne importa i metadati (`ImportConfig` dalla voce del registro) e l'esempio lo salva come `spid-<second-level domain of the entity ID>`, ad esempio `https://posteid.poste.it` diventa `spid-poste` (`TIAM4DSpidIdPBuilder`). Poi aggiunge i mapper di attributo mancanti `fiscalNumber`, `email`, `name` e `familyName`: gli identity provider SPID inviano solo gli attributi richiesti nei metadati SP, che Keycloak ricava dai mapper, e `fiscalNumber` è il principal. La prima voce, *SPID test (spid-saml-check)*, è presente anche senza il registro: salva `spid-test` dall'identity provider demo dell'ambiente di esempio (URL dei metadati modificabile per un altro `SPID_CHECK_PORT`), così `spid-test` si può eliminare e ricreare.
- **CIE ID**: identity server di produzione o di preproduzione, metadati importati da `TIAM4DCieIdPBuilder.MetadataURL`; *Local test (CIE simulator)*, il predefinito: il simulatore CIE dell'ambiente di esempio, metadati importati dall'URL modificabile (predefinito `http://cie-simulator:18444/demo/metadata.xml`, il nome che Keycloak raggiunge in Docker) senza `WithEnvironment`. Poi i mapper di attributo mancanti `fiscalNumber`, `name` e `familyName` (`TIAM4DCieIdPBuilder.AttributeMapper`).
- **Service provider (SPID and CIE)**: organizzazione, contatti (pubblica amministrazione: codice IPA; privati: partita IVA o codice fiscale) e nome del servizio (`WithAttributeConsumingService`, `ServiceName` obbligatorio dei metadati SP).
- **URLs to register with the provider**: redirect URI del broker `{issuer}/broker/{alias}/endpoint` (Entra ID: redirect URI di tipo Web; Google: authorized redirect URI; Facebook: valid OAuth redirect URI; OIDC generico: redirect URI del client; account Microsoft: redirect URI di tipo Web; GitHub: authorization callback URL) e metadati SP `.../spid-sp-metadata` (AgID) e `.../cieid-sp-metadata` (CIE).

## Prova passo per passo

1. `Docker\start.cmd brokering`, poi avviare l'esempio.
2. **Keycloak login page**: accedere come `demo` / `demo`.
3. **IdP administration**: salvare Entra ID (app registration con redirect URI `http://localhost:18180/auth/realms/iamclient4d/broker/entra/endpoint`, oppure con `Docker\identity-providers\entra.ps1`), Google e Facebook (redirect URI `.../broker/google/endpoint` e `.../broker/facebook/endpoint`; Google e Facebook accettano `http` per `localhost`, Facebook finché l'app è in modalità sviluppo), uno o più identity provider SPID, CIE ID.
4. **Sign out**, poi **Sign in with Entra ID**, **Microsoft account**, **Google**, **Facebook**, **SPID** o **CIE**: il browser apre direttamente la pagina del provider.

Gli identity server SPID e CIE accettano solo service provider i cui metadati sono registrati presso AgID o il Ministero dell'Interno: con il Keycloak locale il browser raggiunge la loro pagina con una richiesta firmata, ma il login non può andare a buon fine. L'ambiente di esempio offre sostituti locali per entrambi, descritti di seguito.

### Login SPID completo su questa macchina

Il realm include il provider SPID `spid-test`, collegato all'identity provider demo di spid-saml-check (vedere [Docker/](../../../Docker/README.it.md#spid-e-cie-profilo-brokering)):

1. **Sign in with SPID**, *Other alias...*, `spid-test`: la voce è nel menu anche senza il registro AgID (offline).
2. Il browser apre `http://localhost:18443/demo`: accedere come `ada` / `password123` e confermare gli attributi.
3. L'esempio mostra user info e token dell'utente ottenuto tramite broker (username: il codice fiscale, presente anche nell'attributo utente `fiscalNumber`).

### Login CIE completo su questa macchina (simulatore CIE)

L'ambiente di esempio include un simulatore CIE, un secondo spid-saml-check rietichettato *Simulatore CIE*; il provider CIE viene creato dall'esempio (vedere [Docker/](../../../Docker/README.it.md#spid-e-cie-profilo-brokering)):

1. **Keycloak login page** come `demo` / `demo`; **IdP administration**, *CIE ID*: ambiente *Local test (CIE simulator)* (il predefinito), alias `cie`, **Import metadata and save**.
2. Dopo qualche secondo (il simulatore registra i nuovi metadati SP CIE): **Sign out**, poi **Sign in with CIE**.
3. Il browser apre `http://localhost:18444/demo`: accedere come `marcopolo` / `password123` (livello 3, come CIE ID) entro 60 secondi e confermare gli attributi.
4. Al primo login Keycloak chiede l'email (CIE ID non la restituisce); l'esempio mostra user info e token dell'utente ottenuto tramite broker (username: il codice fiscale).
