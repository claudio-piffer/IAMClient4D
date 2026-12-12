# Keycloak per gli esempi (Docker)

<!-- Traduzione italiana di Docker/README.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](README.md) | **Italiano**

Un unico Keycloak locale per tutti gli esempi di IAMClient4D: il realm `iamclient4d` con tutti i client, le redirect URI e gli utenti di test che gli esempi si aspettano, le estensioni SPID e CIE ID e, su richiesta, un identity provider demo SPID, un simulatore CIE e un gateway HTTPS. Solo per lo sviluppo locale: HTTP in chiaro su `127.0.0.1`, modalità di sviluppo, utenti di test con password note.

I test di integrazione hanno un proprio Keycloak usa e getta (`tests/IdentityProvider/docker`, database in memoria, realm `iam4d-sample`) costruito dalla stessa immagine: vedere [tests/IdentityProvider](../tests/IdentityProvider/README.it.md).

## Prerequisiti

- **Docker** con Compose v2.17 o successivo (`docker compose version`): Docker Desktop su Windows e macOS, Docker Engine con il plugin compose su Linux. Su Windows Docker può girare anche dentro WSL (Docker Engine nella distribuzione predefinita, senza Docker Desktop): gli script `.cmd` usano `docker` dal PATH di Windows e altrimenti eseguono lo script `.sh` in WSL.
- Accesso a Internet la prima volta: vengono scaricate le immagini e costruita l'immagine di Keycloak (i jar SPID e CIE arrivano da GitHub e vengono verificati con il loro SHA-256).
- Porte libere su `127.0.0.1`: `18180` (Keycloak) e, con i profili, `18443`, `18444`, `24443`.

## Procedura

Da questa cartella (Linux/macOS: lo script `.sh` con lo stesso nome):

```bat
start.cmd                 & rem Keycloak + PostgreSQL; waits until Keycloak is ready
start.cmd brokering       & rem also the SPID demo identity provider and the CIE simulator
start.cmd brokering tls   & rem also the HTTPS gateway
stop.cmd                  & rem stop; data kept in the volume
delete-volumes.cmd        & rem stop and remove the data: the next start imports the realm again
logs.cmd [service]        & rem follow the logs: keycloak, db, spid-saml-check, cie-simulator, gateway
```

`start` si può rilanciare in qualsiasi momento: costruisce ciò che è cambiato, avvia ciò che manca e ferma i servizi di un profilo non indicato (ad esempio `start.cmd` dopo `start.cmd tls`). Al primo avvio:

1. `setup-secrets` genera tre password casuali in `secrets/` (admin di Keycloak, admin di PostgreSQL, utente PostgreSQL `keycloak`); un file già esistente viene mantenuto.
2. PostgreSQL crea il database e lo schema `keycloak` (`config/db/setup-schema.sh`).
3. Keycloak crea l'utente admin del realm master e importa `config/keycloak/realm/realm.json`. Il realm viene importato solo se non esiste: dopo una modifica a `realm.json`, eseguire `delete-volumes` e `start`.
4. Con `brokering`, i due container spid-saml-check registrano i metadati SP del realm e rendono attendibile il loro certificato di firma (vedere più avanti).

Con Docker dentro WSL, `start.cmd` apre una finestra ridotta a icona *IAMClient4D WSL keep-alive*: WSL ferma la sua VM quando non resta alcun processo WSL, e con essa i container. `stop.cmd` e `delete-volumes.cmd` la chiudono.

Le impostazioni facoltative vanno in `.env`, accanto a `docker-compose.yml`: copiare `.env.example` e togliere il commento alle impostazioni da modificare (porte, nome dell'utente admin, versioni, nome host del gateway). `.env` e `secrets/` non vengono inclusi nei commit.

## Porte e URL

| Servizio | URL | Profilo |
|---------|-----|---------|
| Keycloak | `http://localhost:18180/auth` (`KC_PORT`) | sempre |
| Realm degli esempi | `http://localhost:18180/auth/realms/iamclient4d` (l'issuer) | sempre |
| Console di amministrazione | `http://localhost:18180/auth/admin` | sempre |
| Identity provider demo SPID | `http://localhost:18443/demo` (`SPID_CHECK_PORT`) | `brokering` |
| Simulatore CIE | `http://localhost:18444/demo` (`CIE_CHECK_PORT`) | `brokering` |
| Gateway HTTPS | `https://localhost:24443/auth` (`DOMAIN_NAME`, `GATEWAY_PORT`) | `tls` |

Le porte di Keycloak e dei simulatori sono pubblicate solo su `127.0.0.1`. Il gateway è pubblicato su tutte le interfacce, per un telefono o un'altra macchina della LAN: impostare `DOMAIN_NAME` in `.env` con il nome host o l'indirizzo IP con cui questi dispositivi lo raggiungono.

Con `tls` Keycloak pubblica come proprio URL `https://DOMAIN_NAME:GATEWAY_PORT/auth`, quindi l'issuer diventa `https://DOMAIN_NAME:GATEWAY_PORT/auth/realms/iamclient4d`: puntare ogni esempio a quell'URL (DMVC: `IAM4D_ISSUER`, con `IAM4D_ALLOW_SELF_SIGNED=true`; VCL KeycloakClient: il base URL del form, con `ACCEPT_SELF_SIGNED_CERTIFICATE = True` in `IAMClient.MainForm.pas`). Per impostazione predefinita gli esempi rifiutano un certificato autofirmato. Al primo avvio il gateway genera un certificato autofirmato (`config/nginx/ssl/certs/`, EC P-256, valido 825 giorni, nomi `localhost`, `127.0.0.1` e `DOMAIN_NAME`) e ne stampa l'impronta SHA-256 nel proprio log.

## Realm `iamclient4d`

| Client | Tipo | Usato da |
|--------|------|---------|
| `iam4d-sample-app` | pubblico, authorization code con PKCE S256; redirect URI `http://localhost/oauth2callback` e `http://127.0.0.1/oauth2callback` (qualsiasi porta, RFC 8252) e `it.iam4d.identitybrokering:/oauth2callback`; scope `kc-admin-api` (audience dell'Admin REST API), audience `api-server` e claim `fiscal_code` (attributo utente `fiscalNumber`, impostato da SPID e CIE; ID token e UserInfo, non l'access token) | VCL KeycloakClient, VCL e FMX IdentityBrokering |
| `iam4d-sample-unigui` | pubblico, authorization code con PKCE; redirect URI `http://localhost:8077/?oauthcallback=keycloak` e `http://localhost:8077/*` | uniGUI KeycloakWebApp |
| `iam4d-sample-service` | confidenziale, solo client credentials, secret `iam4d-test-only-secret`; il suo service account ha `calculator-user`; audience `api-server` | VCL KeycloakClient (scheda Client Credentials); la calcolatrice DMVC rifiuta i suoi token (nessuna persona: `403`) |
| `calculator-web` | confidenziale, authorization code con PKCE S256, secret `calculator-web-test-only-secret`; redirect URI `http://localhost:8092/auth/callback`, post-logout redirect URI `http://localhost:8092/`; audience `api-server` | Client web della calcolatrice DMVC |
| `api-server` | confidenziale, nessun flusso: l'audience dei server DMVC, proprietario dei ruoli client `calculator-user` e `calculator-advanced` | Server DMVC |

| Utente | Password | Ruoli |
|------|----------|-------|
| `demo` | `demo` | `realm-admin` (amministrazione di identity provider e utenti dagli esempi) |
| `student` | `Student#2026` | `calculator-user` |
| `scientist` | `Scientist#2026` | `calculator-user`, `calculator-advanced` |

I client secret e le password qui sopra sono valori di esempio, pubblici insieme al repository: non vanno mai riutilizzati fuori da questo Keycloak locale. I token durano 5 minuti, le sessioni SSO 30 minuti di inattività e al massimo 10 ore. L'admin del realm master è `admin` (`IAM_ADMIN_USER`), con la password in `secrets/kc_admin_password.txt`.

## Esempi

| Esempio | Avvio | Cosa usa |
|--------|-------|--------------|
| [VCL KeycloakClient](../samples/VCL/KeycloakClient) | `start.cmd` | `iam4d-sample-app` (login sulla pagina di Keycloak o con l'alias di un identity provider), `iam4d-sample-service` (scheda Client Credentials), `demo` per la scheda di gestione degli utenti |
| [VCL IdentityBrokering](../samples/VCL/IdentityBrokering/README.it.md) | `start.cmd brokering` | `iam4d-sample-app`, `demo`; SPID `spid-test` (`ada` / `password123`), provider CIE creato dall'esempio (`marcopolo` / `password123`); altri provider salvati dall'esempio o con `identity-providers/*.ps1` |
| [FMX IdentityBrokering](../samples/FMX/IdentityBrokering/README.it.md) | `samples/FMX/IdentityBrokering/keycloak.cmd` (`start.cmd brokering`, poi `adb reverse` di 18180, 18443, 18444) | come la versione VCL, redirect URI `it.iam4d.identitybrokering:/oauth2callback` |
| [uniGUI KeycloakWebApp](../samples/uniGUI/KeycloakWebApp) | `start.cmd` (`brokering` per SPID e CIE sulla pagina di Keycloak) | `iam4d-sample-unigui` su `http://localhost:8077`, `demo` |
| Server di [DMVC ScientificCalculator](../samples/DMVC/ScientificCalculator/README.it.md) | `start.cmd` | issuer `http://localhost:18180/auth/realms/iamclient4d`, audience `api-server`, ruoli `calculator-user` / `calculator-advanced`; token di `student`, `scientist` |
| Client web di DMVC ScientificCalculator | `start.cmd` | `calculator-web` (`CALC_WEB_CLIENT_SECRET=calculator-web-test-only-secret`), `student`, `scientist` |
| DMVC SwaggerAPIVersioning | `start.cmd` | issuer e audience come i server della calcolatrice |

## SPID e CIE (profilo `brokering`)

L'immagine di Keycloak (`keycloak/Dockerfile`) aggiunge l'estensione SPID di [italia/spid-keycloak-provider](https://github.com/italia/spid-keycloak-provider) (tipo di provider `spid-saml`) e l'estensione CIE ID di [lscorcia/keycloak-cieid-provider](https://github.com/lscorcia/keycloak-cieid-provider) (`cieid-saml`). Sono compilate per una specifica minor di Keycloak: mantenere `KC_VERSION`, `SPID_VERSION` e `CIE_VERSION` sulla stessa minor e indicare `SPID_SHA256` e `CIE_SHA256` (GitHub li mostra accanto a ogni asset della release) quando si cambiano le versioni delle estensioni.

Il profilo avvia due container di [italia/spid-saml-check](https://github.com/italia/spid-saml-check) 2.2.5, la suite di test SPID di AgID (immagine `italia/spid-saml-check`, usata senza modifiche; la configurano all'avvio gli script in `spid-saml-check/`):

- **Identity provider demo SPID** (`spid-saml-check`, `http://localhost:18443/demo`). Al realm è collegato il provider SPID `spid-test`, con i mapper `fiscalNumber`, `email`, `name` e `familyName`; il profilo utente del realm dichiara `fiscalNumber`. Utenti: `http://localhost:18443/demo/users`, ad esempio `ada` / `password123`. All'avvio il container rende attendibile su `spid-test` il suo nuovo certificato di firma e registra i metadati SP SPID del realm; poi li registra di nuovo ogni volta che cambiano (ad esempio quando un esempio salva un provider SPID).
- **Simulatore CIE** (`cie-simulator`, `http://localhost:18444/demo`): lo stesso strumento rietichettato *Simulatore CIE* (solo testo), con i controlli sulle richieste del profilo SPID disattivati. Non è CIE ID e non controlla le regole CIE. Il realm non ha un provider CIE: lo creano gli esempi (*Local test (CIE simulator)*, metadati `http://cie-simulator:18444/demo/metadata.xml`, il nome che Keycloak raggiunge in Docker); pochi secondi dopo il simulatore ha registrato i suoi metadati SP. Utenti come sopra, livello 3, ad esempio `marcopolo` / `password123`; la pagina di login scade dopo 60 secondi. CIE ID non restituisce l'email: Keycloak la chiede al primo login.

Gli identity server SPID e CIE reali accettano solo service provider registrati presso AgID o il Ministero dell'Interno: con questo Keycloak la loro pagina di login si apre, ma il login non può andare a buon fine.

## Altri identity provider

`identity-providers/` contiene uno script PowerShell per provider: crea o aggiorna il provider nel realm `iamclient4d` tramite l'Admin REST API, con la stessa configurazione del builder di IAMClient4D, e stampa la redirect URI da registrare presso il provider, `http://localhost:18180/auth/realms/iamclient4d/broker/<alias>/endpoint`.

| Script | Provider (alias) | Variabili d'ambiente (oppure i parametri con lo stesso nome, oppure richieste a video) |
|--------|------------------|-------------------------------------------------|
| `entra.ps1` | Microsoft Entra ID (`entra`) | `ENTRA_TENANT`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET` |
| `microsoft.ps1` | account Microsoft personali (`microsoft`) | `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET` |
| `google.ps1` | Google (`google`) | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` |
| `facebook.ps1` | Facebook (`facebook`) | `FACEBOOK_APP_ID`, `FACEBOOK_APP_SECRET` |
| `github.ps1`, `gitlab.ps1`, `linkedin.ps1` | GitHub, GitLab.com, LinkedIn | `<PROVIDER>_CLIENT_ID`, `<PROVIDER>_CLIENT_SECRET` |
| `oauth2.ps1` | qualsiasi provider OAuth 2.0 | `OAUTH2_AUTHORIZATION_URL`, `OAUTH2_TOKEN_URL`, `OAUTH2_USERINFO_URL`, `OAUTH2_CLIENT_ID`, `OAUTH2_CLIENT_SECRET`; scope e claim come parametri |
| `oidc.ps1` | qualsiasi provider OpenID Connect (`oidc`) | `OIDC_DISCOVERY_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` |

```bat
powershell -ExecutionPolicy Bypass -File identity-providers\google.ps1 -ClientId <client-id>
```

Su Linux e macOS: `pwsh identity-providers/google.ps1 -ClientId <client-id>`. Gli script leggono la password dell'admin da `secrets/kc_admin_password.txt`; `-KeycloakUrl`, `-Realm`, `-AdminUser` e `-AdminPassword` li indirizzano a un altro Keycloak (ad esempio quello di test). Tenere i client secret reali fuori dal repository: passarli nell'ambiente o digitarli quando vengono richiesti. I provider restano nel database fino a `delete-volumes`.

## Ripristino

- `delete-volumes`: elimina il database; al `start` successivo il realm viene importato di nuovo (i provider e gli utenti creati dagli esempi spariscono). Le password in `secrets/` vengono mantenute e riutilizzate.
- Da zero: `delete-volumes`, poi eliminare `secrets/`, `.env` e i file in `config/nginx/ssl/certs/` (tranne `.gitkeep`).

## Risoluzione dei problemi

- **Porta già in uso** (`Bind for 127.0.0.1:18180 failed`): impostare `KC_PORT` (o `SPID_CHECK_PORT`, `CIE_CHECK_PORT`, `GATEWAY_PORT`) in `.env` e riavviare; poi cambiare il base URL anche negli esempi. `spid-test` prende la porta SPID quando il realm viene importato: dopo una modifica di `SPID_CHECK_PORT`, eseguire `delete-volumes`.
- **Keycloak non si avvia dopo l'eliminazione di `secrets/`** (`password authentication failed for user "keycloak"`): PostgreSQL conserva nel volume le password del suo primo avvio. Rimettere al loro posto i vecchi file, oppure eseguire `delete-volumes`. Allo stesso modo, la password dell'admin di Keycloak viene impostata solo al primo avvio: un nuovo `kc_admin_password.txt` non la cambia, e a quel punto i simulatori non riescono a configurare il realm.
- **Certificato del gateway**: viene creato per il `DOMAIN_NAME` del suo primo avvio. Dopo una modifica di `DOMAIN_NAME`, o alla scadenza, eliminare i file in `config/nginx/ssl/certs/` ed eseguire `start.cmd tls`. I browser avvisano della presenza di un certificato autofirmato: rendere attendibile `certificate.crt` sulla macchina di test, oppure accettare l'avviso.
- **I container si fermano da soli** (Docker dentro WSL): la VM di WSL si è fermata perché non restava alcun processo WSL. Tenere aperta la finestra *IAMClient4D WSL keep-alive* di `start.cmd`, o un terminale WSL, e rilanciare `start.cmd`.
- **Il login su `spid-test` fallisce presso l'identity provider demo** dopo il salvataggio di un provider SPID da un esempio: attendere qualche secondo, i metadati SP vengono registrati di nuovo; lo mostra `logs.cmd spid-saml-check`. Un `SQLITE_ERROR` in quel log all'avvio è innocuo.
- **`401` dall'Admin REST API** con un token di un altro client: da Keycloak 26.8.2 il token richiede l'audience del client scope `kc-admin-api`, che qui è uno scope predefinito solo di `iam4d-sample-app`.
