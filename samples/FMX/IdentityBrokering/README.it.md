# Identity brokering (esempio FMX, Android e iOS)

<!-- Traduzione italiana di samples/FMX/IdentityBrokering/README.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](README.md) | **Italiano**

Demo FMX dell'identity brokering di IAMClient4D per il telefono: login diretto con Microsoft Entra ID, un account Microsoft personale, Google, Facebook, SPID o CIE ID attraverso Keycloak (`kc_idp_hint`), e gli identity provider configurati dall'applicazione tramite l'Admin REST API di Keycloak. È la versione mobile di [samples/VCL/IdentityBrokering](../../VCL/IdentityBrokering/README.it.md): stesse funzioni, stessi valori predefiniti, stesso Keycloak di test. Per Android64 si esegue la build completa (Android a 32 bit non è una piattaforma del progetto), per iOS, dispositivo e simulatore, solo la compilazione (qui non c'è un Mac); Win32 e Win64 lo eseguono con il server di loopback, comodo durante lo sviluppo. RAD Studio 13.

Il login non usa un server di loopback sul telefono: Keycloak reindirizza il browser a `it.iam4d.identitybrokering:/oauth2callback`, una URI con uno schema URI a uso privato (RFC 8252 7.1) che il sistema operativo restituisce all'app.

## Schermate

- **Sign in**: riquadri Keycloak, Entra ID (account aziendale o dell'istituto di istruzione), Microsoft (account personale), Google, Facebook, SPID e CIE; la scheda *Connection* (toccarla per modificare base URL, realm e client; mostra la redirect URI della piattaforma); i pulsanti della sessione (user info, token, logout); una finestra di output. Mentre un login attende il browser compare un pulsante **Cancel**.
- **Providers** (amministrazione degli IdP; richiede la sessione della prima pagina; la barra e la pagina compaiono solo quando l'access token ha il ruolo realm-management `view-identity-providers` o `manage-identity-providers`): *Providers* (elenco, aggiornamento, eliminazione, URL da registrare), *Entra ID* (con il *Prompt* inviato a Entra ID: `select_account` o `login`, così che dopo Sign out una sessione Entra ID ancora aperta nel browser non esegua di nuovo l'accesso senza chiedere nulla), *Google*, *Facebook*, *Generic OIDC* (URL di discovery, alias, client e secret; nessun riquadro di login: si accede dalla pagina di Keycloak), *Other providers* (tipo di provider: account Microsoft, LinkedIn, GitHub, GitLab.com o qualsiasi provider OAuth 2.0; alias, client, secret e i campi del tipo: tenant per Microsoft, URL di Enterprise per GitHub, endpoint, scope e campi del profilo per OAuth 2.0; hide on login, trust email, non per GitHub; solo l'account Microsoft ha un riquadro di login, gli altri accedono dalla pagina di Keycloak o con l'alias come `kc_idp_hint`), *SPID* (registro AgID; la prima voce, *SPID test (spid-saml-check)*, salva `spid-test` dall'identity provider demo dello stack di test, anche senza il registro), *CIE ID* (l'ambiente predefinito è *Local test (CIE simulator)*), *Service provider* e *Log*.
- Il riquadro SPID apre un pannello inferiore con gli identity provider del registro AgID e del realm (con il segno di spunta quelli presenti nel realm); *Other alias...* propone `spid-test` ed è presente anche senza il registro.
- Nella pagina *Providers* i campi di scelta (prompt di Entra ID, identity provider e livello SPID, ambiente e livello CIE, tipo di service provider, tipo degli altri provider) aprono lo stesso tipo di pannello inferiore al posto dell'elenco della piattaforma: una riga per scelta con una breve descrizione, quella corrente con il segno di spunta.

## Keycloak e dispositivo

```bat
Docker\start.cmd brokering     & rem Keycloak 26.8.2 + SPID/CIE extensions, http://localhost:18180/auth
```

L'ambiente di esempio di [`Docker/`](../../../Docker/README.it.md), con l'identity provider demo SPID e il simulatore CIE (profilo `brokering`). I valori predefiniti dell'esempio corrispondono al suo realm `iamclient4d` (client `iam4d-sample-app`, utente `demo` / `demo` con `realm-admin`), il cui client accetta `it.iam4d.identitybrokering:/oauth2callback`. Su un telefono `localhost` è il telefono stesso: inoltrare le porte dell'ambiente tramite USB (debug USB attivo, `adb devices` elenca il telefono):

```bat
adb reverse tcp:18180 tcp:18180     & rem Keycloak
adb reverse tcp:18443 tcp:18443     & rem SPID demo identity provider (spid-test)
adb reverse tcp:18444 tcp:18444     & rem CIE simulator
```

Keycloak pubblica `http://localhost:18180/auth` (`KC_HOSTNAME`), quindi ogni redirect dei login tramite broker (SPID, CIE) va a `localhost` sul telefono, attraverso le porte inoltrate.

`keycloak.cmd` (Windows) e `keycloak.sh` in questa cartella eseguono entrambi i passi:

```bat
keycloak.cmd           & rem Docker\start.cmd brokering, then adb reverse of 18180, 18443 and 18444
keycloak.cmd reverse   & rem forward the ports again, after reconnecting the phone
keycloak.cmd logs      & rem follow the Keycloak log
keycloak.cmd stop      & rem remove the forwards, Docker\stop.cmd (data kept)
```

Le porte seguono `Docker/.env` (`KC_PORT`, `SPID_CHECK_PORT`, `CIE_CHECK_PORT`). Con Docker dentro WSL, `start` apre anche una finestra ridotta a icona *IAMClient4D WSL keep-alive* (tramite `Docker\start.cmd`), perché WSL si ferma quando è inattivo e con esso i container; `stop` la chiude. I provider salvati dall'app restano nel database dell'ambiente fino a `Docker\delete-volumes.cmd`. `ADB` seleziona l'adb da usare (predefinito: quello dell'Android SDK di RAD Studio, come `build.bat`; `adb` dal PATH per `keycloak.sh`), `ANDROID_SERIAL` il dispositivo quando ne sono collegati più di uno.

## Build

```bat
samples\FMX\IdentityBrokering\build.bat                 & rem Android64 (default): build and package the APK
samples\FMX\IdentityBrokering\build.bat Android64 install   & rem and install it with adb (the phone must be connected)
samples\FMX\IdentityBrokering\build.bat Win64           & rem desktop, loopback redirect
```

`RSVARS` seleziona un'altra installazione di RAD Studio; `ADB` l'`adb.exe` (predefinito: quello dell'Android SDK di RAD Studio). Output: `samples\bin\FMX\<platform>\Debug`, unit in `samples\dcu\FMX`. iOS richiede un Mac (PAServer): il progetto è configurato per `iOSDevice64` e `iOSSimARM64`, qui viene solo compilato.

Il `.dproj` è modellato su un esempio di RAD Studio 13 e il `.deployproj` è scritto a mano: se il deployment di una piattaforma fallisce, aprire il progetto una volta nell'IDE (scegliere la piattaforma, *Project > Deployment*, salvare).

## Come funziona il login

```pascal
TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode(BaseURL, Realm, ClientID)
  .WithAppRedirect('it.iam4d.identitybrokering:/oauth2callback')   // solo Android e iOS
  .BuildAsync ...
// FormCreate
TIAM4DAppRedirectListener.Install(AppRedirectReceived);
```

1. `StartAuthorizationFlowAsync(Alias)` apre la pagina di Keycloak in una **Custom Tab** (Android) o in Safari (iOS) e restituisce una promise.
2. Dopo il login Keycloak reindirizza a `it.iam4d.identitybrokering:/oauth2callback?code=...&state=...`. L'intent filter del manifest (Android, `singleTask`: l'activity viene ripresa e la Custom Tab, che sta nello stesso task, si chiude da sola) o `CFBundleURLTypes` (iOS) consegna l'URL all'app.
3. `TIAM4DAppRedirectListener` lo passa a `TIAM4DAppRedirect.HandleURL`: se è il redirect del login in attesa (URI e state), il codice viene scambiato (PKCE) e la promise si completa; altrimenti viene ignorato. L'esempio registra nel log schema e percorso di ogni URL che riceve (mai il codice).
4. **Cancel**, oppure il ritorno dal browser senza il redirect (scheda del browser chiusa: l'esempio annulla dopo un secondo; annulla anche se l'utente torna all'app a mano), annulla il login. Il pulsante Indietro chiude il pannello SPID, poi torna alla prima pagina; da lì esce dall'app e annulla un login in sospeso.

Se Android termina l'app mentre il browser è aperto, il redirect non trova alcun login in attesa: l'esempio scrive *Redirect received ... no login is waiting ... the login is interrupted* e l'utente deve accedere di nuovo. Il login in sospeso non viene reso persistente (il README della libreria lo elenca tra gli sviluppi futuri).

## Prova sul telefono

1. `keycloak.cmd` (oppure `Docker\start.cmd brokering` e `adb reverse`, come sopra), `build.bat Android64 install`, avviare **IdentityBrokering**.
2. **Keycloak**: la Custom Tab mostra la pagina di Keycloak; accedere come `demo` / `demo`: la Custom Tab si chiude da sola e l'output mostra user info e token.
3. **Providers**: l'elenco si carica (`spid-test`); *CIE ID* > **Import metadata and save** crea il provider `cie` con il simulatore; attendere qualche secondo (il simulatore registra i nuovi metadati SP).
4. **Sign out**, poi **SPID** > *Other alias...* > `spid-test` (accedere come `ada` / `password123` presso l'identity provider demo e confermare), e **CIE** (`marcopolo` / `password123`, entro 60 secondi).
5. Google e Facebook: salvarli in *Google* e *Facebook* (oppure con `Docker\identity-providers\google.ps1` e `facebook.ps1`), redirect URI `http://localhost:18180/auth/realms/iamclient4d/broker/google/endpoint` e `.../broker/facebook/endpoint`: il telefono raggiunge Keycloak tramite `adb reverse`, quindi funzionano le stesse URI. Entrambi rifiutano le web view incorporate; la Custom Tab è un vero browser.
6. Account Microsoft, LinkedIn, GitHub, GitLab.com, qualsiasi provider OAuth 2.0: salvarli in *Other providers* (oppure con `microsoft.ps1`, `linkedin.ps1`, `github.ps1`, `gitlab.ps1`, `oauth2.ps1` in `Docker\identity-providers`), redirect URI `http://localhost:18180/auth/realms/iamclient4d/broker/<alias>/endpoint`; il riquadro **Microsoft** accede con l'alias `microsoft`.
7. Percorsi di annullamento: chiudere la Custom Tab (login annullato dopo un secondo), **Cancel**, un rifiuto presso l'identity provider (`access_denied`, mostrato come *Login failed*).
8. `adb shell am start -a android.intent.action.VIEW -d "it.iam4d.identitybrokering:/oauth2callback?code=x&state=y"`: l'app passa in primo piano e registra nel log *Redirect ignored* (con un login in attesa) o *no login is waiting*.

## Note e limiti

- `android:usesCleartextTraffic="true"` in `AndroidManifest.template.xml` serve solo per il Keycloak di esempio locale su `http`; in un'app reale usare `https`. Su iOS anche App Transport Security blocca l'`http` in chiaro (il file `info.plist.TemplateiOS.xml` di questo esempio non lo modifica): usare un Keycloak `https`, oppure aggiungere l'eccezione per il proprio host di test.
- Uno schema URI a uso privato può essere rivendicato da un'altra app; PKCE le impedisce di usare il codice (RFC 8252 8.1). Safari chiede all'utente di confermare l'apertura dell'app (questo esempio usa Safari; `TIAM4DAppRedirectListener.Install` può anche aprire il login in una `ASWebAuthenticationSession`, con `ilbAuthenticationSession`).
- `TIAM4DAppRedirectListener.Install` sostituisce `TIAM4DPlatformUtils.OpenURLHandler`, che vale per l'intero processo (per aprire le Custom Tab); `Uninstall` lo ripristina.
- L'annullamento automatico quando l'utente torna dal browser è un'euristica (`BecameActive` e nessun redirect entro un secondo).
- Qui iOS viene solo compilato: la richiesta di conferma di Safari, `CFBundleURLTypes` e l'evento `OpenURL` non vengono provati.
