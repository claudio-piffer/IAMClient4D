# Test di IAMClient4D

<!-- Traduzione italiana di tests/README.md, allineata al commit 2291ad7. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](README.md) | **Italiano**

Programmi console, una cartella per area. In ogni cartella c'è un `run_tests.bat` che compila il programma con `msbuild` e lo esegue:

```bat
tests\<folder>\run_tests.bat            :: Win64 (default)
tests\<folder>\run_tests.bat Win32
tests\<folder>\run_tests.bat Linux64    :: built for Linux, run through WSL (only built without WSL)
```

Il codice di uscita è 0 se tutti i controlli passano. Su Windows gli script eseguono i programmi tramite [`run_checked.bat`](run_checked.bat): la suite fallisce anche se all'uscita viene segnalato un memory leak (`ReportMemoryLeaksOnShutdown`, su stderr), benché il programma abbia restituito 0, e se il codice di uscita è negativo (un crash, un programma terminato dall'esterno).

Esecuzioni `Linux64` e Windows della stessa suite: con WSL in modalità di rete mirrored (`wslinfo --networking-mode`) i due sistemi condividono le porte, anche mentre uno dei due tiene in TIME-WAIT le connessioni chiuse dal test (60 secondi su Linux; in WSL le mostra `ss -tan`, su Windows `netstat` no). Le suite con porte fisse (JWT, TLS, DMVC/RuntimeTest), se eseguite sull'altro sistema entro un minuto, non riescono ad avviare il proprio server (`Could not bind socket`): attendere un minuto oppure eseguire nel frattempo un'altra suite.

Nessun controllo viene saltato in silenzio: quelli che non si possono eseguire (manca Internet, manca un'estensione opzionale di Keycloak) vengono stampati come `SKIP` e conteggiati nel riepilogo. Se manca il server di test la suite fallisce, a meno che non sia impostato `IAM4D_ALLOW_SKIP=1` (IdentityProvider senza Keycloak, TLS senza OpenSSL).

| Cartella | Cosa controlla | Requisiti |
|---|---|---|
| [`Async`](Async/README.it.md) | `Async.Core`: eccezioni, completion source, callback e dispatch mode | nessuno |
| [`Crypto`](Crypto/README.it.md) | Provider LockBox3, TMS e TaurusTLS: vettori JWS e AES-GCM, storage dei token | Cartelle di OpenSSL per TaurusTLS (`OPENSSL_DIRS`, per impostazione predefinita `C:\OpenSSL3-<platform>` e `C:\OpenSSL4-<platform>`, se esistono) |
| [`JWT`](JWT/README.it.md) | `TIAM4DJWTValidator` e `TIAM4DJWKSProvider` con un identity provider fittizio | nessuno |
| [`User`](User/README.it.md) | `IIAM4DUser`: mappa dei claim, claim standard, attributi personalizzati, regola della modalità di caricamento (senza rete) | nessuno |
| [`KeycloakClient`](KeycloakClient/README.it.md) | Flussi di login di `TIAM4DKeycloakClient` con un identity provider fittizio, senza browser | nessuno |
| [`HTTPTimeout`](HTTPTimeout/README.it.md) | Timeout HTTP con un server locale lento | nessuno |
| [`TLS`](TLS/README.it.md) | Validazione dei certificati e pinning delle chiavi pubbliche con handshake TLS reali (server locali Indy + TaurusTLS) | OpenSSL per i server (`OPENSSL_DIR`, predefinita `C:\OpenSSL4-<platform>\bin`) |
| [`IdentityProvider`](IdentityProvider/README.it.md) | Richieste di identity brokering e dell'Admin API, offline; parte online con un Keycloak raggiungibile | Keycloak (`tests\IdentityProvider\docker\up.cmd`); con `IAM4D_ALLOW_SKIP=1` viene eseguita solo la parte offline |
| [`DMVC/RuntimeTest`](DMVC/RuntimeTest/README.it.md) | Integrazione con DMVCFramework via HTTP (bundle, middleware, Minimal API, Swagger) | nessuno |

Variabili d'ambiente:

- `RSVARS` (tutti gli script): il `rsvars.bat` del RAD Studio da usare (predefinito: RAD Studio 37.0 in `C:\Program Files (x86)\Embarcadero\Studio\37.0`).
- `TAURUSTLS_SOURCE` (Crypto, TLS): la cartella `Source` di TaurusTLS (predefinita: `src\Lib\TaurusTLS\Source` del repository, cioè il submodule).
- `TMSDir` (Crypto): la cartella di TMS Cryptography Pack (predefinita: `src\Lib\TMS` del repository).
- `DMVCDir` (DMVC): la cartella di DMVCFramework (predefinita: `src\Lib\delphimvcframework` del repository).
- `IAM4D_ALLOW_SKIP=1` (IdentityProvider, TLS): se mancano Keycloak o OpenSSL, il controllo viene saltato invece di fallire.

[`LateFinalizationU.pas`](LateFinalizationU.pas), posta per prima nella clausola uses di un programma di test, esegue controlli dopo la finalization delle unit in prova (Async, KeycloakClient, DMVC, Crypto): verifica ciò che trova un thread sopravvissuto a quelle unit. Ogni controllo fallito si somma al codice di uscita.

[`AllocFailureU.pas`](AllocFailureU.pas) fa rifiutare al memory manager le allocazioni successive di un thread (Async, JWT): così si raggiungono i percorsi in cui non è possibile creare un timer o un task.

I file prodotti finiscono in `tests\bin` e `tests\dcu`.
