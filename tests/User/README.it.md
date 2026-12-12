# Test dell'oggetto utente

<!-- Traduzione italiana di tests/User/README.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](README.md) | **Italiano**

Programma console che controlla `IIAM4DUser` e i suoi componenti in `IAMClient4D.User`, senza rete: l'utente viene costruito da claim JSON con `TIAM4DUserFactory`, come fa il client a partire dall'id_token o da UserInfo e l'integrazione DMVC a partire dall'access token. Login, UserInfo e cache sono controllati da [`KeycloakClient`](../KeycloakClient/README.it.md) e [`DMVC/RuntimeTest`](../DMVC/RuntimeTest/README.it.md).

## Cosa controlla

| Area | Controlli |
|------|--------|
| `TIAM4DOptional<T>` | `Some`, `None`, `HasValue`, `Value` che solleva un'eccezione se il valore manca, `ValueOrDefault`, `TryGetValue` |
| `TIAM4DClaimRef` | Una stringa è un unico nome di primo livello, punti compresi (`https://app.example.com/tenant`); `Path` legge gli oggetti annidati; un segmento vuoto viene rifiutato; riferimento vuoto; `Find` con `null` |
| Mappa predefinita | I nomi OpenID Connect di ogni proprietà standard, ruoli da `realm_access.roles`; una variabile dichiarata senza assegnazione ha i valori predefiniti |
| Claim standard | Ogni proprietà dal suo claim; `EmailVerified` e `PhoneNumberVerified` come booleani o come stringhe `true`/`false`; `Address` come oggetto o come stringa (formattata); `UpdatedAt`; valori vuoti e `null` trattati come assenti; ruoli da un array o da un'unica stringa, uniti nell'ordine e senza duplicati |
| Attributi personalizzati | Ogni altro claim di primo livello, nell'ordine della sorgente; esclusi i claim standard, di protocollo e della mappa; numeri, booleani, oggetti e array come testo JSON; `Attributes[Name]` restituisce '' se l'attributo manca; nomi case-sensitive |
| Codice fiscale | `fiscal_code` come attributo, con il valore così come arriva (nessuna normalizzazione, `TINIT-` mantenuto), assente senza errori |
| Mappa dei claim | `upn` e una `matricola` numerica come username, un claim che manca nella sorgente risulta assente (nessun fallback), una proprietà disabilitata, la stessa mappa su token e UserInfo, percorsi annidati e nomi URI |
| Regola della modalità di caricamento | Valori predefiniti: `ulmAlwaysUserInfo`, proprietà obbligatorie username, nome e cognome, nessun claim richiesto. `UseToken`: sempre con `ulmTokenOnly`, mai con `ulmAlwaysUserInfo`, con `ulmAuto` se ci sono i claim delle proprietà obbligatorie (attraverso la mappa: se `upn` è mappato, è quello a essere richiesto; una proprietà disabilitata viene ignorata; senza quei claim non bastano gli altri dati della persona) e tutti i claim richiesti; proprietà obbligatorie `[]`: basta un claim della persona (esclusi `*_verified` e `updated_at`) |
| UserInfo unito al token | `MergeClaims`: prevalgono i claim di protocollo del token (`iss`, `aud`, `auth_time`, `acr`, `realm_access`) e i claim della persona e personalizzati di UserInfo, array e oggetti vengono sostituiti per intero, i claim presenti solo nel token restano, l'ordine è quello del token seguito da UserInfo; attraverso la factory: identità e ruoli dal token; `nil` da una delle due parti |
| Identità | `Sub` e `Issuer` obbligatori (senza di essi `EIAM4DSecurityValidationException`, senza valori di claim nel messaggio), `Key` = `Issuer + #0 + Sub` |
| Utente dell'Admin API: username ed email | `TIAM4DUserHelper.HasValidUsername` (3-255 caratteri, `@` e `+` accettati, spazio, `#` e lettere accentate rifiutati), `HasValidEmail` (sull'utente un'email vuota è valida, al massimo 320 caratteri), `IsValid` con i messaggi del validatore, prima lo username; `TIAM4DUserManagementValidator.IsValidUsername` / `IsValidEmail` danno l'esito e il messaggio di `ValidateUsername` / `ValidateEmail` |
| Errori di UserInfo | `BearerChallengeError` (solo il parametro `error`, non `error_description`, in qualsiasi posizione); `RetryAfterSeconds` (secondi; una data HTTP, un valore negativo o assente danno 0); `RaiseUserInfoError`: 401 `EIAM4DSessionEndedException`, 403 `EIAM4DHTTPClientErrorException` con il codice di stato, 429 e 503 `EIAM4DHTTPServerErrorException` con `RetryAfterSeconds`, un redirect `EIAM4DException` con il suo `Location`, un 203 `EIAM4DException` con il solo codice di stato; l'`error` del challenge in `Context['error']` |

## Esecuzione

Dal prompt dei comandi (RAD Studio 13, Win64 se non specificato):

```bat
tests\User\run_tests.bat
tests\User\run_tests.bat Win32
tests\User\run_tests.bat Linux64
```

Codice di uscita: numero di controlli falliti (`0` = tutti superati).
