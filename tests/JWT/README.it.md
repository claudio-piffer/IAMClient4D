# Test del validatore JWT e del provider JWKS

<!-- Traduzione italiana di tests/JWT/README.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](README.md) | **Italiano**

Programma console che controlla `TIAM4DJWTValidator` e `TIAM4DJWKSProvider` con un identity provider fittizio: un server HTTP Indy su `127.0.0.1:18781` serve discovery OIDC e JWKS per qualsiasi `/realms/<name>` e conta le richieste per percorso. Non serve un identity provider reale.

Token e chiavi provengono da `JWTTestVectorsU.pas`, generato da `gen_tokens.py`: due chiavi RSA-2048 e token RS256 emessi da `http://127.0.0.1:18781/realms/test` che scadono nel 2099. I token che falliscono prima del controllo della firma (`kid` casuale, altri issuer, `alg` none) vengono costruiti dal test.

## Cosa controlla

| Area | Controlli |
|------|--------|
| Token valido | Token RS256 accettato con i suoi claim; una richiesta di discovery e una di JWKS, poi la cache delle chiavi; firma alterata rifiutata |
| Formato del token | Rifiutati: token vuoto, con 2 o 4 parti, header non JSON, `typ` dell'header mancante o diverso da `JWT`, header `crit`, padding, caratteri fuori dall'alfabeto base64url o bit inutilizzati impostati nell'ultimo carattere; `typ` del payload confrontato con il tipo di token atteso (`ID` rifiutato dove è atteso `Bearer`, nessun `typ` accettato); `SetAllowedHeaderTypes`: `JWT` ancora accettato con `at+jwt`, `at+jwt` e `application/AT+JWT` superano il controllo di `typ`, `dpop+jwt` rifiutato; solo `at+jwt`: `JWT` rifiutato; lista vuota rifiutata |
| `alg` | Allow-list case-sensitive (RFC 7515): un token firmato correttamente con `alg` `rs256` viene rifiutato, anche con l'allow-list `[RS256]`; `none` rifiutato con qualsiasi combinazione di maiuscole e minuscole (`none`, `NONE`, `None`) |
| Issuer | Issuer atteso vuoto o `/`: ogni token rifiutato senza richieste all'identity provider (l'`iss` del token non viene mai usato per la discovery); un token di un altro issuer rifiutato senza richieste |
| Tempesta di `kid` sconosciuti | 200 token con `kid` casuale: al massimo una richiesta di discovery e una di JWKS, al massimo una voce nella cache negativa, la chiave nota ancora accettata |
| Tempesta parallela | 16 thread, avvio a freddo con un endpoint JWKS lento: token validi accettati, `kid` casuali rifiutati, una richiesta di discovery e una di JWKS |
| Intervallo di refresh | Rotazione delle chiavi: un nuovo `kid` viene rifiutato senza richieste entro l'intervallo e accettato dopo; discovery in cache |
| Cache negativa | Senza intervallo di refresh, 50 `kid` casuali: una richiesta JWKS ciascuno (nessun secondo download), cache negativa limitata da `SetMaxNegativeKidEntries` |
| Identity provider in errore | Chiave scaduta servita mentre l'endpoint JWKS fallisce, nessun nuovo tentativo entro il backoff di 1 s; con l'endpoint di nuovo attivo ma lento, le richieste parallele usano la chiave scaduta mentre è in corso un solo refresh; stale-while-revalidate: una chiave scaduta viene servita senza attendere un endpoint JWKS lento, un solo refresh in background, poi la chiave aggiornata; un `kid` ritirato viene rifiutato al termine del refresh |
| Solo chiavi di firma | Una chiave con `"use":"enc"` elencata per prima viene saltata per un token senza `kid`; una chiave con `kid` corrispondente e `"use":"enc"`, o con `key_ops` senza `verify`, non viene usata; con `key_ops` che contiene `verify` sì |
| Chiavi che i verificatori non possono usare | Elencata prima di una chiave valida, una chiave RSA senza `n` o `e`, con `e` = 1, con `n` con padding o con `e` numerico viene saltata, sia con il `kid` del token (verificato con il vero verificatore RSA) sia senza `kid`; una chiave EC senza `x` o `y`, con `x` con padding o di 3 byte, senza `crv`, con `crv` `P-255` o numerico viene saltata senza `kid`, anche per ES256; un JWKS con la sola chiave RSA senza `n`: chiave non trovata |
| `kid` condiviso | Una chiave EC e una RSA con lo stesso `kid` (RFC 7517 4.5): un token RS256 ottiene la chiave RSA, dopo il refresh e dalla cache; con la sola chiave EC viene rifiutato |
| `alg` della chiave | Stessa chiave RSA: con `alg` `RS256` o senza `alg` verifica il token RS256; con `PS256`, `rs256` o un `alg` non stringa il token viene rifiutato |
| Issuer della discovery | Un documento di discovery con un altro `issuer`, o senza, viene rifiutato senza richieste JWKS (OpenID Connect Discovery 1.0 4.3); una `/` finale è accettata |
| Identity provider non disponibile | Endpoint JWKS in errore o issuer della discovery sbagliato: `EIAM4DJWKSUnavailableException` con `RetryAfterSeconds` (backoff di 1 s, poi il secondo residuo prima del tentativo successivo, 2 s dopo il secondo errore; l'endpoint tornato attivo viene usato dopo il backoff); un `kid` sconosciuto con l'identity provider attivo resta un errore del token |
| JWKS URI | `SetJWKSUri`: chiavi scaricate dall'URL configurato senza discovery, mantenute da `ClearCache`; un URI vuoto ripristina la discovery |
| Isolamento degli issuer | Un provider, due issuer: un endpoint JWKS lento di uno non rallenta l'altro |
| Limite della cache delle chiavi | Un provider, quattro issuer con una chiave ciascuno e `SetMaxCachedKeys(4)`: ogni issuer servito dalla cache, con e senza `kid` (il limite conta le chiavi, non le voci di ricerca); un quinto issuer scarta la chiave usata meno di recente con tutte le sue voci di ricerca; limite ridotto; `ClearCache` |
| Ricerche senza kid dopo un'espulsione | Issuer con due chiavi, limite 2: espulsa la prima chiave, i token senza `kid` (anche limitati a RSA) vanno alla seconda chiave ancora in cache, senza richieste; quando nessuna chiave dell'issuer è più in cache, vengono rifiutati (intervallo di refresh); limite 1 e due chiavi in un JWKS: li prende la seconda chiave, che espelle la prima |
| Dimensione del JWKS | Un JWKS di 2 MiB viene rifiutato con `EIAM4DJWKSUnavailableException` e nulla viene messo in cache; uno di 256 KiB viene accettato |
| Annidamento profondo | Header o payload annidati oltre 512 livelli (il limite di `System.JSON`) rifiutati come JSON non valido, anche a 100001 livelli (nessuno stack overflow); un payload annidato a 501 livelli viene interpretato e rifiutato solo per la firma |
| Cambi delle regole di validazione | Una validazione trattenuta dentro il controllo della firma mentre viene chiamato `SetAllowedAlgs` o `ClearTokenCache`: termina con le regole con cui era iniziata e il suo token non entra nella cache |
| Cache dei token | Gli hit della cache restituiscono claim di proprietà del chiamante; hit concorrenti; espulsione con una sola voce; un token in cache viene validato di nuovo dopo `SetExpectedAzp` e `SetAllowedAlgs`, e rifiutato quando supera il limite di `SetIatMaxAge` |
| Replay del jti | `SetJtiValidation`: token senza `jti` rifiutato, lo stesso token rifiutato la seconda volta (cache dei token attiva), 8 richieste parallele con lo stesso token: una sola accettata, in 20 round |
| Claim temporali | `exp` mancante, non numerico o stringa numerica rifiutato; `exp`, `nbf`, `iat` con parte frazionaria gestiti (un `nbf` frazionario nel futuro non viene ignorato); clock skew di 60 s: `exp` di 30 s fa accettato, di 120 s fa rifiutato; `nbf` e `iat` 30 s nel futuro accettati, 120 s nel futuro rifiutati; `iat` obbligatorio e confrontato con l'età massima quando è impostato `SetIatMaxAge` |
| Codici di errore | Token scaduto `ecJWTExpired`, `nbf` nel futuro `ecJWTNotYetValid`, un'altra audience, nessuna audience attesa in un array, nessun `aud`: `ecJWTAudienceMismatch`; un altro issuer `ecJWTIssuerMismatch` |
| `at_hash` | `ComputeOIDCTokenHash` per RS256, PS256, ES256, RS384, ES384, RS512, PS512 e un valore vuoto, uguale ai valori di `hashlib` di Python (metà sinistra, base64url senza padding); `none`, `EdDSA`, `RS255`, `rs256`, una famiglia sconosciuta, un nome più lungo e un `alg` vuoto: `ENotSupportedException` |
| `aud` e `azp` | Audience attesa accettata, le altre e le varianti di maiuscole e minuscole rifiutate; regole per gli array con `azp` (OIDC Core 3.1.3.7); `azp` atteso; validazione dell'audience disattivata; un'audience attesa vuota con il controllo attivo è un errore di configurazione e non corrisponde mai a un elemento `""` di `aud` |

I test paralleli usano un verificatore che controlla l'identità della chiave invece della firma RSA: provano il provider JWKS, non il provider crittografico.

## Esecuzione

Dal prompt dei comandi (RAD Studio 13, Win64 se non specificato):

```bat
tests\JWT\run_tests.bat
tests\JWT\run_tests.bat Win32
tests\JWT\run_tests.bat Linux64
```

`Linux64` viene eseguito tramite WSL (`THTTPClient` richiede `libcurl`); senza WSL lo script si limita a compilare. Codice di uscita: numero di controlli falliti (`0` = tutti superati, `99` = l'identity provider fittizio non riesce a mettersi in ascolto sulla porta 18781; se succede subito dopo un'esecuzione sull'altro sistema, vedere la nota su WSL e porte fisse in [`tests/README.md`](../README.it.md)). I memory leak vengono segnalati su stderr (Windows). I file della build finiscono in `tests/bin` e `tests/dcu`.

Per rigenerare chiavi e token (Python 3, solo libreria standard):

```bat
python tests\JWT\gen_tokens.py
```
