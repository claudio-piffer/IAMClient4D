# Guida di riferimento alla sicurezza

<!-- Traduzione italiana di docs/reference/Security.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](Security.md) | **Italiano**

Questa guida descrive le funzionalità di sicurezza di IAMClient4D 3.1: la validazione dei JWT, la verifica delle firme, la gestione delle chiavi JWKS, i provider crittografici, la validazione e il pinning dei certificati TLS, la configurazione dei client HTTP e le regole sulle connessioni HTTP in chiaro. Per i flussi di autenticazione del client, vedere [Core.md](Core.it.md); per lo storage dei token, vedere [Storage.md](Storage.it.md). Il filtro JWT di DMVC, che usa il validatore descritto qui, è documentato in [DMVC.md](DMVC.it.md). Chi aggiorna dalla 2.x può consultare le sezioni 2 e 3.3 di [MIGRATION_3.1.md](../MIGRATION_3.1.it.md).

Gli esempi usano l'ambiente di esempio descritto in [Docker/README.md](../../Docker/README.it.md), con `http://localhost:18180/auth/realms/iamclient4d` come issuer e `api-server` come audience.

## Indice

- [Validazione dei JWT](#validazione-dei-jwt)
  - [Passi della validazione](#passi-della-validazione)
  - [Costruttori](#costruttori)
  - [Configurazione](#configurazione)
  - [Cache dei token validati](#cache-dei-token-validati)
  - [Esempio](#esempio)
  - [Interfacce](#interfacce)
  - [Factory](#factory)
  - [Eccezioni](#eccezioni)
- [Verificatori di firma](#verificatori-di-firma)
- [Provider JWKS](#provider-jwks)
- [Provider crittografici](#provider-crittografici)
- [Validazione dei certificati TLS](#validazione-dei-certificati-tls)
- [Configurazione del client HTTP](#configurazione-del-client-http)
- [Regole per l'HTTP in chiaro](#regole-per-lhttp-in-chiaro)
- [Test](#test)

## Validazione dei JWT

Unit: `IAMClient4D.Security.JWT` (`TIAM4DJWTValidator`), `IAMClient4D.Security.Core` (interfacce).

`TIAM4DJWTValidator` valida JWT firmati in JWS compact serialization. Controlla struttura, header e claim, e verifica la firma con una chiave presa dal JWKS dell'issuer atteso. In caso di successo `ValidateToken` restituisce `True` insieme ai claim analizzati; in caso di errore solleva un'eccezione. Non restituisce mai `False`.

È obbligatorio configurare un issuer atteso. La discovery e la ricerca delle chiavi avvengono esclusivamente per quell'issuer, mai per l'`iss` dichiarato dal token stesso. Se l'issuer atteso è vuoto, il validatore rifiuta tutti i token senza effettuare alcuna richiesta di rete.

### Passi della validazione

Il validatore esegue i controlli seguenti nell'ordine indicato e solleva un'eccezione non appena un controllo fallisce.

| # | Controllo | Regola |
|---|---|---|
| 1 | Cache dei token | Se il token è già stato validato (stesso hash SHA-256), il validatore restituisce una copia dei claim in cache e salta i passi successivi. Vedere [Cache dei token validati](#cache-dei-token-validati). |
| 2 | Issuer atteso | Non vuoto. |
| 3 | Struttura | Esattamente tre parti, ciascuna codificata in base64url canonico (alfabeto `A-Z a-z 0-9 - _`, nessun padding, nessuna lunghezza pari a 4n+1 e tutti i bit inutilizzati a zero). Le firme vuote vengono gestite dai controlli su `alg`. |
| 4 | Header e payload | Entrambi devono essere oggetti JSON. Nomi duplicati in uno dei due oggetti, compresi gli oggetti annidati, sollevano `EIAM4DSecurityValidationException` (RFC 7515 4, RFC 7519 4). |
| 5 | `alg` | Obbligatorio; deve corrispondere esattamente, maiuscole e minuscole comprese, a una voce dell'allow-list (RFC 7515). Il valore `none` viene sempre rifiutato, comunque sia scritto. |
| 6 | `typ` dell'header | Con `StrictTyp` abilitato (impostazione predefinita), deve essere presente e corrispondere a uno dei tipi di header ammessi (predefinito `JWT`). Il confronto non distingue tra maiuscole e minuscole e il prefisso `application/` è facoltativo. |
| 7 | `crit` | Rifiutato se presente, perché non è supportata alcuna estensione (RFC 7515 4.1.11). |
| 8 | `typ` del payload | Con `SetExpectedTokenType`: un claim `typ` deve essere una stringa uguale (distinguendo maiuscole e minuscole) al valore atteso. Un token senza `typ` passa il controllo. |
| 9 | `iss` | Obbligatorio; deve corrispondere all'issuer atteso dopo la rimozione dei caratteri `/` finali da entrambi i valori. Il confronto distingue tra maiuscole e minuscole e avviene in tempo costante. |
| 10 | Chiave | Ottenuta dal provider JWKS in base all'issuer atteso e al `kid` dell'header. Se il provider implementa `IIAM4DJWKSKeySelector`, vengono considerate solo le chiavi compatibili con `alg`. Se non viene trovata alcuna chiave, il validatore solleva `EIAM4DJWKSKeyNotFoundException`. |
| 11 | `alg` della chiave | Quando la JWK dichiara `alg`, il valore deve coincidere con l'`alg` del token (RFC 8725 3.1). |
| 12 | Firma | Controllata dal verificatore della firma. Una firma non valida solleva `EIAM4DJWTSignatureInvalidException`. |
| 13 | `aud` | Con la validazione dell'audience abilitata (impostazione predefinita), deve essere configurata un'audience attesa. Il claim `aud` deve essere presente, come stringa non vuota uguale a quell'audience oppure come array che la contiene. Gli altri tipi JSON vengono rifiutati. `ErrorCode`: `ecJWTAudienceMismatch`. |
| 14 | `azp` | Se si usa `SetExpectedAzp`, il claim deve essere presente e corrispondere al valore atteso. Altrimenti, se la validazione dell'audience è abilitata ed è impostato `SetRequireAzpWhenMultipleAud(True)` (impostazione predefinita), il claim è obbligatorio ogni volta che `aud` contiene più di un valore. Un array con un solo valore conta come audience singola. |
| 15 | `jti` | Con `SetJtiValidation`: presente (il controllo del replay è il passo 19). |
| 16 | `iat` | Se si usa `SetIatMaxAge`, il claim deve essere presente, non successivo all'ora corrente più il clock skew e non più vecchio dell'età massima configurata. |
| 17 | `exp` | Obbligatorio. Il token viene rifiutato quando `exp <= now - clock skew` (`ErrorCode`: `ecJWTExpired`). |
| 18 | `nbf` | Facoltativo. Il token viene rifiutato quando `now + clock skew < nbf` (`ErrorCode`: `ecJWTNotYetValid`). |
| 19 | Replay di `jti` | Con `SetJtiValidation` abilitato, un `jti` già visto viene rifiutato. |

I claim `exp`, `nbf` e `iat` devono essere numeri JSON (valori NumericDate, che possono avere una parte frazionaria). Vengono rifiutati stringhe, valori negativi, date successive al 9999-12-31 e numeri non finiti. Il valore di `nbf` viene arrotondato per eccesso, gli altri due per difetto. La funzione pubblica `TryGetNumericDateClaim(AClaims, AName, out AValue, ARoundUp)` segue le stesse regole e restituisce `False` se il claim manca o è `null`.

La funzione `ComputeOIDCTokenHash(AAlg, AValue)`, definita nella stessa unit, calcola l'`at_hash` di un access token usando l'`alg` dell'id_token (OpenID Connect Core 3.1.3.6). Prende la metà sinistra dell'hash SHA-256, SHA-384 o SHA-512 degli ottetti del token e la codifica in base64url senza padding. L'algoritmo di hash viene scelto in base al suffisso 256, 384 o 512 degli algoritmi `RS`, `PS`, `ES` e `HS`; qualsiasi altro `alg` solleva `ENotSupportedException`.

Il validatore non controlla `at_hash`, perché non ha accesso all'access token. Il controllo spetta al client Keycloak, che lo esegue sull'id_token di ogni risposta del token endpoint.

Issuer, audience e `azp` vengono confrontati in tempo costante. `sub` non viene controllato.

### Costruttori

Tutti i costruttori ricevono l'issuer e l'audience attesi. Se non viene fornito un verificatore, il validatore crea un `TUniversalJWTSignatureVerifier` con il provider crittografico scelto in fase di compilazione. Se non viene fornito un provider JWKS, ne crea uno proprio, un `TIAM4DJWKSProvider` con la configurazione HTTP indicata, che non viene condiviso con altri validatori.

| Parametri dopo issuer e audience | Verificatore | Provider JWKS | Configurazione HTTP |
|---|---|---|---|
| `AHTTPConfig` | predefinito | proprio | `AHTTPConfig` |
| `AVerifier, AHTTPConfig` | `AVerifier` | proprio | `AHTTPConfig` |
| `ASSLValidationMode = svmStrict` | predefinito | proprio | 30 s di connessione, 60 s di risposta |
| `AVerifier, ASSLValidationMode` | `AVerifier` | proprio | 30 s / 60 s |
| `AJWKSProvider, AHTTPConfig` | predefinito | `AJWKSProvider` | `AHTTPConfig` |
| `AVerifier, AJWKSProvider, AHTTPConfig` | `AVerifier` | `AJWKSProvider` | `AHTTPConfig` |
| `AJWKSProvider, ASSLValidationMode = svmStrict` | predefinito | `AJWKSProvider` | 30 s / 60 s |

Passare `nil` come verificatore personalizzato solleva `EIAM4DSecurityValidationException`. La configurazione HTTP vale solo per un provider JWKS creato dal validatore stesso.

`TIAM4DJWTValidator` eredita da `TInterfacedObject` e `ValidateToken` non è un metodo pubblico della classe. Per gestire la durata dell'oggetto conviene tenere un riferimento `IIAM4DJWTValidator` e chiamare `ValidateToken` attraverso quell'interfaccia. I metodi `Set*` restano pubblici sulla classe.

### Configurazione

Quando si crea direttamente un validatore valgono i valori predefiniti seguenti. Il client Keycloak (per la validazione dell'id_token) e il filtro DMVC ne sostituiscono alcuni, come descritto dopo la tabella.

| Metodo | Predefinito | Effetto |
|---|---|---|
| `ClockSkewSeconds` (proprietà di `IIAM4DJWTValidator`) | 5 | Tolleranza sugli orologi per `exp`, `nbf`, `iat` e per la conservazione dei `jti`. Accetta valori da 0 a 300; i valori fuori da questo intervallo sollevano `EIAM4DSecurityValidationException`. |
| `SetAllowedAlgs(AAlgs)` | gli algoritmi del verificatore (`GetSupportedAlgorithms` del provider crittografico) | Allow-list di nomi di algoritmo esatti, con distinzione tra maiuscole e minuscole. Una lista vuota rifiuta tutti i token. `none` viene sempre rifiutato e gli algoritmi HS* non sono supportati da nessun verificatore. |
| `SetStrictTyp(AValue)` | `True` | Controlla il `typ` dell'header (passo 6). `False` salta il controllo. |
| `SetAllowedHeaderTypes(ATypes)` | `['JWT']` | Valori di `typ` dell'header accettati quando `StrictTyp` è abilitato. `['JWT', 'at+jwt']` accetta anche gli access token RFC 9068 (opzione del client Keycloak "Use 'at+jwt' as access token header type"); `['at+jwt']` accetta solo questi ultimi. Per gli ID token mantenere `['JWT']`. Una lista vuota o un valore vuoto sollevano `EArgumentException`. |
| `SetExpectedTokenType(AValue)` | `''` (nessun controllo) | `typ` atteso nel payload (RFC 8725 3.11). Keycloak usa `Bearer` per gli access token e `ID` per gli ID token. Il controllo impedisce che un ID token venga accettato come access token. |
| `SetAudienceValidationEnabled(AValue)` | `True` | Controlla `aud` (passo 13). Da disabilitare solo per profili di token senza un `aud` utilizzabile. Disponibile anche su `IIAM4DJWTValidatorConfigurable`. |
| `SetExpectedAzp(AValue)` | `''` (nessun controllo) | `azp` atteso (passo 14). |
| `SetRequireAzpWhenMultipleAud(AValue)` | `True` | `azp` obbligatorio quando `aud` ha più valori (OIDC Core). Ignorato se la validazione dell'audience è disattivata. |
| `SetJtiValidation(AEnabled, ATTLSeconds = 3600)` | disattivato | Abilita la protezione dal replay: un token può essere accettato una sola volta, anche con richieste concorrenti, perché il controllo e la registrazione del suo identificatore sono atomici. Un `jti` viene conservato fino a `exp` più il clock skew, e comunque per almeno `ATTLSeconds`. Il TTL deve essere compreso tra 0 e 86400 secondi; altrimenti viene sollevata `EIAM4DSecurityValidationException`. Quando i `jti` memorizzati superano i 100000, tutti i token vengono rifiutati. Disabilitare il controllo cancella questi valori. Con la protezione dal replay abilitata, la cache dei token validati non viene usata. |
| `ClearJtiCache` | | Dimentica i `jti` memorizzati. |
| `SetIatMaxAge(AMaxAgeSeconds)` | 0 (disattivato) | Età massima del token a partire da `iat`. Valore negativo: `EIAM4DSecurityValidationException`. |
| `SetTokenCacheEnabled(AValue)` | `True` | Cache dei token validati. `False` la svuota. |
| `SetMaxTokenCacheEntries(AValue)` | 10000 | Almeno 1. |
| `SetTokenCacheCleanupInterval(AValue)` | 60 s | Intervallo tra due rimozioni delle voci scadute. Minimo 1. |
| `SetTokenCachePreExpiryBuffer(AValue)` | 30 s | Secondi prima di `exp` in cui un token in cache smette di produrre cache hit. Minimo 0. |
| `ClearTokenCache` | | Svuota la cache dei token. Le validazioni già in corso al momento dello svuotamento non vi aggiungono i loro risultati. |

Ogni setter della policy (clock skew, algoritmi, tipi di header e di payload, audience, `azp`, `jti`, età massima da `iat`, margine prima della scadenza) svuota la cache dei token.

I setter sono sincronizzati con `ValidateToken`. Ogni validazione usa un'istantanea della policy presa all'inizio della chiamata. Se un setter cambia la policy durante una validazione, un token accettato con la policy precedente non viene aggiunto alla cache. Il setter però non interrompe le validazioni già in corso, che terminano con la vecchia policy. Se questa distinzione conta, configurare il validatore prima di validare il primo token. `ValidateToken` supporta chiamate concorrenti e condivide tra i thread il verificatore della firma e il provider JWKS.

Nei propri componenti la libreria applica le impostazioni seguenti:

- **Client Keycloak (id_token):** clock skew di 300 s, `SetIatMaxAge(300 + max(response timeout in s, 60))`, cache dei token disabilitata, tipo di token atteso `ID`, il client ID come audience e l'issuer preso dal documento di discovery. Dopo la validazione il client controlla `azp` e, se presente, verifica `at_hash` rispetto all'access token della stessa risposta (`ecAccessTokenHashMismatch`). I claim `c_hash` e `s_hash` appartengono al flusso ibrido, che la libreria non usa (nel flusso Authorization Code l'id_token non riceve né il codice né lo state).
- **Filtro DMVC:** clock skew di 60 s, tipo di token atteso `Bearer`, tipi di header `['JWT', 'at+jwt']` (vedere [DMVC.md](DMVC.it.md)).

### Cache dei token validati

La cache è abilitata per impostazione predefinita e usa come chiave l'hash SHA-256 del token. Un cache hit richiede solo un lock condiviso (`TLightweightMREW`) e restituisce una copia dei claim analizzati. Una voce può produrre cache hit fino al primo dei limiti seguenti:

- `exp` meno il margine prima della scadenza (30 s);
- `iat` più l'età massima, quando è impostato `SetIatMaxAge`;
- 300 secondi dopo l'inserimento del token nella cache. A quel punto il token deve essere validato di nuovo: così il validatore può smettere di accettare firme fatte con chiavi rimosse dal JWKS.

I token senza `exp` non vengono messi in cache. Quando la cache è piena vengono rimosse prima le voci scadute, poi un ottavo delle voci rimanenti, a partire da quelle usate meno di recente.

### Esempio

<!-- snippet ver=3.0 kind=decl ctx=jwt,security uses=IAMClient4D.Security.JWT.JWKS -->
```delphi
// Restituisce il subject di un access token valido del realm di esempio
function ValidateAccessToken(const AToken: string): string;
var
  LValidator: TIAM4DJWTValidator;
  LValidatorRef: IIAM4DJWTValidator;
  LClaims: TJSONObject;
begin
  LValidator := TIAM4DJWTValidator.Create(
    'http://localhost:18180/auth/realms/iamclient4d', 'api-server', svmStrict);
  LValidatorRef := LValidator; // da qui in poi l'oggetto appartiene al riferimento
  LValidator.SetAllowedHeaderTypes(['JWT', 'at+jwt']);
  LValidator.SetExpectedTokenType('Bearer');
  try
    LValidatorRef.ValidateToken(AToken, LClaims);
    try
      Result := LClaims.GetValue<string>('sub', '');
    finally
      LClaims.Free;
    end;
  except
    on E: EIAM4DJWKSUnavailableException do
      // Chiavi non disponibili: l'identity provider è irraggiungibile, il token non è invalido
      raise;
    on E: EIAM4DSecurityValidationException do
      Result := ''; // token rifiutato: E.Message spiega il motivo
  end;
end;
```

In un'applicazione server reale, il validatore va creato una sola volta e condiviso tra le richieste. Con un nuovo validatore a ogni chiamata, il JWKS viene scaricato ogni volta da capo.

### Interfacce

Unit `IAMClient4D.Security.Core`.

| Interfaccia | Membri | Note |
|---|---|---|
| `IIAM4DJWTValidator` | `ValidateToken(AToken, out AClaims): Boolean`, `ClockSkewSeconds`, `ExpectedIssuer`, `ExpectedAudience`, `ExpectedAzp` | `AClaims` va liberato dal chiamante. |
| `IIAM4DJWTValidatorConfigurable` | `AudienceValidationEnabled`, `SetExpectedAzp`, `SetRequireAzpWhenMultipleAud` | Facoltativa, separata perché i validatori di terze parti non siano obbligati a implementarla. `TIAM4DJWTValidator` le implementa entrambe. |
| `IIAM4DJWTSignatureVerifier` | `Verify(ASigningInput, ASignatureBytes, APublicKeyJWK, AAlg): Boolean`, `GetSupportedAlgorithms` | Deve poter essere usata in modo concorrente. `GetSupportedAlgorithms` fornisce l'allow-list predefinita. |
| `IIAM4DJWKSProvider` | `GetPublicKey(AIssuer, AKeyId)`, `SetManualKey`, `ClearCache`, `SetCacheTTL`, `SetSSLValidationMode` | `GetPublicKey` restituisce un nuovo oggetto che il chiamante deve liberare; una chiave mancante solleva `EIAM4DJWKSKeyNotFoundException` (`TIAM4DJWKSProvider`) o restituisce `nil` (altre implementazioni: il validatore la tratta come mancante). `SetManualKey` copia la JWK. |
| `IIAM4DJWKSKeySelector` | `GetPublicKeyForAlg(AIssuer, AKeyId, AAlg)` | Facoltativa per un provider JWKS: tra le chiavi con lo stesso `kid` (RFC 7517 4.5), sceglie quella il cui tipo è adatto ad `alg` (RS*/PS*: RSA; ES256/384/512: EC P-256/384/521). Il validatore la usa quando è presente. |

### Factory

`TIAM4DJWTValidatorFactory.CreateValidator`, definita in `IAMClient4D.Security.JWT.Factory`, offre 11 overload che restituiscono un `IIAM4DJWTValidator`. Ogni chiamata crea un nuovo validatore. Dopo issuer e audience, gli overload accettano nell'ordine: un provider crittografico facoltativo (`IIAM4DCryptoProvider`) o un tipo di provider (`TIAM4DCryptoProviderType`), un provider JWKS facoltativo e infine una modalità di validazione SSL (predefinita `svmStrict`, con timeout di 30 s per la connessione e di 60 s per la risposta) oppure un `TIAM4DHTTPClientConfig`. Il valore `cpDefault` sceglie il provider compilato nella libreria. `cpCustom` solleva `EArgumentException`: al suo posto va passata un'istanza del provider. Questo valore è deprecato e verrà rimosso nella 4.0.0.

<!-- snippet ver=3.0 kind=body ctx=jwt,security uses=IAMClient4D.Security.JWT.Factory,IAMClient4D.Security.JWT.JWKS -->
```delphi
// Provider JWKS condiviso del processo (TLS strict, timeout di 10 s)
var LValidator: IIAM4DJWTValidator := TIAM4DJWTValidatorFactory.CreateValidator(
  'http://localhost:18180/auth/realms/iamclient4d', 'api-server',
  TIAM4DJWKSProvider.GetInstance, svmStrict);
(LValidator as IIAM4DJWTValidatorConfigurable).SetExpectedAzp('iam4d-sample-service');
```

La factory espone solo l'interfaccia. Per configurare i tipi di header e di payload, la validazione dei `jti`, i limiti su `iat` o le impostazioni della cache, creare direttamente un `TIAM4DJWTValidator`.

### Eccezioni

Le eccezioni sono definite in `IAMClient4D.Exceptions` (e in `IAMClient4D.Security.JWT.JWKS`). Ereditano tutte da `EIAM4DSecurityValidationException`, quindi un unico gestore `on E: EIAM4DSecurityValidationException` intercetta qualsiasi errore di validazione. Ogni altra eccezione sollevata durante la validazione viene incapsulata in una `EIAM4DSecurityValidationException` con il messaggio "General error during JWT validation".

| Eccezione | Sollevata quando |
|---|---|
| `EIAM4DJWTIssuerMismatchException` | `iss` non è l'issuer atteso |
| `EIAM4DJWKSKeyNotFoundException` | nel JWKS dell'issuer non c'è alcuna chiave di firma con quel `kid` (e del tipo richiesto da `alg`); le chiavi che i verificatori non possono usare vengono saltate, così come una chiave RSA sotto `MinModulusBits` |
| `EIAM4DJWTSignatureInvalidException` | la verifica della firma non riesce (anche con una chiave RSA sotto `MinModulusBits` impostata con `SetManualKey`) |
| `EIAM4DJWKSUnavailableException` | L'endpoint di discovery o del JWKS è irraggiungibile, restituisce un errore o fornisce dati non validi, e non è disponibile alcuna chiave utilizzabile in cache. Non è un errore del token: un server dovrebbe rispondere con 503 anziché con 401. `RetryAfterSeconds` indica quanti secondi mancano prima che il provider contatti di nuovo l'identity provider (0 significa alla richiesta successiva, oppure valore sconosciuto). |
| `EIAM4DSecurityValidationException` | tutti gli altri controlli |

## Verificatori di firma

I verificatori della firma sono definiti nelle unit `IAMClient4D.Security.JWT.Verifiers.*`. Implementano tutti `IIAM4DJWTSignatureVerifier`, non hanno stato e si possono usare in modo concorrente, purché lo consenta anche il loro provider crittografico. I nomi degli algoritmi distinguono tra maiuscole e minuscole. Ogni verificatore ha un costruttore senza parametri, che usa il provider crittografico compilato, e un costruttore che accetta un `IIAM4DCryptoProvider`. `Verify` restituisce `False` se la chiave o la firma non sono valide.

I parametri delle chiavi vengono letti tramite `TIAM4DJWKReader` (unit `IAMClient4D.Security.Core`). Il valore `kty` deve essere una stringa JSON che identifica il tipo di chiave, con distinzione tra maiuscole e minuscole, mentre `n`, `e`, `x` e `y` devono essere stringhe JSON codificate in base64url canonico, con le stesse regole delle parti del token (alfabeto `A-Z a-z 0-9 - _`, nessun padding, nessuna lunghezza pari a 4n+1 e bit inutilizzati a zero). Le chiavi che non rispettano questi requisiti non possono verificare una firma.

I verificatori usano `TryGetRSAPublicKey`, che in più chiama `TIAM4DRSAPublicKey.IsValid`, e `TryGetECPublicKey`, che controlla il `crv` dell'algoritmo e la dimensione delle coordinate `x` e `y` (`ECCoordinateSize`). `IsUsablePublicKey` restituisce `True` se la chiave può essere usata da uno dei verificatori (per le chiavi EC, sul `crv` dichiarato). Il provider JWKS applica questa regola nella scelta delle chiavi.

| Classe (unit) | Algoritmi | Regole |
|---|---|---|
| `TUniversalJWTSignatureVerifier` (`.Universal`) | RS*, PS*, ES* | Smista la verifica ai tre verificatori elencati sotto. Un `alg` che non è RS/PS/ES 256/384/512, o che il provider non supporta (`SupportsAlgorithm`), solleva `EIAM4DSecurityValidationException` con il nome del provider e i suoi algoritmi. `GetSupportedAlgorithms` = quelli del provider. Proprietà `CryptoProvider`. |
| `TRSAJWTSignatureVerifier` (`.RSA`) | RS256, RS384, RS512 | JWK con `kty` `RSA`, `n` ed `e`; chiave controllata con `TIAM4DRSAPublicKey.IsValid`; byte zero iniziali di `n` ignorati; firma lunga esattamente quanto il modulo. Costruisce la codifica EMSA-PKCS1-v1_5 e la passa a `RSAVerifyPKCS1`. |
| `TRSAPSSJWTSignatureVerifier` (`.RSAPSS`) | PS256, PS384, PS512 | Stessi controlli su chiave e lunghezza; `RSAVerifyPSS` con MGF1, lunghezza del salt = lunghezza dell'hash (32, 48, 64). |
| `TECDSAJWTSignatureVerifier` (`.ECDSA`) | ES256, ES384, ES512 | JWK con `kty` `EC` e il `crv` dell'algoritmo (P-256, P-384, P-521), `x` e `y` della dimensione piena della coordinata (32, 48, 66 byte); firma grezza `R || S` (64, 96, 132 byte), non DER. Un provider che implementa `IIAM4DECDSAMessageVerifier` riceve il signing input; gli altri ne ricevono il digest tramite `ECDSAVerify`. |

### Regole per le chiavi RSA

I requisiti delle chiavi RSA sono implementati da `TIAM4DRSAPublicKey` (unit `IAMClient4D.Security.Crypto.Interfaces`) e applicati dai verificatori e da tutti i provider crittografici integrati. `IsValid(AModulus, AExponent)` restituisce `True` quando sono soddisfatte tutte le condizioni seguenti:

- `n` è dispari, da `MinModulusBits` a 16384 bit (`MAX_MODULUS_BITS`);
- `e` è dispari, 3 <= e < n;
- `e` è al massimo di 64 bit quando `n` supera i 3072 bit.

La proprietà di classe `MinModulusBits`, valida per tutto il processo, vale 2048 per impostazione predefinita (RFC 7518 3.3 e 4.2). Accetta valori tra 1024 e 16384; i valori fuori da questo intervallo sollevano `EArgumentOutOfRangeException`. Va impostata all'avvio, prima di validare qualsiasi token. Abbassare il minimo solo quando lo richiede la compatibilità con un identity provider legacy:

<!-- snippet ver=3.0 kind=body ctx=jwt uses=IAMClient4D.Security.Crypto.Interfaces -->
```delphi
TIAM4DRSAPublicKey.MinModulusBits := 1024; // solo per sistemi legacy: RSA a 1024 bit non è più sicuro
```

Altri membri: `Stripped` (valore senza i byte zero iniziali), `ModulusSize` (k in byte).

## Provider JWKS

`TIAM4DJWKSProvider`, definito in `IAMClient4D.Security.JWT.JWKS`, implementa sia `IIAM4DJWKSProvider` sia `IIAM4DJWKSKeySelector`. Un solo provider può gestire le chiavi di più issuer.

### Ricerca delle chiavi

- **Discovery:** il provider legge `<issuer>/.well-known/openid-configuration`. Il documento deve contenere l'`issuer` richiesto (OpenID Connect Discovery 1.0 4.3, ignorando i caratteri `/` finali) e un `jwks_uri`. Il provider mette in cache il `jwks_uri` di ogni issuer e ripete la discovery quando scade il TTL della cache o quando il download del JWKS fallisce.
- **`SetJWKSUri(AIssuer, AJWKSUri)`:** scarica le chiavi direttamente da `AJWKSUri`, senza discovery. È utile con identity provider che non supportano la discovery o il cui JWKS si trova a un indirizzo diverso. Un `AJWKSUri` vuoto ripristina la discovery. L'impostazione sopravvive a `ClearCache`. Un issuer vuoto solleva `EIAM4DSecurityValidationException`.
- **Schema di `jwks_uri`:** deve essere `http://` o `https://`, e `https://` quando l'issuer è `https://`. La regola vale per il valore ottenuto dalla discovery e per `SetJWKSUri`; altrimenti viene sollevata `EIAM4DSecurityValidationException` (durante la discovery, come `EIAM4DJWKSUnavailableException`).
- **Solo chiavi di firma:** il provider mette in cache solo le chiavi che i verificatori della firma possono usare (`TIAM4DJWKReader.IsUsablePublicKey`: chiavi RSA con `n` ed `e` accettati da `TIAM4DRSAPublicKey.IsValid`, oppure chiavi EC su P-256, P-384 o P-521 con `x` e `y`). Il campo `use` deve essere assente o uguale a `sig`, e `key_ops` deve essere assente o contenere `verify` (RFC 7517 4.2, 4.3). Le altre chiavi vengono ignorate, così una chiave incompleta che compare prima nel JWKS non impedisce di trovare una chiave valida successiva.
- **Scelta:** il provider restituisce la prima chiave di firma che corrisponde al `kid` del token e, quando si usa `GetPublicKeyForAlg`, al tipo di chiave richiesto da `alg`. Se il token non ha un `kid`, viene restituita la prima chiave corrispondente.
- **Chiavi manuali:** `SetManualKey(AIssuer, AKeyId, AJWK)` memorizza una copia della JWK fornita, che per quell'issuer e quel `kid` prevale sulle chiavi scaricate. È utile per i test e per le configurazioni statiche. `GetPublicKeyForAlg` restituisce le chiavi manuali così come sono state fornite.

### Cache e aggiornamento

| Comportamento | Predefinito | Setter |
|---|---|---|
| TTL della cache delle chiavi | 3600 s | `SetCacheTTL(ASeconds)`, >= 0 |
| Numero massimo di chiavi in cache, per tutti gli issuer insieme. Vengono eliminate per prime le chiavi usate meno di recente. Ogni chiave conta una volta sola, sia che venga cercata con il `kid` sia senza. Una chiave eliminata torna in cache solo al refresh successivo del suo issuer, nel rispetto dell'intervallo tra i refresh. Il limite va impostato abbastanza alto da contenere le chiavi di tutti gli issuer. | 100 | `SetMaxCachedKeys(ACount)`, >= 1 |
| Intervallo minimo tra due refresh dello stesso issuer | 30 s | `SetMinRefreshIntervalSeconds(ASeconds)`, >= 0 (0 disattiva il limite: sconsigliato) |
| TTL della cache negativa dei `kid` | 60 s | `SetNegativeKidTTLSeconds(ASeconds)`, >= 0 |
| Dimensione della cache negativa dei `kid` (si eliminano prima le voci scadute, poi le più vecchie) | 1000 | `SetMaxNegativeKidEntries(ACount)`, >= 1 |

I valori fuori intervallo sollevano `EIAM4DSecurityValidationException`.

- **`kid` sconosciuto (rotazione delle chiavi):** un identificatore di chiave sconosciuto avvia un refresh del JWKS dell'issuer, nel rispetto dell'intervallo minimo dopo un refresh riuscito, o del backoff descritto più avanti dopo un refresh fallito. Nell'intervallo che segue un refresh riuscito, i token con chiavi sconosciute vengono rifiutati senza altre richieste di rete.
- **Un solo refresh alla volta (single flight):** per ogni issuer è in corso al massimo un refresh. I chiamanti concorrenti attendono quel refresh oppure usano le chiavi già in cache.
- **Sostituzione:** un refresh sostituisce l'intero insieme di chiavi dell'issuer. Quando il refresh è completato, le chiavi non più pubblicate non si possono più usare per validare le firme.
- **Stale while revalidate:** quando una chiave in cache ha superato il TTL, viene restituita subito mentre un thread in background aggiorna il JWKS. Per ogni issuer è in corso al massimo un refresh, nel rispetto dell'intervallo dopo un successo e del backoff dopo un errore. Se il provider non è tenuto tramite un riferimento a interfaccia, il refresh viene invece eseguito in modo sincrono all'interno della richiesta. Se il thread in background non si può avviare, la chiave in cache viene comunque restituita e un altro refresh viene tentato dopo il backoff.
- **Identity provider non disponibile:** le chiavi scadute restano utilizzabili fino a 24 ore oltre il loro TTL. Se non è disponibile alcuna chiave utilizzabile, il provider solleva `EIAM4DJWKSUnavailableException`.
- **Backoff dopo un refresh fallito:** gli errori consecutivi ritardano il tentativo successivo per quell'issuer di 1, 2, 4... secondi, oppure del valore di `Retry-After` del server, se è più lungo. Entrambi i ritardi non superano l'intervallo tra i refresh; con l'intervallo a 0, un nuovo tentativo è possibile già alla richiesta successiva. Dopo un timeout il provider attende l'intero intervallo tra i refresh, perché ogni refresh può bloccare le richieste in attesa fino alla durata del timeout. Un refresh riuscito azzera la sequenza di backoff. Finché non è il momento del tentativo successivo, le richieste usano le chiavi in cache (comprese quelle scadute) oppure ricevono subito `EIAM4DJWKSUnavailableException`, con il ritardo rimanente in `RetryAfterSeconds`. I refresh in background seguono le stesse regole.

  Il provider conserva lo stato dei refresh (ultimo refresh, backoff e URI del JWKS ottenuto dalla discovery) per un massimo di 100 issuer. Oltre questo limite scarta lo stato dell'issuer aggiornato meno di recente tra quelli che non hanno un refresh in corso. Una richiesta successiva che ha bisogno del JWKS di quell'issuer avvia subito un refresh, anche se l'intervallo o il backoff precedenti non sarebbero ancora trascorsi.
- **HTTP:** ogni refresh usa un `THTTPClient` distinto creato da `TIAM4DHTTPClientFactory`, con i redirect disabilitati. Le richieste non vengono serializzate. Ogni richiesta è soggetta al timeout di risposta; gli errori di rete, le risposte 429 e le risposte 5xx transitorie vengono ritentati, i timeout e gli errori di certificato no (`GetWithRetry`, al massimo tre tentativi). Un `Retry-After` di un secondo o più fa fallire subito il refresh (`EIAM4DJWKSUnavailableException`), invece di trattenere le altre richieste in attesa delle chiavi di quell'issuer. Le risposte della discovery e del JWKS più grandi di 1 MiB (`IAM4D_METADATA_MAX_RESPONSE_BYTES`) vengono rifiutate qualunque sia lo stato, senza nuovi tentativi, e il loro download viene interrotto (su macOS, iOS e Android le risposte di errore vengono lette fino in fondo e i loro byte scartati). Anche in questo caso viene sollevata `EIAM4DJWKSUnavailableException`. Lo stesso limite di dimensione vale per la discovery nel client Keycloak e in `TIAM4DUserInfoClient`.

Tra gli altri membri ci sono `ClearCache` (svuota le chiavi, la cache negativa, i risultati della discovery e gli intervalli tra i refresh, ma conserva le chiavi manuali e le impostazioni fornite con `SetJWKSUri`), `TryPrefetch(AIssuer)` (popola la cache senza sollevare eccezioni), `NegativeKidCacheCount` e `CachedKeyCount` (per la diagnostica) e `SetSSLValidationMode(AMode)`.

Tutti i metodi pubblici sono thread-safe. Le cache sono protette da `TLightweightMREW`.

### Costruttori e istanze

| Costruttore | Configurazione HTTP | Validatore TLS |
|---|---|---|
| `Create(AHTTPConfig)` | `AHTTPConfig` | proprio, nella modalità di `AHTTPConfig` |
| `Create(AHTTPConfig, ASSLValidator, AHoldSSLMode = True)` | `AHTTPConfig` | `ASSLValidator`, condiviso con il chiamante (valgono i suoi pin); finché è in vita, il provider tiene la riserva (claim) sulla sua modalità (vedere `IIAM4DSSLCertificateValidator`) e `SetSSLValidationMode` la cambia solo se nessun altro componente tiene la riserva. `AHoldSSLMode` False: il chiamante tiene già la riserva sulla modalità di `ASSLValidator` (il client Keycloak, per il provider del proprio validatore dell'id_token); il provider non imposta la modalità né tiene la riserva, e `SetSSLValidationMode` cambia solo la modalità dei suoi download (con un validatore di un'altra implementazione, i certificati di questi download vengono rifiutati finché la modalità del validatore è diversa dalla loro); un validatore in una modalità diversa da quella di `AHTTPConfig` solleva `EIAM4DInvalidConfigurationException`. Il provider scarica le chiavi nella propria modalità (quella di `AHTTPConfig` o dell'ultimo `SetSSLValidationMode`), qualunque sia la modalità corrente del validatore: se il chiamante cambia la modalità del validatore condiviso, il provider non la segue. `nil`: `EArgumentNilException`. |
| `Create(ASSLValidationMode = svmStrict)` | 10 s di connessione, 10 s di risposta | proprio |

- `GetInstance` / `ReleaseInstance`: un'istanza unica per il processo, creata con `Create` (strict, 10 s / 10 s).
- `TIAM4DSharedJWKSProviders` mantiene un provider per ogni configurazione HTTP (modalità SSL e timeout). I client Keycloak che non hanno né chiavi con pin né un validatore personalizzato fornito con `WithSSLValidator` usano questi provider condivisi: così le applicazioni che creano un client per ogni login riusano le chiavi già scaricate. Membri: `Acquire(AHTTPConfig, AIssuer, AJWKSUri)` (restituisce `nil` quando la condivisione è disabilitata), `Clear`, `Count` ed `Enabled` (predefinito `True`; impostarlo a `False` rilascia i provider condivisi). I client con chiavi con pin o con un validatore fornito con `WithSSLValidator` usano invece un provider JWKS dedicato con il proprio validatore. Tutti i membri sono thread-safe.

Di ogni provider creato va tenuto un riferimento `IIAM4DJWKSProvider`. Il provider usa il conteggio dei riferimenti, e i refresh in background si basano su quel riferimento per gestirne la durata.

<!-- snippet ver=3.0 kind=body ctx=jwt,security uses=IAMClient4D.Security.JWT.JWKS -->
```delphi
const
  CIssuer = 'http://localhost:18180/auth/realms/iamclient4d';
var LJWKS := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Create(10000, 20000, svmStrict));
var LJWKSRef: IIAM4DJWKSProvider := LJWKS;
// Nessuna richiesta di discovery: l'indirizzo del JWKS è noto
LJWKS.SetJWKSUri(CIssuer, CIssuer + '/protocol/openid-connect/certs');
LJWKS.SetMinRefreshIntervalSeconds(60);
// I validatori che condividono il provider ne condividono le chiavi
var LApiValidator: IIAM4DJWTValidator := TIAM4DJWTValidator.Create(CIssuer, 'api-server', LJWKSRef, svmStrict);
var LAppValidator: IIAM4DJWTValidator := TIAM4DJWTValidator.Create(CIssuer, 'iam4d-sample-app', LJWKSRef, svmStrict);
```

## Provider crittografici

Unit `IAMClient4D.Security.Crypto.Interfaces` (contratti), `IAMClient4D.Security.Crypto.Factory` (scelta).

Il provider crittografico si sceglie in fase di compilazione in `src/IAMClient4D.Config.inc`, oppure definendo il simbolo corrispondente nelle impostazioni del progetto. Nella libreria viene compilato esattamente un provider; le unit degli altri provider vengono compilate come stub vuoti.

| Simbolo | Define derivato | Firme JWT (unit) | Storage dei token (unit) | Requisiti |
|---|---|---|---|---|
| nessuno (predefinito) | `IAM4D_CRYPTO_LOCKBOX3` | LockBox3: `IAMClient4D.Security.Crypto.LockBox3` | AES-256-CBC + HMAC-SHA256: `IAMClient4D.Storage.Crypto.LockBox3` | LockBox3, incluso in `src/Lib/LockBox3` |
| `IAM4D_TMS` | `IAM4D_CRYPTO_TMS` | TMS Cryptography Pack: `IAMClient4D.Security.Crypto.TMS` | AES-256-GCM: `IAMClient4D.Storage.Crypto.TMS` | TMS Cryptography Pack 1.5.1 o successivo nel search path (licenza commerciale) |
| `IAM4D_TAURUSTLS` | `IAM4D_CRYPTO_TAURUSTLS` | OpenSSL tramite TaurusTLS: `IAMClient4D.Security.Crypto.TaurusTLS`, `IAMClient4D.Crypto.TaurusTLS.Common` | AES-256-GCM: `IAMClient4D.Storage.Crypto.TaurusTLS` | la cartella `Source` di TaurusTLS nel search path (Indy di Delphi; testato con TaurusTLS 1.1), OpenSSL 3.0 o successivo distribuito con l'applicazione |

Definire sia `IAM4D_TMS` sia `IAM4D_TAURUSTLS` provoca un errore fatale di compilazione. Per abilitare uno dei due provider, togliere il punto da `{.$DEFINE IAM4D_TMS}` o da `{.$DEFINE IAM4D_TAURUSTLS}`, poi ricompilare il progetto e le sue dipendenze. TaurusTLS non è incluso nella libreria: va clonato a parte oppure ottenuto inizializzando il submodule facoltativo con `git submodule update --init src/Lib/TaurusTLS`.

| Algoritmi | LockBox3 | TMS | TaurusTLS |
|---|---|---|---|
| RS256, RS384, RS512 | sì | sì | sì |
| PS256, PS384, PS512 | sì | sì | sì |
| ES256, ES384, ES512 | no | sì | sì |
| `GetProviderName` | `LockBox3` | `TMS Cryptography Pack` | `TaurusTLS (OpenSSL)` |

- Tutti i provider accettano chiavi RSA da `MinModulusBits` fino a 16384 bit. TMS supporta la verifica con moduli fino a 8192 bit; con chiavi più grandi la verifica fallisce, anche se per il resto rispettano i requisiti delle chiavi.
- LockBox3 rifiuta i token ES* come non supportati (gli algoritmi ES* sono esclusi dalla sua allow-list predefinita). Chiamare `ECDSAVerify` solleva `EIAM4DCryptoNotSupportedException`.
- TMS supporta la verifica ECDSA solo sul messaggio originale (`IIAM4DECDSAMessageVerifier`). Chiamare `ECDSAVerify` con un digest già calcolato solleva `EIAM4DCryptoNotSupportedException`.
- Tutti e tre i provider si possono usare in modo concorrente. LockBox3 e TMS creano i propri oggetti crittografici separatamente a ogni chiamata.

`TIAM4DCryptoProviderFactory.CreateProvider(AType = cpDefault)` restituisce una nuova istanza del provider compilato. Il valore `cpCustom` solleva `EArgumentException` (è deprecato e verrà rimosso nella 4.0.0; al suo posto va passata l'istanza del provider). `GetDefaultProviderName` restituisce il nome del provider indicato sopra.

### Provider personalizzato

Per usare un proprio provider crittografico, implementare `IIAM4DCryptoProvider` e passarlo a `TUniversalJWTSignatureVerifier.Create(AProvider)` o a un overload di `CreateValidator`. L'implementazione deve supportare l'uso concorrente, perché ogni validatore condivide tra i thread un unico verificatore e quindi un unico provider crittografico.

| Metodo | Contratto |
|---|---|
| `RSAVerifyPKCS1(AExpectedEM, ASignature, AModulus, AExponent)` | `ASignature^e mod n` uguale alla codifica EMSA-PKCS1-v1_5 `AExpectedEM`. Valori big-endian; firma di esattamente k byte. |
| `RSAVerifyPSS(AMessage, ASignature, AModulus, AExponent, AHashAlg, ASaltLen)` | RSASSA-PSS sul messaggio (di cui il provider calcola l'hash). |
| `ECDSAVerify(AHash, AR, AS_, AX, AY, ACurve)` | Sul digest dell'hash della curva (32, 48, 64 byte); `R`, `S`, `x`, `y` della dimensione piena della coordinata. `False` per qualsiasi altra dimensione. Se non è supportato: sollevare `EIAM4DCryptoNotSupportedException`. |
| `GetSupportedAlgorithms`, `SupportsAlgorithm(AAlg)` | Nomi con distinzione tra maiuscole e minuscole. |
| `GetProviderName` | Per i messaggi e il log. |

Come i provider integrati, le implementazioni personalizzate devono rifiutare le chiavi che non superano `TIAM4DRSAPublicKey.IsValid` e le firme la cui lunghezza non è esattamente di k byte. Se il provider ha bisogno del signing input anziché del suo digest, si può implementare anche `IIAM4DECDSAMessageVerifier.ECDSAVerifyMessage(AMessage, ...)`.

### TaurusTLS (OpenSSL)

- RS*: operazione RSA pubblica grezza (`BN_mod_exp`), con il messaggio codificato confrontato in tempo costante. PS* ed ES*: `EVP_DigestVerify` sul messaggio; `ECDSAVerify` su un digest: `EVP_PKEY_verify`.
- Chiavi pubbliche importate come SubjectPublicKeyInfo DER (`d2i_PUBKEY`), senza le API RSA/EC_KEY deprecate in OpenSSL 3.0.
- OpenSSL viene caricato alla creazione del primo provider, con un'operazione thread-safe. Se OpenSSL manca o è precedente alla 3.0, la libreria solleva `EIAM4DOpenSSLException` (`ecCryptoProviderUnavailable`). TaurusTLS carica sia libcrypto sia libssl, quindi vanno distribuite entrambe le librerie. Se l'applicazione usa già TaurusTLS per le connessioni TLS, le stesse librerie vengono condivise.
- Nomi delle librerie cercati da TaurusTLS: su Win64 `libcrypto-4-x64.dll`, poi `-3-x64`; su Win32 `libcrypto-4.dll`, poi `-3`; su Unix `.so.4`, poi `.so.3` (e le libssl corrispondenti). Per le altre piattaforme, vedere la documentazione di TaurusTLS.

`TIAM4DOpenSSL` (unit `IAMClient4D.Crypto.TaurusTLS.Common`), con tutti i membri thread-safe:

| Membro | Descrizione |
|---|---|
| `LibraryPath` | Cartella di libcrypto e libssl. Se vuota: la variabile d'ambiente `OPENSSL_LIBRARY_PATH`, poi il search path del sistema operativo. Ha effetto solo se impostata prima del caricamento di OpenSSL. |
| `EnsureLoaded` | Carica OpenSSL alla prima chiamata e ne controlla la versione; una volta caricato, non prende alcun lock. |
| `VersionNumber`, `VersionText` | Formato `OPENSSL_VERSION_NUMBER`; `major.minor.patch`. |
| `LastErrorMessage` | Svuota la coda degli errori OpenSSL del thread chiamante. |
| `EnterCalls`, `TryEnterCalls`, `LeaveCalls`, `CloseCalls`, `SetUnloadHandler` | Per i provider della libreria: il gate che regola le loro chiamate a OpenSSL (vedere sotto). |

Quando TaurusTLS scarica OpenSSL (`GetOpenSSLLoader.Unload` o finalization delle unit di TaurusTLS), i provider crittografici smettono di accettare chiamate a OpenSSL. Prima di `OPENSSL_cleanup`, un'azione del ciclo di vita di TaurusTLS attende per un massimo di tre secondi che le chiamate in corso terminino e rilascia le chiavi in cache. Finché OpenSSL resta scaricato, tutte le operazioni su `TIAM4DTaurusTLSCryptoProvider` e `TIAM4DTaurusTLSStorageCryptoProvider` sollevano `EIAM4DOpenSSLException`. Quando OpenSSL viene caricato di nuovo, da TaurusTLS oppure tramite `EnsureLoaded` (comprese le chiamate fatte da un nuovo provider o da `VersionNumber`), i provider esistenti tornano utilizzabili.

Se una chiamata non termina entro i tre secondi di attesa, il gate resta chiuso finché quella chiamata è in corso. Le chiavi in cache dell'istanza di OpenSSL scaricata non vengono liberate in quel momento: vengono invece scartate, senza chiamare OpenSSL, prima che un caricamento successivo riapra il gate. Se quella chiamata è ancora in esecuzione quando OpenSSL viene ricaricato, il gate resta chiuso. Al termine della chiamata, la prima invocazione di `EnsureLoaded` (anche attraverso un nuovo provider o `VersionNumber`) scarta le vecchie chiavi e riapre il gate. Se prima avviene un altro scaricamento, è quest'ultimo a scartare le chiavi. Nel frattempo, solo la chiamata rimasta in sospeso può ancora ottenere chiavi dall'istanza di OpenSSL scaricata. Quando inizia la finalization delle unit dei provider, il gate resta chiuso per sempre ed `EnsureLoaded` solleva un'eccezione.

`TIAM4DTaurusTLSCryptoProvider` mantiene una cache delle chiavi pubbliche condivisa da tutte le istanze (esposta tramite membri di classe). Contiene le chiavi analizzate (`EVP_PKEY`) per gli algoritmi PS* ed ES*, indicizzate in base alla loro rappresentazione SubjectPublicKeyInfo DER, quindi una chiave ruotata produce una nuova voce. Gli algoritmi RS* non analizzano le chiavi.

| Membro | Descrizione |
|---|---|
| `KeyCacheCapacity` | Predefinito 64 (`DEFAULT_KEY_CACHE_CAPACITY`), 0 disattiva la cache, al massimo 4096 (`MAX_KEY_CACHE_CAPACITY`); altri valori: `EArgumentOutOfRangeException`. Vengono eliminate per prime le chiavi usate meno di recente. |
| `KeyCacheStats` | `TIAM4DKeyCacheStats`: `Count`, `Capacity`, `Hits`, `Misses`, `Evictions`. |
| `ClearKeyCache` | Libera le chiavi in cache (i contatori vengono mantenuti). |

Le chiavi vengono liberate quando vengono eliminate dalla cache, durante la finalization della unit e quando TaurusTLS scarica OpenSSL. Finché OpenSSL resta scaricato, `ClearKeyCache` e le modifiche a `KeyCacheCapacity` non hanno effetto.

## Validazione dei certificati TLS

Unit `IAMClient4D.Common.Security`.

### Modalità di validazione

`TIAM4DSSLValidationMode`:

| Modalità | Certificato accettato quando |
|---|---|
| `svmStrict` (predefinita) | la piattaforma lo accetta (catena, nome host, date) e, se ci sono chiavi con pin, la sua chiave è tra quelle con pin |
| `svmAllowSelfSigned` | il soggetto non è vuoto e l'ora corrente è compresa nelle date di validità (entrambe in UTC, come le riporta `THTTPClient`); catena e nome host non vengono controllati. Se ci sono chiavi con pin, la sua chiave deve essere tra quelle con pin. Senza pin non è sicura: solo per i test. |

Il client Keycloak sceglie la modalità di validazione con i metodi `WithStrictSSL` e `WithAllowSelfSignedSSL` del builder ([Core.md](Core.it.md)). L'esempio seguente si collega al gateway HTTPS dell'ambiente di esempio (profilo `tls`), che usa un certificato autofirmato:

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('https://localhost:24443/auth', 'iamclient4d', 'iam4d-sample-app')
  .WithAllowSelfSignedSSL // certificato di test: catena e nome host non controllati
  .Build;
```

### Quando viene chiamato il validatore

La libreria installa `OnValidateServerCertificate` su un `THTTPClient` solo quando la validazione del certificato richiede una callback (`TIAM4DHTTPClientSSLHelper.IsCallbackNeeded`): in modalità `svmAllowSelfSigned` oppure quando sono configurati pin di chiavi pubbliche. In modalità `svmStrict` senza pin, la validazione del certificato è interamente a carico della piattaforma. Android fa eccezione: lì la callback viene installata sempre, perché senza callback il `THTTPClient` di Android accetta CA non attendibili e certificati scaduti, registra l'errore in `SecureFailureReasons` ma prosegue con la richiesta. Installare la callback garantisce che l'esito della validazione della piattaforma venga rispettato.

### Pinning delle chiavi pubbliche

- I pin vengono controllati in entrambe le modalità di validazione a ogni richiesta del client, comprese le richieste di discovery, token, UserInfo e logout, e anche nei download del JWKS per la validazione dell'id_token. In modalità `svmStrict`, il certificato deve superare anche i controlli di validazione della piattaforma.
- Un pin è l'hash SHA-256, rappresentato con 64 caratteri esadecimali (senza distinzione tra maiuscole e minuscole), di `TCertificate.PublicKey` così come lo riporta `THTTPClient`: su Windows, Android, macOS e iOS è il modulo RSA in esadecimale maiuscolo. Non è l'hash SPKI definito dalla RFC 7469, perché `THTTPClient` non espone la rappresentazione DER.
- Il pin si può applicare solo alle chiavi pubbliche RSA. Una volta configurati i pin, i certificati per i quali la piattaforma non riporta alcuna chiave pubblica (EC) vengono rifiutati. Su macOS e iOS vengono riportate solo le chiavi RSA a 2048 bit. Il gateway `tls` dell'ambiente di esempio usa un certificato EC P-256 e quindi non può avere un pin.
- Su Linux, libcurl valida i certificati senza invocare la callback. Per questo `AddPinnedPublicKeys` solleva `ENotSupportedException`, e lo stesso fa `Build` quando è configurato `WithPinnedPublicKeys`.
- Prima di ruotare la chiave, aggiungere un pin per la chiave pubblica del certificato successivo, così i client esistenti possono continuare a connettersi dopo la rotazione.

I comandi OpenSSL seguenti calcolano un pin dal certificato del server con lo stesso procedimento usato in `tests/TLS`:

```bash
openssl s_client -connect host:443 -servername host </dev/null | openssl x509 > server.pem
openssl x509 -in server.pem -noout -modulus | cut -d= -f2 | tr -d '\r\n' | openssl dgst -sha256
```

In Delphi, `TIAM4DSSLCertificateValidator.CalculatePublicKeyHash(TCertificate.PublicKey)` produce lo stesso valore: toglie gli spazi, calcola l'hash SHA-256 del testo UTF-8 e ne restituisce la rappresentazione esadecimale. Si aspetta il testo del modulo riportato da `TCertificate.PublicKey`, non una chiave pubblica in formato PEM: l'hash di una chiave PEM non produce un pin corrispondente. Quando un certificato viene rifiutato, il suo hash è incluso nel messaggio passato a `OnCertificateValidation`.

I pin del client si configurano con `WithPinnedPublicKeys` sul builder, oppure con `AddPinnedPublicKeys` e `ClearPinnedPublicKeys` su `IIAM4DClient`. Per il filtro DMVC, usare `PinnedPublicKeys` o `SSLValidator` nella sua configurazione ([DMVC.md](DMVC.it.md)).

### IIAM4DSSLCertificateValidator

| Metodo | Descrizione |
|---|---|
| `SetValidationMode(AMode)`, `GetValidationMode` | Modalità di validazione. Impostare una modalità diversa mentre un componente tiene la riserva sulla modalità (vedere sotto) solleva `EIAM4DInvalidConfigurationException`. |
| `AddPinnedPublicKeys(AHashes)` | Aggiunge pin. Valore vuoto, di lunghezza diversa da 64 caratteri o non esadecimale: `EArgumentException`; su Linux: `ENotSupportedException`. Un array vuoto viene ignorato. |
| `ClearPinnedPublicKeys`, `HasPinnedPublicKeys` | |
| `ValidateCertificate(ACertificate, ASystemAccepted): Boolean` | `ASystemAccepted` è l'esito della piattaforma; in `svmStrict` deve essere richiesto. |

`TIAM4DSSLCertificateValidator` implementa l'interfaccia ed è thread-safe (usa una critical section). La sua modalità predefinita è `svmStrict`. Espone le funzioni di classe `CalculatePublicKeyHash` e `NormalizePublicKeyFormat`. `ValidateCertificateInMode(AMode, ACertificate, ASystemAccepted)` valida un certificato nella modalità `AMode` indicata anziché in quella corrente, usando i pin correnti.

`PinsVersion` tiene traccia delle modifiche ai pin (`AddPinnedPublicKeys`, `ClearPinnedPublicKeys`). `PinsVersionOf(AValidator)` ottiene la versione per qualsiasi validatore: 0 per un'altra implementazione senza pin, `IAM4D_PINS_VERSION_UNKNOWN` per un'altra implementazione con pin. `ClaimValidationModeOf(AValidator, AMode)` chiama `ClaimValidationMode` (descritto sotto) per un `TIAM4DSSLCertificateValidator`; per le altre implementazioni chiama `SetValidationMode(AMode)` e restituisce `nil`, perché non viene tenuta alcuna riserva.

Un validatore passato a `TIAM4DJWKSProvider` o a `TIAM4DUserInfoClient` viene condiviso con il chiamante (per esempio, un authenticator DMVC passa il proprio `SSLValidator`). Il provider o il client usa la modalità di validazione indicata dalla propria configurazione e tiene la riserva su quella modalità per tutta la propria durata. `ClaimValidationMode` restituisce una riserva che vincola la modalità finché non viene rilasciato il suo ultimo riferimento; solo chi tiene la riserva può rilasciarla o cambiare la modalità riservata con `ChangeClaimedValidationMode`.

Se un altro componente richiede una modalità diversa sullo stesso validatore, viene sollevata `EIAM4DInvalidConfigurationException` invece di cambiare la modalità usata dai componenti esistenti. Lo stesso vale per `SetSSLValidationMode` su un provider JWKS e per `SetValidationMode` sul validatore mentre un altro componente tiene la riserva sulla modalità. I componenti configurati con la stessa modalità possono condividere un validatore, come fanno gli authenticator nei web module che usano la stessa configurazione.

Il client Keycloak tiene la riserva sulla modalità della propria configurazione nel suo `SSLValidator`, sia che il validatore gli appartenga sia che lo riceva tramite `WithSSLValidator`. La riserva vale dalla prima configurazione, non prima di essa né dopo una configurazione fallita. I client creati con lo stesso validatore e configurati nella stessa modalità possono quindi condividerlo. Riconfigurare un client con una modalità diversa viene rifiutato finché un altro componente tiene la riserva sulla modalità di quel validatore.

I pin aggiunti a un validatore condiviso valgono dalla richiesta successiva per ogni provider JWKS, client UserInfo e client Keycloak che lo usa. Cancellare i pin in un componente li cancella per tutti. I pool di client HTTP riusano un client solo finché il `PinsVersion` del validatore corrisponde ancora alla versione registrata alla creazione del client, perché una connessione esistente è stata validata con i pin in vigore in quel momento. Quando un validatore personalizzato ha dei pin, i client HTTP non vengono riusati. Su un'implementazione personalizzata dell'interfaccia non viene tenuta alcuna riserva sulla modalità; solo `TIAM4DJWKSProvider.Create` con `AHoldSSLMode` impostato a False controlla che la modalità del validatore corrisponda alla configurazione HTTP.

L'evento `OnCertificateValidation` (`TIAM4DCertificateValidationEvent`: `Sender`, `Certificate`, `Accepted`, `Reason`, `Message`) viene generato dopo la decisione sulla validazione ed è pensato per il log e la diagnostica. Le eccezioni sollevate dal gestore dell'evento vengono ignorate. L'evento scatta solo quando la callback del certificato è installata, come descritto sopra. `Reason` è un `TIAM4DCertificateRejectionReason` con uno dei valori seguenti: `crrNone`, `crrEmptySubject`, `crrNotYetValid`, `crrExpired`, `crrPublicKeyPinningFailed`, `crrSystemValidationFailed` o `crrUnknown`.

Per ricevere gli eventi fin dalla primissima richiesta del client Keycloak (la richiesta di discovery fatta da `Build`), creare il validatore nel proprio codice e passarlo al builder con `WithSSLValidator`. Lo stesso validatore può essere usato anche da un provider JWKS:

<!-- snippet ver=3.0 kind=decl ctx=jwt,security uses=IAMClient4D.Security.JWT.JWKS -->
```delphi
type
  TCertificateLog = class
  public
    procedure CertificateValidated(Sender: TObject; const Certificate: TCertificate;
      Accepted: Boolean; Reason: TIAM4DCertificateRejectionReason; const Message: string);
  end;

procedure TCertificateLog.CertificateValidated(Sender: TObject; const Certificate: TCertificate;
  Accepted: Boolean; Reason: TIAM4DCertificateRejectionReason; const Message: string);
begin
  if not Accepted then
    Writeln('Certificate of ', Certificate.Subject, ' refused: ', Message);
end;

// Provider JWKS i cui download accettano solo una chiave del server con pin
function CreatePinnedJWKSProvider(const ALog: TCertificateLog): IIAM4DJWKSProvider;
var
  LValidator: TIAM4DSSLCertificateValidator;
  LValidatorRef: IIAM4DSSLCertificateValidator;
begin
  LValidator := TIAM4DSSLCertificateValidator.Create;
  LValidatorRef := LValidator;
  LValidator.OnCertificateValidation := ALog.CertificateValidated;
  // SHA-256 del modulo del certificato del server (procedimento OpenSSL descritto sopra)
  LValidator.AddPinnedPublicKeys(['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']);
  Result := TIAM4DJWKSProvider.Create(TIAM4DHTTPClientConfig.Default, LValidatorRef);
end;
```

**Thread dei gestori e lock.** Sia `OnCertificateValidation` sia `ValidateCertificate` di un validatore personalizzato vengono eseguiti all'interno della richiesta HTTP, sul thread che `THTTPClient` usa per validare i certificati. Su Windows, Linux e Android è il thread della richiesta; su macOS e iOS è un thread di `NSURLSession`, mentre il thread della richiesta attende la fine della validazione. Alcune richieste vengono fatte mentre il componente che le invia tiene un lock: tra queste `Configure` del client Keycloak (discovery), il refresh dei token, `Logout` e `RevokeTokens`, e la discovery in `TIAM4DUserInfoClient`. Un gestore deve quindi evitare di:

- Chiamare il componente di cui si sta validando la richiesta, o un client che condivide il validatore. Su macOS e iOS questo provoca un deadlock, perché il thread della richiesta tiene il lock mentre attende il gestore. Sulle altre piattaforme la chiamata rientra nella richiesta già in corso.
- Attendere il main thread (per esempio con `TThread.Synchronize`) o un altro thread che potrebbe chiamare il componente.

Il gestore dovrebbe limitarsi a registrare le informazioni nel log o a passarle a un altro thread, senza attendere che quel thread finisca. La libreria non rileva queste chiamate non sicure.

Un validatore personalizzato deve implementare `IIAM4DSSLCertificateValidator` (vedere la sezione 3.3 di [MIGRATION_3.1.md](../MIGRATION_3.1.it.md)). Lo si collega a un `THTTPClient` tramite `TIAM4DHTTPClientSSLHelper`, oppure lo si passa al client Keycloak con `WithSSLValidator`. `THTTPClient` lo invoca solo in modalità `svmAllowSelfSigned`, quando sono configurati dei pin (`HasPinnedPublicKeys`) oppure su Android. In modalità `svmStrict` senza pin, la validazione è interamente a carico della piattaforma.

## Configurazione del client HTTP

Unit `IAMClient4D.Core`.

### TIAM4DHTTPClientConfig

Questo record contiene le impostazioni del client HTTP. `ConnectionTimeout` limita la risoluzione del nome e l'apertura della connessione. `ResponseTimeout` limita l'intera richiesta fatta dalla libreria, compresi connessione, invio e ricezione della risposta, e fa anche da timeout di invio. Entrambi i valori sono in millisecondi. Su macOS, iOS e Android il timeout di risposta limita solo l'attesa dei dati in arrivo, quindi una risposta che continua ad arrivare a poco a poco non viene interrotta.

| Membro | Descrizione |
|---|---|
| `Create(AConnectionTimeout = 30000, AResponseTimeout = 60000, ASSLValidationMode = svmStrict)` | |
| `Default` | 30000, 60000, `svmStrict`. |
| `FromClientConfig(AClientConfig)` | Timeout e modalità SSL di un `TIAM4DClientConfig`. |
| `ConnectionTimeout`, `ResponseTimeout`, `SSLValidationMode` | Lettura e scrittura. |

### TIAM4DHTTPClientFactory

La factory crea istanze di `THTTPClient` che il chiamante deve liberare. Ogni client usa i timeout configurati, imposta `SendTimeout` a `ResponseTimeout` e si identifica con lo user agent `IAMClient4D/` seguito da `IAM4D_VERSION` (`IAMClient4D/3.1.0`). Imposta anche `HandleRedirects = False`: le risposte 3xx vengono restituite anziché seguite, perché un redirect potrebbe inviare le credenziali a un URL `http://` o a un altro host senza il controllo dei pin.

| Metodo | Descrizione |
|---|---|
| `CreateHTTPClient(AConfig)`, `CreateHTTPClient(AClientConfig)`, `CreateHTTPClient` | Modalità SSL della configurazione (per l'ultimo, la configurazione predefinita). `svmAllowSelfSigned` usa un validatore condiviso in quella modalità, senza pin. |
| `CreateHTTPClient(AClientConfig, ASSLHelper)` | Valida con il validatore di `ASSLHelper` (pin compresi); il chiamante mantiene in vita l'helper e lo libera. |
| `Execute(AClient, AMethod, AURL, ASource, AHeaders, AMaxResponseBytes = 0)` | Esegue una richiesta con `ResponseTimeout` come limite di tempo complessivo. WinHTTP di per sé applica il timeout a ogni singola operazione di rete; su Windows è la libreria ad annullare la richiesta allo scadere del limite. Su macOS, iOS e Android non c'è un limite di tempo complessivo per la richiesta. Solleva `EIAM4DNetworkTimeoutException`, `EIAM4DSSLCertificateException` (certificato rifiutato) o `EIAM4DNetworkUnreachableException` (altri errori di rete), mai una `ENetException` grezza. Quando `AMaxResponseBytes` è maggiore di 0, un corpo che supera quel limite solleva `EIAM4DResponseTooLargeException` qualunque sia lo stato e il download viene interrotto. Su macOS, iOS e Android le risposte con stato 300 o superiore vengono lette fino in fondo e scartate. |
| `GetWithRetry(AClient, AUrl, AHeaders, AMaxRetries = 3, AMaxResponseBytes = 0, AMaxRetryAfterSeconds = IAM4D_POST_RETRY_AFTER_MAX_SECONDS)` | Fa fino ad `AMaxRetries` tentativi in caso di errori di rete (con backoff esponenziale), risposte 429 e risposte 5xx transitorie. I ritardi tra i tentativi seguono le regole di `PostFormUrlEncodedWithRetry`, con `Retry-After` limitato ad `AMaxRetryAfterSeconds`. Le altre risposte 4xx, i timeout, gli errori di certificato e i corpi di risposta troppo grandi non vengono ritentati. Dopo l'ultimo tentativo, o se il ritardo richiesto non si può rispettare, la risposta 429/5xx viene restituita anziché sollevata come eccezione. |
| `PostFormUrlEncodedWithRetry(AClient, AUrl, AForm, AHeaders, AMaxRetries = 3)` | La POST non è idempotente, quindi le richieste vengono ritentate solo dopo una risposta 429 o 503. Il nuovo tentativo segue `Retry-After` (secondi in forma decimale) oppure, se l'header manca, un backoff. La risposta viene restituita subito se `Retry-After` non è espresso in secondi decimali (per esempio una data HTTP o `0x1E`), se supera `IAM4D_POST_RETRY_AFTER_MAX_SECONDS` (30) o se andrebbe oltre il tempo rimanente di `ResponseTimeout`, misurato dall'inizio della chiamata. Errori di rete, timeout e altri codici di stato non vengono ritentati. Dopo l'ultimo tentativo la risposta viene restituita anziché sollevata come eccezione. Il corpo della richiesta (quello usato da `THTTPClient.Post`) viene codificato una sola volta e azzerato dopo l'ultimo tentativo. `AForm` resta di proprietà del chiamante. |
| `EncodeFormBody(AForm)` | Codifica `AForm` come corpo `application/x-www-form-urlencoded` con la stessa rappresentazione in byte di `THTTPClient.Post`. Per non lasciare copie dei valori nella memoria liberata, le righe vengono lette una sola volta senza copiarle e i buffer UTF-8 vengono azzerati. Il buffer restituito va azzerato dal chiamante (`SecureZero`). Le richieste di token, revoca e logout del client usano questa routine. |
| `TryParseRetryAfter(AValue, out ASeconds)` | `Retry-After` nella forma delay-seconds: solo cifre decimali (gli spazi intorno vengono ignorati). |

`TIAM4DHTTPClientSSLHelper` collega un `IIAM4DSSLCertificateValidator` a `THTTPClient.OnValidateServerCertificate`. Tra i suoi membri ci sono `ValidateServerCertificate`, `ValidateServerCertificateStrict`, `ValidateServerCertificateSelfSigned`, `KeepPlatformVerdict`, `IsCallbackNeeded` e `SSLValidator`.

`HandlerFor(AMode)` restituisce il gestore adatto a un client creato in `AMode`: `ValidateServerCertificateSelfSigned` per `svmAllowSelfSigned`, `ValidateServerCertificateStrict` per `svmStrict`. Con un `TIAM4DSSLCertificateValidator` il gestore valida in `AMode` qualunque sia la modalità corrente del validatore, quindi un successivo cambio di modalità su un validatore condiviso non ha effetto sui client HTTP già creati. Le altre implementazioni non possono validare in una modalità indicata esplicitamente: validano solo se la loro modalità corrente è `AMode`, altrimenti il certificato viene rifiutato. Per questo i validatori personalizzati devono applicare `SetValidationMode` e riportare la modalità corrente in `GetValidationMode`. I client della libreria usano questo helper, che va liberato da chi lo possiede.

`IIAM4DClient.CreateHTTPClient` restituisce un client con la configurazione SSL e i pin del client Keycloak ([Core.md](Core.it.md)).

### Versioni TLS e cipher suite

Le versioni TLS e le cipher suite dipendono dalla piattaforma. La libreria non imposta una versione TLS minima né configura le cipher suite, quindi non rifiuta un server per la sua versione TLS se il sistema operativo la accetta. Tutte le richieste della libreria (discovery, token, JWKS, UserInfo, logout, revoca e Admin API), comprese quelle fatte tramite `TIAM4DAuthorizedHTTPClient`, usano `THTTPClient` e quindi lo stack TLS della piattaforma. Per imporre TLS 1.2 o successivo a tutte queste richieste, lo stack TLS va configurato a livello di sistema. Il provider crittografico scelto (`IAM4D_TAURUSTLS`, `IAM4D_TMS`) non interviene nelle connessioni TLS.

Per le proprie richieste interne la libreria lascia vuoto `THTTPClient.SecureProtocols`, così la scelta delle versioni del protocollo spetta al sistema. La libreria non offre alcuna opzione per cambiare questa impostazione. Se si configura direttamente un `THTTPClient`, come quello restituito da `IIAM4DClient.CreateHTTPClient` o esposto da `TIAM4DAuthorizedHTTPClient.HTTPClient`, la RTL di Delphi 13 gestisce l'impostazione così:

| Piattaforma | Stack TLS | `SecureProtocols` |
|---|---|---|
| Windows | WinHTTP (Schannel) | Imposta le versioni della sessione WinHTTP. Se WinHTTP rifiuta l'insieme (un Windows senza TLS 1.3 in WinHTTP), la RTL lo imposta di nuovo senza TLS 1.3 e non controlla il risultato. |
| Linux | libcurl | Ignorato: le versioni le scelgono libcurl e la sua libreria TLS. |
| macOS, iOS | `NSURLSession` | La versione più bassa e quella più alta dell'insieme diventano il minimo e il massimo: una versione esclusa che si trova tra le due viene abilitata lo stesso. |
| Android | `HttpsURLConnection` | Nessun effetto: la RTL imposta le versioni su un `SSLEngine` che la connessione non usa. |

## Regole per l'HTTP in chiaro

La libreria considera un URL come HTTP in chiaro verso un host diverso dal loopback se lo schema è `http` e l'host non è né `localhost`, né un indirizzo IPv4 letterale in `127.0.0.0/8`, né `::1` (`TIAM4DClientConfig.IsInsecureHTTPURL`). Gli URL che non si riescono ad analizzare vengono trattati come non di loopback. Un nome host come `127.0.0.1.example.com` non conta come loopback. Anche un URL `http` che non inizia con `http://` viene trattato come non di loopback: la RTL interpreta le barre rovesciate come barre e invia `http:\\host` in HTTP in chiaro.

Dove sono ammessi solo URL HTTP(S), l'URL deve iniziare con `http://` o `https://` e contenere un host (`TIAM4DClientConfig.IsWellFormedHTTPURL`). La regola vale per il `BaseURL` del client Keycloak e dell'Admin API, per l'issuer e l'endpoint UserInfo di `TIAM4DUserInfoClient`, per gli endpoint del documento di discovery e per il redirect URI post-logout. Gli URL non validi sollevano `EIAM4DInvalidConfigurationException`, che indica il valore errato, anche quando `AllowInsecureHTTP` è abilitato.

| Dove | Regola | Deroga |
|---|---|---|
| `BaseURL` del client Keycloak e URL della callback esterna | HTTP in chiaro verso un host diverso dal loopback: `EIAM4DInvalidConfigurationException` al `Build` o alla configurazione | `WithAllowInsecureHTTP` (builder), `TIAM4DClientConfig.WithAllowInsecureHTTP` |
| Redirect URI post-logout di `GenerateLogoutURL` | Solo HTTP(S); HTTP in chiaro verso un host diverso dal loopback rifiutato | lo stesso `AllowInsecureHTTP` |
| Documento di discovery di un realm `https` | Qualsiasi endpoint `http` (authorization, token, userinfo, end session, revocation, JWKS): `EIAM4DInvalidConfigurationException` | nessuna |
| Documento di discovery di un realm `http` | Senza l'abilitazione esplicita, HTTP in chiaro verso un host diverso dal loopback rifiutato, anche per un realm sul loopback e per un documento messo in cache da un client con l'abilitazione esplicita | `AllowInsecureHTTP` del client |
| App redirect (`WithAppRedirect`) | Solo schemi URI a uso privato; `http` e `https` rifiutati (`EArgumentException`) | nessuna |
| Provider JWKS | `jwks_uri` deve essere HTTP(S), e HTTPS per un issuer HTTPS | nessuna |
| `TIAM4DUserInfoClient`, `User.UserInfoEndpoint` di DMVC | Un endpoint UserInfo indicato esplicitamente non può essere in HTTP in chiaro verso un host diverso dal loopback, a meno che non lo sia anche l'issuer (un issuer vuoto conta come `https`); altrimenti `EIAM4DInvalidConfigurationException` alla creazione, in DMVC un errore all'avvio. Un endpoint ottenuto dalla discovery deve essere `https` se l'issuer è `https`, e non può essere in HTTP in chiaro verso un altro host se l'issuer è sul loopback | `AAllowInsecureHTTP` dei costruttori, `User.AllowInsecureHTTP` (non per l'endpoint ottenuto dalla discovery di un issuer `https`) |
| `TIAM4DAuthorizedHTTPClient` | Bearer non inviato in HTTP in chiaro verso un host diverso dal loopback (`EIAM4DInvalidConfigurationException`); un URL che non è HTTP(S): `EArgumentException`; redirect mai seguiti | proprietà `AllowInsecureHTTP` |
| Base URL dell'Admin API ([AdminAPI.md](AdminAPI.it.md#creazione-del-manager)) | HTTP in chiaro verso un host diverso dal loopback: `EIAM4DInvalidConfigurationException` alla creazione | `AAllowInsecureHTTP` dei costruttori; con `Create(AClient, ...)`, anche l'`AllowInsecureHTTP` del `TIAM4DKeycloakClient` per gli host del suo `BaseURL` e del suo issuer |

In tutta la libreria `AllowInsecureHTTP` vale `False` per impostazione predefinita. Abilitarlo permette a codici di autorizzazione, token, password e client secret di viaggiare in chiaro. Va usato solo negli ambienti di test (per esempio quando un telefono si collega a un'istanza di Keycloak sulla rete locale), mai in produzione.

<!-- snippet ver=3.0 kind=body ctx=client -->
```delphi
// Keycloak sulla LAN, raggiunto da un dispositivo di test
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://192.168.1.10:18180/auth', 'iamclient4d', 'iam4d-sample-app')
  .WithAllowInsecureHTTP // solo ambienti di test
  .Build;
```

Quando vengono usati indipendentemente dal client, il validatore e il provider JWKS applicano solo la regola su `jwks_uri` descritta sopra: un issuer `http://` viene accettato su qualsiasi host.

## Test

| Cartella | Contenuto |
|---|---|
| [tests/JWT](../../tests/JWT/README.it.md) | Validatore e provider JWKS contro un identity provider fittizio: `alg`, isolamento degli issuer, raffiche di `kid` sconosciuti, intervallo tra i refresh, cache negativa, chiavi scadute, solo chiavi di firma, issuer della discovery, `SetJWKSUri`, cache dei token, replay di `jti` in parallelo. |
| [tests/Crypto](../../tests/Crypto/README.it.md) | Ogni provider crittografico con i vettori JWS delle RFC 7515/7520 e di OpenSSL, vettori AES-256-GCM, storage AES dei token. |
| [tests/TLS](../../tests/TLS/README.it.md) | Modalità di validazione e pinning su handshake TLS reali (Windows, Linux). |
