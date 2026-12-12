# Guida di riferimento allo storage dei token

<!-- Traduzione italiana di docs/reference/Storage.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](Storage.md) | **Italiano**

Questa guida spiega come il client Keycloak conserva i propri token: l'interfaccia dello storage, lo storage in memoria cifrato con AES fornito dalla libreria, i provider crittografici disponibili, la gestione delle chiavi e l'integrazione di storage personalizzati. Per i flussi di autenticazione del client, vedere [Core.md](Core.it.md). La scelta del provider crittografico in fase di compilazione è descritta in [Security.md](Security.it.md#provider-crittografici).

## Indice

- [Interfaccia](#interfaccia)
- [Come il client usa lo storage](#come-il-client-usa-lo-storage)
- [Storage AES in memoria](#storage-aes-in-memoria)
- [Provider crittografici dello storage](#provider-crittografici-dello-storage)
- [Chiavi e AAD](#chiavi-e-aad)
- [Storage personalizzato](#storage-personalizzato)
- [Piattaforme](#piattaforme)

## Interfaccia

L'interfaccia `IIAM4DTokenStorage` è definita in `IAMClient4D.Storage.Core`. I suoi metodi rispettano i contratti seguenti:

| Metodo | Contratto |
|---|---|
| `SaveTokens(const Tokens: TIAM4DTokens)` | Sostituisce i token memorizzati. Se il metodo solleva un'eccezione, i token memorizzati in precedenza devono restare invariati. |
| `LoadTokens: TIAM4DTokens` | Restituisce i token memorizzati, oppure un record vuoto (`Default(TIAM4DTokens)`) se non ce ne sono. Solleva un'eccezione solo se i dati non si possono leggere (dati corrotti, decifratura fallita o formato non supportato). Vedere **Una lettura che fallisce** più avanti. |
| `ClearTokens` | Rimuove i token. |
| `HasTokens: Boolean` | Indica se ci sono token memorizzati. |
| `IsAccessTokenValid: Boolean` | Restituisce `True` se ci sono token memorizzati e l'ora corrente è precedente ad `AccessTokenExpiry` meno il margine di scadenza. Il margine non supera la metà della durata del token (vedere **Margine di scadenza** più avanti). |
| `IsRefreshTokenValid: Boolean` | Applica lo stesso controllo a `RefreshTokenExpiry`. Un refresh token senza una scadenza locale usa la data nel lontano futuro `IAM4D_NO_TOKEN_EXPIRY`, con le stesse regole di confronto. |

Il record `TIAM4DTokens` (unit `IAMClient4D.Core`) contiene `AccessToken`, `RefreshToken`, `IDToken`, `ExpiresIn`, `RefreshExpiresIn`, `AccessTokenExpiry`, `RefreshTokenExpiry` (`TDateTime` in UTC) e `Scope` (gli scope concessi, come stringa separata da spazi). Per la serializzazione il record offre `TIAM4DTokens.ToJSONObject` e `FromJSONObject`; `TIAM4DTokenSerializer` (unit `IAMClient4D.Common.TokenSerializer`) offre anche `ToJSONString`, `FromJSONString`, `ToBytes` e `FromBytes`. Le date di scadenza vengono serializzate in formato ISO 8601 UTC.

Quando la risposta del token endpoint contiene un `refresh_expires_in` pari a 0, oppure non lo contiene affatto (come nel caso di un token offline di Keycloak), `RefreshTokenExpiry` viene impostato a `IAM4D_NO_TOKEN_EXPIRY` (9999-01-01 UTC): il client può allora usare il refresh token finché il server non lo rifiuta. Se la risposta non contiene un refresh token, `RefreshTokenExpiry` viene impostato ad `AccessTokenExpiry`: la sessione termina alla scadenza dell'access token.

## Come il client usa lo storage

Questa sezione descrive come `TIAM4DKeycloakClient` interagisce con `IIAM4DTokenStorage`. Ogni storage personalizzato deve supportare questo comportamento:

- **Nessuno storage indicato**: quando `TIAM4DKeycloakClient.Create` riceve `nil` come storage, crea uno storage in memoria cifrato con AES, con una chiave casuale di 32 byte, l'AAD `IAMClient4D/v1` e un margine di scadenza di 120 secondi (limitato alla metà della durata di ciascun token). Il builder usa gli stessi valori predefiniti quando non viene chiamato alcun metodo per lo storage, ma rispetta il margine configurato con `WithTokenExpiryBuffer`.
- **Cancellazione alla configurazione**: il client chiama `ClearTokens` sia quando viene creato sia quando viene configurato (`Build`, `BuildAsync`). Gli eventuali token lasciati nello storage da un'esecuzione precedente o da un altro client vengono scartati. La libreria non supporta la persistenza della sessione tra un riavvio e l'altro dell'applicazione.
- **Scritture**: durante login, refresh, logout e revoca, il client chiama `SaveTokens` e `ClearTokens` tenendo un lock. Queste operazioni devono quindi essere brevi.
- **Un salvataggio che fallisce**: il client si affida al fatto che, se un salvataggio fallisce, lo storage conservi i token memorizzati in precedenza.

  Se i token ottenuti durante un login non si possono salvare, il client scarta il nuovo login e chiude la relativa sessione Keycloak, lasciando intatti la sessione e l'utente precedenti.

  Se un salvataggio fallisce durante un refresh dei token, il client chiude la sessione: cancella i token memorizzati (con la rotazione dei refresh token, quello memorizzato in precedenza non è più valido), chiude la sessione Keycloak usando il refresh token appena emesso e propaga l'eccezione dello storage. La chiamata successiva richiede un nuovo login. Se fallisce il salvataggio di un token Client Credentials rinnovato, il client cancella i token, come per qualsiasi altro errore di rinnovo.
- **Letture**: `HasTokens`, `LoadTokens`, `IsAccessTokenValid` e `IsRefreshTokenValid` si possono chiamare da qualsiasi thread, ma vengono eseguiti sotto lo stesso lock delle scritture. Non vengono mai eseguiti in parallelo a un salvataggio o a una cancellazione dello stesso client.
- **Lock tenuti durante una chiamata**: durante ogni chiamata a un metodo dello storage, il client tiene il proprio lock dei token. A seconda dell'operazione, può tenere anche uno dei lock seguenti:

  - il lock della configurazione, quando chiama `ClearTokens` durante `Configure`, `Build` o `BuildAsync`;
  - il lock di completamento del login, quando salva su un worker thread i token ottenuti tramite `StartAuthorizationFlowAsync`;
  - il lock del refresh, durante `GetAccessToken`, `GetUserInfo` e `LoadUser` quando rinnovano i token, e durante `Logout` e `RevokeTokens`.

  Questi lock sono rientranti. Per evitare deadlock e comportamenti inattesi, un metodo dello storage non deve:
  - attendere il main thread (con `TThread.Synchronize` o aspettando una chiamata accodata con `TThread.Queue`), né un altro thread che potrebbe chiamare il client. Quel thread potrebbe essere in attesa proprio del lock già tenuto dal metodo dello storage, e ne risulterebbe un deadlock. Basta anche solo una chiamata concorrente a `IsAuthenticated` o a `GetAccessToken` sul main thread;
  - chiamare il metodo `Configure` del client. La chiamata acquisirebbe il lock della configurazione dopo quello dei token, invertendo l'ordine dei lock di una chiamata a `Configure` su un altro thread. Sullo stesso thread, i token in corso di salvataggio potrebbero sopravvivere alla nuova configurazione;
  - chiamare il client in alcun modo. Una chiamata dallo stesso thread non si blocca, ma può rientrare nello storage mentre un'operazione è ancora in corso.

  Per avvisare l'applicazione, usare `TThread.Queue` senza attendere l'esecuzione della callback accodata. La libreria non rileva queste chiamate vietate.
- **Una lettura che fallisce**: se un metodo di lettura solleva un'eccezione, il client chiude la sessione chiamando `ClearTokens`, scarta l'utente e propaga l'eccezione dello storage; `IsAuthenticated` restituisce invece `False`. Per questo uno storage dovrebbe sollevare eccezioni solo quando i dati non si possono leggere. I problemi transitori, come un file temporaneamente bloccato da un altro processo o un database non disponibile per breve tempo, vanno ritentati all'interno dello storage: propagarli disconnetterebbe l'utente.
- **Una cancellazione che fallisce**: se `ClearTokens` solleva un'eccezione mentre il client sta chiudendo una sessione (logout, revoca, refresh rifiutato, salvataggio fallito durante un refresh o lettura fallita), il client considera comunque la sessione chiusa. Smette di leggere i token rimasti nello storage finché un login riuscito non salva nuovi token o una cancellazione successiva non va a buon fine. `IsAuthenticated` restituisce `False` e `GetAccessToken` richiede un nuovo login (o, con Client Credentials, richiede un nuovo token).

  La chiamata propaga l'errore dello storage, tranne `IsAuthenticated`, che restituisce `False`. A questa regola ci sono altre due eccezioni: quando un refresh restituisce un ID token che appartiene a un'altra identità, oppure un ID token il cui `at_hash` non corrisponde al nuovo access token, prevale l'errore di validazione originale. L'errore dello storage viene incluso nel suo `Context` con la chiave `IAM4D_CONTEXT_TOKEN_STORAGE_ERROR`.
- **Margine di scadenza**: per stabilire la validità dei token il client si affida a `IsAccessTokenValid` e `IsRefreshTokenValid`. Quando l'access token non è più valido, rinnova i token (Authorization Code e password grant) o richiede un nuovo access token (Client Credentials). `IsAuthenticated` usa `IsRefreshTokenValid` per Authorization Code e il password grant, e `IsAccessTokenValid` per Client Credentials.

  Lo storage AES limita il margine di scadenza alla metà della durata del token. Usa `ExpiresIn` per l'access token e `RefreshExpiresIn` per il refresh token (oppure `ExpiresIn` se non c'è un refresh token). In questo modo un token che dura meno del doppio del margine configurato resta utilizzabile per la prima metà della sua durata, invece di essere considerato subito scaduto. In passato, per esempio, un refresh token da 60 secondi con il margine predefinito di 120 secondi faceva restituire `False` a `IsAuthenticated` subito dopo il login.

  Se la durata è 0 o negativa (sconosciuta), viene usato l'intero margine configurato. Un margine negativo viene trattato come 0. Gli storage personalizzati possono applicare la stessa logica con `TIAM4DTokenExpiry` (unit `IAMClient4D.Storage.Core`): `IsValid(Expiry, LifetimeSeconds, BufferSeconds)`, insieme ad `AccessLifetimeSeconds` e `RefreshLifetimeSeconds` di un record `TIAM4DTokens`.
- **Invalidazione**: dopo una risposta 401, `InvalidateAccessToken` salva gli stessi token con `AccessTokenExpiry := 0`. Lo storage deve allora restituire `False` da `IsAccessTokenValid`.

## Storage AES in memoria

La classe `TIAM4DAESMemoryTokenStorageRawKey32` (unit `IAMClient4D.Storage.AESMemoryTokenStorage`) implementa `IIAM4DTokenStorage`. I token vengono cifrati e conservati esclusivamente nella memoria del processo: lo storage non li scrive mai su disco e vanno persi quando il processo termina.

| Costruttore | Descrizione |
|---|---|
| `Create(AKey32, AAAD: TBytes; ATokenExpiryBufferSeconds = 120)` | Usa il provider crittografico scelto in fase di compilazione, con `AKey32` come chiave. Una chiave di lunghezza diversa da 32 byte solleva `EIAM4DStorageException`. |
| `Create(ACryptoProvider: IIAM4DStorageCryptoProvider; AAAD: TBytes; ATokenExpiryBufferSeconds = 120)` | Usa il provider crittografico per lo storage indicato. Un provider `nil` o un margine negativo sollevano `EIAM4DStorageException`. |

Entrambi i costruttori applicano un margine di scadenza limitato alla metà della durata di ciascun token (vedere **Margine di scadenza** più sopra).

Lo storage conserva una propria copia di `AAAD`, mentre la chiave di cifratura resta all'interno del provider crittografico.

Lo storage si comporta così:

- **Salvataggio**: i token vengono serializzati in JSON UTF-8, preceduti da una lunghezza di 4 byte in big-endian e cifrati con l'AAD. Il blob risultante è formato da due byte di versione (formato 1.0) seguiti dall'output del provider. Il blob precedente viene cancellato in modo sicuro. I payload più grandi di 10 MiB (`MAX_FRAME_SIZE`) vengono rifiutati.
- **Caricamento**: lo storage controlla la versione del formato (versione principale 1), usa il provider per decifrare e autenticare i dati e poi analizza il risultato.
- **Controlli di scadenza senza decifratura**: lo storage conserva in chiaro, accanto al blob cifrato, `AccessTokenExpiry`, `RefreshTokenExpiry` e la durata di entrambi i token. Così `IsAccessTokenValid` e `IsRefreshTokenValid` possono controllare la scadenza senza decifrare i token. Entrambi confrontano la scadenza con `TDateTime.NowUTC` tramite `TIAM4DTokenExpiry.IsValid`.
- **Errori**: se la serializzazione o la cifratura fallisce durante `SaveTokens`, il metodo solleva `EIAM4DStorageException` ("Failed to save tokens (RawKey32): ...") e conserva i token memorizzati in precedenza. Durante `LoadTokens`, un blob di due byte o meno ("Corrupted blob (too short).") o con una versione principale non supportata ("Unsupported blob format version ...") solleva `EIAM4DStorageException` senza cancellare i token. Un errore di decifratura, di autenticazione o di analisi solleva `EIAM4DStorageException` ("Failed to load tokens (RawKey32): ...", con il motivo dell'errore indicato dal provider) e cancella i token.
- **Cancellazione sicura**: i buffer in chiaro e la stringa JSON serializzata vengono sovrascritti, come il vecchio blob a ogni salvataggio. Il blob e l'AAD vengono sovrascritti alla distruzione. I buffer di byte vengono sovrascritti in tre passate: zeri, `$FF`, poi di nuovo zeri.
- **Thread safety**: lo storage si può usare in modo concorrente e si basa su `TLightweightMREW`. `HasTokens` e i controlli di scadenza acquisiscono un lock condiviso, mentre `SaveTokens`, `LoadTokens` e `ClearTokens` acquisiscono un lock esclusivo (un caricamento che non riesce a decifrare il blob cancella i token). Tutte le chiamate al provider crittografico avvengono sotto il lock esclusivo, quindi non è necessario che il provider stesso sia thread-safe.

## Provider crittografici dello storage

Il contratto del provider crittografico per lo storage è definito in `IAMClient4D.Storage.Crypto.Interfaces`, la factory in `IAMClient4D.Storage.Crypto.Factory`. Il provider dello storage viene scelto in fase di compilazione insieme al provider crittografico per i JWT (`IAM4D_TMS`, `IAM4D_TAURUSTLS` o nessuno dei due; vedere [Security.md](Security.it.md#provider-crittografici)).

| | LockBox3 (predefinito) | TMS (`IAM4D_TMS`) | TaurusTLS (`IAM4D_TAURUSTLS`) |
|---|---|---|---|
| Classe (unit) | `TIAM4DLockBox3StorageCryptoProvider` (`IAMClient4D.Storage.Crypto.LockBox3`) | `TIAM4DTMSStorageCryptoProvider` (`IAMClient4D.Storage.Crypto.TMS`) | `TIAM4DTaurusTLSStorageCryptoProvider` (`IAMClient4D.Storage.Crypto.TaurusTLS`) |
| `GetAlgorithm` | `AES-256-CBC-HMAC-SHA256` | `AES-256-GCM` | `AES-256-GCM` |
| Costruzione | Encrypt-then-MAC | AEAD | AEAD (OpenSSL `EVP_aes_256_gcm`) |
| Chiavi | `Kenc = HMAC-SHA256(Key32, 'enc')`, `Kmac = HMAC-SHA256(Key32, 'mac')` | `Key32` usata direttamente | `Key32` usata direttamente |
| Frame | `[IV 16][ciphertext][HMAC tag 32]` | `[nonce 12][ciphertext][tag 16]` | `[nonce 12][ciphertext][tag 16]` |
| Valori casuali | IV di 16 byte dal CSPRNG | Nonce dal CSPRNG | Nonce da `RAND_bytes` |
| Thread-safe | no | no | sì |

- **LockBox3** usa AES-256-CBC standard con padding PKCS#7 (da 1 a 16 byte), così il testo cifrato è sempre formato da uno o più blocchi completi. Il tag di autenticazione è `HMAC-SHA256(Kmac, AAD || IV || ciphertext || length of AAD as 8-byte big-endian)`: viene confrontato in tempo costante e verificato prima della decifratura. I frame prodotti dalle versioni precedenti alla 3.1 non sono supportati.
- **TMS**: se il tag di autenticazione non corrisponde, il testo in chiaro scritto dalla libreria viene cancellato in modo sicuro.
- **TaurusTLS** carica OpenSSL quando viene creato il provider. Se OpenSSL manca o ha una versione precedente alla 3.0, solleva `EIAM4DOpenSSLException`.
- Ogni provider cancella in modo sicuro il proprio materiale crittografico alla distruzione.

Ogni provider usa un formato di frame diverso, quindi un blob scritto da un provider non può essere letto da un altro. Per uno storage in memoria questo non è un problema.

`TIAM4DStorageCryptoProviderFactory` offre i metodi seguenti:

| Metodo | Descrizione |
|---|---|
| `CreateProvider(AKey32; AType = scpDefault)` | Crea una nuova istanza del provider scelto in fase di compilazione. Una chiave di lunghezza diversa da 32 byte, oppure `scpCustom`, solleva `EArgumentException`. `scpCustom` è deprecato e verrà rimosso nella 4.0.0: passare invece direttamente allo storage l'istanza del provider. |
| `GetDefaultProviderName` | `LockBox3`, `TMS Cryptography Pack` o `TaurusTLS (OpenSSL)`. |
| `GetDefaultAlgorithmName` | `AES-256-CBC-HMAC-SHA256` o `AES-256-GCM`. |

Per implementare un proprio provider crittografico, usare l'interfaccia `IIAM4DStorageCryptoProvider`:

| Metodo | Contratto |
|---|---|
| `Encrypt(APlaintext, AAAD): TBytes` | Restituisce un frame cifrato autosufficiente, che comprende l'IV o il nonce e il tag di autenticazione. In caso di errore solleva `EIAM4DStorageEncryptionException`. |
| `Decrypt(ACiphertext, AAAD): TBytes` | Autentica il testo cifrato e l'AAD prima di restituire il testo in chiaro. Dati manomessi, una chiave errata o un AAD diverso sollevano `EIAM4DStorageDecryptionException`. |
| `GetProviderName`, `GetAlgorithm` | Restituiscono i nomi del provider e dell'algoritmo, per i messaggi e il log. |

Non è necessario che il provider sia thread-safe, perché lo storage AES serializza tutte le chiamate che gli rivolge. Alla distruzione, però, deve cancellare in modo sicuro il proprio materiale crittografico.

Le eccezioni crittografiche dello storage sono definite in `IAMClient4D.Storage.Crypto.Interfaces`. La classe base, `EIAM4DStorageCryptoException`, discende da `EIAM4DException`, espone la proprietà `ProviderName` e usa l'`ErrorCode` `ecUnknown`. Le sue discendenti sono `EIAM4DStorageEncryptionException` (`ecStorageEncryptionFailed`) e `EIAM4DStorageDecryptionException` (`ecStorageDecryptionFailed`). Lo storage AES incapsula queste eccezioni in `EIAM4DStorageException`.

## Chiavi e AAD

La chiave di cifratura protegge i token da un'esposizione parziale della memoria del processo, per esempio tramite crash dump o pagine di memoria finite nel file di swap, purché la chiave stessa non venga esposta. Poiché la chiave si trova nello stesso processo, questa protezione non vale contro un attaccante in grado di leggere sia i token cifrati sia la chiave.

| Chiamata del builder | Chiave | AAD |
|---|---|---|
| Nessuna, oppure `WithIAMClient4DAESStorage` | Chiave casuale di 32 byte generata dal CSPRNG al momento di `Build` | `IAMClient4D/v1` |
| `WithIAMClient4DAESStorage(AKey32, AAAD = nil)` | Una copia di `AKey32`. Una chiave di lunghezza diversa da 32 byte solleva `EArgumentException` | `AAAD`, oppure `IAMClient4D/v1` se vuoto |
| `WithCustomStorage(AStorage)` | quella dello storage | quello dello storage |

- Il builder conserva una propria copia della chiave e dell'AAD finché non viene distrutto, e a quel punto le azzera. La propria copia va cancellata dopo `Build` con `SecureZero` di `IAMClient4D.Common.SecureMemory`.
- I byte casuali vengono generati da `TIAM4DCryptoUtils.GenerateSecureRandomBytes` (unit `IAMClient4D.Common.CryptoUtils`), che usa il generatore di numeri casuali crittograficamente sicuro (CSPRNG) della piattaforma: `BCryptGenRandom` su Windows, `SecRandomCopyBytes` su iOS, `getentropy` su macOS, `getrandom` su Linux (con fallback su `/dev/urandom` se il kernel o un filtro seccomp rifiuta la chiamata) e `/dev/urandom` su Android.
- I dati autenticati aggiuntivi (AAD, additional authenticated data) vengono autenticati ma non cifrati. Legano il blob cifrato a un contesto preciso, come un'applicazione o una versione del formato. Se l'AAD fornito in fase di decifratura è diverso dall'originale, la decifratura fallisce.
- `WithTokenExpiryBuffer` (120 secondi per impostazione predefinita) configura il margine di scadenza dello storage AES creato dal builder, limitato alla metà della durata di ciascun token. Non configura lo storage fornito tramite `WithCustomStorage`, che applica una propria politica di scadenza.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.Common.CryptoUtils,IAMClient4D.Common.SecureMemory -->
```delphi
var LKey := TIAM4DCryptoUtils.GenerateSecureRandomBytes(32);
try
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
    .WithIAMClient4DAESStorage(LKey, TEncoding.UTF8.GetBytes('my-app/tokens/v1'))
    .WithTokenExpiryBuffer(60)
    .Build;
finally
  SecureZero(LKey); // il builder e lo storage conservano una propria copia
end;
```

## Storage personalizzato

Il metodo `WithCustomStorage(AStorage)` del builder usa lo storage `AStorage` indicato al posto dello storage AES predefinito. Passare `nil` solleva `EArgumentNilException`. Una chiamata successiva a `WithIAMClient4DAESStorage` sostituisce lo storage personalizzato; in caso contrario, l'implementazione personalizzata prevale indipendentemente dall'ordine in cui vengono chiamati gli altri metodi del builder.

Uno storage personalizzato deve rispettare il contratto descritto in [Come il client usa lo storage](#come-il-client-usa-lo-storage). In particolare, le letture devono essere thread-safe e i metodi dello storage non devono né attendere il main thread né chiamare il client. `LoadTokens` deve restituire un record vuoto quando non ci sono token memorizzati. I controlli di scadenza devono usare l'ora UTC e un margine di scadenza (`TIAM4DTokenExpiry` offre la stessa logica dello storage AES). Dopo `AccessTokenExpiry := 0`, il risultato deve essere `IsAccessTokenValid = False`.

Anche uno storage personalizzato dovrebbe conservare i token cifrati, perché fino alla scadenza danno accesso alle risorse dell'utente.

L'esempio seguente crea uno storage AES con un provider crittografico scelto esplicitamente nel codice dell'applicazione:

<!-- snippet ver=3.0 kind=body ctx=client,storage uses=IAMClient4D.Storage.AESMemoryTokenStorage,IAMClient4D.Storage.Crypto.Interfaces,IAMClient4D.Storage.Crypto.Factory,IAMClient4D.Common.CryptoUtils -->
```delphi
var LProvider: IIAM4DStorageCryptoProvider :=
  TIAM4DStorageCryptoProviderFactory.CreateProvider(TIAM4DCryptoUtils.GenerateSecureRandomBytes(32));
Writeln(LProvider.GetProviderName, ': ', LProvider.GetAlgorithm);
LClient := TIAM4DClientConfigBuilder.New
  .ForClientCredentials('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-service', 'iam4d-test-only-secret')
  .WithCustomStorage(TIAM4DAESMemoryTokenStorageRawKey32.Create(LProvider, TEncoding.UTF8.GetBytes('my-service/v1'), 60))
  .Build;
```

È possibile anche implementare un proprio storage. L'esempio seguente usa un decorator che delega la conservazione dei token all'implementazione AES e avvisa l'applicazione ogni volta che i token vengono salvati o cancellati, anche all'apertura e alla chiusura di una sessione.

<!-- snippet ver=3.0 kind=decl ctx=client,storage uses=IAMClient4D.Storage.AESMemoryTokenStorage,IAMClient4D.Common.CryptoUtils -->
```delphi
type
  TNotifyingTokenStorage = class(TInterfacedObject, IIAM4DTokenStorage)
  private
    FInner: IIAM4DTokenStorage;
    FOnChange: TProc<Boolean>;
  public
    constructor Create(const AInner: IIAM4DTokenStorage; const AOnChange: TProc<Boolean>);
    procedure SaveTokens(const Tokens: TIAM4DTokens);
    function LoadTokens: TIAM4DTokens;
    procedure ClearTokens;
    function HasTokens: Boolean;
    function IsAccessTokenValid: Boolean;
    function IsRefreshTokenValid: Boolean;
  end;

constructor TNotifyingTokenStorage.Create(const AInner: IIAM4DTokenStorage; const AOnChange: TProc<Boolean>);
begin
  inherited Create;
  FInner := AInner;
  FOnChange := AOnChange;
end;

procedure TNotifyingTokenStorage.SaveTokens(const Tokens: TIAM4DTokens);
begin
  FInner.SaveTokens(Tokens);
  // Chiamato sotto il lock dei token del client: handler breve, mai attendere il main thread
  FOnChange(True);
end;

function TNotifyingTokenStorage.LoadTokens: TIAM4DTokens;
begin
  Result := FInner.LoadTokens;
end;

procedure TNotifyingTokenStorage.ClearTokens;
begin
  FInner.ClearTokens;
  FOnChange(False);
end;

function TNotifyingTokenStorage.HasTokens: Boolean;
begin
  Result := FInner.HasTokens;
end;

function TNotifyingTokenStorage.IsAccessTokenValid: Boolean;
begin
  Result := FInner.IsAccessTokenValid;
end;

function TNotifyingTokenStorage.IsRefreshTokenValid: Boolean;
begin
  Result := FInner.IsRefreshTokenValid;
end;

procedure BuildClient;
var
  LKey: TBytes;
begin
  LKey := TIAM4DCryptoUtils.GenerateSecureRandomBytes(32);
  LClient := TIAM4DClientConfigBuilder.New
    .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
    .WithCustomStorage(TNotifyingTokenStorage.Create(
      TIAM4DAESMemoryTokenStorageRawKey32.Create(LKey, TEncoding.UTF8.GetBytes('my-app/v1')),
      procedure(AHasTokens: Boolean)
      begin
        // Qualsiasi thread: una UI deve accodare l'aggiornamento sul main thread
        Writeln('Session ', BoolToStr(AHasTokens, True));
      end))
    .Build;
end;
```

## Piattaforme

Lo storage AES in memoria non contiene codice specifico per una piattaforma e funziona su tutte le piattaforme supportate dalla libreria: Windows, Linux, Android, iOS e macOS. I byte casuali vengono ottenuti dal CSPRNG di sistema. Restano validi i requisiti del provider crittografico scelto: TaurusTLS richiede che le librerie OpenSSL siano distribuite sul sistema di destinazione, mentre TMS richiede i propri file sorgente e una licenza valida (vedere [Security.md](Security.it.md#provider-crittografici)).
