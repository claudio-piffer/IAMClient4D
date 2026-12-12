# Admin API di Keycloak: gestione degli utenti

<!-- Traduzione italiana di docs/reference/AdminAPI.md, allineata al commit a2863ab. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](AdminAPI.md) | **Italiano**

Questa guida descrive l'API di gestione degli utenti di IAMClient4D 3.1. Copre utenti, password, required action, ruoli del realm e dei client, gruppi, identità federate e sessioni di un singolo realm, tramite la Keycloak Admin REST API (`{BaseURL}/admin/realms/{realm}`).

Gli identity provider hanno un proprio manager (`IIAM4DIdentityProviderManager`) sullo stesso base URL; vedere [IdentityBrokering.md](IdentityBrokering.it.md). Per l'autenticazione e la gestione dei token, vedere [Core.md](Core.it.md). La [guida alla configurazione di Keycloak](KeycloakSetup.it.md) spiega come configurare il client di amministrazione, mentre [MIGRATION_3.1.md, sezione 6](../MIGRATION_3.1.it.md#6-admin-api) descrive le modifiche rispetto alla 2.x.

## Indice

- [Unit](#unit)
- [Token di amministrazione](#token-di-amministrazione)
- [Creazione del manager](#creazione-del-manager)
- [Tipi di dati](#tipi-di-dati)
- [Utenti](#utenti)
- [Operazioni in batch](#operazioni-in-batch)
- [Password, email e required action](#password-email-e-required-action)
- [Stato dell'account](#stato-dellaccount)
- [Ruoli del realm](#ruoli-del-realm)
- [Client e ruoli client](#client-e-ruoli-client)
- [Gruppi](#gruppi)
- [Identità federate](#identità-federate)
- [Sessioni](#sessioni)
- [Errori](#errori)
- [Validazione](#validazione)
- [Helper](#helper)
- [Esempi](#esempi)

## Unit

| Unit | Contenuto |
|------|---------|
| `IAMClient4D.UserManagement.Core` | Record (`TIAM4DUser`, `TIAM4DRole`, `TIAM4DGroup`, ...), `IIAM4DUserManager` (sincrono), `IIAM4DUserManagerAsync` |
| `IAMClient4D.UserManagement.Keycloak` | `TIAM4DKeycloakUserManager` (implementazione sincrona); alias dei provider di autenticazione |
| `IAMClient4D.UserManagement.Keycloak.Async` | `TIAM4DKeycloakUserManagerAsync` (wrapper asincrono) |
| `IAMClient4D.UserManagement.Validation` | `TIAM4DUserManagementValidator` |
| `IAMClient4D.UserManagement.Helpers` | Record helper (JSON, validazione, filtri), `TIAM4DRoleLookupCache` |
| `IAMClient4D.UserManagement.Constants` | Limiti, dimensione della pagina, dimensione dei batch |
| `IAMClient4D.Admin.Keycloak.Base` | `TIAM4DKeycloakAdminBase` (costruttori, pool HTTP, errori), `IKeycloakAuthProvider`, `TClientBasedAuthProvider`, `TTokenBasedAuthProvider` |
| `IAMClient4D.Exceptions` | Eccezioni |

La libreria fornisce le implementazioni di `IIAM4DUserManager` e `IIAM4DUserManagerAsync`. Queste interfacce non sono pensate come punti di estensione, perché nelle minor release possono ricevere nuovi metodi. Per personalizzarne il comportamento, incapsulare un'istanza di `TIAM4DKeycloakUserManager`.

## Token di amministrazione

Ogni richiesta include il bearer token fornito dal provider di autenticazione. Prima di consentire l'operazione richiesta, Keycloak verifica quanto segue:

- **Ruoli**: il token deve contenere i ruoli client adeguati di `realm-management`: `view-users` / `query-users` per le letture, `manage-users` per modificare gli utenti oppure `realm-admin` per l'accesso amministrativo completo. Se manca il ruolo richiesto, Keycloak restituisce HTTP 403. Vedere [KeycloakSetup.md](KeycloakSetup.it.md#client-per-ladmin-rest-api).
- **Audience (Keycloak 26.8.2 e successive)**: il token deve includere l'audience fornita dal client scope `kc-admin-api`. Per impostazione predefinita questo scope è assegnato solo ad `admin-cli` e `security-admin-console`. Va aggiunto come client scope predefinito al client che ottiene il token (*Clients* > client > *Client scopes* > *Add client scope* > `kc-admin-api`, *Default*). Senza questo scope, ogni richiesta all'Admin API restituisce HTTP 401 (`EIAM4DHTTPClientErrorException`).

Nell'[ambiente di esempio](../../Docker/README.it.md), il client pubblico `iam4d-sample-app` ha già `kc-admin-api` tra i suoi scope predefiniti e l'utente `demo` (password `demo`) ha il ruolo `realm-admin`. Un'applicazione che usa `iam4d-sample-app` ed è autenticata come `demo` può quindi chiamare tutti i metodi descritti qui. Il client confidenziale `iam4d-sample-service`, invece, non ha nessun ruolo di `realm-management`.

## Creazione del manager

I costruttori sono definiti nella unit `IAMClient4D.Admin.Keycloak.Base` ed ereditati da `TIAM4DKeycloakUserManager`.

| Costruttore | Token |
|-------------|-------|
| `Create(AClient: IIAM4DClient; ABaseURL = ''; ARealm = ''; AAllowInsecureHTTP = False)` | Usa `TClientBasedAuthProvider`, che chiama `AClient.GetAccessToken` prima di ogni operazione e rinnova il token quando necessario. I client HTTP vengono creati tramite `AClient.CreateHTTPClient`, con le sue impostazioni TLS. Se il base URL o il realm sono omessi, vengono ricavati da `AClient.Issuer` (`{BaseURL}/realms/{realm}`, usando l'ultimo segmento `/realms/`). L'HTTP in chiaro fuori dal loopback richiede `AAllowInsecureHTTP` oppure un host corrispondente coperto dall'impostazione `AllowInsecureHTTP` del client, come descritto più avanti. |
| `Create(AAccessToken, ABaseURL, ARealm)` | Usa `TTokenBasedAuthProvider` con un token statico, che non viene mai rinnovato, e la configurazione HTTP predefinita. |
| `Create(AAccessToken, ABaseURL, ARealm, AHTTPConfig: TIAM4DHTTPClientConfig; AAllowInsecureHTTP = False)` | Usa un token statico con i timeout e la modalità di validazione SSL indicati in `AHTTPConfig`. |
| `Create(AAuthProvider: IKeycloakAuthProvider; ABaseURL, ARealm; AAllowInsecureHTTP = False)` | Usa un provider di autenticazione personalizzato che implementa `GetAccessToken` e `CreateHTTPClient`. |

`ABaseURL` è l'URL di Keycloak, compreso il percorso relativo (per esempio `http://localhost:18180/auth`), ma senza `/realms`. Il costruttore solleva `EIAM4DInvalidConfigurationException` se il client o il provider è nil, se il token, il base URL o il realm sono vuoti, oppure se il base URL non è un URL `http://` o `https://` ben formato con un host. Anche con l'HTTP non sicuro abilitato, l'URL viene comunque validato. Quando il costruttore con il client ricava `ABaseURL` o `ARealm` dall'issuer, la stessa eccezione viene sollevata se il client non è stato configurato (l'issuer è vuoto) o se l'issuer non contiene `/realms/`.

Poiché ogni richiesta include il token di amministrazione, l'HTTP in chiaro viene rifiutato fuori dal loopback (`localhost`, `127.0.0.0/8`, `[::1]`), a meno che non venga abilitato esplicitamente. Ci sono due modi per abilitarlo:

- Passare `AAllowInsecureHTTP` al costruttore.
- Quando si crea il manager da un `TIAM4DKeycloakClient`, usare la configurazione `AllowInsecureHTTP` già presente nel client. Il manager legge questa impostazione al momento della creazione, tramite `AllowsInsecureHTTPTo`. L'impostazione vale solo quando il base URL del manager corrisponde all'host del `BaseURL` o dell'issuer del client e quell'URL usa `http`. Per esempio, un base URL ricavato da un issuer `http` è coperto da questa impostazione.

Se la discovery è fallita e sia il base URL sia il realm sono indicati esplicitamente, viene considerato solo l'host del `BaseURL` del client. Il client non può fornire un access token per quella configurazione fallita, quindi non viene inviata alcuna richiesta finché `Configure` non va a buon fine.

Il manager legge questo permesso una sola volta, alla creazione. Se in seguito il client viene riconfigurato con `Configure` per usare un altro host, il permesso non cambia: il manager invierà i token della nuova configurazione del client al proprio base URL.

I nomi host vengono confrontati senza distinguere maiuscole e minuscole e senza considerare la porta (`http://kc.test` e `http://kc.test:9090` si riferiscono entrambi all'host `kc.test`). Un `BaseURL` o un issuer `https` non consente l'HTTP in chiaro verso lo stesso host. Per usare un host diverso bisogna passare esplicitamente `AAllowInsecureHTTP`, anche se il client stesso consente l'HTTP non sicuro.

Queste opzioni vanno usate solo negli ambienti di test.

`TIAM4DKeycloakUserManagerAsync` offre il costruttore `Create(ASyncManager: IIAM4DUserManager)`, il costruttore con il client descritto sopra e `Create(AAccessToken, ABaseURL, ARealm; AAllowInsecureHTTP = False)`, che usa un token statico e la configurazione HTTP predefinita. Per indicare una configurazione HTTP diversa o un provider di autenticazione personalizzato, creare prima il manager sincrono e passarlo al wrapper asincrono.

**Client HTTP.** Ogni manager mantiene un proprio pool di client HTTP. Un'operazione prende in prestito un client dal pool e lo restituisce al termine, così connessioni e sessioni TLS vengono riutilizzate. Il pool conserva fino a 4 client inattivi: è quindi preferibile tenere un solo manager per un servizio o un batch, anziché crearne uno a ogni chiamata. Le operazioni concorrenti sullo stesso manager usano client HTTP distinti.

I client inattivi non vengono conservati quando un `TClientBasedAuthProvider` restituisce False per `ReusesHTTPClients`. Questo accade quando il client sottostante non è un `TIAM4DKeycloakClient`, oppure quando usa un validatore SSL personalizzato con chiavi con pin. Quando un `TClientBasedAuthProvider` usa un `TIAM4DKeycloakClient`, le modifiche alla configurazione del client o ai suoi pin fanno scartare i client HTTP inattivi: le operazioni successive usano client creati con i timeout e la modalità di validazione SSL correnti.

Il pool si basa su questi membri pubblici di `TClientBasedAuthProvider`: `CreateHTTPClientOf(out AGeneration)`, che restituisce un client HTTP insieme alla generazione della configurazione usata per crearlo, `ReusesHTTPClients` e `HTTPClientGeneration`. Questi ultimi due riflettono le proprietà corrispondenti di `TIAM4DKeycloakClient`, comprese le modifiche alla configurazione e ai pin. Con altre implementazioni del client restituiscono rispettivamente False e 0.

I redirect HTTP non vengono seguiti, perché potrebbero inoltrare il bearer token a un'altra destinazione. Una risposta 3xx solleva `EIAM4DInvalidConfigurationException`.

Il `ResponseTimeout` della configurazione HTTP limita la durata di ogni richiesta. Su macOS, iOS e Android limita invece l'attesa dei dati, non la durata complessiva della richiesta. Il superamento del timeout solleva `EIAM4DNetworkTimeoutException`.

La proprietà `MaxResponseBytes` del manager limita la dimensione del corpo della risposta, qualunque sia il codice di stato HTTP. Il valore predefinito è `IAM4D_ADMIN_MAX_RESPONSE_BYTES` (16 MiB). Il limite è particolarmente importante perché ruoli, assegnazioni dei ruoli, gruppi e tipi di mapper non sono paginati. Se una risposta supera il limite, la libreria solleva `EIAM4DResponseTooLargeException` e interrompe il download. Su macOS, iOS e Android le risposte con stato 300 o superiore vengono lette fino in fondo e i byte vengono scartati. Né le risposte troppo grandi né le richieste andate in timeout vengono ripetute.

Se un realm restituisce liste più grandi del limite predefinito, aumentare `MaxResponseBytes` oppure impostarlo a 0 per disattivare il limite. I valori negativi sollevano `EArgumentOutOfRangeException`. La proprietà si può modificare in qualsiasi momento; le richieste già in corso mantengono il limite originale. È dichiarata sulla classe, non sull'interfaccia, e si imposta così: `(LUserManager as TIAM4DKeycloakUserManager).MaxResponseBytes := 64 * 1024 * 1024`.

Un manager asincrono creato con `Create(ASyncManager)` usa il limite del manager sincrono; gli altri costruttori mantengono il valore predefinito. Per personalizzare il limite, creare e configurare il manager sincrono prima di passarlo al wrapper. Se si deriva una propria classe da `TIAM4DKeycloakAdminBase`, usare il metodo protected `AdminExecute` per applicare sia il timeout della richiesta sia il limite sulla dimensione della risposta.

**Sincrono o asincrono.** I metodi di `IIAM4DUserManager` sono bloccanti, quindi adatti a worker thread, action DMVC, servizi e applicazioni console. `IIAM4DUserManagerAsync` esegue il metodo sincrono corrispondente in un task (`TAsyncCore.New`) e restituisce una promise. Per impostazione predefinita le callback vengono eseguite sul main thread (vedere [AsyncCore.md](AsyncCore.it.md)). Ogni operazione tiene un proprio riferimento al manager sincrono, quindi il wrapper può essere rilasciato (per esempio alla chiusura di un form) mentre le operazioni sono ancora in esecuzione. I metodi asincroni copiano anche gli array ricevuti.

**URL.** ID, nomi e alias vengono codificati singolarmente in percent-encoding come segmenti di percorso. Gli spazi diventano `%20` e i caratteri `+`, `/`, `?`, `#` e `%` vengono codificati. I segmenti vuoti, `.` e `..` sollevano `EIAM4DInvalidConfigurationException` prima che venga inviata qualsiasi richiesta. Si evita così, per esempio, che un ID utente vuoto trasformi una richiesta `UnlockUser` in un'operazione che sblocca l'intero realm. I parametri della query vengono codificati come form (`mario+test@example.com` diventa `email=mario%2Btest%40example.com`).

## Tipi di dati

Tutti i tipi seguenti sono definiti in `IAMClient4D.UserManagement.Core`. Sono record, quindi non ci sono oggetti da liberare.

### TIAM4DUser

| Campo | Lettura | Creazione (`CreateUser`) | Aggiornamento (`UpdateUser`) |
|-------|------|-----------------------|-----------------------|
| `ID` | sì | Inviato se non vuoto; di norma si lascia vuoto, così l'ID lo assegna Keycloak | obbligatorio |
| `Username` | sì | inviato | Omesso se vuoto, così il valore resta invariato |
| `Email`, `FirstName`, `LastName` | sì | inviati se non vuoti | Sempre inviati; un campo vuoto cancella il valore |
| `Enabled`, `EmailVerified` | sì | sempre inviati | sempre inviati |
| `CreatedTimestamp` | tempo Unix in ms | inviato se maggiore di 0 | inviato se maggiore di 0 |
| `Attributes[Name]`, `AllAttributes` | sì | inviati se presenti | Inviati se ci sono attributi, in sostituzione di quelli esistenti; altrimenti omessi |
| `RequiredActions` | action di `TIAM4DRequiredAction` | inviate insieme a `OtherRequiredActions`, se presenti | Sempre inviate insieme a `OtherRequiredActions` |
| `OtherRequiredActions` | altre action, con il nome usato da Keycloak (`VERIFY_PROFILE`, `webauthn-register`, personalizzate) | come sopra | Come sopra; l'aggiornamento di un utente non scarta queste action |
| `TemporaryPassword`, `RequirePasswordChange` | no | credenziale password, `temporary` = `RequirePasswordChange` | ignorati |
| `FederationLink` | ID dello user storage provider (LDAP, Kerberos); vuoto per un utente locale | mai inviato | mai inviato |

`TIAM4DUser.Create(AUsername, AEmail, AFirstName = '', ALastName = '', AEnabled = True)` inizializza `RequirePasswordChange` a True, `EmailVerified` a False e `CreatedTimestamp` al tempo Unix corrente in millisecondi, l'unità usata da Keycloak. `Default(TIAM4DUser)` inizializza tutti i campi a valori vuoti o False.

Il record offre `AddAttribute(Name, Values)` (per aggiungere o sostituire un attributo), `RemoveAttribute`, `TryGetAttribute`, `AddRequiredAction`, `AddRequiredActions` (senza duplicati), `RemoveRequiredAction` e `HasRequiredAction`. I nomi degli attributi vengono confrontati senza distinguere maiuscole e minuscole.

`TIAM4DRequiredAction` definisce queste action: `raVerifyEmail` (`VERIFY_EMAIL`), `raUpdatePassword` (`UPDATE_PASSWORD`), `raConfigureOTP` (`CONFIGURE_TOTP`), `raUpdateProfile` (`UPDATE_PROFILE`) e `raTermsAndConditions` (`TERMS_AND_CONDITIONS`). Il suo helper offre `ToString`, `FromString` (che solleva `EArgumentException` per un valore non riconosciuto) e `TryFromString`.

### Altri record

| Tipo | Campi |
|------|--------|
| `TIAM4DUserSearchCriteria` | `Username`, `Email`, `FirstName`, `LastName`, `Search`, `Enabled` con `FilterByEnabled`, `FirstResult`, `MaxResults`. `Create(ASearch = '', AFirstResult = 0, AMaxResults = 100)`: nessun filtro su enabled |
| `TIAM4DRole` | `ID`, `Name`, `Description`, `Composite`, `ContainerID` (UUID interno del client, vuoto per un ruolo del realm), `ClientID` (`clientId` del client, vuoto per un ruolo del realm) |
| `TIAM4DGroup` | `ID`, `Name`, `Path` (percorso completo, es. `/sales/italy`) |
| `TIAM4DRealmClient` | `ID` (UUID), `ClientID`, `Name`, `Description`, `Enabled`, `Roles`; `TryGetRoleByName` (case-sensitive), `TryGetRoleByID`, `HasRole`. `TIAM4DRealmClientArray` ha `TryGetRoleByName`, `TryGetRoleAndClientByName`, `HasRole` |
| `TIAM4DFederatedIdentity` | `IdentityProvider` (alias), `UserID`, `UserName` (l'account presso quel provider) |
| `TIAM4DUserSession` | `SessionID`, `IPAddress`, `UserAgent`, `Started`, `LastAccess` (Unix ms), `Clients` (client ID della sessione) |
| `TIAM4DUserTryResult`, `TIAM4DRoleTryResult`, `TIAM4DGroupTryResult` | `Found` e `User` / `Role` / `Group` (vuoto se non trovato) |
| `TIAM4DPasswordReset` | `UserID`, `Password`, `Temporary`; `Create(AUserID, APassword, ATemporary = True)` |
| `TIAM4DRoleAssignment` | `UserID`, `Roles`; `Create(AUserID, ARoles)` |
| `TIAM4DOperationResult` | `Identifier`, `Success`, `ErrorMessage` |
| `TIAM4DUsersCreateResult` | `Username`, `ID` (vuoto in caso di errore), `ErrorMessage`; `Success` = `ErrorMessage` vuoto |
| `TIAM4DUserGetResult` | `UserID`, `User`, `ErrorMessage`; `Success` = `ErrorMessage` vuoto |

## Utenti

Tutti i percorsi delle richieste che seguono sono relativi a `{BaseURL}/admin/realms/{realm}`. Ogni metodo ha un metodo `...Async` corrispondente in `IIAM4DUserManagerAsync`. Le procedure asincrone restituiscono un `IAsyncVoidPromise`, le funzioni un `IAsyncPromise<T>`.

| Metodo | Richiesta | Note |
|--------|---------|-------|
| `CreateUser(AUser): string` | `POST users` | Restituisce il nuovo ID letto da `Location`. Un `TemporaryPassword` deve superare `ValidatePassword`. HTTP 409 solleva `EIAM4DUserAlreadyExistsException`. |
| `GetUser(AUserID)` | `GET users/{id}` | 404: `EIAM4DHTTPNotFoundException` |
| `GetUserByUsername(AUsername)`, `TryGetUserByUsername` | `GET users?username=&exact=true` | Se non trova nessun utente, solleva `EIAM4DUserNotFoundException` oppure restituisce `Found` a False. Chiama prima `ValidateUsernameLookup`. |
| `GetUserByEmail(AEmail)`, `TryGetUserByEmail` | `GET users?email=&exact=true` | Come sopra, ma chiama prima `ValidateEmail`. Entrambi i metodi sollevano `EIAM4DInvalidUserDataException` se più utenti condividono lo stesso indirizzo email (nei realm che ammettono email duplicate). |
| `GetUsersByIDs(AUserIDs, ACancellationToken = nil)` | `GET users/{id}` per ogni elemento | Restituisce un `TIAM4DUserGetResult` per ogni ID, nell'ordine dell'input. Vedere [Operazioni in batch](#operazioni-in-batch). |
| `SearchUsers(ACriteria)` | `GET users?...&first=&max=` | Invia solo i criteri impostati; `enabled` solo se è impostato `FilterByEnabled`. Chiama prima `ValidatePaging`. |
| `GetUsersCount: Integer` | `GET users/count` | Solleva `EIAM4DException` se il corpo della risposta non è numerico. |
| `UpdateUser(AUser)` | `PUT users/{id}` | Sostituisce il profilo secondo la tabella precedente. Recuperare l'utente con `GetUser`, modificare il record e poi aggiornarlo. Keycloak conserva i dati omessi dalla richiesta (credenziali, federation link e attributi, se il record non ne contiene). Gli attributi inviati sostituiscono quelli esistenti, tranne gli attributi non gestiti nascosti dal profilo utente (verificato su Keycloak 26.8). Un `ID` vuoto solleva `EIAM4DInvalidConfigurationException`. |
| `DeleteUser(AUserID)` | `DELETE users/{id}` | |
| `CreateUsers`, `UpdateUsers`, `DeleteUsers` | una richiesta per elemento | Batch |

## Operazioni in batch

| Sincrono (`IIAM4DUserManager`) | Asincrono | Risultato per elemento |
|----------------------------|-------|-------------|
| `CreateUsers(AUsers, ACancellationToken)` | `CreateUsersAsync(AUsers)` | `TIAM4DUsersCreateResult` |
| `GetUsersByIDs(AUserIDs, ACancellationToken)` | `GetUsersByIDsAsync(AUserIDs)` | `TIAM4DUserGetResult` |
| `UpdateUsers(AUsers, ACancellationToken)` | `UpdateUsersAsync(AUsers)` | `TIAM4DOperationResult` (`Identifier` = username) |
| `DeleteUsers(AUserIDs, ACancellationToken)` | `DeleteUsersAsync(AUserIDs)` | `TIAM4DOperationResult` (ID utente) |
| `SetPasswords(APasswordResets, ACancellationToken)` | `SetPasswordsAsync(APasswordResets)` | `TIAM4DOperationResult` (ID utente) |
| `AssignRolesToUsers(ARoleAssignments, ACancellationToken)` | `AssignRolesToUsersAsync(...)` | `TIAM4DOperationResult` (ID utente), ruoli del realm |
| `AssignClientRolesToUsers(ARoleAssignments, ACancellationToken)` | `AssignClientRolesToUsersAsync(...)` | `TIAM4DOperationResult` (ID utente), ruoli client |

- **Dimensione**: un batch deve contenere da 1 a 1000 elementi (`IAM4D_MIN_BATCH_SIZE`, `IAM4D_MAX_BATCH_SIZE`). Altrimenti il manager solleva `EIAM4DException` prima di inviare qualsiasi richiesta (nell'API asincrona l'errore arriva tramite `OnError`).
- **Ordine e indipendenza**: gli elementi vengono elaborati in sequenza con un solo client HTTP. L'array dei risultati contiene una voce per elemento, nello stesso ordine dell'input. Se un elemento fallisce, il messaggio di errore viene registrato e l'elaborazione prosegue con l'elemento successivo. Il messaggio include la posizione dell'elemento e lo username o l'ID, tranne che per `GetUsersByIDs`, che registra `User not found: {id}`, `HTTP {status}: {status text}` o `{exception class}: {message}` senza la posizione. Le operazioni in batch non sono atomiche: se un elemento successivo fallisce, quelli già riusciti non vengono annullati.
- **Token**: il bearer token viene reimpostato prima di elaborare ogni elemento. `TClientBasedAuthProvider` lo rinnova quando necessario, mentre un token statico resta invariato.
- **Validazione per elemento**: un `TemporaryPassword` o una password non validi (secondo `ValidatePassword`), un aggiornamento senza `ID` o un ruolo client senza `ID`/`ContainerID`/`ClientID` vengono segnalati come errore di quell'elemento, senza inviare la richiesta. Un'assegnazione senza ruoli riesce senza inviare nessuna richiesta.
- **Conflitti**: `CreateUsers` registra HTTP 409 nell'`ErrorMessage` dell'elemento anziché sollevare `EIAM4DUserAlreadyExistsException`. `GetUsersByIDs` segnala HTTP 404 come `User not found: {id}`.
- **Annullamento**: i metodi sincroni controllano `ACancellationToken.IsCancellationRequested` prima di elaborare ogni elemento. I metodi asincroni passano la propria operazione come cancellation token, quindi chiamare `Cancel` sull'operazione restituita da `Run` ha lo stesso effetto. L'elemento già in corso viene portato a termine. Gli elementi rimanenti vengono marcati con `Success` a False ed `ErrorMessage` uguale a `IAM4D_OPERATION_CANCELLED` (`'Operation cancelled'`). Se il task è già partito, la promise si completa comunque con l'array completo dei risultati tramite `OnSuccess`. Se `Cancel` viene chiamato prima che il task parta, l'operazione termina nello stato Cancelled senza chiamare `OnSuccess`.

## Password, email e required action

| Metodo | Richiesta | Note |
|--------|---------|-------|
| `SetPassword(AUserID, APassword, ATemporary = False)` | `PUT users/{id}/reset-password` | Chiama prima `ValidateUserID` e `ValidatePassword`. Keycloak applica poi la password policy del realm (HTTP 400 se non è rispettata). Con `ATemporary` l'utente deve cambiare la password al login successivo. |
| `SetPasswords(APasswordResets, ...)` | per elemento | Batch |
| `SendPasswordResetEmail(AUserID)` | `PUT users/{id}/execute-actions-email` con `["UPDATE_PASSWORD"]` | Richiede che per il realm sia configurato l'SMTP. |
| `SendVerifyEmail(AUserID)` | `PUT users/{id}/send-verify-email` | |
| `GetUserRequiredActions(AUserID)` | `GET users/{id}` | Restituisce solo le action definite in `TIAM4DRequiredAction`. Le altre sono disponibili tramite `GetUser(...).OtherRequiredActions`. |
| `SetUserRequiredActions(AUserID, AActions)` | `PUT users/{id}` con `requiredActions` | Sostituisce tutte le required action, comprese quelle non definite in `TIAM4DRequiredAction`. |
| `RemoveUserRequiredActions(AUserID, AActions)` | `GET` poi `PUT users/{id}` | Rimuove `AActions` conservando tutte le altre action, comprese quelle non riconosciute. |

## Stato dell'account

| Metodo | Richiesta | Note |
|--------|---------|-------|
| `EnableUser(AUserID)`, `DisableUser(AUserID)` | `PUT users/{id}` con il solo `enabled` | |
| `IsUserLocked(AUserID): Boolean` | `GET attack-detection/brute-force/users/{id}` | Restituisce il valore di `disabled`, che indica un blocco temporaneo dovuto al rilevamento brute force. Restituisce False con HTTP 404 (nessun record); gli altri errori sollevano un'eccezione. |
| `UnlockUser(AUserID)` | `DELETE attack-detection/brute-force/users/{id}` | Cancella il record di rilevamento brute force dell'utente indicato. |

## Ruoli del realm

I nomi dei ruoli sono case-sensitive, come in Keycloak: una ricerca con una diversa combinazione di maiuscole e minuscole non trova il ruolo.

| Metodo | Richiesta | Note |
|--------|---------|-------|
| `GetRealmRoles` | `GET roles` | |
| `GetRoleByName(ARoleName)`, `TryGetRoleByName` | `GET roles/{name}` | 404: `EIAM4DRoleNotFoundException` / `Found` False |
| `GetUserRoles(AUserID)` | `GET users/{id}/role-mappings/realm` | Assegnazioni dirette dei ruoli del realm |
| `HasRole(AUserID, ARoleName)` | come `GetUserRoles` | Cerca il nome esatto del ruolo tra le assegnazioni dirette. |
| `AssignRolesToUser(AUserID, ARoles)`, `RemoveRolesFromUser` | `POST` / `DELETE users/{id}/role-mappings/realm` | Invia `id`, `name` e `description` di ogni ruolo. Passare ruoli recuperati da Keycloak. |
| `AssignRoleByName(AUserID, ARoleName)`, `RemoveRoleByName` | `GET roles/{name}`, poi `POST` / `DELETE` | Recupera il singolo ruolo anziché l'elenco completo. Se il ruolo non esiste o maiuscole e minuscole non corrispondono, solleva `EIAM4DRoleNotFoundException`. |
| `GetUsersWithRole(ARoleName, AFirstResult = 0, AMaxResults = 100)` | `GET roles/{name}/users?first=&max=` | Chiama prima `ValidatePaging`. |
| `AssignRolesToUsers(ARoleAssignments, ...)` | per elemento | Batch |

## Client e ruoli client

`AClientID` è il `clientId` del client (per esempio `api-server`). Il manager lo risolve con `GET clients?clientId=`, usando la prima corrispondenza. Se il client non esiste, solleva `EIAM4DHTTPNotFoundException` (`Client "..." not found`). I ruoli restituiti da questi metodi hanno valorizzati sia `ContainerID` sia `ClientID`.

| Metodo | Richiesta | Note |
|--------|---------|-------|
| `GetClients: TIAM4DRealmClientArray` | `GET clients`, poi `GET clients/{uuid}/roles` per ogni client | Restituisce tutti i client con i relativi ruoli. |
| `GetClientByClientID(AClientID)` | ricerca, `GET clients/{uuid}`, `GET clients/{uuid}/roles` | |
| `GetClientRolesByClientID(AClientID)` | ricerca, `GET clients/{uuid}/roles` | Restituisce ruoli che si possono passare direttamente ad `AssignClientRolesToUser`. |
| `GetUserClientRolesByClientID(AUserID, AClientID)` | ricerca, `GET users/{id}/role-mappings/clients/{uuid}` | Assegnazioni dirette |
| `HasClientRoleByClientID(AUserID, AClientID, ARoleName)` | come sopra | Cerca il nome esatto del ruolo. |
| `AssignClientRolesToUser(AUserID, ARoles)` | `POST users/{id}/role-mappings/clients/{ContainerID}`, una per client | Valida tutti i ruoli prima di inviare qualsiasi richiesta. Un ruolo senza `ID`, `ContainerID` o `ClientID` solleva `EIAM4DInvalidConfigurationException`. I ruoli vengono raggruppati per client e i client vengono elaborati nell'ordine in cui compare il loro primo ruolo. |
| `AssignClientRoleByClientID(AUserID, AClientID, ARoleName)` | ricerca, `GET clients/{uuid}/roles/{name}`, `POST` | Solleva `EIAM4DRoleNotFoundException` se il ruolo non viene trovato. |
| `RemoveClientRoleByClientID(AUserID, AClientID, ARoleName)` | ricerca, `GET` del ruolo, nuova ricerca, `DELETE` | |
| `RemoveClientRolesFromUserByClientID(AUserID, AClientID, ARoles)` | ricerca, `DELETE users/{id}/role-mappings/clients/{uuid}` | |
| `AssignClientRolesToUsers(ARoleAssignments, ...)` | per elemento | Batch |

Un ID utente, un client ID, un nome di ruolo o un array di ruoli vuoti sollevano `EIAM4DInvalidConfigurationException` prima che venga inviata qualsiasi richiesta. Fanno eccezione `AssignClientRoleByClientID` e `RemoveClientRoleByClientID`: questi metodi risolvono prima il client e recuperano il ruolo, quindi un ID utente vuoto viene rifiutato dopo quelle richieste.

## Gruppi

I percorsi dei gruppi iniziano con `/` e identificano ogni livello della gerarchia (per esempio `/sales/italy`). Come i nomi dei ruoli, sono case-sensitive.

| Metodo | Richiesta | Note |
|--------|---------|-------|
| `GetGroups` | `GET groups`, poi `GET groups/{id}/children?first=&max=100` per ogni gruppo con figli | Restituisce l'intera gerarchia dei gruppi come elenco piatto, sottogruppi compresi. I `subGroups` inline (versioni di Keycloak precedenti alla 23) vengono letti direttamente. |
| `GetGroupByPath(APath)`, `TryGetGroupByPath` | `GET group-by-path/{segment}/{segment}...` | Invia una sola richiesta, codificando separatamente ogni segmento del percorso e aggiungendo la `/` iniziale se serve. Se il percorso restituito non corrisponde esattamente, maiuscole e minuscole comprese, il metodo solleva `EIAM4DGroupNotFoundException` o restituisce `Found` a False. Un percorso vuoto solleva `EIAM4DInvalidConfigurationException`. |
| `GetUserGroups(AUserID)` | `GET users/{id}/groups` | Appartenenze dirette |
| `IsMemberOfGroup(AUserID, AGroupPath)` | come `GetUserGroups` | Cerca il percorso completo esatto tra le appartenenze dirette ai gruppi. |
| `AddUserToGroupByPath(AUserID, AGroupPath)`, `RemoveUserFromGroupByPath` | ricerca per percorso, `PUT` / `DELETE users/{id}/groups/{groupId}` | Solleva `EIAM4DGroupNotFoundException` se il gruppo non esiste. |
| `GetUsersInGroupByPath(AGroupPath, AFirstResult = 0, AMaxResults = 100)` | ricerca per percorso, `GET groups/{id}/members?first=&max=` | Chiama `ValidatePaging` prima di cercare il gruppo. |

## Identità federate

Le identità federate collegano un utente ad account presso gli identity provider esterni del realm (identity brokering; vedere [IdentityBrokering.md](IdentityBrokering.it.md)). Questi collegamenti sono distinti dal collegamento allo user storage rappresentato da `TIAM4DUser.FederationLink`.

| Metodo | Richiesta | Note |
|--------|---------|-------|
| `GetUserFederatedIdentities(AUserID)` | `GET users/{id}/federated-identity` | |
| `IsUserFederated(AUserID)` | come sopra | Restituisce True se l'utente ha almeno un collegamento a un'identità federata. |
| `LinkFederatedIdentity(AUserID, AFederatedIdentity)` | `POST users/{id}/federated-identity/{alias}` | Richiede `IdentityProvider`, `UserID` e `UserName` (altrimenti solleva `EIAM4DInvalidConfigurationException`), oltre al ruolo `manage-users`. Un collegamento già esistente solleva `EIAM4DHTTPConflictException`. |
| `UnlinkFederatedIdentity(AUserID, AIdentityProvider)` | `DELETE users/{id}/federated-identity/{alias}` | Solleva `EIAM4DHTTPNotFoundException` se l'identità non è collegata. |

`TIAM4DFederatedIdentity.Create(AIdentityProvider, AUserID, AUserName)` è fornito da un record helper in `IAMClient4D.UserManagement.Helpers`: per usare il metodo, aggiungere questa unit alla clausola `uses`.

## Sessioni

| Metodo | Richiesta | Note |
|--------|---------|-------|
| `GetUserSessions(AUserID)`, `GetUserSessionCount` | `GET users/{id}/sessions` | Solo sessioni normali (nessuna sessione offline) |
| `RevokeUserSession(AUserID, ASessionID)` | `GET users/{id}/sessions`, poi `DELETE sessions/{sessionId}` | Chiude una singola sessione dell'utente indicato. Se l'ID della sessione non è nell'elenco delle sessioni dell'utente, solleva `EIAM4DHTTPNotFoundException` senza inviare la `DELETE`, che altrimenti potrebbe chiudere qualsiasi sessione del realm. Sono supportate solo le sessioni normali. Una sessione offline, il cui ID distinto non viene restituito da `GetUserSessions`, solleva `EIAM4DHTTPNotFoundException` e resta attiva. Per chiudere le sessioni offline di un client, usare `RevokeUserConsent`. |
| `RevokeUserConsent(AUserID, AClientID)` | `DELETE users/{id}/consents/{clientId}` | Passare come `AClientID` il `clientId` del client, non il suo ID interno. Revoca il consenso dell'utente per quel client e i relativi token offline, i cui refresh token vengono poi rifiutati (Keycloak 26.8.2). Le sessioni normali restano attive (vedere `LogoutUser` e `RevokeUserSession`). Solleva `EIAM4DHTTPNotFoundException` se per quel client non ci sono né un consenso né un token offline da revocare, oppure se l'utente o il client non esistono. |
| `LogoutUser(AUserID)` | `POST users/{id}/logout` | Chiude le sessioni normali dell'utente. Le sessioni offline restano attive e i loro refresh token continuano a funzionare (Keycloak 26.8.2). |

## Errori

Le eccezioni sono definite in `IAMClient4D.Exceptions`. Le regole seguenti per la gestione degli errori HTTP valgono sia per il manager degli utenti sia per quello degli identity provider:

| Stato | Eccezione | Proprietà |
|--------|-----------|------------|
| 403 | `EIAM4DInsufficientPermissionsException` | `StatusCode`, `ResponseBody` |
| 404 | `EIAM4DHTTPNotFoundException` | come sopra |
| 409 | `EIAM4DHTTPConflictException` | come sopra |
| altri 4xx (400, 401, ...) | `EIAM4DHTTPClientErrorException` (classe base delle tre precedenti) | come sopra |
| 5xx | `EIAM4DHTTPServerErrorException` | `StatusCode`, `ResponseBody`, `RetryAfterSeconds` (`Retry-After` nella forma delay-seconds, altrimenti 0) |
| altri (3xx) | `EIAM4DInvalidConfigurationException` | nessuna; di solito il base URL non punta all'Admin API |
| qualsiasi, con un corpo oltre `MaxResponseBytes` (predefinito `IAM4D_ADMIN_MAX_RESPONSE_BYTES`, 16 MiB) | `EIAM4DResponseTooLargeException` | `Endpoint` (senza la query string), `MaxBytes` |

Il messaggio dell'eccezione include l'operazione, lo stato HTTP e al massimo 500 caratteri del corpo della risposta. Se il corpo è vuoto, al suo posto viene usato il testo dello stato. Quando sono disponibili, il messaggio riporta anche il metodo HTTP e l'URL, privato della query string. Il corpo completo della risposta è disponibile tramite `ResponseBody`.

La libreria fornisce anche classi di eccezione più specifiche:

| Eccezione | Classe base | Sollevata da |
|-----------|----------|-----------|
| `EIAM4DUserNotFoundException` (`ErrorCode` `ecUserNotFound`, `UserIdentifier`) | `EIAM4DHTTPNotFoundException` | `GetUserByUsername`, `GetUserByEmail` |
| `EIAM4DRoleNotFoundException` (`ecRoleNotFound`) | `EIAM4DHTTPNotFoundException` | `GetRoleByName`, `*RoleByName`, `*ClientRoleByClientID` |
| `EIAM4DGroupNotFoundException` (`ecGroupNotFound`) | `EIAM4DHTTPNotFoundException` | `GetGroupByPath`, `*ByPath` |
| `EIAM4DHTTPNotFoundException` | | `GetUser` e le altre richieste per ID (404), le ricerche dei client per `clientId`, `RevokeUserSession`, `RevokeUserConsent`, `UnlinkFederatedIdentity` |
| `EIAM4DUserAlreadyExistsException` (`ecUserAlreadyExists`, `ConflictingField` `'username'` o `'email'`, `Value`) | `EIAM4DHTTPConflictException` | `CreateUser` |
| `EIAM4DInvalidUserDataException` | `EIAM4DException` | `ValidateUsername`, `ValidateUsernameLookup`, `ValidateEmail`, `ValidatePassword`; email duplicata in `GetUserByEmail` / `TryGetUserByEmail` |
| `EIAM4DInvalidConfigurationException` | `EIAM4DException` | Argomenti vuoti o non validi (ID, nomi, percorsi, paginazione), ruoli senza dati del client, costruttori |
| `EIAM4DException` | | Dimensione del batch, `GetUsersCount` non numerico |

Tutti gli errori "not found", sia quando Keycloak restituisce HTTP 404 sia quando un nome non si trova in un elenco, sono rappresentati da una `EIAM4DHTTPNotFoundException` o da una sua sottoclasse, con `StatusCode` a 404. Si possono quindi gestire con un solo gestore di eccezioni, distinguendo i singoli casi tramite `ErrorCode` o la classe dell'eccezione. I metodi asincroni segnalano le stesse classi di eccezione tramite `OnError`.

## Validazione

La classe `TIAM4DUserManagementValidator` è definita in `IAMClient4D.UserManagement.Validation`. I suoi metodi di classe sono thread-safe, con la valutazione delle espressioni regolari protetta da un lock. Il manager esegue questi controlli prima di inviare le richieste, e le applicazioni possono usare gli stessi metodi per validare il proprio input.

| Metodo | Regola | Eccezione |
|--------|------|-----------|
| `ValidateUserID`, `ValidateClientID`, `ValidateContainerID`, `ValidateGroupPath`, `ValidateGroupID`, `ValidateRoleName`, `ValidateSessionID` | non vuoto | `EIAM4DInvalidConfigurationException` |
| `ValidateRolesArray(ACount)` | almeno un ruolo | `EIAM4DInvalidConfigurationException` |
| `ValidatePaging(AFirst, AMax)` | `AFirst` 0 o più, `AMax` 1 o più (con un max negativo Keycloak elimina il limite) | `EIAM4DInvalidConfigurationException` |
| `ValidateUsername` | da 3 a 255 caratteri; lettere, cifre, `.`, `_`, `-`, `@`, `+` | `EIAM4DInvalidUserDataException` |
| `ValidateUsernameLookup` | non vuoto, al massimo 255 caratteri (il formato è lasciato a Keycloak) | `EIAM4DInvalidUserDataException` |
| `ValidateEmail` | non vuoto, al massimo 320 caratteri, pattern RFC 5322 semplificato | `EIAM4DInvalidUserDataException` |
| `IsValidUsername`, `IsValidEmail` | le regole di `ValidateUsername` e `ValidateEmail`; overload con `out AErrorMessage`, il messaggio che solleverebbero | nessuna: `Boolean` |
| `ValidatePassword` | da 8 a 4096 caratteri | `EIAM4DInvalidUserDataException` |

`CreateUser` non chiama `ValidateUsername`, così Keycloak può applicare le regole sullo username definite nel profilo utente del realm. I limiti della validazione sono definiti in `IAMClient4D.UserManagement.Constants` (`IAM4D_MIN_PASSWORD_LENGTH`, `IAM4D_MAX_PASSWORD_LENGTH`, `IAM4D_MIN_USERNAME_LENGTH`, `IAM4D_MAX_USERNAME_LENGTH`, `IAM4D_MAX_EMAIL_LENGTH`), insieme a `IAM4D_DEFAULT_PAGE_SIZE` (100) e ai limiti sulla dimensione dei batch.

## Helper

La unit `IAMClient4D.UserManagement.Helpers` fornisce i record helper. Delphi consente un solo helper attivo per tipo: prevale quello dell'ultima unit applicabile nella clausola `uses`.

| Helper | Membri |
|--------|---------|
| `TIAM4DUserHelper` | `ToJSON`, `FromJSON`, `IsValid` (username e, se impostata, email, con le regole e i messaggi di `TIAM4DUserManagementValidator`), `HasValidEmail` (un'email vuota è valida), `HasValidUsername`, `Clone`, `WithEmail`, `WithFirstName`, `WithLastName`, `WithEnabled`, `WithEmailVerified`, `WithTemporaryPassword`, `WithAttribute`, `WithRequiredAction` (restituiscono copie), `FullName`, `HasAttribute` |
| `TIAM4DUserAttributeHelper` | `GetValue`, `AddValue`, `ToArray`, `Count`, `IsEmpty`, `Create`, `ToJSON` |
| `TIAM4DRoleHelper` | `IsRealmRole` / `IsClientRole` (`ContainerID` vuoto o valorizzato), `Equals`, `SameAs`, `Clone`, `CreateRealmRole`, `CreateClientRole`, `WithDescription`, `DisplayName` |
| `TIAM4DGroupHelper` | `ToJSON`, `FromJSON`, `ParentPath`, `Level`, `IsRootGroup`, `IsSubGroupOf`, `Equals`, `Clone`, `Create` |
| `TIAM4DUserArrayHelper` (`TArray<TIAM4DUser>`) | `TryFindByID`, `TryFindByUsername`, `TryFindByEmail` (case-insensitive), `FilterByEnabled`, `FilterByAttribute`, `FilterByRequiredAction`, `Count` |
| `TIAM4DRoleArrayHelper` (`TArray<TIAM4DRole>`) | `TryFindByName`, `Contains` (case-sensitive), `FilterByRealmRole`, `FilterByClientRole`, `FilterByClientID`, `FilterByContainerID`, `Count` |
| `TIAM4DFederatedIdentityHelper` | `Create`, `ToJSON`, `FromJSON`, `IsValid` (tutti e tre i campi), `Clone`, `DisplayString` |
| `TIAM4DUserSessionHelper` | `DurationInSeconds`, `IdleTimeInSeconds`, `StartedDateTime`, `LastAccessDateTime`, `HasAccessedClient`, `ClientCount`, `IsActive(AIdleThresholdSeconds = 1800)`, `Clone`, `DisplayString`, JSON |
| `TIAM4DPasswordResetHelper` | `IsValid`, `HasValidPasswordLength`, `Clone`, `WithTemporary` |
| `TIAM4DOperationResultHelper`, `TIAM4DOperationResultArrayHelper` | `CreateSuccess`, `CreateFailure`, `DisplayString`; `SuccessCount`, `FailureCount`, `AllSucceeded`, `AllFailed`, `GetFailures`, `GetSuccesses`, `SummaryString` |
| `TIAM4DJSONHelper` (classe) | Class function. Su una chiave di un `TJSONObject`: `GetString`, `GetBool`, `GetInt64` (`ADefault` quando la chiave manca o è null oppure, per `GetBool`, quando non è un booleano), `GetArray` (`nil` quando non è un array). Altre: `MapArray<T>` (da `TJSONArray` a `TArray<T>` con un mapper), `TryGetScalar` (una stringa, un numero o un booleano come testo; False per nil, null, un oggetto o un array) |
| `TIAM4DRoleLookupCache` (classe) | Offre ricerche basate su dizionario in un array di ruoli: `TryGetRoleByName` (case-sensitive), `TryGetRoleByID` (case-insensitive) e `HasRole`. La cache va liberata esplicitamente. |

## Esempi

Gli esempi seguenti presuppongono che `LClient` sia un client `iam4d-sample-app` autenticato come `demo` (vedere [Token di amministrazione](#token-di-amministrazione)) e che `LUserManager` sia dichiarato come `IIAM4DUserManager`.

Creare un manager a partire da un client autenticato oppure da un access token statico:

<!-- snippet ver=3.0 kind=body ctx=client,umgr -->
```delphi
// Base URL e realm da LClient.Issuer; il token viene rinnovato da LClient
LUserManager := TIAM4DKeycloakUserManager.Create(LClient);

// Token statico (es. ricevuto da un altro servizio): mai rinnovato
LUserManager := TIAM4DKeycloakUserManager.Create(LClient.GetAccessToken,
  'http://localhost:18180/auth', 'iamclient4d');
```

Creare un utente con una password temporanea, assegnargli un ruolo del realm, aggiungerlo a un gruppo e inviargli un'email di verifica. Questo esempio sincrono va eseguito in un worker thread:

<!-- snippet ver=3.0 kind=body ctx=umgr -->
```delphi
var LUser := TIAM4DUser.Create('mario.rossi', 'mario.rossi@example.com', 'Mario', 'Rossi');
LUser.TemporaryPassword := 'Welcome#2026';   // RequirePasswordChange è True
LUser.AddAttribute('department', ['sales']);
try
  var LUserID := LUserManager.CreateUser(LUser);
  LUserManager.AssignRoleByName(LUserID, 'offline_access');
  LUserManager.AddUserToGroupByPath(LUserID, '/sales/italy');  // un gruppo esistente
  LUserManager.SendVerifyEmail(LUserID);
except
  on E: EIAM4DUserAlreadyExistsException do
    Writeln('Already exists: ', E.ConflictingField, ' ', E.Value);
  on E: EIAM4DHTTPNotFoundException do
    Writeln('Missing role or group: ', E.Message);
  on E: EIAM4DInsufficientPermissionsException do
    Writeln('Missing realm-management roles');
end;
```

Per aggiornare un utente, recuperare il record esistente, modificare i campi che interessano e salvarlo. I campi del profilo lasciati vuoti cancellano i valori corrispondenti in Keycloak:

<!-- snippet ver=3.0 kind=body ctx=umgr -->
```delphi
var LUser := LUserManager.GetUserByUsername('student');
LUser.LastName := '';
LUser.AddRequiredAction(raUpdateProfile);
LUserManager.UpdateUser(LUser);
```

Cercare gli utenti ed elaborare i risultati una pagina alla volta:

<!-- snippet ver=3.0 kind=body ctx=umgr -->
```delphi
var LCriteria := TIAM4DUserSearchCriteria.Create('example.com', 0, 50);
LCriteria.FilterByEnabled := True;
LCriteria.Enabled := True;
repeat
  var LPage := LUserManager.SearchUsers(LCriteria);
  for var LUser in LPage do
    Writeln(LUser.Username);
  if Length(LPage) < LCriteria.MaxResults then
    Break;
  LCriteria.FirstResult := LCriteria.FirstResult + LCriteria.MaxResults;
until False;
```

Assegnare, verificare e rimuovere un ruolo client di `api-server`:

<!-- snippet ver=3.0 kind=body ctx=umgr -->
```delphi
var LUser := LUserManager.GetUserByUsername('student');
LUserManager.AssignClientRoleByClientID(LUser.ID, 'api-server', 'calculator-advanced');
if LUserManager.HasClientRoleByClientID(LUser.ID, 'api-server', 'calculator-advanced') then
  LUserManager.RemoveClientRoleByClientID(LUser.ID, 'api-server', 'calculator-advanced');
```

Importare un batch di utenti da un form con il manager asincrono, con la possibilità di annullare l'operazione:

<!-- snippet ver=3.0 kind=body ctx=umgr,ui uses=IAMClient4D.UserManagement.Keycloak.Async -->
```delphi
var LAsync: IIAM4DUserManagerAsync := TIAM4DKeycloakUserManagerAsync.Create(LUserManager);
var LUsers: TArray<TIAM4DUser>;
SetLength(LUsers, 100);
for var I := 0 to High(LUsers) do
begin
  LUsers[I] := TIAM4DUser.Create(Format('user%.3d', [I]), Format('user%.3d@example.com', [I]));
  LUsers[I].TemporaryPassword := 'Welcome#2026';
end;

var LOperation := LAsync.CreateUsersAsync(LUsers)
  .OnSuccess(
    procedure(const AResults: TArray<TIAM4DUsersCreateResult>)
    begin
      for var LResult in AResults do
        if not LResult.Success then
          ShowMessage(LResult.ErrorMessage);  // 'Operation cancelled' per gli elementi non eseguiti
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      ShowMessage(AException.Message);        // es. più di 1000 elementi
    end)
  .Run;
// Più tardi, es. da un pulsante di annullamento
LOperation.Cancel;
```

Collegare un utente locale a un account presso un identity provider esterno ed elencare le identità federate dell'utente:

<!-- snippet ver=3.0 kind=body ctx=umgr uses=IAMClient4D.UserManagement.Helpers -->
```delphi
var LUser := LUserManager.GetUserByEmail('mario.rossi@example.com');
LUserManager.LinkFederatedIdentity(LUser.ID,
  TIAM4DFederatedIdentity.Create('entra', '00000000-0000-0000-0000-000000000000', 'mario.rossi@example.com'));
for var LLink in LUserManager.GetUserFederatedIdentities(LUser.ID) do
  Writeln(LLink.IdentityProvider, ': ', LLink.UserName);
```
