# Identity brokering

<!-- Traduzione italiana di docs/reference/IdentityBrokering.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](IdentityBrokering.md) | **Italiano**

Questa guida descrive l'identity brokering in IAMClient4D 3.1. Con l'identity brokering, Keycloak delega l'autenticazione a un identity provider esterno (Microsoft Entra ID, Google, Facebook, account Microsoft, LinkedIn, GitHub, GitLab, SPID, CIE ID o qualsiasi provider OpenID Connect, OAuth 2.0 o SAML 2.0), mentre l'applicazione continua a ricevere token di Keycloak.

IAMClient4D permette di avviare un login direttamente con un determinato provider (`kc_idp_hint`) e di gestire gli identity provider e i loro mapper tramite l'Admin REST API di Keycloak. Fornisce inoltre builder che applicano impostazioni predefinite sicure. Per i flussi di login vedere [Core.md](Core.it.md), per la validazione dei token [Security.md](Security.it.md) e per la gestione degli utenti e delle loro identità federate [AdminAPI.md](AdminAPI.it.md).

## Indice

- [Unit](#unit)
- [Login diretto (kc_idp_hint)](#login-diretto-kc_idp_hint)
- [Manager degli identity provider](#manager-degli-identity-provider)
- [Record](#record)
- [Copie, segreti e alias](#copie-segreti-e-alias)
- [Errori](#errori)
- [Builder](#builder)
- [OpenID Connect](#openid-connect)
- [Microsoft Entra ID](#microsoft-entra-id)
- [OAuth 2.0](#oauth-20)
- [Provider social](#provider-social)
- [SAML 2.0](#saml-20)
- [SPID e CIE ID](#spid-e-cie-id)
- [Tipi di provider senza builder](#tipi-di-provider-senza-builder)
- [Test ed esempi](#test-ed-esempi)

## Unit

| Unit | Contenuto |
|------|---------|
| `IAMClient4D.IdentityProvider.Core` | Record, `IIAM4DIdentityProviderManager`, `IIAM4DIdentityProviderManagerAsync`, `IAM4D_IDP_PROVIDER_OIDC` / `_SAML` / `_OAUTH2`, `IAM4D_IDP_SECRET_MASK` |
| `IAMClient4D.IdentityProvider.Keycloak` | `TIAM4DKeycloakIdentityProviderManager` (sincrono), mapping JSON |
| `IAMClient4D.IdentityProvider.Keycloak.Async` | `TIAM4DKeycloakIdentityProviderManagerAsync` |
| `IAMClient4D.IdentityProvider.Builders` | Builder, alias (`IAM4D_IDP_ALIAS_*`), tipi di provider (`IAM4D_IDP_PROVIDER_*`), tipi di mapper (`IAM4D_IDP_MAPPER_*`), formati NameID (`IAM4D_SAML_NAMEID_*`), `IAM4D_SPID_REGISTRY_URL` |
| `IAMClient4D.Core`, `IAMClient4D.Config.Builder` | `IAM4D_IDP_HINT_NONE`, `StartAuthorizationFlowAsync(AIdpHint)`, `GenerateAuthURL(..., AIdpHint)`, `TIAM4DAuthRequestOptions.WithIdpHint`, `WithIdentityProvider` |

## Login diretto (kc_idp_hint)

L'hint indica l'**alias** di un identity provider configurato nel realm. Keycloak lo usa per saltare la propria pagina di login e reindirizzare l'utente direttamente a quel provider.

| Dove | Effetto |
|-------|--------|
| `TIAM4DClientConfigBuilder.WithIdentityProvider(AAlias)` | Vale per ogni login avviato dal client (`Config.IdpHint`). Gli altri metodi `With*` mantengono questa impostazione. Disponibile solo per Authorization Code; con Client Credentials e con gli altri grant viene sollevata `EInvalidOpException` |
| `StartAuthorizationFlowAsync(AIdpHint = '')`, `StartAuthorizationFlowAsync(AIdpHint, ALoginHint)` | Vale per un singolo login |
| `GenerateAuthURL(ALoginHint = '', AIdpHint = '')` | Genera l'URL di autorizzazione per una callback esterna (dopo `InitializeAuthorizationFlow`) |
| `TIAM4DAuthRequestOptions.WithIdpHint` | Indica il provider insieme alle altre opzioni di un singolo login |

Un argomento esplicito prevale sull'hint configurato. Se l'argomento è vuoto, il client usa `Config.IdpHint`; se sono vuoti entrambi, Keycloak mostra la propria pagina di login. Per mostrare quella pagina anche quando è configurato un provider, si passa `IAM4D_IDP_HINT_NONE` (`'/none'`, definito in `IAMClient4D.Core` e mai valido come alias di un provider): in questo modo il client non invia alcun hint.

<!-- snippet ver=3.0 kind=body ctx=client,ui -->
```delphi
// Ogni login di questo client va su Entra ID
LClient := TIAM4DClientConfigBuilder.New
  .ForAuthorizationCode('http://localhost:18180/auth', 'iamclient4d', 'iam4d-sample-app')
  .WithIdentityProvider('entra')
  .Build;

// Un solo login: l'applicazione mostra i propri pulsanti e passa l'alias
LClient.StartAuthorizationFlowAsync('cie')
  .OnSuccess(
    procedure(const AAccessToken: string)
    begin
      ShowMessage('Logged in');
    end)
  .Run;

// Pagina di login di Keycloak per questo login, nonostante WithIdentityProvider
LClient.StartAuthorizationFlowAsync(IAM4D_IDP_HINT_NONE).Run;
```

- `kc_idp_hint` è un suggerimento, non una restrizione di accesso: togliendolo dall'URL ricompare la pagina di login di Keycloak. Per nascondere un provider da quella pagina si usa `HideOnLogin`. Per imporre un determinato provider lato server, occorre ridefinire il browser flow del client Keycloak con l'authenticator *Identity Provider Redirector*.
- Per SPID si configura un provider distinto per ciascun identity provider SPID (Poste, Aruba, InfoCert e così via), ognuno con il proprio alias (ad esempio `spid-poste`). L'applicazione mostra i provider disponibili e passa l'alias scelto dall'utente. Entra ID e CIE usano ciascuno un solo provider.

## Manager degli identity provider

Il manager si trova nelle unit `IAMClient4D.IdentityProvider.Keycloak` e `.Keycloak.Async`. `TIAM4DKeycloakIdentityProviderManager` eredita da `TIAM4DKeycloakAdminBase` e condivide con il manager degli utenti costruttori, gestione dei token, pool di client HTTP, politica sui redirect, timeout, limite alla dimensione delle risposte e codifica degli URL (vedere [AdminAPI.md, creazione del manager](AdminAPI.it.md#creazione-del-manager)).

`TIAM4DKeycloakIdentityProviderManagerAsync` offre i seguenti costruttori: `Create(ASyncManager)`, `Create(AClient, ABaseURL = '', ARealm = '', AAllowInsecureHTTP = False)` e `Create(AAccessToken, ABaseURL, ARealm, AAllowInsecureHTTP = False)`. Ogni metodo asincrono esegue in un task il corrispondente metodo sincrono e, per impostazione predefinita, le callback vengono eseguite sul main thread (vedere [AsyncCore.md](AsyncCore.it.md)). Il wrapper si può rilasciare senza rischi anche mentre le sue operazioni sono ancora in corso.

**Token.** L'access token deve avere, tra i ruoli di `realm-management`, `view-identity-providers` per le operazioni di lettura e `manage-identity-providers` per quelle di scrittura, oppure il ruolo `realm-admin`. Keycloak 26.8.2 e successivi richiedono anche l'audience fornita dal client scope `kc-admin-api` (vedere [AdminAPI.md, token di amministrazione](AdminAPI.it.md#token-di-amministrazione) e [KeycloakSetup.md](KeycloakSetup.it.md#client-per-ladmin-rest-api)): senza di essa ogni richiesta restituisce HTTP 401. Nell'[ambiente di esempio](../../Docker/README.it.md), un access token che `iam4d-sample-app` ottiene per l'utente `demo` ha sia i permessi sia l'audience necessari.

Tutti i percorsi della tabella seguente sono relativi a `{BaseURL}/admin/realms/{realm}/identity-provider`. Ogni metodo ha un corrispondente metodo `...Async`.

| Metodo | Richiesta | Note |
|--------|---------|-------|
| `GetIdentityProviders` | `GET instances?first=&max=100`, pagina per pagina | Recupera tutti i provider (Keycloak 24+ ne restituisce 100 per richiesta). Si ferma quando una pagina contiene meno di 100 voci o quando il server ignora la paginazione. Prima di ogni pagina recupera di nuovo il token |
| `GetIdentityProviders(ASearch, AFirst, AMax)` | `GET instances?search=&first=&max=` | Recupera una sola pagina. `ASearch` filtra sull'alias: per prefisso come impostazione predefinita (`name*`), per sottostringa (`*name*`), per corrispondenza esatta (`"name"`) oppure, se vuoto, restituisce tutti gli alias. Un valore di `AFirst` minore di 0 o di `AMax` minore di 1 solleva un'eccezione prima della richiesta |
| `GetIdentityProvider(AAlias)`, `TryGetIdentityProvider` | `GET instances/{alias}` | Se il provider non esiste: `EIAM4DHTTPNotFoundException` / `Found` è False |
| `CreateIdentityProvider(AIdP)` | `POST instances` | Non invia `InternalID` |
| `UpdateIdentityProvider(AIdP)` | `PUT instances/{alias}` | |
| `SaveIdentityProvider(AIdP)` | `GET`, poi `PUT` o `POST` | Crea o aggiorna un provider in base al suo alias |
| `DeleteIdentityProvider(AAlias)` | `DELETE instances/{alias}` | Solleva `EIAM4DHTTPNotFoundException` se il provider non esiste |
| `IsProviderInstalled(AProviderID)` | `GET providers/{id}` | Restituisce True se il tipo di provider è disponibile in Keycloak (ad esempio `IAM4D_IDP_PROVIDER_SPID` quando è installata l'estensione SPID). Con HTTP 400 e 404 restituisce False |
| `ImportConfig(AProviderID, AFromURL): TIAM4DConfigMap` | `POST import-config` | Keycloak scarica il documento di discovery OIDC o i metadati SAML e restituisce la configurazione che ne ricava. L'URL deve essere raggiungibile da Keycloak. Argomenti vuoti sollevano un'eccezione |
| `ExportServiceProviderMetadata(AAlias): string` | `GET instances/{alias}/export` | Restituisce il descrittore di service provider SAML di Keycloak per un singolo provider SAML. Per SPID e CIE, vedere invece [SPID e CIE ID](#spid-e-cie-id) |
| `GetMappers(AAlias)` | `GET instances/{alias}/mappers` | |
| `GetMapper(AAlias, AMapperID)` | `GET instances/{alias}/mappers/{id}` | Solleva `EIAM4DHTTPNotFoundException` se il mapper appartiene a un altro provider |
| `GetMapperTypes(AAlias)` | `GET instances/{alias}/mapper-types` | Restituisce i tipi di mapper supportati dal provider, con le loro proprietà, ordinati per ID |
| `CreateMapper(AMapper): string` | `POST instances/{alias}/mappers` | Restituisce l'ID del nuovo mapper, senza inviare l'`ID` originale. Alias, nome e tipo di mapper sono obbligatori |
| `UpdateMapper(AMapper)` | `PUT .../mappers/{id}` | `ID` obbligatorio |
| `DeleteMapper(AAlias, AMapperID)` | `DELETE .../mappers/{id}` | |

Il manager solleva `EIAM4DInvalidConfigurationException` se un alias è vuoto o contiene `/`, `\`, `?`, `#`, `%`, `&` o uno spazio. Per creare o aggiornare un provider serve inoltre un `ProviderID`.

**Versioni di Keycloak.** Il manager è stato testato con Keycloak 26.8, 26.7 e 25.0. Invia `HideOnLogin` sia come campo `hideOnLogin`, usato da Keycloak 26, sia come chiave di configurazione `hideOnLoginPage`, usata dalle versioni precedenti. Se Keycloak risponde HTTP 400 con *Unrecognized field "hideOnLogin"*, il manager ripete la richiesta senza quel campo. In lettura dà la precedenza al campo e, in sua assenza, ricorre alla chiave di configurazione, che poi rimuove da `Config`.

## Record

I record sono definiti in `IAMClient4D.IdentityProvider.Core`. Keycloak usa una rappresentazione comune per tutti gli identity provider (`IdentityProviderRepresentation`): a seconda del tipo di provider cambiano solo il `ProviderID` e la configurazione. `TIAM4DIdentityProvider` rispecchia questa rappresentazione, quindi la libreria può leggere e aggiornare anche i provider configurati in origine dalla console di amministrazione.

### TIAM4DIdentityProvider

| Proprietà | Campo Keycloak | Note |
|----------|----------------|-------|
| `Alias` | `alias` | Identifica il provider e fa parte dei suoi URL del broker (`{realm URL}/broker/{alias}/endpoint`) |
| `DisplayName` | `displayName` | Testo del pulsante nella pagina di login |
| `ProviderID` | `providerId` | `oidc`, `saml`, `oauth2`, `google`, `spid-saml`, ... |
| `InternalID` | `internalId` | Di fatto in sola lettura: non viene mai inviato alla creazione di un provider |
| `Enabled` | `enabled` | Impostato a True da `Create` |
| `TrustEmail` | `trustEmail` | Considera verificati gli indirizzi email forniti dal provider. Per sapere quando è sicuro, vedere i singoli builder |
| `StoreToken`, `AddReadTokenRoleOnCreate` | `storeToken`, `addReadTokenRoleOnCreate` | Conservazione dei token del provider |
| `LinkOnly` | `linkOnly` | Consente solo il collegamento di account esistenti, non il login |
| `HideOnLogin` | `hideOnLogin` / `hideOnLoginPage` | Nasconde il provider dalla pagina di login, lasciandolo raggiungibile tramite `kc_idp_hint` |
| `FirstBrokerLoginFlowAlias`, `PostBrokerLoginFlowAlias` | stessi nomi | Flussi di autenticazione |
| `Config` | `config` | `TIAM4DConfigMap` |
| `SyncMode` | config `syncMode` | `ismDefault` (rimuove la chiave e usa il valore predefinito di Keycloak), `ismImport`, `ismLegacy`, `ismForce`, `ismInherit` |

`TIAM4DIdentityProvider.Create(AAlias, AProviderID)` toglie gli spazi iniziali e finali da entrambi gli argomenti e imposta `Enabled`. Il record `TIAM4DIdentityProviderTryResult` contiene `Found` e `IdentityProvider`.

### TIAM4DConfigMap

Una collezione ordinata di coppie chiave-valore di tipo stringa, con chiavi che distinguono tra maiuscole e minuscole e voci conservate nell'ordine di inserimento. Ha semantica di valore: assegnare una mappa, o un record che contiene una mappa, crea una copia indipendente.

| Membro | Note |
|--------|-------|
| `Values[AKey]` | Legge il valore (stringa vuota se la chiave manca) o lo scrive (aggiungendo o sostituendo la voce). Una chiave vuota solleva `EArgumentException` |
| `Contains`, `TryGetValue`, `Remove`, `Clear`, `Count`, `Entries` | |
| `GetBool(AKey, ADefault = False)`, `SetBool` | Memorizza `'true'` o `'false'` e legge il valore senza distinguere tra maiuscole e minuscole |
| `Merge(ASource)` | Aggiunge o sostituisce le voci con le chiavi e i valori di `ASource` |

Quando Keycloak restituisce valori di configurazione come numeri o booleani JSON, la mappa ne conserva la rappresentazione testuale JSON.

### Mapper

`TIAM4DIdentityProviderMapper` contiene `ID` (non inviato alla creazione), `Name`, `IdentityProviderAlias`, `MapperType` (ad esempio `hardcoded-role-idp-mapper`, `IAM4D_IDP_MAPPER_*`) e `Config`. Per inizializzare un mapper si usa `Create(AIdentityProviderAlias, AName, AMapperType)`.

`TIAM4DIdentityProviderMapperType`, restituito da `GetMapperTypes`, descrive i tipi di mapper disponibili tramite `ID`, `Name`, `Category`, `HelpText` e `Properties`. Ogni proprietà è un record `TIAM4DConfigProperty` con `Name`, `DisplayLabel`, `HelpText`, `PropertyType`, `DefaultValue`, `Options`, `Secret`, `Required` e `ReadOnly`.

## Copie, segreti e alias

- **Copie.** Alla creazione di un provider o di un mapper, il manager omette rispettivamente `InternalID` e l'`ID` del mapper. Così un provider o un mapper letto da Keycloak può essere ricreato con un altro alias o in un altro realm.
- **Maschera del segreto.** Keycloak restituisce il client secret come `**********` (`IAM4D_IDP_SECRET_MASK`). In aggiornamento, lasciare questa maschera in `clientSecret` conserva il segreto memorizzato. Keycloak 26.8.1+ restituisce però HTTP 400 se l'aggiornamento cambia anche il client ID, il token URL, l'autenticazione del client o altre impostazioni di destinazione: in quel caso occorre fornire il segreto reale. Se la maschera compare in qualsiasi altra chiave di configurazione, o in qualsiasi chiave durante la creazione di un provider, il manager solleva `EIAM4DInvalidConfigurationException` prima di inviare la richiesta, perché altrimenti Keycloak memorizzerebbe come segreto la maschera stessa. Quando si copia un provider, occorre fornire il segreto reale prima di crearlo.
- **Alias.** Un alias esistente non si può rinominare: Keycloak 26 restituisce HTTP 400. Occorre invece creare un provider con il nuovo alias ed eliminare quello vecchio. I mapper e i collegamenti esistenti degli utenti (identità federate) non vengono trasferiti automaticamente.

## Errori

| Caso | Eccezione |
|------|-----------|
| Argomento non valido, validazione del builder (`Build`), maschera del segreto, risposta 3xx | `EIAM4DInvalidConfigurationException` |
| 403 (manca `manage-identity-providers` / `view-identity-providers`) | `EIAM4DInsufficientPermissionsException` |
| 404, alias o mapper inesistente | `EIAM4DHTTPNotFoundException` |
| 409 (alias già esistente) | `EIAM4DHTTPConflictException` |
| altri 4xx (400: configurazione rifiutata da Keycloak; 401: manca l'audience `kc-admin-api`) | `EIAM4DHTTPClientErrorException` (`StatusCode`, `ResponseBody`) |
| 5xx | `EIAM4DHTTPServerErrorException` |
| Il corpo della risposta supera il `MaxResponseBytes` del manager (predefinito `IAM4D_ADMIN_MAX_RESPONSE_BYTES`, 16 MiB), qualunque sia lo status | `EIAM4DResponseTooLargeException` |

Il manager degli identity provider usa la stessa corrispondenza tra status HTTP ed eccezioni del manager degli utenti: vedere [AdminAPI.md, errori](AdminAPI.it.md#errori).

## Builder

I builder sono definiti in `IAMClient4D.IdentityProvider.Builders`. Ogni builder espone un'interfaccia (`TIAM4DxxxIdPBuilder.New` restituisce `IIAM4DxxxIdPBuilder`). Il suo metodo `Build` restituisce un record `TIAM4DIdentityProvider` da passare a `CreateIdentityProvider`, `UpdateIdentityProvider` o `SaveIdentityProvider`.

`Build` valida la configurazione e, se non è valida, solleva `EIAM4DInvalidConfigurationException`. Il builder applica le proprie impostazioni di sicurezza per ultime, quindi non si possono disattivare tramite `WithConfig`. Dove un controllo di sicurezza può essere disattivato, il builder offre un metodo esplicito per farlo.

| Builder | `New` | Tipo di provider |
|---------|-------|---------------|
| `TIAM4DOidcIdPBuilder` | `New(AAlias)` | `oidc` |
| `TIAM4DEntraIdPBuilder` | `New(AAlias = 'entra')` | `oidc` |
| `TIAM4DOAuth2IdPBuilder` | `New(AAlias)` | `oauth2` |
| `TIAM4DGoogleIdPBuilder` | `New(AAlias = 'google')` | `google` |
| `TIAM4DFacebookIdPBuilder` | `New(AAlias = 'facebook')` | `facebook` |
| `TIAM4DMicrosoftIdPBuilder` | `New(AAlias = 'microsoft')` | `microsoft` |
| `TIAM4DLinkedInIdPBuilder` | `New(AAlias = 'linkedin')` | `linkedin-openid-connect` |
| `TIAM4DGitHubIdPBuilder` | `New(AAlias = 'github')` | `github` |
| `TIAM4DGitLabIdPBuilder` | `New(AAlias = 'gitlab')` | `gitlab` |
| `TIAM4DSamlIdPBuilder` | `New(AAlias)` | `saml` |
| `TIAM4DSpidIdPBuilder` | `New(AAlias)` | `spid-saml` (estensione) |
| `TIAM4DCieIdPBuilder` | `New(AAlias = 'cie')` | `cieid-saml` (estensione) |

Gli alias dei builder devono corrispondere a `^[A-Za-z0-9._-]+$`. Nel registrare Keycloak presso il provider esterno, usare `{Keycloak}/realms/{realm}/broker/{alias}/endpoint` come redirect URI (OIDC o OAuth 2.0) o come URL dell'assertion consumer service (SAML).

**Metodi comuni** (disponibili su ogni builder, dove applicabile):

| Metodo | Effetto | Non disponibile su |
|--------|--------|--------|
| `WithClient(AClientID, AClientSecret)` | Imposta `clientId` (senza spazi iniziali e finali) e `clientSecret`. `Build` richiede un client ID e un client secret, tranne con `private_key_jwt`, che non richiede il client secret | SAML, SPID, CIE |
| `WithDisplayName` | `DisplayName` | |
| `WithScopes(AScopes)` | Sostituisce gli scope predefiniti con un valore `defaultScope` separato da spazi | SAML, SPID, CIE |
| `WithPrompt(APrompt)` | config `prompt` | Facebook, LinkedIn, GitHub, GitLab, SAML, SPID, CIE |
| `WithSyncMode` | `SyncMode` | |
| `WithTrustEmail(AValue = True)` | Imposta `TrustEmail`, nel rispetto delle regole di validazione del singolo builder | GitHub |
| `WithHideOnLogin(AValue = True)` | `HideOnLogin` | |
| `WithFirstBrokerLoginFlow(AFlowAlias)` | `FirstBrokerLoginFlowAlias` | |
| `WithConfig(AKey, AValue)` | Imposta qualsiasi altra chiave di configurazione | |

Quando un builder abilita PKCE, imposta `pkceEnabled` e usa `S256` come `pkceMethod`.

## OpenID Connect

`TIAM4DOidcIdPBuilder` serve per provider come Okta, Auth0, ADFS, Ping, un'altra istanza di Keycloak o un'installazione self-managed di GitLab.

| Metodo | Effetto |
|--------|--------|
| `WithImportedConfig(AConfig)` | Importa gli endpoint del provider da `ImportConfig(IAM4D_IDP_PROVIDER_OIDC, discovery URL)`, sostituendo in blocco `authorizationUrl`, `tokenUrl`, `userInfoUrl`, `jwksUrl`, `logoutUrl`, `issuer`, `tokenIntrospectionUrl` e `metadataDescriptorUrl`. Le chiavi assenti dal documento importato vengono rimosse |
| `WithEndpoints(AAuthorizationURL, ATokenURL, AUserInfoURL = '', ALogoutURL = '')` | Imposta gli endpoint a mano; un valore vuoto rimuove la chiave corrispondente. Se usato insieme a `WithImportedConfig`, prevale l'ultima chiamata |
| `WithJwksURL`, `WithIssuer` | Impostano rispettivamente `jwksUrl` e `issuer` (più issuer possono essere separati da virgole) |
| `WithClientAuthMethod(AMethod, ASigningAlgorithm = '')` | `ocaClientSecretPost` (predefinito), `ocaClientSecretBasic`, `ocaPrivateKeyJwt` (non richiede il client secret; Keycloak firma con una chiave del realm, quindi presso il provider va registrato `{realm URL}/protocol/openid-connect/certs`), `ocaClientSecretJwt` |
| `DisableIssuerCheck`, `DisableSignatureValidation`, `DisablePkce` | Disattivano esplicitamente i controlli di sicurezza corrispondenti o PKCE |

Per impostazione predefinita il builder richiede gli scope `openid profile email`, usa `client_secret_post`, controlla l'issuer, valida le firme con il JWKS (`useJwksUrl`) e abilita PKCE con S256.

`Build` solleva un'eccezione in uno qualsiasi dei casi seguenti:

- manca l'alias, il client, l'URL di autorizzazione o l'URL del token;
- manca l'issuer mentre la validazione dell'issuer è attiva, oppure manca l'URL del JWKS mentre la validazione delle firme è attiva;
- è indicato un algoritmo di firma senza un metodo di autenticazione JWT, oppure l'algoritmo appartiene a una famiglia incompatibile (`private_key_jwt`: `RS256`..`RS512`, `PS256`..`PS512`, `ES256`..`ES512`, `EdDSA`; `client_secret_jwt`: `HS256`, `HS384`, `HS512`);
- `TrustEmail` è attivo mentre la validazione dell'issuer o quella delle firme è disattivata. Altrimenti un token emesso da un altro issuer, o un token contraffatto, potrebbe rivendicare l'indirizzo email di un utente esistente (nOAuth).

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DOidcIdPBuilder.New('okta')
    .WithImportedConfig(LManager.ImportConfig(IAM4D_IDP_PROVIDER_OIDC,
      'https://example.okta.com/.well-known/openid-configuration'))
    .WithClient('okta-client-id', 'okta-client-secret')
    .WithClientAuthMethod(ocaClientSecretBasic)
    .WithDisplayName('Okta')
    .Build);
```

## Microsoft Entra ID

`TIAM4DEntraIdPBuilder` configura OpenID Connect verso `login.microsoftonline.com`. In Entra ID occorre registrare un'applicazione, indicando il redirect URI e creando un client secret.

- `WithTenant(ATenant)` è obbligatorio. Accetta un directory ID (GUID), `organizations`, `common`, `consumers` o un nome di dominio composto da lettere, cifre, `.` e `-`.
- Il builder configura gli endpoint di autorizzazione, del token e di logout sotto `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/`, l'endpoint JWKS `.../discovery/v2.0/keys` e l'endpoint UserInfo `https://graph.microsoft.com/oidc/userinfo`. Abilita inoltre PKCE S256, sceglie `client_secret_post` e imposta il nome visualizzato a `Microsoft`.
- L'issuer `https://login.microsoftonline.com/{tenant}/v2.0` viene controllato solo quando si indica un directory ID, perché i token multi-tenant riportano il tenant dell'utente.
- `WithTrustEmail` richiede un directory ID, altrimenti `Build` solleva un'eccezione. Senza un directory ID fisso vengono accettati token di qualsiasi tenant, e Microsoft non verifica il claim `email` (nOAuth).

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DEntraIdPBuilder.New
    .WithTenant('6f1c3a52-0b7e-4d2a-9c8f-2e5d7b4a1c90')  // directory ID, oppure 'organizations'
    .WithClient('entra-application-id', 'entra-client-secret')
    .WithSyncMode(ismImport)
    .Build);
```

## OAuth 2.0

`TIAM4DOAuth2IdPBuilder` è pensato per i provider che supportano OAuth 2.0 ma non OpenID Connect, come Strava, Discord, Dropbox o un'API interna. Keycloak usa l'access token per recuperare il profilo dell'utente dall'endpoint UserInfo; non ci sono né firme di token né issuer da validare. Se il provider supporta OpenID Connect, è preferibile `TIAM4DOidcIdPBuilder`.

| Metodo | Effetto |
|--------|--------|
| `WithImportedConfig(AConfig)` | Importa `authorizationUrl`, `tokenUrl`, `userInfoUrl` e `tokenIntrospectionUrl` da `ImportConfig(IAM4D_IDP_PROVIDER_OAUTH2, metadata URL)` |
| `WithEndpoints(AAuthorizationURL, ATokenURL, AUserInfoURL)` | `Build` richiede tutti e tre gli URL. Se usato insieme a `WithImportedConfig`, prevale l'ultima chiamata |
| `WithUserProfileClaims(AUserID, AUserName, AEmail)` | Imposta `userIDClaim`, `userNameClaim` ed `emailClaim` sui campi JSON corrispondenti della risposta UserInfo (con la notazione a punti per i campi annidati). I valori vuoti mantengono i predefiniti di Keycloak (`sub`, `preferred_username`, `email`) |
| `WithNameClaims(AFullName, AGivenName, AFamilyName)` | `fullNameClaim`, `givenNameClaim`, `familyNameClaim` (predefiniti `name`, `given_name`, `family_name`) |
| `WithClientAuthMethod`, `DisablePkce` | Come per OpenID Connect |

Per impostazione predefinita il builder non richiede scope, abilita PKCE S256 e usa `client_secret_post`. L'ID utente deve essere stabile e univoco, perché Keycloak lo usa per collegare gli account. `WithTrustEmail` va abilitato solo per provider che verificano gli indirizzi email: in questo flusso Keycloak non dispone di un claim `email_verified`.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DOAuth2IdPBuilder.New('strava')
    .WithEndpoints('https://www.strava.com/oauth/authorize', 'https://www.strava.com/oauth/token',
      'https://www.strava.com/api/v3/athlete')
    .WithClient('strava-client-id', 'strava-client-secret')
    .WithScopes(['read'])
    .WithUserProfileClaims('id', 'username', '')
    .WithNameClaims('', 'firstname', 'lastname')
    .WithDisplayName('Strava')
    .Build);
```

## Provider social

Per questi provider integrati Keycloak conosce già gli endpoint. I builder configurano il client, gli scope, PKCE dove supportato e i controlli di sicurezza che Keycloak non abilita per impostazione predefinita.

| Builder | Predefiniti | Metodi specifici | Trust email |
|---------|----------|------------------|-------------|
| `TIAM4DGoogleIdPBuilder` | scope `openid profile email`, PKCE | `WithHostedDomains(ADomains)` imposta `hostedDomain` per limitare il login agli account Google Workspace dei domini indicati (convertiti in minuscolo). `['*']` da solo accetta qualsiasi account Workspace ma esclude gli account personali. Domini non validi sollevano un'eccezione | Google imposta `email_verified` |
| `TIAM4DFacebookIdPBuilder` | scope `email public_profile`, senza PKCE | `WithFetchedFields(AFields)` imposta `fetchedFields` per richiedere altri campi della Graph API oltre a `id`, `name`, `email`, `first_name` e `last_name`. Ciascuno può richiedere un permesso corrispondente negli scope | Disabilitato per impostazione predefinita. Abilitarlo permette a un account Facebook di impossessarsi di un account locale con lo stesso indirizzo email |
| `TIAM4DMicrosoftIdPBuilder` | tenant `consumers`, scope `User.Read`, PKCE | `WithTenant` accetta `consumers` (account personali, predefinito anche quando il valore è vuoto), `common`, `organizations` o un directory ID. Usa OAuth 2.0 con il profilo di Microsoft Graph, senza id_token; per gli account aziendali è preferibile `TIAM4DEntraIdPBuilder` | Disponibile solo con un directory ID; altrimenti `Build` solleva un'eccezione (nOAuth) |
| `TIAM4DLinkedInIdPBuilder` | scope `openid profile email`, senza PKCE | | Keycloak legge `email_verified` dall'id_token |
| `TIAM4DGitHubIdPBuilder` | scope `user:email`, PKCE | `WithEnterprise(ABaseURL, AApiURL)` configura GitHub Enterprise Server. Vanno indicati entrambi gli URL o nessuno dei due; entrambi devono usare `https` | Non supportato, perché Keycloak non controlla se l'indirizzo email è verificato. Se `TrustEmail` viene impostato a mano, `Build` solleva un'eccezione |
| `TIAM4DGitLabIdPBuilder` | scope `openid read_user email` (`openid` è obbligatorio), PKCE; valida firma e issuer dell'id_token (`https://gitlab.com`) | Supporta solo gitlab.com (Keycloak 26 ne ha gli URL fissati nel codice). Per un'istanza GitLab self-managed, usare `TIAM4DOidcIdPBuilder` con il relativo documento di discovery | Richiede lo scope `email` |

Gli account Facebook registrati con un numero di telefono non hanno un indirizzo email, quindi al primo login Keycloak chiede all'utente di fornirne uno. Per le GitHub App, aggiungere `WithConfig('githubJsonFormat', 'true')`.

`AttributeMapper(AIdentityProviderAlias, AJsonField, AUserAttribute)` è disponibile per Google, Facebook, Microsoft, LinkedIn e GitHub. Restituisce un mapper di tipo `<provider>-user-attribute-mapper`, che importa un campo del profilo in un attributo dell'utente con sync mode `INHERIT`. L'attributo di destinazione va dichiarato nello user profile del realm. Per GitLab, Keycloak non fornisce un importatore di attributi.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DGoogleIdPBuilder.New
    .WithClient('google-client-id', 'google-client-secret')
    .WithHostedDomains(['example.com'])
    .WithTrustEmail
    .Build);
LManager.CreateMapper(TIAM4DGoogleIdPBuilder.AttributeMapper('google', 'picture', 'picture'));

LManager.SaveIdentityProvider(
  TIAM4DGitHubIdPBuilder.New
    .WithClient('github-client-id', 'github-client-secret')
    // .WithEnterprise('https://github.example.com', 'https://github.example.com/api/v3')
    .Build);
```

**App iOS.** La guideline 4.8 (Login Services) dell'App Store richiede alle app che usano un login di terze parti o social per l'account principale di offrire un servizio di login equivalente che tuteli la privacy, come Sign in with Apple. Tra le eccezioni ci sono le identità elettroniche governative (SPID, CIE ID) e gli account esclusivamente aziendali. Keycloak ha bisogno di un'estensione per supportare Sign in with Apple, e IAMClient4D non fornisce un builder dedicato (vedere [Tipi di provider senza builder](#tipi-di-provider-senza-builder)).

## SAML 2.0

`TIAM4DSamlIdPBuilder` serve a configurare ADFS, Shibboleth, Google Workspace (SAML) o altri identity provider SAML.

| Metodo | Effetto |
|--------|--------|
| `WithImportedConfig(AConfig)` | Importa le impostazioni dell'identity provider da `ImportConfig(IAM4D_IDP_PROVIDER_SAML, metadata URL)`: `idpEntityId`, `singleSignOnServiceUrl`, `singleLogoutServiceUrl`, `signingCertificate`, `encryptionPublicKey`, i binding e il formato NameID. Il builder mantiene le proprie impostazioni di firma |
| `WithIdentityProviderEndpoints(AEntityID, ASingleSignOnURL, ASigningCertificate, ASingleLogoutURL = '')` | Configura a mano le impostazioni del provider, con binding POST. Se usato insieme a `WithImportedConfig`, l'ultima chiamata sostituisce i dati del provider impostati dalla precedente |
| `WithMetadataURL(AURL)` | Keycloak legge e aggiorna le chiavi di firma dai metadati (`useMetadataDescriptorUrl`) |
| `WithServiceProviderEntityID(AEntityID)` | `entityId` (predefinito: l'URL del realm) |
| `WithNameIDFormat(AFormat)` | `IAM4D_SAML_NAMEID_PERSISTENT`, `_TRANSIENT`, `_EMAIL`, `_UNSPECIFIED`; sostituisce il formato importato |
| `WithPrincipal(AType, AAttribute = '')` | `sptSubject` (NameID), `sptAttribute`, `sptFriendlyAttribute` con il nome dell'attributo |
| `DisableRequestSigning` | Disattiva la firma delle AuthnRequest |
| `AllowUnsignedAssertions` | Ammette asserzioni non firmate, continuando a validare la firma della risposta |
| `DisableSignatureValidation` | Disattiva del tutto la validazione delle firme (solo ambienti di test) |

Per impostazione predefinita il builder usa AuthnRequest e asserzioni firmate, validazione delle firme, binding POST, `RSA_SHA256`, NameID persistente (se non è importato o impostato esplicitamente) e il NameID del subject come principal.

`Build` solleva un'eccezione se mancano l'entity ID o l'URL di single sign-on; se la validazione delle firme è attiva ma non è disponibile un certificato di firma e non si usa `WithMetadataURL`; se un principal diverso dal subject non ha un attributo; se il principal è un NameID transient; oppure se `TrustEmail` è attivo senza validazione delle firme.

`AttributeMapper(AIdentityProviderAlias, AAttributeName, AUserAttribute)` restituisce un `saml-user-attribute-idp-mapper` che mappa un attributo SAML, indicato per nome, su un attributo dell'utente.

Con `ExportServiceProviderMetadata(AAlias)` si ottiene il descrittore di service provider da registrare presso l'identity provider.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DSamlIdPBuilder.New('adfs')
    .WithImportedConfig(LManager.ImportConfig(IAM4D_IDP_PROVIDER_SAML,
      'https://adfs.example.com/FederationMetadata/2007-06/FederationMetadata.xml'))
    .WithNameIDFormat(IAM4D_SAML_NAMEID_EMAIL)
    .WithDisplayName('Corporate account')
    .Build);
LManager.CreateMapper(TIAM4DSamlIdPBuilder.AttributeMapper('adfs',
  'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname', 'firstName'));
var LMetadata := LManager.ExportServiceProviderMetadata('adfs');
```

## SPID e CIE ID

`TIAM4DSpidIdPBuilder` richiede l'estensione di Keycloak `italia/spid-keycloak-provider` (tipo di provider `spid-saml`), mentre `TIAM4DCieIdPBuilder` richiede `lscorcia/keycloak-cieid-provider` (tipo di provider `cieid-saml`). La versione dell'estensione deve corrispondere a quella di Keycloak. Per verificare che l'estensione necessaria sia installata si usa `IsProviderInstalled`.

**Profilo comune** (regole AgID). Entrambi i builder applicano le seguenti impostazioni in `New` e le mantengono quando si importano i metadati:

- AuthnRequest e asserzioni firmate, validazione delle firme e metadati SP firmati. `Build` riattiva queste impostazioni anche se sono state modificate tramite `WithConfig`;
- `forceAuthn`, binding POST, `RSA_SHA256`, NameID transient e `fiscalNumber` come attributo principal;
- livello di autenticazione SpidL2 (`WithLevel(slL1 | slL2 | slL3)`, confronto `minimum`) e indice dell'attribute consuming service pari a 1;
- `TrustEmail` attivo e sync mode `FORCE` per impostazione predefinita. Per cambiare queste impostazioni, usare `WithTrustEmail(False)` o `WithSyncMode`.

| Metodo | Effetto |
|--------|--------|
| `WithImportedConfig(AConfig)` | Importa dai metadati le impostazioni dell'identity provider |
| `WithServiceProviderEntityID`, `WithLevel` | |
| `WithAttributeConsumingService(AIndex, AName)` | Imposta l'indice (0 o maggiore) e il nome del servizio; `Build` li richiede entrambi |
| `WithOrganization(AName, ADisplayName, AURL, ALocale = 'it')` | Imposta i dati dell'organizzazione nei metadati SP |

`Build` richiede inoltre il certificato di firma dell'identity provider, importato o fornito a mano, a meno che Keycloak non sia configurato per leggere i metadati tramite `WithMetadataURL` (solo SPID).

L'identity provider invia solo gli attributi richiesti nei metadati SP, e Keycloak ricava questo elenco dai mapper configurati. Con `AttributeMapper(AIdentityProviderAlias, AAttribute, AUserAttribute)` si aggiunge un mapper per `fiscalNumber` (il principal) e uno per ogni altro attributo necessario (`email`, `name`, `familyName` e così via).

**Metadati SP.** `ExportServiceProviderMetadata` non include i dati di contatto richiesti da AgID. Vanno invece registrati i metadati pubblicati dalle estensioni: `TIAM4DSpidIdPBuilder.ServiceProviderMetadataURL(AKeycloakURL, ARealm)` (`{Keycloak}/realms/{realm}/spid-sp-metadata`, che copre tutti i provider SPID del realm) e `TIAM4DCieIdPBuilder.ServiceProviderMetadataURL` (`.../cieid-sp-metadata`).

### SPID

Si configura un provider Keycloak per ciascun identity provider SPID. Gli URL dei loro metadati sono disponibili nel registro AgID (`IAM4D_SPID_REGISTRY_URL`).

| Metodo | Effetto |
|--------|--------|
| `WithMetadataURL`, `WithIdentityProviderEndpoints` | Come per SAML |
| `WithPublicServiceProvider(AIpaCode, AEmail, APhone = '')` | Per le pubbliche amministrazioni; richiede un codice IPA |
| `WithPrivateServiceProvider(AVatNumber, AFiscalCode, ACompany, AEmail, APhone = '')` | Richiede una partita IVA (con il prefisso del paese, ad esempio `IT12345678901`) o un codice fiscale |
| `WithBillingContact(ACompany, AEmail, APhone, ARegisteredName, AAddress, AStreetNumber, APostalCode, ACity, AProvince, ACountry = 'IT')` | Disponibile solo per i service provider privati; altrimenti `Build` solleva un'eccezione |

L'estensione legge i dati dell'organizzazione e di contatto dal primo provider SPID abilitato in ordine di alias, quindi questi dati vanno configurati su ogni provider SPID.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DSpidIdPBuilder.New('spid-poste')
    .WithDisplayName('Poste ID')
    .WithImportedConfig(LManager.ImportConfig(IAM4D_IDP_PROVIDER_SPID,
      'https://registry.spid.gov.it/entities-idp/https%3A%2F%2Fposteid.poste.it'))
    .WithLevel(slL2)
    .WithAttributeConsumingService(1, 'Servizi online')
    .WithOrganization('Comune di Esempio', 'Comune di Esempio', 'https://www.comune.esempio.it')
    .WithPublicServiceProvider('c_x000', 'protocollo@comune.esempio.it')
    .WithHideOnLogin
    .Build);
LManager.CreateMapper(TIAM4DSpidIdPBuilder.AttributeMapper('spid-poste', 'fiscalNumber', 'fiscalNumber'));
var LMetadataURL := TIAM4DSpidIdPBuilder.ServiceProviderMetadataURL('http://localhost:18180/auth', 'iamclient4d');
```

### CIE ID

| Metodo | Effetto |
|--------|--------|
| `WithEnvironment(ceProduction \| cePreProduction)` | Seleziona gli endpoint dell'identity server (produzione per impostazione predefinita). Si può chiamare prima o dopo `WithImportedConfig` |
| `MetadataURL(AEnvironment = ceProduction)` (metodo di classe) | Restituisce l'URL dei metadati dell'identity server, da usare con `ImportConfig` |
| `WithPublicServiceProvider(ACompany, AIpaCode, AIpaCategory, AEmail, APhone = '')` | Pubblica amministrazione |
| `WithPrivateServiceProvider(ACompany, AVatNumber, AFiscalCode, AEmail, APhone = '')` | Service provider privato |
| `WithTechnicalContact(ACompany, AVatNumber, AFiscalCode, AEmail, APhone = '')` | Contatto tecnico |

Il nome visualizzato predefinito è `CIE ID`. `Build` rifiuta i metadati importati che appartengono a un identity server diverso da quello scelto con `WithEnvironment`. Se `WithEnvironment` non viene chiamato, l'ambiente è determinato dai metadati importati.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak,IAMClient4D.IdentityProvider.Builders -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
LManager.SaveIdentityProvider(
  TIAM4DCieIdPBuilder.New
    .WithEnvironment(cePreProduction)
    .WithImportedConfig(LManager.ImportConfig(IAM4D_IDP_PROVIDER_CIE,
      TIAM4DCieIdPBuilder.MetadataURL(cePreProduction)))
    .WithAttributeConsumingService(1, 'Servizi online')
    .WithPublicServiceProvider('Comune di Esempio', 'c_x000', 'L6', 'protocollo@comune.esempio.it')
    .WithOrganization('Comune di Esempio', 'Comune di Esempio', 'https://www.comune.esempio.it')
    .Build);
```

## Tipi di provider senza builder

Per i tipi di provider senza un builder dedicato, come i provider integrati `bitbucket` e `paypal` o un'estensione per Sign in with Apple, il provider si configura a mano con le stesse chiavi di configurazione della console di amministrazione di Keycloak.

<!-- snippet ver=3.0 kind=body ctx=client uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak -->
```delphi
var LManager: IIAM4DIdentityProviderManager := TIAM4DKeycloakIdentityProviderManager.Create(LClient);
var LIdP := TIAM4DIdentityProvider.Create('bitbucket', 'bitbucket');
LIdP.Config.Values['clientId'] := 'bitbucket-client-id';
LIdP.Config.Values['clientSecret'] := 'bitbucket-client-secret';
LManager.CreateIdentityProvider(LIdP);
```

Per recuperare i provider in modo asincrono da un form, si usa il manager asincrono:

<!-- snippet ver=3.0 kind=body ctx=client,ui uses=IAMClient4D.IdentityProvider.Core,IAMClient4D.IdentityProvider.Keycloak.Async -->
```delphi
var LAsync: IIAM4DIdentityProviderManagerAsync := TIAM4DKeycloakIdentityProviderManagerAsync.Create(LClient);
LAsync.GetIdentityProvidersAsync
  .OnSuccess(
    procedure(const AProviders: TArray<TIAM4DIdentityProvider>)
    begin
      for var LIdP in AProviders do
        ShowMessage(LIdP.Alias + ' (' + LIdP.ProviderID + ')');
    end)
  .OnError(
    procedure(const AException: Exception)
    begin
      ShowMessage(AException.Message);
    end)
  .Run;
```

## Test ed esempi

- `tests/IdentityProvider` copre i builder, il mapping JSON e, su un'istanza reale di Keycloak, le operazioni di gestione e i redirect di login per ogni tipo di provider (vedere il relativo README). `tests/IdentityProvider/docker` avvia un'istanza usa e getta di Keycloak con le estensioni SPID e CIE e l'identity provider di test di AgID (`up.cmd` / `down.cmd`).
- `Docker/identity-providers/*.ps1` contiene gli script per aggiungere provider all'[ambiente di esempio](../../Docker/README.it.md).
- `samples/VCL/KeycloakClient` include un campo per l'identity provider da usare al login e mostra come elencare, salvare (Entra ID) ed eliminare i provider.
- `samples/VCL/IdentityBrokering` offre pulsanti di login per Entra ID, Google, Facebook, account Microsoft, SPID e CIE, insieme a una scheda di amministrazione per ogni builder tranne quello SAML generico (`TIAM4DSamlIdPBuilder`). `samples/FMX/IdentityBrokering` offre le stesse funzionalità per Android e iOS.
