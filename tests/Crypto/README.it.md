# Test di crittografia di IAMClient4D

<!-- Traduzione italiana di tests/Crypto/README.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](README.md) | **Italiano**

Programma console che controlla, attraverso l'API pubblica, il provider crittografico scelto in compilazione (LockBox3, TMS o TaurusTLS): factory, `TUniversalJWTSignatureVerifier`, provider crittografico dello storage e `TIAM4DAESMemoryTokenStorageRawKey32`.

## Cosa controlla

| Area | Controlli |
|------|--------|
| Vettori JWS | RFC 7515 A.2/A.3/A.4, RFC 7520 4.1/4.2/4.3 e firme OpenSSL per tutti gli RS*/PS*/ES* (RSA 2048/3072/4096, P-256/384/521), firme RS256/PS256 che iniziano con un byte zero: valide, con firma alterata, con input alterato; algoritmi non supportati rifiutati |
| Confusione delle chiavi | RS256 presentato come PS256, chiave EC con RS256, chiave RSA con ES256, curva sbagliata, `crv` cambiato, punto non appartenente alla curva |
| Parametri JWK | `TIAM4DJWKReader.IsCanonicalBase64URL`; chiavi RS256, PS256 ed ES256 rifiutate senza `kty`, con un altro `kty` (anche `rsa`) o con un `kty` che non è una stringa, con `n`, `e`, `x`, `y` con padding, con uno spazio, nell'alfabeto base64 standard (`+`, `/`), con bit inutilizzati impostati nell'ultimo carattere, mancanti o non stringhe |
| Nomi degli algoritmi | Case-sensitive: `rs256`, `Rs256`, `none`, `HS256`, ... rifiutati dal verificatore universale, dai verificatori RSA/RSA-PSS/ECDSA e da `SupportsAlgorithm` |
| Chiavi RSA | Attraverso il verificatore e direttamente con il provider: `e` = 1, `e` = 2 (RS e PS), `e` >= `n`, `e` oltre 64 bit con `n` oltre 3072 bit, `n` oltre 16384 bit, `n` di 1024 e 2047 bit (RS e PS) rifiutati, benché la firma sia matematicamente corretta; `e` = 3, `e` a 64 bit, `e` = 65537 + phi(n) < `n` (2048 bit), `n` di 8192 e 9216 bit accettati (TMS: `n` oltre 8192 bit rifiutato, senza sollevare eccezioni) |
| Dimensione minima RSA | `TIAM4DRSAPublicKey.MinModulusBits`: predefinito 2048, valori fuori da 1024..16384 rifiutati; chiavi da 1024 e 2047 bit accettate con il minimo pari alla loro dimensione, rifiutate con il minimo di un bit più alto; chiavi da 2048 bit rifiutate con 3072 |
| Lunghezze RSA | Firma senza il byte zero iniziale o con un byte zero in più rifiutata (verificatore e provider); `n` della JWK con un byte zero iniziale accettato |
| Codifica ECDSA | Firma DER, 2 * dimensione +- 1 byte, `r`/`s` = 0, = `n`, + `n` (P-521) rifiutati; provider, sul messaggio (TMS, TaurusTLS) e sul digest (TaurusTLS): `R`, `S`, `x`, `y` con padding o troncati, `R` e `S` scambiati, messaggio o digest alterato, digest più lungo o più corto di un byte rifiutati |
| Provider dello storage | Andata e ritorno (cifratura e decifratura), testi in chiaro da 0 a 33 byte, IV nuovo a ogni cifratura, AAD vuoto, AAD sbagliato, testo cifrato o tag alterato, frame troncato, chiave sbagliata; vettori AES-256-GCM (Go `crypto/cipher`) per i provider GCM; Windows: il testo in chiaro non resta nella memoria liberata dopo una decifratura né dopo un frame che non supera l'autenticazione; LockBox3: AES-256-CBC standard con padding PKCS#7 (vettori OpenSSL, frame autentici con padding non valido o blocchi parziali rifiutati, lunghezza del frame), IV da 16 byte tutti diversi e casuali in ogni byte |
| Storage dei token | Salvataggio, caricamento e cancellazione con il provider della factory e con un provider personalizzato; argomenti non validi; margine di scadenza al massimo pari a metà della durata del token (`TIAM4DTokenExpiry`), margine intero se la durata è sconosciuta, refresh token senza una durata propria, access token invalidato |
| Concorrenza | Verificatore condiviso (tutti i provider) e provider dello storage (TaurusTLS, l'unico documentato come thread-safe) usati da task paralleli; TaurusTLS: `TIAM4DOpenSSL.EnsureLoaded` da task paralleli |
| Cache delle chiavi (TaurusTLS) | Limiti di capacità; stessi risultati per ogni vettore senza cache, durante il riempimento e leggendo dalla cache; hit e miss; RS* non cercati in cache; viene scartata per prima la chiave usata meno di recente; capacità ridotta; chiavi rifiutate non messe in cache; `n` con un byte di segno sulla stessa voce; verifica parallela con una chiave scartata a ogni ricerca; memoria del processo stabile su 3000 chiavi espulse e 3000 cancellate (la memoria di OpenSSL non compare nel report dei leak); tempi con e senza cache (stampati) |

## Esecuzione

Dal prompt dei comandi (RAD Studio 13, Win64 se non specificato):

```bat
tests\Crypto\run_tests.bat
tests\Crypto\run_tests.bat Win32
tests\Crypto\run_tests.bat Linux64
```

Lo script compila `IAM4DCryptoTest.dproj` una volta per provider (`/p:Provider=LockBox3|TMS|TaurusTLS`, con cartelle DCU/EXE separate) ed esegue ciascun eseguibile. La build TaurusTLS viene eseguita una volta per ogni cartella di `OPENSSL_DIRS` (predefinite: quelle esistenti tra `C:\OpenSSL3-<platform>` e `C:\OpenSSL4-<platform>`; se non ne esiste nessuna, l'esecuzione viene saltata; una cartella indicata esplicitamente deve esistere). Linux64 viene eseguito tramite WSL con l'OpenSSL della distribuzione.

Variabili: `RSVARS` (un altro RAD Studio), `OPENSSL_DIRS`, `TAURUSTLS_SOURCE` (cartella `Source` di TaurusTLS, predefinita `src\Lib\TaurusTLS\Source` del repository, cioè il submodule), `TMSDir` (cartella di TMS Cryptography Pack, predefinita `src\Lib\TMS` del repository).

L'eseguibile si può anche lanciare direttamente; l'argomento opzionale è la cartella di OpenSSL (solo per le build TaurusTLS):

```bat
IAM4DCryptoTest.exe C:\OpenSSL4-Win64
```

Le esecuzioni TaurusTLS terminano scaricando OpenSSL (`GetOpenSSLLoader.Unload`) mentre quattro thread verificano firme PS256, ES256 e RS256 e cifrano e decifrano con provider creati in precedenza: nessuna eccezione diversa da `EIAM4DOpenSSLException`, nessuna chiamata va a buon fine dopo che `Unload` è terminato; in seguito la verifica, `Encrypt` e `Decrypt` sollevano `EIAM4DOpenSSLException`, le chiavi in cache vengono liberate, `ClearKeyCache`, `KeyCacheCapacity` e `LastErrorMessage` non sollevano nulla. Poi `EnsureLoaded` ricarica OpenSSL e i provider creati in precedenza tornano a verificare, cifrare e decifrare. Segue uno scaricamento con una chiamata che resta dentro il gate oltre l'attesa di 3 secondi: le chiavi in cache, che appartengono all'OpenSSL scaricato, vengono scartate prima che un caricamento riapra le chiamate e non vengono mai consegnate a una chiamata successiva; finché la chiamata è dentro, un caricamento lascia le chiamate chiuse; una volta uscita la chiamata, `EnsureLoaded` scarta le chiavi e riapre le chiamate senza un altro scaricamento (le chiavi PS256 ed ES256 vengono decodificate di nuovo), e anche uno scaricamento precedente a qualsiasi `EnsureLoaded` le scarta.

Le build TaurusTLS controllano anche `TIAM4DOpenSSL.EnsureLoaded` dopo la finalization della sua unit (`LateFinalizationU`), come farebbe un thread sopravvissuto alla unit: solleva `EIAM4DOpenSSLException` e non carica nulla. Con `--unloaded` il programma non carica nulla ed esegue solo quel controllo; lo script lo lancia una volta per piattaforma.

Il progetto è compilato con il controllo di range e di overflow (`{$R+}`, `{$Q+}`), come può esserlo un progetto che include la libreria: un'espressione che non sta nel proprio tipo fa fallire il test (codice di uscita 2).

Codice di uscita: 0 tutti superati, 1 controlli falliti, 2 errore fatale (ad esempio OpenSSL non trovato). I memory leak vengono segnalati su stderr all'uscita (Windows).

## Vettori

`CryptoTestVectorsU.pas` è generato da `gen_vectors.py` (solo libreria standard di Python 3): lo script scarica le RFC 7515/7520, ne estrae chiavi e firme e firma nuovi vettori con la CLI di OpenSSL (chiavi nuove a ogni esecuzione; le firme ECDSA vengono ripetute finché `R` o `S` non inizia con un byte zero). I vettori delle chiavi RSA (`RSA_KEY_VECTORS`) e le firme RS256/PS256 che iniziano con un byte zero sono firmati dallo script stesso e sono deterministici: la chiave della RFC 7515 A.2 e chiavi prodotte da un generatore con seed.

```bat
python tests\Crypto\gen_vectors.py C:\OpenSSL3-Win64\bin\openssl.exe
```
