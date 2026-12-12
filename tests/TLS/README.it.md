# Test TLS

<!-- Traduzione italiana di tests/TLS/README.md, allineata al commit 679dc74. La fonte è il testo inglese: ogni modifica va fatta prima lì. -->

[English](README.md) | **Italiano**

Validazione dei certificati e pinning delle chiavi pubbliche con handshake TLS reali, senza Keycloak.

Tre server HTTPS locali (Indy + TaurusTLS, `127.0.0.1:18943-18945`) presentano i certificati della cartella [`certs`](certs):

| Certificato | Chiave | Validità |
|---|---|---|
| `rsa.pem` | RSA 2048 | 2026-2046, autofirmato, SAN `IP:127.0.0.1` |
| `expired.pem` | RSA 2048 | 2020-2021 |
| `ec.pem` | ECDSA P-256 | 2026-2046 |

Il client è il `THTTPClient` di `TIAM4DHTTPClientFactory` con l'helper SSL e il validatore della libreria, così come lo costruisce `TIAM4DKeycloakClient`: i controlli vedono ciò che riportano WinHTTP (Windows) o libcurl (Linux).

I pin attesi sono costanti calcolate con OpenSSL, non con IAMClient4D:

```bash
openssl x509 -in certs/rsa.pem -noout -modulus | cut -d= -f2 | tr -d '\r\n' | openssl dgst -sha256
```

| Controllo | Windows | Linux |
|---|---|---|
| modalità strict: autofirmato rifiutato; modalità che ammette gli autofirmati: autofirmato accettato, scaduto rifiutato, ECDSA accettato | sì | sì |
| pin calcolato con la ricetta OpenSSL accettato (maiuscole o minuscole, uno fra più pin); un altro pin rifiutato, l'hash riportato è quello di OpenSSL | sì | - |
| modalità strict con il pin giusto: comunque rifiutato; scaduto con il suo pin rifiutato; ECDSA con i pin rifiutato | sì | - |
| i pin aggiunti al validatore di un provider JWKS dopo la sua creazione valgono dal download successivo | sì | - |
| un provider JWKS che ammette gli autofirmati, con un altro pin: rifiutato dal controllo del pin | sì | - |
| un provider JWKS in modalità strict che condivide il validatore del proprietario continua ad aggiornarsi in modalità strict anche dopo che il proprietario ha impostato il validatore per ammettere gli autofirmati | sì | - |
| `AddPinnedPublicKeys` solleva `ENotSupportedException` | - | sì |

```bat
tests\TLS\run_tests.bat [Win32|Win64|Linux64]
```

`OPENSSL_DIR`: cartella di libcrypto/libssl per i server Windows (predefinita `C:\OpenSSL4-<platform>\bin`, poi `C:\OpenSSL3-<platform>\bin`). Su Linux si usa l'OpenSSL della distribuzione. Senza OpenSSL il programma esce con 2 (con 0 se `IAM4D_ALLOW_SKIP=1`). I server sono in ascolto su porte fisse: subito dopo un'esecuzione sull'altro sistema (`Linux64` dopo Windows o viceversa) potrebbero non avviarsi, vedere la nota su WSL e porte fisse in [`tests/README.md`](../README.it.md).

I certificati servono solo per i test (le chiavi private sono incluse di proposito). Per rigenerarli (cambiano i pin in `IAM4DTLSTest.dpr`):

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa.key -out rsa.pem -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -not_before 20260101000000Z -not_after 20460101000000Z
openssl req -x509 -newkey rsa:2048 -nodes -keyout expired.key -out expired.pem -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -not_before 20200101000000Z -not_after 20210101000000Z
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ec.key -out ec.pem -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1" -not_before 20260101000000Z -not_after 20460101000000Z
```
