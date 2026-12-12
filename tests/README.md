# IAMClient4D Tests

**English** | [Italiano](README.it.md)

Console programs, one folder per area. Each folder has a `run_tests.bat` that builds the program with `msbuild` and runs it:

```bat
tests\<folder>\run_tests.bat            :: Win64 (default)
tests\<folder>\run_tests.bat Win32
tests\<folder>\run_tests.bat Linux64    :: built for Linux, run through WSL (only built without WSL)
```

Exit code 0 when every check passes. On Windows the scripts run the programs through [`run_checked.bat`](run_checked.bat): a memory leak reported at exit (`ReportMemoryLeaksOnShutdown`, on stderr) fails the suite too, although the program set exit code 0, and so does a negative exit code (a crash, a program ended from outside).

`Linux64` and Windows runs of the same suite: with WSL in mirrored networking mode (`wslinfo --networking-mode`) a port is shared by the two systems, also while one of them keeps the closed connections of the test in TIME-WAIT (60 seconds on Linux; `ss -tan` in WSL shows them, `netstat` on Windows does not). The suites with fixed ports (JWT, TLS, DMVC/RuntimeTest) cannot start their server when run on the other system within a minute (`Could not bind socket`): wait a minute, or run another suite in between.

Nothing is skipped silently: a check that cannot run (no Internet, an optional Keycloak extension missing) is printed as `SKIP` and counted in the summary. A missing test server fails the suite, unless `IAM4D_ALLOW_SKIP=1` (IdentityProvider without Keycloak, TLS without OpenSSL).

| Folder | What it checks | Needs |
|---|---|---|
| [`Async`](Async/README.md) | `Async.Core`: exceptions, completion sources, callbacks and dispatch modes | nothing |
| [`Crypto`](Crypto/README.md) | LockBox3, TMS and TaurusTLS providers: JWS and AES-GCM vectors, token storage | OpenSSL folders for TaurusTLS (`OPENSSL_DIRS`, default `C:\OpenSSL3-<platform>` and `C:\OpenSSL4-<platform>` when they exist) |
| [`JWT`](JWT/README.md) | `TIAM4DJWTValidator` and `TIAM4DJWKSProvider` against a fake identity provider | nothing |
| [`User`](User/README.md) | `IIAM4DUser`: claim map, standard claims, custom attributes, load mode rule (no network) | nothing |
| [`KeycloakClient`](KeycloakClient/README.md) | Login flows of `TIAM4DKeycloakClient` against a fake identity provider, no browser | nothing |
| [`HTTPTimeout`](HTTPTimeout/README.md) | HTTP timeouts against a slow local server | nothing |
| [`TLS`](TLS/README.md) | Certificate validation and public key pinning over real TLS handshakes (local Indy + TaurusTLS servers) | OpenSSL for the servers (`OPENSSL_DIR`, default `C:\OpenSSL4-<platform>\bin`) |
| [`IdentityProvider`](IdentityProvider/README.md) | Identity brokering and Admin API requests, offline; online part with a reachable Keycloak | Keycloak (`tests\IdentityProvider\docker\up.cmd`); `IAM4D_ALLOW_SKIP=1` runs the offline part alone |
| [`DMVC/RuntimeTest`](DMVC/RuntimeTest/README.md) | DMVCFramework integration over HTTP (bundle, middleware, Minimal API, Swagger) | nothing |

Environment variables:

- `RSVARS` (every script): the `rsvars.bat` of the RAD Studio to use (default: RAD Studio 37.0 in `C:\Program Files (x86)\Embarcadero\Studio\37.0`).
- `TAURUSTLS_SOURCE` (Crypto, TLS): the TaurusTLS `Source` folder (default `src\Lib\TaurusTLS\Source` of the repository, ignored by Git).
- `TMSDir` (Crypto): the TMS Cryptography Pack folder (default `src\Lib\TMS` of the repository).
- `DMVCDir` (DMVC): the DMVCFramework folder (default `src\Lib\delphimvcframework` of the repository).
- `IAM4D_ALLOW_SKIP=1` (IdentityProvider, TLS): a missing Keycloak or OpenSSL is a skip instead of a failure.

[`LateFinalizationU.pas`](LateFinalizationU.pas), first in the uses of a test program, runs checks after the finalization of the units under test (Async, KeycloakClient, DMVC, Crypto): what a thread that outlives them finds. A failed check adds to the exit code.

[`AllocFailureU.pas`](AllocFailureU.pas) makes the memory manager refuse the next allocations of one thread (Async, JWT): it reaches the paths where a timer or a task cannot be created.

Outputs go to `tests\bin` and `tests\dcu`.
