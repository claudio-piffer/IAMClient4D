# User Object Test

**English** | [Italiano](README.it.md)

Console program that checks `IIAM4DUser` and its building blocks in `IAMClient4D.User`, without network: the user is built from JSON claims by `TIAM4DUserFactory`, as the client does from the id_token or UserInfo and the DMVC integration from the access token. The login, UserInfo and cache are checked by [`KeycloakClient`](../KeycloakClient/README.md) and [`DMVC/RuntimeTest`](../DMVC/RuntimeTest/README.md).

## What it checks

| Area | Checks |
|------|--------|
| `TIAM4DOptional<T>` | `Some`, `None`, `HasValue`, `Value` raising when absent, `ValueOrDefault`, `TryGetValue` |
| `TIAM4DClaimRef` | A string is one top-level name, dots included (`https://app.example.com/tenant`); `Path` reads nested objects; an empty segment refused; empty reference; `Find` with `null` |
| Default map | The OpenID Connect names of every standard property, roles `realm_access.roles`; a variable declared without assignment has the defaults |
| Standard claims | Every property from its claim; `EmailVerified` and `PhoneNumberVerified` as booleans or `true`/`false` strings; `Address` as an object or a string (formatted); `UpdatedAt`; blank and `null` values absent; roles from an array or one string, merged in order without duplicates |
| Custom attributes | Every other top-level claim, in the order of the source; standard, protocol and map claims left out; numbers, booleans, objects and arrays as JSON text; `Attributes[Name]` '' when absent; case-sensitive names |
| Fiscal code | `fiscal_code` as an attribute, the value as sent (no normalization, `TINIT-` kept), absent without error |
| Claim map | `upn` and a numeric `matricola` as username, a claim missing from the source absent (no fallback), a disabled property, the same map on token and UserInfo, nested path and URI names |
| Load mode rule | Defaults: `ulmAlwaysUserInfo`, required properties username, given and family name, no required claim. `UseToken`: `ulmTokenOnly` always, `ulmAlwaysUserInfo` never, `ulmAuto` with the claims of the required properties (through the map: `upn` mapped is the one required; a disabled property skipped; other data of the person without them are not enough) and every required claim; required properties `[]`: at least one claim of the person (`*_verified` and `updated_at` excluded) |
| UserInfo merged over the token | `MergeClaims`: protocol claims (`iss`, `aud`, `auth_time`, `acr`, `realm_access`) of the token, claims of the person and custom claims of UserInfo win, arrays and objects replaced as a whole, claims only in the token kept, order of the token then UserInfo; through the factory: identity and roles of the token; `nil` on either side |
| Identity | `Sub` and `Issuer` required (`EIAM4DSecurityValidationException` without them, no claim value in the message), `Key` = `Issuer + #0 + Sub` |
| Admin API user: username and email | `TIAM4DUserHelper.HasValidUsername` (3-255 characters, `@` and `+` accepted, space, `#` and accented letters refused), `HasValidEmail` (empty valid on the user, at most 320 characters), `IsValid` with the messages of the validator, username first; `TIAM4DUserManagementValidator.IsValidUsername` / `IsValidEmail` give the answer and the message of `ValidateUsername` / `ValidateEmail` |
| UserInfo errors | `BearerChallengeError` (the `error` parameter only, not `error_description`, in any position); `RetryAfterSeconds` (seconds; an HTTP date, a negative or no value 0); `RaiseUserInfoError`: 401 `EIAM4DSessionEndedException`, 403 `EIAM4DHTTPClientErrorException` with the status, 429 and 503 `EIAM4DHTTPServerErrorException` with `RetryAfterSeconds`, a redirect `EIAM4DException` naming its `Location`, a 203 `EIAM4DException` with the status only; the `error` of the challenge in `Context['error']` |

## Run

From a command prompt (RAD Studio 13, Win64 by default):

```bat
tests\User\run_tests.bat
tests\User\run_tests.bat Win32
tests\User\run_tests.bat Linux64
```

Exit code: number of failed checks (`0` = all passed).
