# Changelog

## 1.4.1

- Fixed critical bug that did not allow verification of totp passwords.

## 1.4.0

- Added support for 15 second intervals in totp functions. Previously, only 30 and 60 seconds were allowed.

## 1.3.0

- Added support for all the different TOTP type parameters from exports, parsing, and password generation.
- Added version and algorithm support for LeoAuth. Changed the secret form to match.
- Removed old Global folders uploaded by accident and fixed their location.
- Fixed various small bugs throughout the functions.
- Changed otp to password in variables and arguments.

## 1.2.0

- Added support for NTP server in the auto_verify function and in the core password generate functions.
- Moved the auto_verify function to a more logical place.

## 1.1.0

- Fixed a critical bug that would cause an infinite loop when creating a password with symbols.
- Renamed many of the functions to avoid conflictions.
- Renamed the folders to be more consistent.
- Removed unnecessary functions (verify_at_func) since the regular function can also support this.
- Added documentation that the minimum password length has changed from 3 to 4.
- Fixed issues with length of exports that export secrets too long.

## 1.0.1

- Fixed bug that rejects legal password forms as illegal in password verification for leoauth.
- Fixed error returns to be more consistent in the verify password/otp functions.

## 1.0.0

- Re-worked on the uri export functions for leoauth and totp.
- Added a uri decoder and verification function.
- Fixed code consistency.

## 0.2.2

- Fixed package distribution to include the `_global` module.

## 0.2.1

- Added support for special characters in LeoAuth password policies.
- Fixed interval and epoch parsing issues.

## 0.2.0

- Added support for verifying passwords against up to 10 past intervals.
- Integrated timecode retrieval into the verification function using `return_timecode`.
- Added customizable, cryptographically secure recovery code generation.
- Added remaining time calculation until the next time window.
- Restructured code, simplified functions and fixed consistency issues.
- Updated documentation, README and changelog.

## 0.1.0

- Standard six-digit, 30-second HMAC-SHA1 TOTP and custom LeoAuth.
- Public `otp`, `leo` and `auto_verify` interfaces; secret generation, verification, timecode retrieval and provisioning URI generation.
- Consistent credential parsing, Base32 validation and timestamp boundaries.
- PyPI build metadata, distribution manifest and licensing documentation.