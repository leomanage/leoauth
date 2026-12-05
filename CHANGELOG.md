# Changelog

## 0.1.0rc1 — Release candidate

- Standard six-digit, 30-second HMAC-SHA1 TOTP and custom LeoAuth RAK v1.
- Public `otp`, `leo` and `auto_verify` interfaces; secret generation,
  verification, timecode retrieval and provisioning URI generation.
- Consistent credential parsing, Base32 validation and timestamp boundaries.
- Regression tests covering RFC 6238 vectors and existing RAK v1 behavior.
- PyPI build metadata, distribution manifest and licensing documentation.

No changes to the audited authentication algorithms are introduced by packaging.
This is a proposed initial package version; no public release is implied.
