```text
    __    __________  ___   __  __________  __
   / /   / ____/ __ \/   | / / / /_  __/ / / /
  / /   / __/ / / / / /| |/ / / / / / / /_/ / 
 / /___/ /___/ /_/ / ___ / /_/ / / / / __  /  
/_____/_____/\____/_/  |_\____/ /_/ /_/ /_/   
```
By LeoManage

**Customizable, time-based authentication. Flexible and independent.**

LeoAuth is an authentication library designed for developers, individuals and enterprises. It provides standard time-based one-time password (TOTP) authentication and a separate, custom mechanism for automatically rotating alphanumeric passwords.
LeoAuth operates locally, eliminating the need for dedicated authentication servers, external API requests or continuous internet connectivity.

## Features
- Standard TOTP authentication compatible with Google Authenticator.
- Custom LeoAuth time-based passwords.
- Configurable password lengths of up to 30 characters.
- Uppercase letters, lowercase letters and numeric characters.
- Credential-specific password complexity policies.
- Automatic password rotation every 30 seconds.
- Offline password generation and verification.
- Lightweight developer integration.
- Python SDK (standard library only; no runtime dependencies).

## LeoAuth vs. Traditional TOTP
|          Feature          |    Traditional TOTP  |             LeoAuth               |
|---------------------------|----------------------|-----------------------------------|
| Password length           | Typically 6–8 digits | Custom: from 3-30 characters      |
| Numeric characters        | Yes                  | Yes                               |
| Uppercase letters         | No                   | Yes                               |
| Lowercase letters         | No                   | Yes                               |
| Custom complexity         | No                   | Yes                               |
| Offline operation         | Yes                  | Yes                               |
| Dedicated server required | No                   | No                                |

## Installation
Python 3.10 or newer is required (the release candidate has been tested on Python 3.13.5). After a stable version is published to PyPI:
```bash
pip install leoauth
```

For the proposed initial pre-release, once published: `pip install --pre leoauth`.

## Usage

```python
import leoauth

# Standard TOTP (SHA1, six digits, 30-second interval).
secret = leoauth.otp.generate_secret()
code = leoauth.otp.now(secret)
assert leoauth.otp.verify(secret, code)

# Custom LeoAuth RAK authentication.
credential = leoauth.leo.generate_secret(
    lower_case_letters=True,
    upper_case_letters=True,
    integers=True,
    length=16
)
password = leoauth.leo.now(credential)
assert leoauth.auto_verify(secret=credential, otp=password)
```

Both modules expose `generate_secret`, `now`, `at`, `verify`,
`verify_and_get_timecode`, `validate_secret` and `provisioning_uri`.
`auto_verify(secret, otp, timestamp=None)` detects the credential type and delegates
verification. It does not provide replay protection by itself.

Use `at` and explicit `timestamp` values for testing or controlled operations.
Live authentication must use the verifier's trusted clock.

Standard TOTP generates 160-bit or longer secrets; legacy imported secrets as short
as 80 bits remain supported for compatibility. Imported TOTP secrets must have valid,
canonical Base32 encoding (case-insensitive, correctly padded or unpadded) and no more
than 128 characters including padding.

LeoAuth credentials use `:SECRET:RAK:POLICY:`. Each key is independently generated,
32–128 Base32 characters (divisible by eight). `L`, `U` and `I` denote required
lowercase letters, uppercase letters and digits. The policy ends with the password
length. The order of policy letters is part of the v1 algorithm.

## How It Works
LeoAuth uses a shared secret and the current time window to generate deterministic, time-based passwords.
Each LeoAuth credential contains configuration information defining the length and complexity of the generated password.
Applications can independently generate and verify passwords without communicating with an external authentication service.

## Use Cases
- Multi-factor authentication.
- Web application authentication.
- Enterprise authentication.
- Rotating application credentials.
- Internal software authentication.
- Custom authentication integrations.
- Authentication integrations using independently managed security controls.

## Enterprise Roadmap
LeoAuth is designed with enterprise deployment in mind. Planned capabilities include:
- Command-line credential provisioning.
- Remote credential deployment through PowerShell.
- Windows Hello integration.
- Centralized credential management.
- Mobile authenticator applications.
- Additional programming language SDKs.

## Security

LeoAuth RAK v1 uses HMAC-SHA256 with domain-separated key derivation and deterministic
rejection sampling. It is a custom mechanism, not a standard or an independently
reviewed cryptographic protocol. Standard TOTP implements the six-digit HMAC-SHA1,
30-second RFC 6238 profile directly, using Python's standard library.

Production integrations must:

- Retrieve the credential from trusted server-side storage for the account being authenticated.
- Protect shared credentials and provisioning URIs as secrets. Never log them or send them to a third-party QR service.
- Use TLS, a trusted synchronized verifier clock and account-based rate limiting.
- Use `verify_and_get_timecode` and atomically accept only a timecode greater than the last accepted one, stored per credential. `None` means verification failed; zero is a valid timecode.
- Keep the acceptance window narrow (zero by default; use adjacent windows only when clock drift requires it).
- Enforce a strong output policy at enrollment. The supported range of 3–30 characters is a format capability, not a security recommendation. For RAK, prefer at least 16 characters with all three character classes where compatible. Short policies can be weaker than six-digit TOTP.
- Prefer phishing-resistant authentication where the threat model requires it. Neither OTP mechanism binds the code to the relying party or prevents real-time phishing.

The Python package does not implement server-side credential storage, rate limiting,
replay state, authorization, or license enforcement. Its stateless verification functions
must be integrated with these controls as appropriate. See `AUDIT.md` for the current
release blockers and review scope.

## Licensing
LeoAuth is free for noncommercial use under the terms of `LICENSE`.
Commercial use, including internal business use, requires a separate written commercial license.
For commercial licensing details, contact LeoManage at https://leomanage.com or hello@leomanage.com.

## Developer
Developed and maintained by **LeoManage**.
Website: https://leomanage.com
Copyright © 2026 LeoManage. All rights reserved regarding proprietary LeoAuth components.
