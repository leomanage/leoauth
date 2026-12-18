```text
    __    __________  ___   __  __________  __
   / /   / ____/ __ \/   | / / / /_  __/ / / /
  / /   / __/ / / / / /| |/ / / / / / / /_/ / 
 / /___/ /___/ /_/ / ___ / /_/ / / / / __  /  
/_____/_____/\____/_/  |_\____/ /_/ /_/ /_/   
```
By LeoManage

**Customizable, time-based authentication. Flexible and independent.**

LeoAuth is an authentication library designed for developers, individuals and enterprises. It provides support for standard time-based one-time password (TOTP) authentication alongside a custom authentication mechanism for generating and verifying time-based passwords with configurable lengths, character requirements, rotation intervals and epochs.

## Features
- Standard TOTP authentication compatible with Google Authenticator.
- Custom LeoAuth time-based password generation with configurable HMAC-SHA1, HMAC-SHA256, or HMAC-SHA512 algorithms.
- Configurable password lengths from 4 to 30 characters.
- Customizable password character sets, including lowercase letters, uppercase letters, digits and special characters.
- Credential-specific password complexity policies.
- Configurable password rotation intervals and custom epochs.
- Configurable past-interval verification.
- Matching timecode retrieval for replay protection integration.
- Cryptographically secure recovery code generation.
- Automatic authentication type detection and verification.
- Credential provisioning URI generation.
- Time remaining calculation until the next password rotation.
- Offline password generation and verification.
- Database-independent architecture.
- Lightweight developer integration.
- No external dependencies.
- Optional NTP support for password generation/verification.

## LeoAuth vs. Traditional TOTP
|            Feature           |       Traditional TOTP       |            LeoAuth              |
|------------------------------|------------------------------|---------------------------------|
| Password length              | Typically 6–8 digits         | Custom: 4–30 characters         |
| Numeric characters           | Yes                          | Yes                             |
| Uppercase letters            | No                           | Yes                             |
| Lowercase letters            | No                           | Yes                             |
| Special characters           | No                           | Yes                             |
| Custom complexity            | No                           | Yes                             |
| Rotation interval            | Typically 30 seconds         | 10 seconds to 365 days          |
| Rotation starting point      | Typically Unix epoch         | Credential-specific timestamp   |
| Embedded password policy     | No                           | Yes                             |
| Embedded rotation policy     | No                           | Yes                             |
| Rotating Authentication Key  | No                           | Yes                             |
| Offline operation            | Yes                          | Yes                             |

## Installation
Python 3.10 or newer is required (the release candidate has been tested on Python 3.13.5).
Install with:
```bash
pip install leoauth
```

## Usage
Docs is available at: https://docs.leomanage.com/leoauth

LeoAuth credentials uses the custom secret form: `:VERSION:ALGORITHM:SECRETKEY:RAK:POLICY:INTERVAL:EPOCH:CHECKSUM:`. Version number is created automatically with the secret. Hashing algorithm is represented by a number; a table is found below. Each key is independently generated,
32–128 Base32 characters (divisible by eight). `L`, `U`, `I`, and `S` denote required
lowercase letters, uppercase letters, digits, and special characters. Password length is then provided. Custom intervals
can be provided in seconds. Norms and defaults are 30 seconds; however, from 10 seconds and up
to 31536000 seconds can be provided, which is one year. Epoch can also be set in unix timestamp. Norms and defaults are 0.
Checksum is added to make sure the secret was not accidentally malformed.
Example secret: `:1:2:BN2BMXBW7X3XQI5OKGMGFQFT3TAAY7SV:4VA2TIVZHS4XISOXRYPYIOTDGCMJV6VT:LUIS6:864000:1796461200:47b328b1:`
Definition: `:VERSION:ALGORITHM:SECRETKEY:RAK:POLICY:INTERVAL:EPOCH:CHECKSUM:`
|   Component  |                                 Description                                  |
|--------------|------------------------------------------------------------------------------|
|       1      | The version of the LeoAuth Secret. Created automatically during generation   |
|       2      | Algorithm type used for password generation                                  |
|  Secret key  | 32–128 Base32 characters, divisible by 8                                     |
|      RAK     | 32–128 Base32 characters, divisible by 8                                     |
|    `LUIS6`   | 6 characters containing lowercase, uppercase, digits, and special characters |
|   `864000`   | Rotation interval of 10 days                                                 |
| `1796461200` | Custom starting Unix timestamp                                               |
|  `47b328b1`  | Checksum of the entire secret                                                |

Algorithm table:
|  ID |     Algorithm     |
|-----|-------------------|
|  1  | SHA1              |
|  2  | SHA256            |
|  3  | SHA512            |

## How It Works
LeoAuth uses a shared secret and the current time window to generate deterministic, time-based passwords.
Each LeoAuth credential contains configuration information defining the length and complexity of the generated password.
Applications can independently generate and verify passwords without communicating with an external authentication service.

## Use Cases
- Multi-factor authentication (MFA).
- Web and enterprise application authentication.
- Rotating application credentials.
- Custom authentication integrations.
- Password replacement with appropriate security controls.

## Production Security Requirements
Production integrations must:
- Store authentication secrets securely in trusted server-side storage.
- Protect secrets, recovery codes and provisioning URIs from unauthorized access.
- Use TLS, synchronized system clocks and account-based rate limiting.
- Implement replay protection using `return_timecode=True` and atomically track the last accepted timecode per credential. `None` indicates failed verification; `0` is a valid timecode.
- Keep `past_interval` as low as possible. The default is `0`.
- Enforce strong password policies. For LeoAuth, prefer at least 16 characters with all four character categories enabled.
- Store recovery codes securely and enforce single-use verification.
- Use phishing-resistant authentication where required, as neither authentication mechanism prevents real-time phishing.

## Scope and Responsibilities
LeoAuth is a stateless, database-independent authentication library. Credential storage, replay protection, rate limiting, authorization and recovery code management remain the responsibility of the integrating developer.

## Licensing
LeoAuth is free for noncommercial use under the terms of `LICENSE`.
Commercial use, including internal business use, requires a separate written commercial license.
For commercial licensing details, contact LeoManage at https://leomanage.com or hello@leomanage.com.

## Developer
Developed and maintained by **LeoManage**.
Website: https://leomanage.com
Copyright © 2026 LeoManage. All rights reserved regarding proprietary LeoAuth components.