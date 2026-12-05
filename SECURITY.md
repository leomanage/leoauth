# Security policy

## Supported versions

Version 0.1.0rc1 is a release candidate, not a certified production release.
A stable-version support policy will be established by LeoManage before stable
release. No maintenance period or response-time SLA is promised here.

## Reporting a vulnerability

Contact LeoManage privately through https://leomanage.com and request a secure
channel for a vulnerability report. Include the affected version, affected API,
reproduction steps using synthetic credentials, and security impact. Please
coordinate disclosure with the maintainer. Do not send live secrets, RAK values,
provisioning URIs, API tokens or personal information in an initial report.

## Integration requirements

- Obtain credentials from trusted account-specific storage and use the verifier's clock.
- Rate limit authentication attempts and atomically enforce replay prevention
  using `verify_and_get_timecode` and a stored last accepted counter per credential.
- Protect enrollment, recovery, provisioning URIs and credentials, and use TLS.
- Choose strong password policies. Three-character policies are supported for
  compatibility, not recommended for production; prefer LUI16 or stronger.
- Neither mechanism is phishing-resistant. Use an appropriate phishing-resistant
  factor when required by the threat model.

RAK v1 is a custom HMAC-SHA256 construction; independent cryptographic review
and actual client interoperability tests are outstanding. See AUDIT.md in the
source distribution for review scope and remaining release gates.
