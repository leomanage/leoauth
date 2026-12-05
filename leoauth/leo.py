"""
LeoAuth Rotating Authentication Key (RAK) Authentication.

Provides customizable, time-based password generation,
verification, secret generation and credential provisioning
using HMAC-SHA256.

Supports alphanumeric passwords between 3 and 30 characters,
with configurable password complexity requirements.

Developed and maintained by LeoManage.
"""

# Import the secret generation function.
from ._LEO.generate_secret import generate_secret_func as generate_secret

# Import the OTP generation functions.
from ._LEO.generate_otp import generate_otp_func as now
from ._LEO.generate_otp import generate_otp_at_func as at

# Import the OTP verification functions.
from ._LEO.verify import verify_otp_func as verify
from ._LEO.verify import verify_and_get_timecode_func as verify_and_get_timecode
from ._LEO.verify import validate_secret_func as validate_secret

# Import the credential provisioning function.
from ._LEO.export import provisioning_uri_func as provisioning_uri

# Define the publicly accessible functions.
__all__ = [
    "generate_secret",
    "now",
    "at",
    "verify",
    "verify_and_get_timecode",
    "validate_secret",
    "provisioning_uri"
]