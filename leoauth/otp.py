"""
LeoAuth Standard OTP Authentication.

Provides RFC 6238 time-based one-time password generation,
verification, secret generation and credential provisioning.

Compatible with Google Authenticator.
"""

# Import the secret generation function.
from ._OTP.generate_secret import generate_secret_func as generate_secret

# Import the OTP generation functions.
from ._OTP.generate_otp import generate_otp_func as now
from ._OTP.generate_otp import generate_otp_at_func as at

# Import the OTP verification functions.
from ._OTP.verify import verify_otp_func as verify
from ._OTP.verify import verify_and_get_timecode_func as verify_and_get_timecode
from ._OTP.verify import validate_secret_func as validate_secret

# Import the credential provisioning function.
from ._OTP.export import provisioning_uri_func as provisioning_uri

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