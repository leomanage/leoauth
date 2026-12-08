"""
Functions that support standard 6 digit TOTP secrets and codes.
"""

# Import the secret generation function.
from .generate_secret import generate_secret_func as generate_secret

# Import the OTP generation functions.
from .generate_otp import generate_otp_func as now
from .generate_otp import generate_otp_at_func as at

# Import the OTP verification functions.
from .verify import verify_otp_func as verify
from .._Global.check_secret_type import _validate_totp_secret_func as validate_secret

# Import the credential provisioning function.
from .export import provisioning_uri_func as provisioning_uri

# Define the publicly accessible functions.
__all__ = [
    "generate_secret",
    "now",
    "at",
    "verify",
    "validate_secret",
    "provisioning_uri"
]