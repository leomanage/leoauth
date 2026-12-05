"""
LeoAuth Authentication Library.

Developed and maintained by LeoManage.

This library provides two authentication mechanisms:

- otp: Standard TOTP authentication compatible with Google Authenticator.
- leo: Custom LeoAuth RAK authentication.

Website: https://leomanage.com
"""

# Import the standard OTP authentication module.
from . import otp

# Import the custom LeoAuth authentication module.
from . import leo

# Define the publicly accessible modules.
__all__ = [
    "otp",
    "leo",
    "auto_verify"
]

def auto_verify (secret: str, otp: str, timestamp: int | float | None = None) -> (bool):
    """
    This function is meant to automatically detect the authentication type and verify the provided password.

    :param secret: The LeoAuth or standard TOTP secret.
    :type secret: str

    :param otp: The provided authentication password.
    :type otp: str

    :param timestamp: An optional Unix timestamp used for verification.
    :type timestamp: int | float | None

    :return: Whether the provided password is valid.
    :rtype: bool
    """

    # Import the LeoAuth verification functions.
    from leoauth._LEO.verify import validate_secret_func as validate_leoauth_secret_func
    from leoauth._LEO.verify import verify_otp_func as verify_leoauth_func

    # Import the standard OTP verification functions.
    from leoauth._OTP.verify import validate_secret_func as validate_otp_secret_func
    from leoauth._OTP.verify import verify_otp_func

    # Check if the provided secret is a string.
    if (not isinstance(secret, str)):
        raise TypeError("Secret must be a string")

    # Bound the provided credential before detecting its type.
    if (len(secret) > 296):
        raise ValueError("Invalid or unsupported authentication secret")

    # Check if the provided secret is LeoAuth type.
    if (validate_leoauth_secret_func(secret=secret)):

        # Verify the LeoAuth password.
        return verify_leoauth_func(secret=secret, otp=otp, timestamp=timestamp)

    # Check if a malformed LeoAuth secret was provided.
    if (":" in secret):
        raise ValueError("Invalid LeoAuth secret")

    # Check if the provided secret is standard OTP type.
    if (validate_otp_secret_func(secret=secret)):

        # Verify the standard OTP.
        return verify_otp_func(secret=secret, otp=otp, timestamp=timestamp)

    # Return an error if no supported authentication type was found.
    raise ValueError("Invalid or unsupported authentication secret")
