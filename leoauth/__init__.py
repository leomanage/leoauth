"""
LeoAuth Authentication Library.
Developed and maintained by LeoManage.

This library provides two authentication mechanisms:
- otp: Standard TOTP authentication compatible with Google Authenticator.
- leo: Custom LeoAuth authentication.

Website: https://leomanage.com
Docs: https://docs.leomanage.com/leoauth
"""

# Import the standard OTP authentication module.
from ._OTP import otp

# Import the custom LeoAuth authentication module.
from ._LEO import leo

# Import secret verification and classification.
from ._Global.check_secret_type import check_secret_type_func as check_secret_type

# Import the backup codes generator.
from ._Global.generate_recovery_codes import generate_recovery_codes_func as generate_recovery_codes

# Import the time remaining.
from ._Global.time_remaining import time_remaining_func as time_remaining

# Import the uri decoder.
from ._Global.decode_uri import decode_uri_func as decode_uri

# Define the publicly accessible modules.
__all__ = [
    "otp",
    "leo",
    "auto_verify",
    "check_secret_type",
    "generate_recovery_codes",
    "decode_uri"
]

def auto_verify (secret: str, otp: str, past_interval: int = 0, return_timecode: bool = False, timestamp: int | float | None = None) -> (bool | int | None):
    """
    This function is meant to automatically detect the authentication type and verify the provided password.

    :param secret: The LeoAuth or standard TOTP secret.
    :type secret: str

    :param otp: The provided authentication password.
    :type otp: str

    :param past_interval: The amount on past intervals to check against the time.
    :type past_interval: int

    :param return_timecode: Whether to return the matching timecode.
    :type return_timecode: bool

    :param timestamp: An optional Unix timestamp used for verification.
    :type timestamp: int | float | None

    :return: Whether the OTP is valid, or the matching timecode or None.
    :rtype: bool | int | None
    """

    # Import the check the type.
    from leoauth._Global import check_secret_type

    # Import the LeoAuth verification functions.
    from leoauth._LEO.verify import verify_otp_func as verify_leoauth_func

    # Import the standard OTP verification functions.
    from leoauth._OTP.verify import verify_otp_func as verify_totp_func

    # Check the secret type.
    secretType = check_secret_type.check_secret_type_func(secret=secret)

    # Check if the secret is type LeoAuth.
    if (secretType == 'leoauth'):

        # Verify the LeoAuth password.
        return verify_leoauth_func(secret=secret, otp=otp, past_interval=past_interval, return_timecode=return_timecode, timestamp=timestamp)

    # Check if the secret is type Totp.
    elif (secretType == 'totp'):

        # Verify the Totp password.
        return verify_totp_func(secret=secret, otp=otp, past_interval=past_interval, return_timecode=return_timecode, timestamp=timestamp)

    # Raise an error if no supported authentication type was found.
    raise ValueError("Invalid or unsupported authentication secret")