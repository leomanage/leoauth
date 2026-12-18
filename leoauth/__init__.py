"""
LeoAuth Authentication Library.
Developed and maintained by LeoManage.

This library provides two authentication mechanisms:
- totp: Standard TOTP authentication compatible with Google Authenticator.
- leoauth: Custom LeoAuth authentication.

Website: https://leomanage.com
Docs: https://docs.leomanage.com/leoauth
"""

# Import the standard totp authentication module.
from ._totp import totp

# Import the custom LeoAuth authentication module.
from ._leoauth import leoauth

# Import secret verification and classification.
from ._global.check_secret_type import check_secret_type_func as check_secret_type

# Import the backup codes generator.
from ._global.generate_recovery_codes import generate_recovery_codes_func as generate_recovery_codes

# Import the time remaining.
from._global.time_remaining import time_remaining_func as time_remaining

# Import the uri decoder.
from ._global.decode_uri import decode_uri_func as decode_uri

# Import to get the NTP.
from ._global.get_ntp_time import get_ntp_time_func as get_ntp_time

# Import auto verify.
from ._global.auto_verify import auto_verify_func as auto_verify

# Define the publicly accessible modules.
__all__ = [
    "totp",
    "leoauth",
    "auto_verify",
    "check_secret_type",
    "generate_recovery_codes",
    "time_remaining",
    "get_ntp_time",
    "decode_uri"
]