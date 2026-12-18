from leoauth._leoauth.verify_leoauth_password import verify_leoauth_password_func
from leoauth._totp.verify_totp_password import verify_totp_password_func
from leoauth._global import check_secret_type

def auto_verify_func (secret: str, password: str, totp_algorithm: str | None = 'SHA1', totp_digits: int | None = 6, totp_period: int | None = 30, past_interval: int = 0, return_timecode: bool = False, ntp: bool = False, ntp_server: str = "time.cloudflare.com", ntp_timeout: float = 2.0, server_time_failover = True, timestamp: int | float | None = None) -> (bool | int | None):
    """
    This function is meant to automatically detect the authentication type and verify the provided password.

    :param secret: The LeoAuth or standard TOTP secret.
    :type secret: str

    :param password: The provided authentication password.
    :type password: str

    :param past_interval: The amount on past intervals to check against the time.
    :type past_interval: int

    :param return_timecode: Whether to return the matching timecode.
    :type return_timecode: bool

    :param totp_algorithm: The algorithm. The options are: SHA1, SHA256, SHA512. Default: SHA1. Relavant for totp type.
    :type totp_algorithm: str | None

    :param totp_digits: The digit length. The options are: 6, 8. Default: 6. Relavant for totp type.
    :type totp_digits: int | None

    :param totp_period: The interval period. The options are: 15, 30, 60. Default: 30. Relavant for totp type.
    :type totp_period: int | None

    :param ntp: If the ntp server should be used instead of the server time.
    :type ntp: bool

    :param ntp_server: The NTP server to use. Only relavant if ntp is True. Default server is ntp_server is time.cloudflare.com.
    :type ntp_server: str

    :param ntp_timeout: Amount of seconds to wait for an NTP response till failure.
    :type ntp_timeout: float

    :param server_time_failover: whether to fail back to the server time if NTP fails or if not available.
    :type server_time_failover: bool


    :param timestamp: An optional Unix timestamp used for verification.
    :type timestamp: int | float | None

    :return: Whether the password is valid, or the matching timecode or None.
    :rtype: bool | int | None
    """

    # Check the secret type.
    secretType = check_secret_type.check_secret_type_func(secret=secret)

    # Check if the secret is type LeoAuth.
    if (secretType == 'leoauth'):

        # Verify the LeoAuth password.
        return verify_leoauth_password_func(secret=secret, password=password, past_interval=past_interval, return_timecode=return_timecode, ntp=ntp, ntp_server=ntp_server, ntp_timeout=ntp_timeout, server_time_failover=server_time_failover, timestamp=timestamp)

    # Check if the secret is type Totp.
    elif (secretType == 'totp'):

        # Verify the Totp password.
        return verify_totp_password_func(secret=secret, password=password, past_interval=past_interval, return_timecode=return_timecode, algorithm=totp_algorithm , digits=totp_digits, period=totp_period, ntp=ntp, ntp_server=ntp_server, ntp_timeout=ntp_timeout, server_time_failover=server_time_failover, timestamp=timestamp)

    # Raise an error if no supported authentication type was found.
    raise ValueError("Invalid or unsupported authentication secret")