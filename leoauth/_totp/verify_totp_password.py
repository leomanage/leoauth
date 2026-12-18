from leoauth._totp.generate_totp_password import generate_totp_password_func
from leoauth._global.check_secret_type import validate_totp_secret_func
from leoauth._global.get_ntp_time import get_ntp_time_func
import hmac, time

def verify_totp_password_func (secret: str, password: str, past_interval: int = 0, return_timecode: bool = False, algorithm: str | None = 'SHA1', digits: int | None = 6, period: int | None = 30, ntp: bool = False, ntp_server: str = "time.cloudflare.com", ntp_timeout: float = 2.0, server_time_failover = True, timestamp: int | float | None = None) -> (bool | int | None):
    """
    This function is meant to verify the provided password.

    :param secret: The Base32 secret.
    :type secret: str

    :param password: The provided password.
    :type password: str

    :param past_interval: The amount of past intervals to check against the time.
    :type past_interval: int

    :param return_timecode: Whether to return the matching timecode.
    :type return_timecode: bool

    :param algorithm: The algorithm. The options are: SHA1, SHA256, SHA512. Default: SHA1.
    :type algorithm: str | None

    :param digits: The digit length. The options are: 6, 8. Default: 6.
    :type digits: int | None

    :param period: The interval period. The options are: 15, 30, 60. Default: 30.
    :type period: int | None

    :param ntp: If the ntp server should be used instead of the server time.
    :type ntp: bool

    :param ntp_server: The NTP server to use. Only relavant if ntp is True. Default server is ntp_server is time.cloudflare.com.
    :type ntp_server: str

    :param ntp_timeout: Amount of seconds to wait for an NTP response till failure.
    :type ntp_timeout: float

    :param server_time_failover: whether to fail back to the server time if NTP fails or if not available.
    :type server_time_failover: bool

    :param timestamp: An optional Unix timestamp used to generate the password.
    :type timestamp: int | float | None

    :return: Whether the password is valid, or the matching timecode or None.
    :rtype: bool | int | None
    """

    # Check if the secret is valid.
    validate_totp_secret_func(secret=secret)

    # Default parameters if none is provided.
    if (algorithm is None):
        algorithm = 'SHA1'
    if (digits is None):
        digits = 6
    if (period is None):
        period = 30

    # Check if the algorithms is not supported.
    supported_algorithms = ['SHA1','SHA256','SHA512']
    if ((not isinstance(algorithm, str) or algorithm not in supported_algorithms)):

        # Raise an error.
        raise ValueError("Unsupported algorithm. SHA1, SHA256, and SHA512 are supported")

    # Check if the digit length is not supported.
    if ((not isinstance(digits, int) or digits not in (6, 8))):

        # Raise an error.
        raise ValueError("Unsupported password length. 6 and 8 are supported")

    # Check if the period is not supported.
    if ((not isinstance(period, int) or period not in (15, 30, 60))):

        # Raise an error.
        raise ValueError("Unsupported period. 15, 30, and 60 seconds are supported")

    # Check if the return timecode parameter is valid.
    if (type(return_timecode) is not bool):

        # Raise an error.
        raise TypeError("Return timecode must be a boolean")

    # Check if the provided password is incorrectly formatted.
    if (not isinstance(password, str) or len(password) not in digits or not password.isascii() or not password.isdigit()):

        # Raise an error.
        raise TypeError("Password in illegal format")

    # Check if a timestamp was provided.
    if (timestamp is None):

        # Check if the NTP server is to be used.
        if (ntp):

            try:

                # Call the function to grab the NTP time.
                timestamp = get_ntp_time_func(ntp_server=ntp_server, ntp_timeout=ntp_timeout)

            # Check if an exception occurred.
            except (OSError, ValueError):

                # Check if failover is set.
                if (server_time_failover):

                    # Set the current timestamp.
                    timestamp = time.time()

                # Else, return error.
                else:

                    # Raise the original error.
                    raise

        # Else, use server time.
        else:

            # Get server time.
            timestamp = time.time()

    # Check if the timestamp is of a valid type.
    if (not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool)):

        # Raise an error.
        raise TypeError("Timestamp must be an integer or float")

    # Check if the timestamp is valid.
    if (not 0 <= timestamp < 253402300800):

        # Raise an error.
        raise ValueError("Invalid timestamp")

    # Validate the past interval.
    if (type(past_interval) is not int or not 0 <= past_interval <= 10):

        # Raise an error.
        raise ValueError("Past interval must be an integer between 0 and 10")

    # Check the current and permitted past intervals.
    for interval in range(past_interval + 1):

        # Calculate the timestamp for the selected interval.
        intervalTimestamp = timestamp - (interval * period)

        # Prevent negative time windows.
        if (intervalTimestamp < 0):

            # Break the loop.
            break

        # Generate the password for the selected interval.
        currentPassword = generate_totp_password_func(secret=secret, algorithm=algorithm , digits=digits, period=period, ntp=ntp, ntp_server=ntp_server, ntp_timeout=ntp_timeout, server_time_failover=server_time_failover, timestamp=intervalTimestamp)

        # Securely compare the provided password.
        if (hmac.compare_digest(currentPassword, password)):

            # Check if the timecode is to be returned.
            if (return_timecode):

                # Return the matching timecode.
                return int(intervalTimestamp) // period

            # Return True.
            return True

    # Return the failed verification result.
    return None if return_timecode else False