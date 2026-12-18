from leoauth._leoauth.generate_leoauth_password import generate_leoauth_password_func, parse_leoauth_secret_func
from leoauth._global.check_secret_type import validate_leoauth_secret_func
from leoauth._global.get_ntp_time import get_ntp_time_func
import hmac, re, time

def verify_leoauth_password_func (secret: str, password: str, past_interval: int = 0, return_timecode: bool = False, ntp: bool = False, ntp_server: str = "time.cloudflare.com", ntp_timeout: float = 2.0, server_time_failover = True, timestamp: int | float | None = None) -> (bool | int | None):
    """
    This function is meant to verify the provided LeoAuth password.

    :param secret: The LeoAuth secret.
    :type secret: str

    :param password: The provided LeoAuth password.
    :type password: str

    :param past_interval: The amount of past intervals to check against the time.
    :type past_interval: int

    :param return_timecode: Whether to return the matching timecode.
    :type return_timecode: bool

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

    # Validate the secret.
    validate_leoauth_secret_func(secret=secret)

    # Extract the interval and epoch from the LeoAuth secret.
    _, _, _, _, _, _, _, interval, epoch = parse_leoauth_secret_func(secret)

    # Check if the return timecode parameter is valid.
    if (type(return_timecode) is not bool):

        # Raise an error.
        raise TypeError("Return timecode must be a boolean")

    # Check if the provided password is incorrectly formatted.
    if (not isinstance(password, str) or not re.fullmatch(r"[A-Za-z0-9!@#$%^&*()\-_=+.,?]{4,30}", password)):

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

    # Check if the timestamp is before the credential epoch.
    if (timestamp < epoch):

        # Raise an error.
        raise ValueError("Timestamp cannot be before the credential epoch")

    # Validate the past interval.
    if (type(past_interval) is not int or not 0 <= past_interval <= 10):

        # Raise an error.
        raise ValueError("Past interval must be an integer between 0 and 10")

    # Check the current and permitted past intervals.
    for pastInterval in range(past_interval + 1):

        # Calculate the timestamp for the selected interval.
        intervalTimestamp = int(timestamp) - (pastInterval * interval)

        # Check if the calculated timestamp is before the credential epoch.
        if (intervalTimestamp < epoch):

            # Break the loop.
            break

        # Generate the LeoAuth password for the selected interval.
        currentOTP = generate_leoauth_password_func(secret=secret, ntp=ntp, ntp_server=ntp_server, ntp_timeout=ntp_timeout, server_time_failover=server_time_failover, timestamp=intervalTimestamp)

        # Securely compare the provided password.
        if (hmac.compare_digest(currentOTP, password)):

            # Check if the timecode is to be returned.
            if (return_timecode):

                # Return the matching timecode.
                return (intervalTimestamp - epoch) // interval

            # Return True.
            return True

    # Return the failed verification result.
    return None if return_timecode else False