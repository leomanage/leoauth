from leoauth._global.check_secret_type import validate_totp_secret_func
from leoauth._totp.generate_totp_password import generate_totp_password_func
import hmac, time

def verify_totp_password_func (secret: str, otp: str, past_interval: int = 0, return_timecode: bool = False, ntp: bool = False, ntp_server: str = "time.cloudflare.com", ntp_timeout: float = 2.0, server_time_failover = True, timestamp: int | float | None = None) -> (bool | int | None):
    """
    This function is meant to verify the provided OTP.

    :param secret: The Base32 secret.
    :type secret: str

    :param otp: The provided OTP.
    :type otp: str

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

    :return: Whether the OTP is valid, or the matching timecode or None.
    :rtype: bool | int | None
    """

    # Check if the secret is valid.
    validate_totp_secret_func(secret=secret)

    # Check if the return timecode parameter is valid.
    if (type(return_timecode) is not bool):

        # Raise an error.
        raise TypeError("Return timecode must be a boolean")

    # Check if the provided OTP is incorrectly formatted.
    if (not isinstance(otp, str) or len(otp) != 6 or not otp.isascii() or not otp.isdigit()):

        # Raise an error.
        raise TypeError("OTP in illegal format")

    # Check if a timestamp was provided.
    if (timestamp is None):

        # Set the current timestamp.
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

        # Prevent negative time windows.
        if (timestamp < interval * 30):

            # Break the loop.
            break

        # Calculate the timestamp for the selected interval.
        intervalTimestamp = timestamp - (interval * 30)

        # Generate the OTP for the selected interval.
        currentOTP = generate_totp_password_func(secret=secret, ntp=ntp, ntp_server=ntp_server, ntp_timeout=ntp_timeout, server_time_failover=server_time_failover, timestamp=intervalTimestamp)

        # Securely compare the provided OTP.
        if (hmac.compare_digest(currentOTP, otp)):

            # Check if the timecode is to be returned.
            if (return_timecode):

                # Return the matching timecode.
                return int(intervalTimestamp) // 30

            # Return True.
            return True

    # Return the failed verification result.
    return None if return_timecode else False