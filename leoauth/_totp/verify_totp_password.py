from leoauth._global.check_secret_type import validate_totp_secret_func
from leoauth._totp.generate_totp_password import generate_totp_password_func
import hmac, time

def verify_totp_password_func (secret: str, otp: str, past_interval: int = 0, return_timecode: bool = False, timestamp: int | float | None = None) -> (bool | int | None):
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
        currentOTP = generate_totp_password_func(secret=secret, timestamp=intervalTimestamp)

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