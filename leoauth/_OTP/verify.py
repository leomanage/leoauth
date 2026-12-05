from leoauth._OTP.generate_otp import generate_otp_func, generate_otp_at_func, _decode_secret_func
import hmac, time

def verify_otp_func (secret: str, otp: str, timestamp: int | float | None = None) -> (bool):
    """
    This function is meant to verify the provided OTP.

    :param secret: The Base32 secret.
    :type secret: str

    :param otp: The provided OTP.
    :type otp: str

    :param timestamp: An optional Unix timestamp used to generate the password.
    :type timestamp: int | float | None

    :return: Whether the OTP is valid.
    :rtype: bool
    """

    # Check if the secret is valid.
    if (not validate_secret_func(secret)):
        raise ValueError("Invalid OTP secret")

    # Check if the provided OTP is validly formatted.
    if (not isinstance(otp, str) or len(otp) != 6 or not otp.isascii() or not otp.isdigit()):
        return False

    # Generate the current OTP.
    currentOTP = generate_otp_func(secret=secret, timestamp=timestamp)

    # Securely compare the provided OTP.
    return hmac.compare_digest(currentOTP, otp)

def verify_and_get_timecode_func (secret: str, otp: str, valid_window: int = 0) -> (int | None):
    """
    This function is meant to verify an OTP and return its matching timecode.

    :param secret: The Base32 secret.
    :type secret: str

    :param otp: The provided OTP.
    :type otp: str

    :param valid_window: The number of adjacent time windows to accept.
    :type valid_window: int

    :return: The matching timecode or None.
    :rtype: int | None
    """

    # Check if the secret is valid.
    if (not validate_secret_func(secret)):
        raise ValueError("Invalid OTP secret")

    # Check if the provided OTP is validly formatted.
    if (not isinstance(otp, str) or len(otp) != 6 or not otp.isascii() or not otp.isdigit()):
        return None

    # Check if the requested window is valid.
    if (type(valid_window) is not int or not 0 <= valid_window <= 2):
        raise ValueError("Valid window must be between 0 and 2")

    # Calculate the current timecode.
    currentTimecode = int(time.time()) // 30

    # Iterate through the accepted time windows.
    for offset in range(valid_window, -valid_window - 1, -1):

        # Calculate the timecode.
        timecode = currentTimecode + offset

        # Check if the timecode is within the supported range.
        if (not 0 <= timecode * 30 < 253402300800):
            continue

        # Generate the OTP for the timecode.
        generatedOTP = generate_otp_at_func(secret, timecode * 30)

        # Securely compare the provided OTP.
        if (hmac.compare_digest(generatedOTP, otp)):
            return timecode

    # Return None if verification failed.
    return None

def validate_secret_func (secret: str) -> (bool):
    """
    This function is meant to validate a Base32 secret.

    :param secret: The provided secret.
    :type secret: str

    :return: Whether the secret is valid.
    :rtype: bool
    """

    try:

        # Decode and validate the provided secret.
        _decode_secret_func(secret)

    except (ValueError, TypeError):
        return False

    # Return True if all validation checks passed.
    return True
