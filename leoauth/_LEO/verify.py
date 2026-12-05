from leoauth._LEO.generate_otp import generate_otp_func, generate_otp_at_func, _parse_secret_func
import hmac, time, re

def verify_otp_func (secret: str, otp: str, timestamp: int | float | None = None) -> (bool):
    """
    This function is meant to verify the provided LeoAuth password.

    :param secret: The LeoAuth secret.
    :type secret: str

    :param otp: The provided LeoAuth password.
    :type otp: str

    :param timestamp: An optional Unix timestamp used to generate the password.
    :type timestamp: int | float | None

    :return: Whether the password is valid.
    :rtype: bool
    """

    # Check if the secret is valid.
    if (not validate_secret_func(secret)):
        raise ValueError("Invalid LeoAuth secret")

    # Check if the provided password is validly formatted.
    if (not isinstance(otp, str)):
        return False

    if (not re.fullmatch(r"[A-Za-z0-9]{3,30}", otp)):
        return False

    # Generate the current LeoAuth password.
    currentOTP = generate_otp_func(secret=secret, timestamp=timestamp)

    # Securely compare the provided password.
    return hmac.compare_digest(currentOTP, otp)

def verify_and_get_timecode_func (secret: str, otp: str, valid_window: int = 0) -> (int | None):
    """
    This function is meant to verify a LeoAuth password and return its matching timecode.

    :param secret: The LeoAuth secret.
    :type secret: str

    :param otp: The provided LeoAuth password.
    :type otp: str

    :param valid_window: The number of adjacent time windows to accept.
    :type valid_window: int

    :return: The matching timecode or None.
    :rtype: int | None
    """

    # Validate and extract the LeoAuth credential components.
    _, _, _, _, _, interval, epoch = _parse_secret_func(secret)

    # Check if the provided password is validly formatted.
    if (not isinstance(otp, str)):
        return None

    if (not re.fullmatch(r"[A-Za-z0-9]{3,30}", otp)):
        return None

    # Check if the requested window is valid.
    if (type(valid_window) is not int or not 0 <= valid_window <= 2):
        raise ValueError("Valid window must be between 0 and 2")

    # Calculate the current timecode.
    currentTimecode = (int(time.time()) - epoch) // interval

    # Iterate through the accepted time windows.
    for offset in range(valid_window, -valid_window - 1, -1):

        # Calculate the timecode.
        timecode = currentTimecode + offset

        # Calculate the timestamp.
        timestamp = epoch + timecode * interval

        # Check if the timecode is within the supported range.
        if (timecode < 0 or not epoch <= timestamp < 253402300800):
            continue

        # Generate the LeoAuth password for the timecode.
        generatedOTP = generate_otp_at_func(secret, timestamp)

        # Securely compare the provided password.
        if (hmac.compare_digest(generatedOTP, otp)):
            return timecode

    # Return None if verification failed.
    return None

def validate_secret_func (secret: str) -> (bool):
    """
    This function is meant to validate a LeoAuth secret containing
    the secret, Rotating Authentication Key (RAK) and password type.

    :param secret: The provided LeoAuth secret.
    :type secret: str

    :return: Whether the LeoAuth secret is valid.
    :rtype: bool
    """

    try:

        # Validate the LeoAuth credential components.
        _parse_secret_func(secret)

    except (ValueError, TypeError):
        return False

    # Return True if all validation checks passed.
    return True
