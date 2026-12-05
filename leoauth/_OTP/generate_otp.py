import base64, time, hmac, hashlib, re, binascii


def _decode_secret_func (secret: str) -> (bytes):
    """ Decode and validate the Base32 secret used for standard TOTP. """

    # Check if the provided secret is a string.
    if (not isinstance(secret, str)):
        raise TypeError("Secret must be a string")

    # Bound the provided secret before decoding it.
    if (not 16 <= len(secret) <= 128):
        raise ValueError("Invalid OTP secret length")

    # Check if the secret contains only Base32 characters and trailing padding.
    if (not re.fullmatch(r"[A-Za-z2-7]+={0,6}", secret)):
        raise ValueError("Invalid Base32 secret")

    # Normalize the secret and calculate the required padding.
    unpaddedSecret = secret.rstrip("=").upper()
    paddedSecret = unpaddedSecret + "=" * ((8 - len(unpaddedSecret) % 8) % 8)

    # Check if the provided padding is correct.
    if ("=" in secret and secret.upper() != paddedSecret):
        raise ValueError("Invalid Base32 padding")

    # Decode the Base32 secret.
    try:
        decodedSecret = base64.b32decode(paddedSecret)

    except (ValueError, binascii.Error):
        raise ValueError("Invalid Base32 secret") from None

    # Check if the secret uses canonical Base32 encoding.
    if (base64.b32encode(decodedSecret).decode("ascii") != paddedSecret):
        raise ValueError("Invalid Base32 encoding")

    # Retain support for legacy 80-bit secrets.
    if (len(decodedSecret) < 10):
        raise ValueError("Secrets must be at least 80 bits")

    # Return the decoded secret.
    return decodedSecret


def generate_otp_func (secret: str, timestamp: int | float | None = None) -> (str):
    """
    This function is meant to generate a 6-digit OTP compatible with Google Authenticator.

    :param secret: The Base32 secret used to generate the OTP.
    :type secret: str

    :param timestamp: An optional Unix timestamp used to generate the OTP.
    :type timestamp: int | float | None

    :return: The generated 6-digit OTP.
    :rtype: str
    """

    # Decode and validate the provided secret.
    decodedSecret = _decode_secret_func(secret)

    # Check if a timestamp was provided.
    if (timestamp is None):
        timestamp = time.time()

    # Check if the timestamp is valid.
    if (not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool)):
        raise TypeError("Timestamp must be an integer or float")

    if (not 0 <= timestamp < 253402300800):
        raise ValueError("Invalid timestamp")

    # Calculate the current 30-second time window.
    currentTime = int(timestamp) // 30

    # Convert the time window into bytes.
    timeBytes = currentTime.to_bytes(8, 'big')

    # Generate the HMAC-SHA1 digest.
    digest = hmac.new(decodedSecret, timeBytes, hashlib.sha1).digest()

    # Calculate the dynamic offset.
    offset = digest[-1] & 0x0F

    # Extract the 31-bit integer.
    code = int.from_bytes(digest[offset:offset + 4], 'big') & 0x7FFFFFFF

    # Return the generated 6-digit OTP.
    return str(code % 1000000).zfill(6)

def generate_otp_at_func (secret: str, timestamp: int | float) -> (str):
    """
    This function is meant to generate an OTP for a specific timestamp.

    :param secret: The Base32 secret.
    :type secret: str

    :param timestamp: The Unix timestamp.
    :type timestamp: int | float

    :return: The generated OTP.
    :rtype: str
    """
    
    # Check if a timestamp was provided.
    if (timestamp is None):
        raise TypeError("Timestamp must be an integer or float")

    # Return the generated OTP.
    return generate_otp_func(secret, timestamp)
