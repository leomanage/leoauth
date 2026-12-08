from leoauth._Global.check_secret_type import _validate_totp_secret_func
import base64, time, hmac, hashlib

def _decode_secret_func (secret: str) -> (bytes):
    """
    Decode and validate the Base32 secret used for standard TOTP.
    
    :param secret: The Base32 secret used to generate the OTP.
    :type secret: str

    :return: The raw bytes of the secret.
    :rtype: bytes
    """

    # Check if the secret is valid.
    _validate_totp_secret_func(secret=secret)

    # Normalize the secret and calculate the required padding.
    unpaddedSecret = secret.rstrip("=").upper()
    paddedSecret = unpaddedSecret + "=" * ((8 - len(unpaddedSecret) % 8) % 8)

    # Decode the Base32 secret.
    decodedSecret = base64.b32decode(paddedSecret)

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

    # Calculate the requested 30-second time window.
    currentTime = (int(timestamp) // 30)

    # Check if the calculated time window is valid.
    if (currentTime < 0):

        # Raise an error.
        raise ValueError("Invalid time window")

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

        # Raise an error.
        raise TypeError("Timestamp must be an integer or float")

    # Return the generated OTP.
    return generate_otp_func(secret, timestamp)