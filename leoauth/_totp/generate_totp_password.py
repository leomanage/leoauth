from leoauth._global.check_secret_type import validate_totp_secret_func
from leoauth._global.get_ntp_time import get_ntp_time_func
import base64, time, hmac, hashlib

def _decode_totp_secret_func (secret: str) -> (bytes):
    """
    Decode and validate the Base32 secret used for standard TOTP.
    
    :param secret: The Base32 secret used to generate the password.
    :type secret: str

    :return: The raw bytes of the secret.
    :rtype: bytes
    """

    # Check if the secret is valid.
    validate_totp_secret_func(secret=secret)

    # Normalize the secret and calculate the required padding.
    unpaddedSecret = secret.rstrip("=").upper()
    paddedSecret = unpaddedSecret + "=" * ((8 - len(unpaddedSecret) % 8) % 8)

    # Decode the Base32 secret.
    decodedSecret = base64.b32decode(paddedSecret)

    # Return the decoded secret.
    return decodedSecret

def generate_totp_password_func (secret: str, algorithm: str | None = 'SHA1', digits: int | None = 6, period: int | None = 30, ntp: bool = False, ntp_server: str = "time.cloudflare.com", ntp_timeout: float = 2.0, server_time_failover = True, timestamp: int | float | None = None) -> (str):
    """
    This function is meant to generate a 6-digit password compatible with Google Authenticator.

    :param secret: The Base32 secret used to generate the password.
    :type secret: str

    :param algorithm: The algorithm. The options are: SHA1, SHA256, SHA512. Default: SHA1.
    :type algorithm: str | None

    :param digits: The digit length. The options are: 6, 8. Default: 6.
    :type digits: int | None

    :param period: The interval period. The options are: 15, 30, 60. Default: 30.
    :type period: int | None

    :param ntp: If the ntp server should be used instead of the server time.
    :type ntp: bool

    :param ntp_server: The NTP server to use. Only relavant if ntp is True. Default server: time.cloudflare.com.
    :type ntp_server: str

    :param ntp_timeout: Amount of seconds to wait for an NTP response till failure.
    :type ntp_timeout: float

    :param server_time_failover: whether to fail back to the server time if NTP fails or if not available.
    :type server_time_failover: bool

    :param timestamp: An optional Unix timestamp used to generate the password.
    :type timestamp: int | float | None

    :return: The generated 6-digit password.
    :rtype: str
    """

    # Decode and validate the provided secret.
    decodedSecret = _decode_totp_secret_func(secret)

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
        raise ValueError("Timestamp must be an integer or float")

    # Check if the timestamp is valid.
    if (not 0 <= timestamp < 253402300800):

        # Raise an error.
        raise ValueError("Invalid timestamp")

    # Calculate the requested in the specified time.
    currentTime = (int(timestamp) // period)

    # Check if the calculated time window is valid.
    if (currentTime < 0):

        # Raise an error.
        raise ValueError("Invalid time window")

    # Convert the time window into bytes.
    timeBytes = currentTime.to_bytes(8, 'big')

    # Generate the digest based on the requested algorithm.
    digest = hmac.new(decodedSecret, timeBytes, algorithm.lower()).digest()

    # Calculate the dynamic offset.
    offset = digest[-1] & 0x0F

    # Extract the 31-bit integer.
    code = int.from_bytes(digest[offset:offset + 4], 'big') & 0x7FFFFFFF

    # Return the password Password in the requested length.
    return str(code % (10 ** digits)).zfill(digits)