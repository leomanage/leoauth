from leoauth._global.check_secret_type import validate_totp_secret_func
from leoauth._global.get_ntp_time import get_ntp_time_func
import base64, time, hmac, hashlib

def _decode_totp_secret_func (secret: str) -> (bytes):
    """
    Decode and validate the Base32 secret used for standard TOTP.
    
    :param secret: The Base32 secret used to generate the OTP.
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

def generate_totp_password_func (secret: str, ntp: bool = False, ntp_server: str = "time.cloudflare.com", ntp_timeout: float = 2.0, server_time_failover = True, timestamp: int | float | None = None) -> (str):
    """
    This function is meant to generate a 6-digit OTP compatible with Google Authenticator.

    :param secret: The Base32 secret used to generate the OTP.
    :type secret: str

    :param ntp: If the ntp server should be used instead of the server time.
    :type ntp: bool

    :param ntp_server: The NTP server to use. Only relavant if ntp is True. Default server is ntp_server is time.cloudflare.com.
    :type ntp_server: str

    :param ntp_timeout: Amount of seconds to wait for an NTP response till failure.
    :type ntp_timeout: float

    :param server_time_failover: whether to fail back to the server time if NTP fails or if not available.
    :type server_time_failover: bool

    :param timestamp: An optional Unix timestamp used to generate the OTP.
    :type timestamp: int | float | None

    :return: The generated 6-digit OTP.
    :rtype: str
    """

    # Decode and validate the provided secret.
    decodedSecret = _decode_totp_secret_func(secret)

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