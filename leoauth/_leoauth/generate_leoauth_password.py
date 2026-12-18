from leoauth._global.check_secret_type import validate_leoauth_secret_func
from leoauth._global.get_ntp_time import get_ntp_time_func
import base64, time, hmac, re, string

def parse_leoauth_secret_func (secret: str) -> (tuple[int, int, bytes, bytes, str, str, int, int, int]):
    """
    Extract the LeoAuth credential components.

    :param secret: The Base32 secret used to generate the password.
    :type secret: str

    :return: The decoded and parsed information from the secret.
    :rtype: tuple
    """

    # Validate the secret.
    validate_leoauth_secret_func(secret=secret)

    # Split the LeoAuth secret into its components.
    secretParts = secret[1:-1].split(":")

    # Extract the components.
    version, algorithm, secretKey, RAK, passwordType, interval, epoch, _ = secretParts

    # Check if the password type follows the required format.
    passwordTypeMatch = re.fullmatch(r"([LIUS]{1,4})([3-9]|[12][0-9]|30)", passwordType)

    # Extract the password character requirements.
    passwordCharacters = passwordTypeMatch.group(1)

    # Extract the requested password length.
    passwordLength = int(passwordTypeMatch.group(2))

    # Decode the Base32 components.
    decodedSecretKey = base64.b32decode(secretKey)
    decodedRAK = base64.b32decode(RAK)

    # Convert the interval into an integer.
    interval = int(interval)

    # Convert the version into an integer.
    version = int(version)

    # Convert the epoch into an integer.
    epoch = int(epoch)

    # Decode the algorithm.
    decoded_algorithm = {
        1: 'SHA1',
        2: 'SHA256',
        3: 'SHA512'
    }

    # Convert the algorithm into an integer.
    algorithm = int(algorithm)

    # Return the decoded components and password policy.
    return version, decoded_algorithm[algorithm], decodedSecretKey, decodedRAK, passwordType, passwordCharacters, passwordLength, interval, epoch

def generate_leoauth_password_func (secret: str, ntp: bool = False, ntp_server: str = "time.cloudflare.com", ntp_timeout: float = 2.0, server_time_failover = True, timestamp: int | float | None = None) -> (str):
    """
    This function is meant to generate the password using a LeoAuth secret.

    :param secret: The LeoAuth secret containing the secret, Rotating Authentication Key (RAK), password type, interval, epoch and checksum.
    :type secret: str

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

    :return: The generated LeoAuth password.
    :rtype: str
    """

    # Validate and extract the LeoAuth credential components.
    _, algorithm, decodedSecret, decodedRAK, passwordType, passwordCharacters, passwordLength, interval, epoch = parse_leoauth_secret_func(secret)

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

    # Check if the timestamp is valid.
    if (not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool)):

        # Raise an error.
        raise TypeError("Timestamp must be an integer or float")

    if (not 0 <= timestamp < 253402300800):

        # Raise an error.
        raise ValueError("Invalid timestamp")

    # Check if the timestamp is before the credential epoch.
    if (timestamp < epoch):

        # Raise an error.
        raise ValueError("Timestamp cannot be before the credential epoch")

    # Calculate the current time window using the interval and epoch.
    currentTime = (int(timestamp) - epoch) // interval

    # Convert the time window into bytes.
    timeBytes = currentTime.to_bytes(8, "big")

    # Convert the interval into bytes.
    intervalBytes = interval.to_bytes(8, "big")

    # Convert the epoch into bytes.
    epochBytes = epoch.to_bytes(8, "big")

    # Generate the rotating authentication key.
    randomizedRAK = hmac.new(decodedRAK,b"LeoAuth-Randomize:" + timeBytes + intervalBytes + epochBytes,algorithm.lower()).digest()

    # Derive the password generation key.
    passwordKey = hmac.new(decodedSecret,b"LeoAuth-Derive:" + randomizedRAK + passwordType.encode("ascii"),algorithm.lower()).digest()

    # Define the password criteria.
    passwordCriteria = {
        "L": string.ascii_lowercase,
        "U": string.ascii_uppercase,
        "I": string.digits,
        "S": "!@#$%^&*()-_=+.,?"
    }

    # Build the allowed character set.
    charset = "".join(passwordCriteria[char] for char in passwordCharacters)

    # Initialize the deterministic byte generator.
    def generateBytesFunc():

        # Set the initial counter.
        counter = 0

        while (True):

            # Generate a new cryptographic block.
            generatedBlock = hmac.new(passwordKey,b"LeoAuth-Generate:" + counter.to_bytes(8, "big"),algorithm.lower()).digest()

            # Return each generated byte.
            yield from generatedBlock

            # Increase the counter.
            counter += 1

    # Initialize the cryptographic byte stream.
    byteStream = generateBytesFunc()

    # Calculate the rejection sampling limit.
    samplingLimit = 256 - (256 % len(charset))

    # Generate a password matching the requested criteria.
    while (True):

        # Initialize the password character list.
        generatedCharacters = []

        # Generate the requested number of characters.
        while (len(generatedCharacters) < passwordLength):

            # Grab the next cryptographic byte.
            generatedByte = next(byteStream)

            # Reject bytes that would introduce modulo bias.
            if (generatedByte >= samplingLimit):

                # Continue.
                continue

            # Add the generated character.
            generatedCharacters.append(charset[generatedByte % len(charset)])

        # Join the generated characters.
        generatedPassword = "".join(generatedCharacters)

        # Check if the password meets all requested character requirements.
        if (all(any(char in passwordCriteria[criteria] for char in generatedPassword)for criteria in passwordCharacters)):

            # Return the generated password.
            return generatedPassword