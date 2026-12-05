import base64, time, hmac, hashlib, re, binascii, string

def _parse_secret_func (secret: str) -> (tuple[bytes, bytes, str, str, int, int, int]):
    """ Validate and extract the LeoAuth credential components. """

    # Check if the provided secret is a string.
    if (not isinstance(secret, str)):
        raise TypeError("Secret must be a string")

    # Check if the credential length is within the supported range.
    if (not 84 <= len(secret) <= 296):
        raise ValueError("Invalid LeoAuth secret length")

    # Check if the secret follows the LeoAuth format.
    if (not secret.startswith(":") or not secret.endswith(":")):
        raise ValueError("Secret is not a compatible LeoAuth type")

    # Split the LeoAuth secret into its components.
    secretParts = secret[1:-1].split(":")

    # Check if all required components are provided.
    if (len(secretParts) != 6):
        raise ValueError("Invalid LeoAuth secret structure")

    # Set the original secret.
    originalSecret = secret

    # Extract the components.
    secret, RAK, passwordType, interval, epoch, checksum = secretParts

    # Check if the secret is valid Base32.
    if (not re.fullmatch(r"[A-Z2-7]{32,128}", secret) or len(secret) % 8 != 0):
        raise ValueError("Secret must contain 32-128 Base32 characters and be divisible by 8")

    # Check if the RAK is valid Base32.
    if (not re.fullmatch(r"[A-Z2-7]{32,128}", RAK) or len(RAK) % 8 != 0):
        raise ValueError("RAK must contain 32-128 Base32 characters and be divisible by 8")

    # Check if the secret and RAK are identical.
    if (hmac.compare_digest(secret, RAK)):
        raise ValueError("Secret and RAK must be different")

    # Check if the password type follows the required format.
    passwordTypeMatch = re.fullmatch(r"([LIU]{1,3})([3-9]|[12][0-9]|30)", passwordType)

    if (not passwordTypeMatch):
        raise ValueError("Invalid password type")

    # Extract the password character requirements.
    passwordCharacters = passwordTypeMatch.group(1)

    # Check if duplicate character requirements were provided.
    if (len(set(passwordCharacters)) != len(passwordCharacters)):
        raise ValueError("Duplicate password character requirements")

    # Extract the requested password length.
    passwordLength = int(passwordTypeMatch.group(2))

    # Decode the Base32 components.
    try:
        decodedSecret = base64.b32decode(secret)
        decodedRAK = base64.b32decode(RAK)

    except (ValueError, binascii.Error):
        raise ValueError("Invalid Base32 encoding") from None

    # Check if the interval follows the required format.
    if (not re.fullmatch(r"[1-9][0-9]{1,7}", interval)):
        raise ValueError("Invalid interval format")

    # Convert the interval into an integer.
    interval = int(interval)

    # Check if the requested interval is valid.
    if (not 10 <= interval <= 31536000):
        raise ValueError("Interval must be between 10 and 31536000 seconds")

    # Check if the epoch follows the required format.
    if (not re.fullmatch(r"0|[1-9][0-9]{0,11}", epoch)):
        raise ValueError("Invalid epoch format")

    # Convert the epoch into an integer.
    epoch = int(epoch)

    # Check if the requested epoch is valid.
    if (not 0 <= epoch < 253402300800 or epoch > int(time.time())):
        raise ValueError("Epoch must be a valid Unix timestamp and cannot be in the future")

    # Check if the checksum follows the required format.
    if (not re.fullmatch(r"[a-f0-9]{8}", checksum)):
        raise ValueError("Invalid checksum format")

    # Grab the part that the checksum needs to check.
    secretToCheck = originalSecret.rsplit(':', 2)[0] + ':'

    # Generate the checksum.
    createdChecksum = hashlib.sha256(secretToCheck.encode("utf-8")).hexdigest()[:8]

    # Check if the checksums do not match.
    if (not hmac.compare_digest(checksum, createdChecksum)):
        raise ValueError("Checksum failed")

    # Return the decoded components and password policy.
    return decodedSecret, decodedRAK, passwordType, passwordCharacters, passwordLength, interval, epoch

def generate_otp_func (secret: str, timestamp: int | float | None = None) -> (str):
    """
    This function is meant to generate the password using a LeoAuth secret.

    :param secret: The LeoAuth secret containing the secret, Rotating Authentication Key (RAK), password type, interval, epoch and checksum.
    :type secret: str

    :param timestamp: An optional Unix timestamp used to generate the password.
    :type timestamp: int | float | None

    :return: The generated LeoAuth password.
    :rtype: str
    """

    # Validate and extract the LeoAuth credential components.
    decodedSecret, decodedRAK, passwordType, passwordCharacters, passwordLength, interval, epoch = _parse_secret_func(secret)

    # Check if a timestamp was provided.
    if (timestamp is None):
        timestamp = time.time()

    # Check if the timestamp is valid.
    if (not isinstance(timestamp, (int, float)) or isinstance(timestamp, bool)):
        raise TypeError("Timestamp must be an integer or float")

    if (not 0 <= timestamp < 253402300800):
        raise ValueError("Invalid timestamp")

    # Check if the timestamp is before the credential epoch.
    if (timestamp < epoch):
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
    randomizedRAK = hmac.new(
        decodedRAK,
        b"LeoAuth-v1-RAK:" + timeBytes + intervalBytes + epochBytes,
        hashlib.sha256
    ).digest()

    # Derive the password generation key.
    passwordKey = hmac.new(
        decodedSecret,
        b"LeoAuth-v1-Password:" + randomizedRAK + passwordType.encode("ascii"),
        hashlib.sha256
    ).digest()

    # Define the password criteria.
    passwordCriteria = {
        "L": string.ascii_lowercase,
        "U": string.ascii_uppercase,
        "I": string.digits
    }

    # Build the allowed character set.
    charset = "".join(passwordCriteria[char] for char in passwordCharacters)

    # Initialize the deterministic byte generator.
    def generateBytesFunc():

        # Set the initial counter.
        counter = 0

        while (True):

            # Generate a new cryptographic block.
            generatedBlock = hmac.new(
                passwordKey,
                b"LeoAuth-v1-Stream:" + counter.to_bytes(8, "big"),
                hashlib.sha256
            ).digest()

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
                continue

            # Add the generated character.
            generatedCharacters.append(
                charset[generatedByte % len(charset)]
            )

        # Join the generated characters.
        generatedPassword = "".join(generatedCharacters)

        # Check if the password meets all requested character requirements.
        if (all(
            any(char in passwordCriteria[criteria] for char in generatedPassword)
            for criteria in passwordCharacters
        )):

            # Return the generated password.
            return generatedPassword

def generate_otp_at_func (secret: str, timestamp: int | float) -> (str):
    """
    This function is meant to generate a LeoAuth password for a specific timestamp.

    :param secret: The LeoAuth secret.
    :type secret: str

    :param timestamp: The Unix timestamp.
    :type timestamp: int | float

    :return: The generated LeoAuth password.
    :rtype: str
    """

    # Check if a timestamp was provided.
    if (timestamp is None):
        raise TypeError("Timestamp must be an integer or float")

    # Return the generated password.
    return generate_otp_func(secret, timestamp)