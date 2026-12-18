import hmac, hashlib, re, time, base64, binascii

def check_secret_type_func (secret: str) -> (str):
    """
    This function is meant to check the type of secret that was provided.

    :param secret: The LeoAuth or standard TOTP secret.
    :type secret: str

    :return: The type of secret is retuned. This can be leoauth or totp
    :rtype: str
    """

    # Check if the secret is legal using general checks.
    if (not isinstance(secret, str)):

        # Raise an error.
        raise TypeError("Secret must be a string")

    # Check if the length too long.
    if (len(secret) > 296):

        # Raise an error.
        raise ValueError("Secret is longer than 296 characters")

    # Check if the secret is LeoAuth type.
    if (":" in secret):

        # Validate the LeoAuth secret.
        validate_leoauth_secret_func(secret=secret)

        # Return LeoAuth type.
        return 'leoauth'

    # Validate the TOTP secret.
    validate_totp_secret_func(secret=secret)

    # Return TOTP type.
    return 'totp'

def validate_leoauth_secret_func (secret: str) -> (bool):
    """
    This function is meant to validate a LeoAuth secret.

    :param secret: The provided secret.
    :type secret: str

    :return: True is returned if the secret is validated.
    :rtype: bool
    """

    # Set the supported version numbers.
    SUPPORTED_LEOAUTH_SECRET_VERSION = [1]

    # Algorithm types.
    SUPPORTED_ALGORITHM_TYPES = [1, 2, 3]

    # Check if no secret was provided.
    if (not secret or not isinstance(secret, str)):

        # Raise an error.
        raise ValueError("Secret cannot be empty and must be a string")

    # Check if the secret follows the LeoAuth format.
    if (not secret.startswith(":") or not secret.endswith(":")):

        # Raise an error.
        raise ValueError("Secret is not a compatible LeoAuth type")

    # Split the LeoAuth secret into its components.
    secretParts = secret[1:-1].split(":")

    # Check if all required components are provided.
    if (len(secretParts) != 8):

        # Raise an error.
        raise ValueError("Invalid LeoAuth secret structure")

    # Extract the components.
    version, algorithm, secretKey, RAK, passwordType, interval, epoch, checksum = secretParts

    # Check if the checksum follows the required format.
    if (not re.fullmatch(r"[a-f0-9]{8}", checksum)):

        # Raise an error.
        raise ValueError("Invalid checksum format")

    # Grab the part that the checksum needs to check.
    secretToCheck = secret.rsplit(':', 2)[0] + ':'

    # Generate the checksum.
    createdChecksum = hashlib.sha256(secretToCheck.encode("utf-8")).hexdigest()[:8]

    # Check if the checksums do not match.
    if (not hmac.compare_digest(checksum, createdChecksum)):

        # Raise an error.
        raise ValueError("Checksum failed")

    # Check if the version is legal.
    if not re.fullmatch(r"[0-9]+", version):

        # Raise an error.
        raise ValueError("Invalid LeoAuth version")

    # Convert the version into an integer.
    version = int(version)

    # Check if the version is not valid.
    if (version not in range(1,100)):

        # Raise an error.
        raise ValueError("Version is not legal. Must be from 1-99")

    # Check if the version is not supported.
    if (version not in SUPPORTED_LEOAUTH_SECRET_VERSION):

        # Raise an error.
        raise ValueError("Version is not supported")

    # Check if the algorithm is legal.
    if not re.fullmatch(r"[0-9]+", algorithm):

        # Raise an error.
        raise ValueError("Invalid LeoAuth algorithm")

    # Convert the algorithm into an integer.
    algorithm = int(algorithm)

    # Check if the algorithm is not valid.
    if (algorithm not in range(1,100)):

        # Raise an error.
        raise ValueError("Algorithm is not legal. Must be from 1-99")

    # Check if the algorithm is not supported.
    if (algorithm not in SUPPORTED_ALGORITHM_TYPES):

        # Raise an error.
        raise ValueError("Algorithm is not supported")

    # Check if the secretKey is not a valid Base32.
    if (not re.fullmatch(r"[A-Z2-7]{32,128}", secretKey) or len(secretKey) % 8 != 0):

        # Raise an error.
        raise ValueError("Secret key must contain 32-128 Base32 characters and be divisible by 8")
    
    # Check if the RAK is not a valid Base32.
    if (not re.fullmatch(r"[A-Z2-7]{32,128}", RAK) or len(RAK) % 8 != 0):

        # Raise an error.
        raise ValueError("RAK must contain 32-128 Base32 characters and be divisible by 8")
    
    # Check if the secretKey and RAK are identical.
    if (hmac.compare_digest(secretKey, RAK)):

        # Raise an error.
        raise ValueError("Secret key and RAK must be different")

    # Attempt to decode the secret key.
    try:
        decodedSecretKey = base64.b32decode(secretKey)

    # Check if an exception occurred.
    except (ValueError, binascii.Error):
        
        # Raise an error.
        raise ValueError("Secret key is an invalid Base32 encoding") from None

    # Attempt to decode the RAK.
    try:
        decodedRAK = base64.b32decode(RAK)

    # Check if an exception occurred.
    except (ValueError, binascii.Error):
        
        # Raise an error.
        raise ValueError("RAK is an invalid Base32 encoding") from None

    # Check if the password type follows the required format.
    passwordTypeMatch = re.fullmatch(r"([LUIS]{1,4})([3-9]|[12][0-9]|30)", passwordType)

    # Check if the password does not follow the correct format.
    if (not passwordTypeMatch):

        # Raise an error.
        raise ValueError("Invalid password type")

    # Extract the password character requirements.
    passwordCharacters = passwordTypeMatch.group(1)

    # Check if duplicate character requirements were provided.
    if (len(set(passwordCharacters)) != len(passwordCharacters)):

        # Raise an error.
        raise ValueError("Duplicate password character requirements")

    # Extract the requested password length.
    passwordLength = int(passwordTypeMatch.group(2))

    # Check if the passsword length is illegal.
    if (passwordLength < 4 or passwordLength > 30):

        # Raise an error.
        raise ValueError("Password length must be between 4 - 30 characters")

    # Check if the interval follows the required format.
    if (not re.fullmatch(r"[1-9][0-9]{1,7}", interval)):

        # Raise an error.
        raise ValueError("Invalid interval format")

    # Convert the interval into an integer.
    interval = int(interval)

    # Check if the requested interval is valid.
    if (not 10 <= interval <= 31536000):

        # Raise an error.
        raise ValueError("Interval must be between 10 and 31536000 seconds")

    # Check if the epoch follows the required format.
    if (not re.fullmatch(r"0|[1-9][0-9]{0,11}", epoch)):

        # Raise an error.
        raise ValueError("Invalid epoch format")

    # Convert the epoch into an integer.
    epoch = int(epoch)

    # Check if the requested epoch is valid.
    if (not 0 <= epoch < 253402300800 or epoch > int(time.time())):

        # Raise an error.
        raise ValueError("Epoch must be a valid Unix timestamp and cannot be in the future")

    # Return True if all validation checks passed.
    return True

def validate_totp_secret_func (secret: str) -> (bool):
    """
    This function is meant to validate a standard TOTP secret.

    :param secret: The provided TOTP secret.
    :type secret: str

    :return: True is returned if the secret is validated.
    :rtype: bool
    """

    # Check if the secret is.
    if (not secret or not isinstance(secret, str)):

        # Raise an error.
        raise ValueError("TOTP secret cannot be empty and should be a string")

    # Check if the secret is too long.
    if (len(secret) > 296):

        # Raise an error.
        raise ValueError("Secret cannot exceed 296 characters")

    # Check if the secret follows the required Base32 format.
    if (not re.fullmatch(r"[A-Z2-7]+", secret)):

        # Raise an error.
        raise ValueError("Invalid TOTP Base32 format")

    # Check if the Base32 length is valid.
    if (len(secret) % 8 not in (0, 2, 4, 5, 7)):

        # Raise an error.
        raise ValueError("Invalid TOTP Base32 length")

    # Calculate the required Base32 padding.
    paddedSecret = secret + "=" * (-len(secret) % 8)

    # Attempt to decode the secret.
    try:
        decodedSecret = base64.b32decode(paddedSecret)

    # Check if an exception occurred.
    except (ValueError, binascii.Error):

        # Raise an error.
        raise ValueError("Invalid TOTP Base32 encoding") from None

    # Check if the secret uses canonical Base32 encoding.
    if (base64.b32encode(decodedSecret).decode("ascii").rstrip("=") != secret):

        # Raise an error.
        raise ValueError("Non-canonical TOTP Base32 encoding")

    # Check if the secret contains at least 128 bits.
    if (len(decodedSecret) < 16):

        # Raise an error.
        raise ValueError("TOTP secret must contain at least 128 bits")

    # Return True if all validation checks passed.
    return True