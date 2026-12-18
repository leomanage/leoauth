import secrets, time, hashlib

def generate_leoauth_secret_func (secret_length: int = 32, rak_length: int = 32, algorithm: str = 'SHA256', lower_case_letters: bool = False, upper_case_letters: bool = True, integers: bool = True, special: bool = False, length: int = 6, interval: int = 30, epoch: int = 0) -> (str):
    """
    This function is meant to create a LeoAuth secret.

    :param secret_length: The length of the secret. Must be between 32 and 128 characters and divisible by 8.
    :type secret_length: int

    :param rak_length: The length of the Rotating Authentication Key (RAK). Must be between 32 and 128 characters and divisible by 8.
    :type rak_length: int

    :param algorithm: The algorithm. The options are: SHA1, SHA256, SHA512. Default: SHA256.
    :type algorithm: str | None

    :param lower_case_letters: If the password policy requires lower case letters.
    :type lower_case_letters: bool

    :param upper_case_letters: If the password policy requires upper case letters.
    :type upper_case_letters: bool

    :param integers: If the password policy requires integers.
    :type integers: bool

    :param special: If the password policy requires special characters.
    :type special: bool

    :param length: The length of the generated password. Must be between 4 and 30 characters.
    :type length: int

    :param interval: The interval when the password changes. Default is 30.
    :type interval: int

    :param epoch: The epoch or the base line that the intervals should start from. Default is 0, which is January 1, 1970.
    :type epoch: int

    :return: The created LeoAuth secret.
    :rtype: str
    """

    # Set the version number.
    LEOAUTH_SECRET_VERSION = 1

    # Algorithm types.
    algorithm_types = {
        'SHA1': 1,
        'SHA256': 2,
        'SHA512': 3
    }

    # Check if the provided lengths are integers.
    if (type(secret_length) is not int or type(rak_length) is not int or type(length) is not int):

        # Return an error.
        raise TypeError("Lengths must be integers")

    # Check if the requested secret length is valid.
    if (not 32 <= secret_length <= 128 or secret_length % 8 != 0):

        # Return an error.
        raise ValueError("Secret length must be between 32-128 characters and divisible by 8")

    # Check if the requested RAK length is valid.
    if (not 32 <= rak_length <= 128 or rak_length % 8 != 0):

        # Return an error.
        raise ValueError("RAK length must be between 32-128 characters and divisible by 8")

    # Check if the password policy types are booleans.
    if (not all(isinstance(policy, bool) for policy in (lower_case_letters, upper_case_letters, integers, special))):

        # Return an error.
        raise TypeError("Password policy types must be booleans")

    # Check if no password policy types are given.
    if (not lower_case_letters and not upper_case_letters and not integers and not special):

        # Return an error.
        raise ValueError("At least one type of password policy needs to be allowed")

    # Check if the password length is not legal.
    if (not 4 <= length <= 30):

        # Return an error.
        raise ValueError("Password length must be between 4-30 characters")

    # Check if the requested interval is valid.
    if (type(interval) is not int or not 10 <= interval <= 31536000):

        # Return an error.
        raise ValueError("Interval must be between 10 and 31536000 seconds")

    # Check if the requested epoch is valid.
    if (type(epoch) is not int or not 0 <= epoch <= int(time.time())):

        # Return an error.
        raise ValueError("Epoch must be a valid Unix timestamp and cannot be in the future")

    # Check if the algorithms is not supported.
    supported_algorithms = ['SHA1','SHA256','SHA512']
    if ((not isinstance(algorithm, str) or algorithm not in supported_algorithms)):

        # Raise an error.
        raise ValueError("Unsupported algorithm. SHA1, SHA256, and SHA512 are supported")

    # Encode the algorithm 
    encoded_algorithm = algorithm_types[algorithm]

    # Set the allowed Base32 characters.
    characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    # Set the generated secret.
    createdSecret = "".join(secrets.choice(characters) for _ in range(secret_length))

    # Set the generated RAK.
    createdRAK = "".join(secrets.choice(characters) for _ in range(rak_length))

    # Ensure the secret and RAK are different.
    while (createdSecret == createdRAK):

        # Generate a new RAK.
        createdRAK = "".join(secrets.choice(characters) for _ in range(rak_length))

    # Set the password character requirment list.
    passwordCharacterRequirmentList = []

    # Check if the password policy requires lower case letters.
    if (lower_case_letters):

        # Append the lower case letter requirment.
        passwordCharacterRequirmentList.append('L')

    # Check if the password policy requires upper case letters.
    if (upper_case_letters):

        # Append the upper case letter requirment.
        passwordCharacterRequirmentList.append('U')

    # Check if the password policy requires integers.
    if (integers):

        # Append the integer requirment.
        passwordCharacterRequirmentList.append('I')

    # Check if the password policy requires special characters.
    if (special):

        # Append the integer requirment.
        passwordCharacterRequirmentList.append('S')

    # Create the password character policy requirment.
    passwordCharacterRequirment = ''.join(passwordCharacterRequirmentList)

    # Create the final password policy requirment.
    passwordRequirment = f"{passwordCharacterRequirment}{length}"

    # Create the LeoAuth Secret.
    leoAuthSecret = f':{LEOAUTH_SECRET_VERSION}:{encoded_algorithm}:{createdSecret}:{createdRAK}:{passwordRequirment}:{interval}:{epoch}:'

    # Generate the checksum.
    checksum = hashlib.sha256(leoAuthSecret.encode("utf-8")).hexdigest()[:8]

    # Return the full secret.
    return f'{leoAuthSecret}{checksum}:'