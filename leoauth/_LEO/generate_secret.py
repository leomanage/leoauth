import secrets

def generate_secret_func (secret_length: int = 32, rak_length: int = 32, lower_case_letters: bool = False, upper_case_letters: bool = True, integers: bool = True, length: int = 6) -> (str):
    """
    This function is meant to create a LeoAuth secret.

    :param secret_length: The length of the secret. Must be between 32 and 128 characters and divisible by 8.
    :type secret_length: int

    :param rak_length: The length of the Rotating Authentication Key (RAK). Must be between 32 and 128 characters and divisible by 8.
    :type rak_length: int

    :param lower_case_letters: If the password policy requires lower case letters.
    :type lower_case_letters: bool

    :param upper_case_letters: If the password policy requires upper case letters.
    :type upper_case_letters: bool

    :param integers: If the password policy requires integers.
    :type integers: bool

    :param length: The length of the generated password. Must be between 3 and 30 characters.
    :type length: int

    :return: The created LeoAuth secret.
    :rtype: str
    """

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
    if (not all(isinstance(policy, bool) for policy in (lower_case_letters, upper_case_letters, integers))):

        # Return an error.
        raise TypeError("Password policy types must be booleans")

    # Check if no password policy types are given.
    if (not lower_case_letters and not upper_case_letters and not integers):

        # Return an error.
        raise ValueError("At least one type of password policy needs to be allowed")

    # Check if the password length is not legal.
    if (not 3 <= length <= 30):

        # Return an error.
        raise ValueError("Password length must be between 3-30 characters")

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

    # Create the password character policy requirment.
    passwordCharacterRequirment = ''.join(passwordCharacterRequirmentList)

    # Create the final password policy requirment.
    passwordRequirment = f"{passwordCharacterRequirment}{length}"

    # Create and return the LeoAuth secret.
    return f':{createdSecret}:{createdRAK}:{passwordRequirment}:'