import secrets, string

def generate_recovery_codes_func (length: int = 12, count: int = 6, integers: bool = True, lower_characters: bool = True, upper_characters: bool = True) -> (list):
    """
    This function is meant to create recovery codes.

    :param length: The length of each backup code. Can range from 4-30.
    :type length: int

    :param count: The count of backup codes to create. Can range from 1-12.
    :type count: int

    :param integers: Whether to include integers as part of the backup codes.
    :type integers: bool

    :param lower_characters: Whether to include lower case characters as part of the backup codes.
    :type lower_characters: bool

    :param upper_characters: Whether to include upper case characters as part of the backup codes.
    :type upper_characters: bool

    :return: A list of backup codes is returned.
    :rtype: list
    """

    # Check if the provided length is valid.
    if (type(length) is not int or not 3 <= length <= 30):

        # Raise an error.
        raise ValueError("Length must be an integer between 4 and 30")

    # Check if the provided count is valid.
    if (type(count) is not int or not 1 <= count <= 12):

        # Raise an error.
        raise ValueError("Count must be an integer between 1 and 12")

    # Check if the character parameters are valid.
    if (type(integers) is not bool or type(lower_characters) is not bool or type(upper_characters) is not bool):

        # Raise an error.
        raise TypeError("Character parameters must be booleans")

    # Check if at least one character type was selected.
    if (not any((integers, lower_characters, upper_characters))):

        # Raise an error.
        raise ValueError("At least one character type must be enabled")

    # Initialize the character criteria.
    characterCriteria = []

    # Check if integers are to be included.
    if (integers):
        characterCriteria.append(string.digits)

    # Check if lower case characters are to be included.
    if (lower_characters):
        characterCriteria.append(string.ascii_lowercase)

    # Check if upper case characters are to be included.
    if (upper_characters):
        characterCriteria.append(string.ascii_uppercase)

    # Build the allowed character set.
    charset = "".join(characterCriteria)

    # Initialize the recovery codes list.
    recoveryCodes = []

    # Generate the requested amount of recovery codes.
    while (len(recoveryCodes) < count):

        # Generate a cryptographically secure recovery code.
        recoveryCode = "".join(secrets.choice(charset) for _ in range(length))

        # Check if the recovery code already exists.
        if (recoveryCode in recoveryCodes):

            # Continue.
            continue

        # Check if the recovery code meets all character requirements.
        if (not all(any(char in criteria for char in recoveryCode) for criteria in characterCriteria)):

            # Continue.
            continue

        # Add the recovery code to the list.
        recoveryCodes.append(recoveryCode)

    # Return the generated recovery codes.
    return recoveryCodes