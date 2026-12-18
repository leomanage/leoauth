import secrets

def generate_totp_secret_func (length: int = 32) -> (str):
    """
    This function is meant to create the secret for the password.

    :param length: The length of the secret to be generated. Must be between 32 and 128 characters and divisible by 8.
    :type length: int

    :return: The created secret.
    :rtype: str
    """

    # Check if the provided length is an integer.
    if (type(length) is not int):

        # Return an error.
        raise TypeError("Length must be an integer")

    # Check if the requested secret length is valid.
    if (not 32 <= length <= 128 or length % 8 != 0):

        # Return an error.
        raise ValueError("Secret length must be between 32-128 characters and divisible by 8")

    # Set the allowed Base32 characters.
    characters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    # Return the created secret.
    return "".join(secrets.choice(characters) for _ in range(length))