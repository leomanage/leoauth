from .._leoauth.generate_leoauth_password import parse_leoauth_secret_func
import time

def time_remaining_func (type: str, secret: str | None = None, totp_period: int = 30) -> (int):
    """
    This function checks how much time is left until the next time window.

    :param type: The type of password. This can be: totp or leoauth.
    :type type: str

    :param secret: The full secret. This is needed only if the type is leoauth.
    :type secret: str | None

    :param totp_period: The interval period. The options are: 15, 30, 60. Default: 30. Relavant for totp type.
    :type totp_period: int | None

    :return: The amount of time in seconds until the next time window.
    :rtype: int
    """

    # Check if the provided type is valid.
    if (not isinstance(type, str) or type not in ("totp", "leoauth")):

        # Raise an error.
        raise ValueError("Type is not supported")

    # Check if the secret type is LeoAuth.
    if (type == "leoauth"):

        # Check if a secret is not legal.
        if (not secret or not isinstance(secret, str)):

            # Raise an error.
            raise ValueError("Secret cannot be empty and must be a string")

        # Validate and extract the LeoAuth credential components.
        _, _, _, _, _, _, _, interval, epoch = parse_leoauth_secret_func(secret)

    # Check if the secret type is TOTP.
    elif (type == "totp"):

        # Check if the period is not supported.
        if ((not isinstance(totp_period, int) or totp_period not in (15, 30, 60))):

            # Raise an error.
            raise ValueError("Unsupported period. 15, 30, and 60 seconds are supported")

        # Set the standard TOTP interval.
        interval = totp_period

        # Set the standard TOTP epoch.
        epoch = 0

    # Get the current timestamp.
    timestamp = int(time.time())

    # Check if the timestamp is before the credential epoch.
    if (timestamp < epoch):

        # Raise an error.
        raise ValueError("Timestamp cannot be before the credential epoch")

    # Calculate the remaining time until the next time window.
    remainingTime = interval - ((timestamp - epoch) % interval)

    # Return the remaining time.
    return remainingTime