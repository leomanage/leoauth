from leoauth._global.check_secret_type import validate_totp_secret_func
from urllib.parse import quote, urlencode

def export_totp_uri_func (secret: str, name: str, issuer: str | None = None, algorithm: str | None = 'SHA1', digits: int | None = 6, period: int | None = 30) -> (str):
    """
    This function is meant to generate a totp provisioning URI.

    :param secret: The Base32 secret.
    :type secret: str

    :param name: The account name.
    :type name: str

    :param issuer: The organization or service name.
    :type issuer: str | None

    :param algorithm: The algorithm. The options are: SHA1, SHA256, SHA512. Default: SHA1.
    :type algorithm: str | None

    :param digits: The digit length. The options are: 6, 8. Default: 6.
    :type digits: int | None

    :param period: The interval period. The options are: 15, 30, 60. Default: 30.
    :type period: int | None

    :return: The generated provisioning URI.
    :rtype: str
    """

    # Check if the secret is valid.
    validate_totp_secret_func(secret=secret)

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

    # Check if the name is not legal.
    if (not name or not isinstance(name, str) or not 1 <= len(name) <= 256 or ":" in name):

        # Raise an error.
        raise ValueError("Account name must be string of 1–256 characters and not contain a colon")
    
    # Create the account label.
    label = quote(name, safe="")

    # Create the URI parameters.
    parameters = {
        "secret": secret.upper().rstrip("="),
        "algorithm": algorithm,
        "digits": digits,
        "period": period
    }

    # Check if the issuer is legal.
    if (issuer is not None and (not isinstance(issuer, str) or len(issuer) > 256 or ":" in issuer)):

        # Raise an error.
        raise ValueError("Issuer must be a string of up to 256 characters and cannot contain a colon")

    # Check if an issuer was provided.
    if (issuer):

        # Set the issuer.
        label = quote(issuer, safe="") + ":" + label
        parameters["issuer"] = issuer

    # Create the provisioning URI.
    uri = f"otpauth://totp/{label}?{urlencode(parameters, quote_via=quote)}"

    # Check if the final length is too long.
    if (len(uri) > 4096):

        # Raise an error.
        raise ValueError("Encoded provisioning URI cannot exceed 4096 characters")

    # Return the final uri.
    return uri