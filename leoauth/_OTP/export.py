from leoauth._Global.check_secret_type import _validate_totp_secret_func
from urllib.parse import quote, urlencode

def provisioning_uri_func (secret: str, name: str, issuer: str | None = None) -> (str):
    """
    This function is meant to generate an OTP provisioning URI.

    :param secret: The Base32 secret.
    :type secret: str

    :param name: The account name.
    :type name: str

    :param issuer: The organization or service name.
    :type issuer: str | None

    :return: The generated provisioning URI.
    :rtype: str
    """

    # Check if the secret is valid.
    _validate_totp_secret_func(secret=secret)

    # Check if the account name and issuer have valid types.
    if (not isinstance(name, str) or (issuer is not None and not isinstance(issuer, str))):

        # Raise an error.
        raise TypeError("Account name and issuer must be strings")

    # Check if the account name was provided.
    if (not name or ":" in name):

        # Raise an error.
        raise ValueError("Invalid account name")

    # Create the account label.
    label = quote(name, safe="")

    # Create the URI parameters.
    parameters = {
        "secret": secret.upper().rstrip("="),
        "algorithm": "SHA1",
        "digits": 6,
        "period": 30
    }

    # Check if an issuer was provided.
    if (issuer):

        # Validate the issuer.
        if (":" in issuer):

            # Raise an error.
            raise ValueError("Invalid issuer")

        # Set the issuer.
        label = quote(issuer, safe="") + ":" + label
        parameters["issuer"] = issuer

    # Return the provisioning URI.
    return f"otpauth://totp/{label}?{urlencode(parameters, quote_via=quote)}"