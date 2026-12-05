from leoauth._LEO.generate_otp import _parse_secret_func
from urllib.parse import quote, urlencode

def provisioning_uri_func (secret: str, name: str, issuer: str | None = None) -> (str):
    """
    This function is meant to generate a LeoAuth provisioning URI.

    :param secret: The LeoAuth secret.
    :type secret: str

    :param name: The account name.
    :type name: str

    :param issuer: The organization or service name.
    :type issuer: str | None

    :return: The generated provisioning URI.
    :rtype: str
    """

    # Validate and extract the LeoAuth credential components.
    _, _, _, _, _, interval, epoch = _parse_secret_func(secret)

    # Check if the account name and issuer have valid types.
    if (not isinstance(name, str) or (issuer is not None and not isinstance(issuer, str))):
        raise TypeError("Account name and issuer must be strings")

    # Check if the account name was provided.
    if (not name or ":" in name):
        raise ValueError("Invalid account name")

    # Create the account label.
    label = quote(name, safe="")

    # Create the URI parameters.
    parameters = {
        "secret": secret,
        "algorithm": "SHA256",
        "version": 1,
        "period": interval,
        "epoch": epoch
    }

    # Check if an issuer was provided.
    if (issuer):

        # Validate the issuer.
        if (":" in issuer):
            raise ValueError("Invalid issuer")

        # Set the issuer.
        label = quote(issuer, safe="") + ":" + label
        parameters["issuer"] = issuer

    # Return the provisioning URI.
    return f"leoauth://rak/{label}?{urlencode(parameters, quote_via=quote)}"