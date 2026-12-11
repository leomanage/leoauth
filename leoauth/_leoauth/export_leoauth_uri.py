from leoauth._leoauth.generate_leoauth_password import parse_leoauth_secret_func
from urllib.parse import quote, urlencode

def export_leoauth_uri_func (secret: str, name: str, issuer: str | None = None) -> (str):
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
    _, _, _, _, _, _, _ = parse_leoauth_secret_func(secret)

    # Check if the account name and issuer have valid types.
    if (not isinstance(name, str) or (issuer is not None and not isinstance(issuer, str))):

        # Raise an error.
        raise TypeError("Account name and issuer must be strings")

    # Check if the name is in a legal length and does not include a colon.
    if (not 1 <= len(name) <= 256 or ":" in name):

        # Raise an error.
        raise ValueError("Account name must be 1–256 characters and cannot contain a colon")

    # Check if the issuer is in a legal length.
    if (issuer is not None and len(issuer) > 256):

        # Raise an error.
        raise ValueError("Issuer cannot exceed 256 characters")

    # Create the account label.
    label = quote(name, safe="")

    # Create the URI parameters.
    parameters = {
        "secret": secret,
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

    # Create the provisioning URI.
    uri = f"leoauth://leoauth/{label}?{urlencode(parameters, quote_via=quote)}"

    # Check if the final length is too long.
    if (len(uri) > 4096):

        # Raise an error.
        raise ValueError("Encoded provisioning URI cannot exceed 4096 characters")

    # Return the final uri.
    return uri