from urllib.parse import urlsplit, parse_qs, unquote
from . import check_secret_type

def decode_uri_func (uri: str) -> (dict):
    """
    This function is meant to check if the URI is supported and return the parameters.

    :param uri: The raw uri from a scan.
    :type uri: str

    :return: If the uri was decoded, the content are returned.
    :rtype: dict
    """

    # Validate the URI type and length.
    if (not isinstance(uri, str) or not 20 <= len(uri) <= 4096):
        raise ValueError("Invalid URI length")

    # Check the URI type.
    if (uri.startswith("leoauth://leoauth/")):
        uriType = "leoauth"
    elif (uri.startswith("otpauth://totp/")):
        uriType = "totp"
    else:
        raise ValueError("Invalid URI type")

    try:

        # Decode the URI.
        parsedUri = urlsplit(uri)

        # Check if a fragment was provided.
        if (parsedUri.fragment):
            raise ValueError("URI fragmented")

        # Extract the label.
        label = unquote(parsedUri.path[1:], errors="strict")

        # Extract the parameters.
        parameters = parse_qs(
            parsedUri.query,
            keep_blank_values=True,
            strict_parsing=True,
            errors="strict",
            max_num_fields=20
        )

        # Check for duplicate parameters.
        if (any(len(value) != 1 for value in parameters.values())):
            raise ValueError("Duplicate URI parameter")

        # Extract the secret and issuer.
        secret = parameters.get("secret", [""])[0]
        issuer = parameters.get("issuer", [""])[0]

        # Extract the name and issuer from the label.
        if (":" in label):

            # Split the label issuer and the name.
            labelIssuer, name = label.split(":", 1)

            # Check if the issuers match.
            if (issuer and issuer != labelIssuer):

                # Raise an error.
                raise ValueError("Issuer mismatch between the label and URI parameters")

            # Set the issuer.
            issuer = labelIssuer

        else:

            # Set the name.
            name = label

        # Check if the name contains a colon.
        if (":" in name or ":" in issuer):
            raise ValueError("Account name or issuer cannot contain a colon")

        # Check if the name is not in the legal length.
        if (not 1 <= len(name) <= 256):

            # Raise an error.
            raise ValueError("Invalid name length")

        # Check if the secret length is not in the legal length.
        if (not 1 <= len(secret) <= 2048):

            # Raise an error.
            raise ValueError("Invalid secret length")

        # Check if the issuer length is not in the legal length.
        if (len(issuer) > 256):

            # Raise an error.
            raise ValueError("Invalid issuer length")

        # Check if the URI is TOTP.
        if (uriType == "totp"):
            algorithm = parameters.get("algorithm", ["SHA1"])[0]
            digits = parameters.get("digits", ["6"])[0]
            period = parameters.get("period", ["30"])[0]
            if algorithm.upper() != "SHA1":
                raise ValueError("Unsupported TOTP algorithm. Only SHA1 is supported.")
            if digits != "6":
                raise ValueError("Unsupported TOTP digit count. Only 6 digits are supported.")
            if period != "30":
                raise ValueError("Unsupported TOTP period. Only 30 seconds are supported.")

        # Check the secret type.
        secret_type = check_secret_type.check_secret_type_func(secret=secret)

        # Check if there was a type miss-match.
        if (secret_type != uriType):
            raise ValueError("URI-secret type miss-match")

        # Return the decoded parameters.
        return {
            'Type': secret_type,
            'Name': name,
            'Secret': secret,
            'Issuer': issuer
        }

    # Check if an exception occurred.
    except UnicodeError as e:
        raise ValueError("Invalid URI encoding") from e
    except ValueError:
        raise