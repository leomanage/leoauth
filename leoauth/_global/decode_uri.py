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

        # Raise an error.
        raise ValueError("Invalid URI length or type")

    # Check and set the URI type.
    if (uri.startswith("leoauth://leoauth/")):
        uriType = "leoauth"
    elif (uri.startswith("otpauth://totp/")):
        uriType = "totp"
    else:

        # Raise an error.
        raise ValueError("Invalid URI type")

    try:

        # Decode the URI.
        parsedUri = urlsplit(uri)

        # Check if a fragment was provided.
        if ("#" in uri):

            # Raise an error.
            raise ValueError("URI fragmented")

        # Extract the parameters.
        parameters = parse_qs(parsedUri.query, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=20)

        # Check for duplicate parameters.
        if (any(len(values) != 1 for values in parameters.values())):

            # Raise an error.
            raise ValueError("Duplicate URI parameters")

        # Extract the label.
        label = unquote(parsedUri.path[1:], errors="strict")

        # Set the default label issuer.
        label_issuer = None

        # Extract the name and issuer from the label.
        if (":" in label):

            # Split the label issuer and the name.
            label_issuer, name = label.split(":", 1)

            # Check if the label issuer is empty.
            if (not label_issuer):

                # Raise an error.
                raise ValueError("Invalid label issuer")

            # Remove optional spaces after the separator.
            name = name.lstrip(" ")

        else:

            # Set the name.
            name = label

        # Check if the name is not legal.
        if (not 1 <= len(name) <= 256 or ":" in name):

            # Raise an error.
            raise ValueError("Account name must be a string of 1–256 characters and not contain a colon")

        # Grab the parameter issuer.
        param_issuer = parameters.get("issuer", [None])[0]

        # Check if the issuers conflict.
        if (param_issuer and label_issuer and param_issuer != label_issuer):

            # Raise an error.
            raise ValueError("Issuer mismatch between label and query parameter")

        # Set the final issuer.
        issuer = param_issuer or label_issuer or None

        # Check if the issuer is legal.
        if (issuer is not None and (len(issuer) > 256 or ":" in issuer)):

            # Raise an error.
            raise ValueError("Issuer must be a string of up to 256 characters and cannot contain a colon")

        # Extract the secret.
        secret = parameters.get("secret", [""])[0]

        # Check the secret type.
        secret_type = check_secret_type.check_secret_type_func(secret=secret)

        # Check if there was a type mismatch.
        if (secret_type != uriType):

            # Raise an error.
            raise ValueError("URI-secret type mismatch")

        # Create the decoded parameters.
        decodedParameters = {
            'Type': secret_type,
            'Name': name,
            'Secret': secret,
        }

        # Add the issuer if one was provided.
        if (issuer is not None):
            decodedParameters["Issuer"] = issuer

        # Check if the URI is TOTP.
        if (secret_type == "totp"):

            # Grab the algorithm.
            algorithm = parameters.get("algorithm", ["SHA1"])[0]

            # Check if the algorithm is not supported.
            supported_algorithms = ['SHA1', 'SHA256', 'SHA512']
            if (algorithm not in supported_algorithms):

                # Raise an error.
                raise ValueError("Unsupported algorithm. SHA1, SHA256, and SHA512 are supported")

            # Grab the digit length.
            digits = parameters.get("digits", ["6"])[0]

            # Check if the digit length is not supported.
            if (digits not in ("6", "8")):

                # Raise an error.
                raise ValueError("Unsupported password length. 6 and 8 are supported")

            # Grab the period.
            period = parameters.get("period", ["30"])[0]

            # Check if the period is not supported.
            if (period not in ("15", "30", "60")):

                # Raise an error.
                raise ValueError("Unsupported period. 15, 30, and 60 seconds are supported")

            # Add the TOTP parameters.
            decodedParameters["Algorithm"] = algorithm
            decodedParameters["Digits"] = int(digits)
            decodedParameters["Period"] = int(period)

        # Return the decoded parameters.
        return decodedParameters

    # Check if an encoding exception occurred.
    except UnicodeError as e:

        # Raise an error.
        raise ValueError("Invalid URI encoding") from e