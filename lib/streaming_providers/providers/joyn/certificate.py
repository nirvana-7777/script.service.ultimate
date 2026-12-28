# streaming_providers/providers/joyn/certificate.py
import base64
from .protobuf import extract_pb_field
from ...base.utils.logger import logger


def resolve_server_certificate(http_manager, certificate_url: str):
    """
    Fetch the certificate URL, parse the protobuf SignedMessage, extract
    field 4 (DER certificate), and return Base64-encoded text.

    Raises ValueError if the field is missing or the payload cannot be parsed.
    """
    response = http_manager.get(certificate_url)
    response.raise_for_status()
    logger.debug(
        f"cert bytes: len={len(response.content)}, "
        f"first16={response.content[:16].hex()}, "
        f"type={type(response.content).__name__}"
    )
    cert_der = extract_pb_field(response.content, 4)
    return base64.b64encode(cert_der).decode("ascii")