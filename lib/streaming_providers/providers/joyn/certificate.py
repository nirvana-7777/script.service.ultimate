# streaming_providers/providers/joyn/certificate.py
import base64


def resolve_server_certificate(http_manager, certificate_url: str) -> str:
    """
    Fetch the Widevine service certificate and return it Base64-encoded,
    exactly as served (the CDM needs the whole signed message).

    Raises ValueError if the response is empty.
    """
    response = http_manager.get(certificate_url)
    response.raise_for_status()
    if not response.content:
        raise ValueError("empty Widevine service certificate")
    return base64.b64encode(response.content).decode("ascii")
