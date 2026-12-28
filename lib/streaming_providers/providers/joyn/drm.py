# streaming_providers/providers/joyn/drm.py
import json
from typing import Any, Optional

from ...base.models import DRMConfig, DRMSystem, LicenseConfig


def build_widevine_config(
    config: Any,
    license_url: str,
    server_certificate_b64: Optional[str] = None,
) -> DRMConfig:
    """
    Build a Widevine DRMConfig.

    `server_certificate_b64` must be Base64-encoded certificate data
    (DER -> base64), or None. Callers are responsible for obtaining the
    certificate (fetching the URL, extracting the protobuf field,
    Base64-encoding the DER) and for any padding normalisation.
    """
    return DRMConfig(
        system=DRMSystem.WIDEVINE,
        priority=1,
        license=LicenseConfig(
            server_url=license_url,
            server_certificate=server_certificate_b64,
            req_headers=json.dumps(config.drm_license_headers()),
            req_data="{CHA-RAW}",
            use_http_get_request=False,
        ),
    )