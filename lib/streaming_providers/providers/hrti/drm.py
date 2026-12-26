# streaming_providers/providers/hrti/drm.py
"""
Widevine for HRTi: raw challenge POSTed to the channel's widevine_la_url
(the token is part of the URL).

VERIFY on a device: the browser's license request headers were not captured.
"""

from ...base.models.drm import DRMConfig, DRMSystem, LicenseConfig
from .constants import HRTiDefaults


def build_widevine_config(license_url: str) -> DRMConfig:
    headers = {**HRTiDefaults.stream_headers(), "Content-Type": "application/octet-stream"}
    config = DRMConfig(
        system=DRMSystem.WIDEVINE,
        priority=HRTiDefaults.WIDEVINE_PRIORITY,
        license=LicenseConfig(server_url=license_url, req_headers=headers),
    )
    config.validate()
    return config
