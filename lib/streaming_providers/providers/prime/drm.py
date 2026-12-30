# streaming_providers/providers/prime/drm.py
"""Widevine config; the license request goes straight from the player's CDM to Amazon."""

from ...base.models.drm import DRMConfig, DRMSystem, LicenseConfig, LicenseUnwrapperParams
from .constants import PrimeConfig


def build_widevine(config: PrimeConfig, access_token: str, license_url: str) -> DRMConfig:
    license_config = LicenseConfig.create_with_req_data(
        req_data_template="widevine2Challenge={CHA-B64U}",
        server_url=license_url,
        req_headers={
            "User-Agent": config.user_agent,
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        unwrapper="json,base64",
        unwrapper_params=LicenseUnwrapperParams(path_data="widevine2License/license"),
    )
    drm = DRMConfig(system=DRMSystem.WIDEVINE, priority=1, license=license_config)
    drm.validate()
    return drm
