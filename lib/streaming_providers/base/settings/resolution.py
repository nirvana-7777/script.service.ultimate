# streaming_providers/base/settings/resolution.py
"""
Preferred resolution per provider, read from resolution.json in the config dir.

    {"prime": "UHD", "joyn_de": "HD"}

Keys are provider instance names (as in providers_enabled.json); the plugin name
("joyn") applies to all its countries. Values: SD, HD, UHD (any case).
No file or no entry means SD. The file is user-maintained and never written.
"""

from typing import Optional

from ..utils.environment import get_vfs_instance
from ..utils.logger import logger

RESOLUTIONS = ("SD", "HD", "UHD")
DEFAULT_RESOLUTION = "SD"
FILENAME = "resolution.json"


def normalize_resolution(value: object) -> str:
    """Return SD, HD or UHD; anything unknown is logged and becomes SD."""
    if value is None:
        return DEFAULT_RESOLUTION
    text = str(value).strip().upper()
    if text in RESOLUTIONS:
        return text
    logger.warning(f"resolution: unknown value {value!r}, using {DEFAULT_RESOLUTION}")
    return DEFAULT_RESOLUTION


def get_preferred_resolution(
    name: str, plugin_name: Optional[str] = None, config_dir: Optional[str] = None
) -> str:
    """Instance entry first, then plugin entry, then SD. Never raises."""
    try:
        vfs = get_vfs_instance(config_dir=config_dir)
        if not vfs.exists(FILENAME):
            return DEFAULT_RESOLUTION
        data = vfs.read_json(FILENAME)
        if not isinstance(data, dict):
            logger.warning(f"resolution: {FILENAME} is not a JSON object, using SD")
            return DEFAULT_RESOLUTION
        for key in (name, plugin_name):
            if key in data:
                return normalize_resolution(data[key])
    except Exception as e:
        logger.warning(f"resolution: cannot read {FILENAME}: {e}")
    return DEFAULT_RESOLUTION
