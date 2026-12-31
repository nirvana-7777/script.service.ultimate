# streaming_providers/base/drm/blacklist.py
"""
Providers that must not use system-specific DRM plugins (Widevine, PlayReady,
...). GENERIC plugins stay available to them.

Two files are combined: the one shipped in resources/config and an optional
blacklist_drm.json in the config dir (/config in Docker). The user file can
only add providers, never remove shipped ones.
"""

import json
from pathlib import Path
from typing import FrozenSet, Optional

from ..utils.environment import get_vfs_instance
from ..utils.logger import logger

BLACKLIST_PATH = Path(__file__).resolve().parents[4] / "resources" / "config" / "blacklist_drm.json"


class DRMBlacklist:
    def __init__(self, path: Path = BLACKLIST_PATH, config_dir: Optional[str] = None):
        # None means "a file is unusable": every provider is treated as listed.
        self._names: Optional[FrozenSet[str]] = self._load(path)

        user_path = Path(get_vfs_instance(config_dir=config_dir).join_path("blacklist_drm.json"))
        if user_path.exists():
            extra = self._load(user_path)
            if extra is None or self._names is None:
                self._names = None
            else:
                self._names |= extra
                logger.info(f"DRMBlacklist: added {sorted(extra)} from '{user_path}'")

    @staticmethod
    def _load(path: Path) -> Optional[FrozenSet[str]]:
        try:
            with open(path, encoding="utf-8") as handle:
                names = json.load(handle)["providers"]
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                raise ValueError("'providers' must be a list of strings")
        except Exception as e:
            logger.error(
                f"DRMBlacklist: cannot load '{path}': {e} - system-specific DRM "
                f"plugins are disabled for ALL providers"
            )
            return None
        return frozenset(n.strip().lower() for n in names)

    def is_blocked(self, provider_name: str) -> bool:
        """'joyn' covers joyn_de, joyn_at, ...; 'joyn_de' covers only that one."""
        if self._names is None:
            return True
        name = provider_name.lower()
        base, sep, country = name.rpartition("_")
        return name in self._names or bool(sep and len(country) == 2 and base in self._names)
