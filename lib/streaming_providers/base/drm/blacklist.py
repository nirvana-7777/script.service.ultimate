# streaming_providers/base/drm/blacklist.py
"""
Providers that must not use system-specific DRM plugins (Widevine, PlayReady,
...). GENERIC plugins stay available to them.
"""

import json
from pathlib import Path
from typing import FrozenSet, Optional

from ..utils.logger import logger

BLACKLIST_PATH = Path(__file__).resolve().parents[4] / "resources" / "config" / "blacklist_drm.json"


class DRMBlacklist:
    def __init__(self, path: Path = BLACKLIST_PATH):
        # None means "file unusable": every provider is treated as listed.
        self._names: Optional[FrozenSet[str]] = self._load(path)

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
