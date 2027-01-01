# streaming_providers/providers/prime/stations.py
"""Linear stations of the Live-TV page, shared by the channel and EPG managers."""

import threading
import time
from typing import Any, Dict, Optional, Tuple

from ...base.errors import AuthError, ProviderError, RateLimitError
from ...base.utils.logger import logger
from . import catalog
from .constants import PrimeDefaults


class PrimeStations:
    def __init__(self, api: Any):
        self._api = api
        self._lock = threading.Lock()
        self._cache: Optional[Tuple[Dict[str, Dict[str, Any]], float]] = None

    def clear_cache(self) -> None:
        self._cache = None

    def get(self) -> Dict[str, Dict[str, Any]]:
        """stationId -> {"name", "logo", "schedule": [entries sorted by start]}."""
        with self._lock:
            if not self._cache or time.time() - self._cache[1] > PrimeDefaults.STATIONS_CACHE_TTL:
                self._cache = (self._load(), time.time())
            return self._cache[0]

    def _load(self) -> Dict[str, Dict[str, Any]]:
        found: Dict[str, Dict[str, Any]] = {}
        resource = self._api.landing("home", "live")
        seen = set()
        for _ in range(PrimeDefaults.MAX_STATION_PAGES):
            self._collect(resource, found)
            ref = catalog.next_page(resource)
            if not ref or ref[2] in seen:
                break
            seen.add(ref[2])
            try:
                resource = self._api.landing(ref[0] or "home", ref[1] or "live", ref[2])
            except (AuthError, RateLimitError):
                raise
            except ProviderError as exc:
                logger.warning(f"prime: live TV page skipped: {exc}")
                break
        for station in found.values():
            station["schedule"] = [station["schedule"][k] for k in sorted(station["schedule"])]
        return found

    @staticmethod
    def _collect(resource: Dict[str, Any], found: Dict[str, Dict[str, Any]]) -> None:
        # a station shows up in several rows: merge by id and start time
        for model in catalog.stations(resource):
            station = found.setdefault(model["stationId"], {
                "name": str(model["stationTitle"]).strip(),
                "logo": model.get("stationImageUrl") or "",
                "schedule": {},
            })
            for entry in model.get("schedule") or []:
                if isinstance(entry, dict) and isinstance(entry.get("startTime"), int):
                    station["schedule"].setdefault(entry["startTime"], entry)
