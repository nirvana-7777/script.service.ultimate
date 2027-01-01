# streaming_providers/providers/prime/epg_manager.py
"""Programme guide out of the station schedules."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from ...base.managers import EpgManager
from ...base.managers.epg import EpgCapability
from ...base.models.epg_models import EPGEntry, EPGFlags
from . import catalog
from .constants import PrimeDefaults


def _entry(channel_id: str, raw: Dict[str, Any]) -> Optional[EPGEntry]:
    meta = raw.get("titleModel") or {}
    try:
        start, end = int(raw["startTime"]) // 1000, int(raw["endTime"]) // 1000
    except (KeyError, TypeError, ValueError):
        return None
    title, series = meta.get("title"), meta.get("seriesTitle")
    if not (title or series) or end <= start:
        return None
    attributes = raw.get("airingAttributes") or []
    flags = EPGFlags.UNDEFINED
    if meta.get("contentType") == "EPISODE":
        flags |= EPGFlags.IS_SERIES
    if "LIVE" in attributes:
        flags |= EPGFlags.IS_LIVE
    if "NEW" in attributes:
        flags |= EPGFlags.IS_NEW
    rating = str(meta.get("regulatoryRating") or "")
    images = meta.get("titleImageUrls") or {}
    return EPGEntry(
        broadcast_id=EPGEntry.encode_broadcast_id(
            PrimeDefaults.PROVIDER_NAME, channel_id, start),
        title=series or title,
        start=start,
        end=end,
        episode_name=title if series and title != series else None,
        program_id=meta.get("id"),
        description=meta.get("synopsis"),
        icon=images.get("WIDE"),
        season_number=meta.get("seasonNumber"),
        episode_number=meta.get("episodeNumber"),
        parental_rating=int(rating) if rating.isdigit() else None,
        flags=flags,
    )


class PrimeEpgManager(EpgManager):
    EPG_CAPABILITIES = EpgCapability.CHANNEL | EpgCapability.GRID

    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any,
                 stations: Any):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._stations = stations

    @property
    def epg_window(self):
        return 0, 1

    def handles_channel_id(self, channel_id: str) -> bool:
        return channel_id.startswith(catalog.STATION_PREFIX)

    def get_epg(self, channel_id: str, start_time: Optional[datetime] = None,
                end_time: Optional[datetime] = None, **kw: Any) -> List[EPGEntry]:
        return self.get_epg_grid([channel_id], start_time, end_time)[channel_id]

    def get_epg_grid(self, channel_ids: Optional[List[str]] = None,
                     start_time: Optional[datetime] = None,
                     end_time: Optional[datetime] = None,
                     **kw: Any) -> Dict[str, List[EPGEntry]]:
        stations = self._stations.get() if self.auth.has_tokens else {}
        if channel_ids is None:
            channel_ids = [catalog.STATION_PREFIX + s for s in stations]
        result = {}
        for channel_id in channel_ids:
            station = stations.get(channel_id[len(catalog.STATION_PREFIX):], {}) \
                if self.handles_channel_id(channel_id) else {}
            entries = (_entry(channel_id, raw) for raw in station.get("schedule", []))
            result[channel_id] = [
                e for e in entries if e
                and not (start_time and e.end <= start_time.timestamp())
                and not (end_time and e.start >= end_time.timestamp())
            ]
        return result
