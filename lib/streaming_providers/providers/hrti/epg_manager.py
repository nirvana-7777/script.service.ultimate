# streaming_providers/providers/hrti/epg_manager.py
"""
EPG from HRTi's static daily dumps (one file per day, all channels, no login).

One file serves every channel, so the grid is native. The dumps carry no
image URLs.
"""

import threading
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any, ClassVar, Dict, List, Optional, Tuple

from ...base.epg_capability import EpgCapability
from ...base.errors import RateLimitError, ServerError
from ...base.managers import EpgManager
from ...base.models.epg_models import EPGEntry, EPGFlags
from ...base.utils.logger import logger
from .constants import HRTiDefaults
from .errors import safe_errors

_LABEL = HRTiDefaults.PROVIDER_LABEL

# {channel_id: {programme_id: programme}}
_Day = Dict[str, Dict[str, Dict[str, Any]]]


def _timestamp(value: str) -> int:
    """'20261226143300 +0100' -> unix seconds."""
    return int(datetime.strptime(value, "%Y%m%d%H%M%S %z").timestamp())


def _names(value: Any) -> Optional[List[str]]:
    if isinstance(value, str):
        value = [value]
    names = [str(v).strip() for v in value or [] if str(v).strip()]
    return names or None


def _number(node: Any) -> Optional[int]:
    text = str((node or {}).get("value") or "")
    return int(text) if text.isdigit() else None


def _to_entry(channel_id: str, item: Dict[str, Any]) -> EPGEntry:
    attrs = item["@attributes"]
    start = _timestamp(attrs["start"])
    credits = item.get("credits") or {}
    rating = str((item.get("rating") or {}).get("value") or "")
    age = rating.rstrip("+")
    season, episode = _number(item.get("season")), _number(item.get("episode"))
    return EPGEntry(
        broadcast_id=EPGEntry.encode_broadcast_id(HRTiDefaults.PROVIDER_NAME, channel_id, start),
        title=item["title"].strip(),
        start=start,
        end=_timestamp(attrs["stop"]),
        program_id=str(attrs["id"]),
        description=(item.get("desc") or "").strip() or None,
        cast=_names(credits.get("actor")),
        directors=_names(credits.get("director")),
        writers=_names(credits.get("writer")),
        season_number=season,
        episode_number=episode,
        parental_rating=int(age) if age.isdigit() else None,
        parental_rating_code=rating or None,
        is_adult=bool(item.get("is_adult")),
        flags=EPGFlags.IS_SERIES if season or episode else None,
    )


class HRTiEpgManager(EpgManager):
    EPG_CAPABILITIES: ClassVar = EpgCapability.CHANNEL | EpgCapability.GRID

    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any,
                 clock=time.time):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._clock = clock
        self._days: Dict[date, Tuple[float, Optional[_Day]]] = {}
        self._lock = threading.RLock()

    @property
    def epg_window(self) -> Tuple[int, int]:
        return HRTiDefaults.EPG_PAST_DAYS, HRTiDefaults.EPG_FUTURE_DAYS

    # -- dumps ---------------------------------------------------------
    def _fetch_day(self, day: date) -> Optional[_Day]:
        """One dump indexed by channel, or None when there is no file."""
        with safe_errors("EPG"):
            resp = self.http_manager.get(
                HRTiDefaults.EPG_DAY_URL.format(day=day.strftime("%d-%m-%Y")),
                headers=HRTiDefaults.api_headers(),
                operation="api",
                raise_for_status=False,
            )
            if resp.status_code == 429:
                raise RateLimitError(f"{_LABEL}: EPG rate limited")
            if resp.status_code in (403, 404):
                logger.debug(f"{_LABEL}: no EPG file for {day} (HTTP {resp.status_code})")
                return None
            if resp.status_code >= 400:
                raise ServerError(f"{_LABEL}: EPG HTTP {resp.status_code}")
            programmes = resp.json()["programme"]
        if isinstance(programmes, dict):
            programmes = [programmes]
        index: _Day = {}
        for item in programmes:
            try:
                attrs = item["@attributes"]
                index.setdefault(str(attrs["channel"]), {})[str(attrs["id"])] = item
            except (KeyError, TypeError):
                logger.warning(f"{_LABEL}: skipping EPG item without channel or id")
        return index

    def _day(self, day: date) -> Optional[_Day]:
        cached = self._days.get(day)
        if cached and self._clock() - cached[0] < HRTiDefaults.EPG_CACHE_TTL:
            return cached[1]
        index = self._fetch_day(day)
        self._days[day] = (self._clock(), index)
        return index

    def _load(self, start: datetime, end: datetime) -> List[_Day]:
        # One day of padding on both sides: programmes cross midnight and the
        # file date is local Croatian time.
        first = start.astimezone(timezone.utc).date() - timedelta(days=1)
        last = end.astimezone(timezone.utc).date() + timedelta(days=1)
        wanted = [first + timedelta(days=n) for n in range((last - first).days + 1)]
        with self._lock:
            days = [d for d in map(self._day, wanted) if d is not None]
        if not days:
            raise ServerError(f"{_LABEL}: no EPG files for {first} to {last}")
        return days

    # -- public --------------------------------------------------------
    def get_epg_grid(
        self,
        channel_ids: Optional[List[str]] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        **kw: Any,
    ) -> Dict[str, List[EPGEntry]]:
        now = datetime.fromtimestamp(self._clock(), timezone.utc)
        start = start_time or now - timedelta(days=HRTiDefaults.EPG_PAST_DAYS)
        end = end_time or now + timedelta(days=HRTiDefaults.EPG_FUTURE_DAYS)
        days = self._load(start, end)
        if channel_ids is None:
            channel_ids = sorted({cid for day in days for cid in day})

        result: Dict[str, List[EPGEntry]] = {}
        for channel_id in map(str, channel_ids):
            items: Dict[str, Dict[str, Any]] = {}
            for day in days:
                for pid, item in day.get(channel_id, {}).items():
                    old = items.get(pid)
                    if not old or (item.get("updated_at") or 0) >= (old.get("updated_at") or 0):
                        items[pid] = item
            entries = []
            for item in items.values():
                try:
                    entry = _to_entry(channel_id, item)
                except (KeyError, TypeError, ValueError, AttributeError) as exc:
                    logger.warning(f"{_LABEL}: skipping EPG item: {type(exc).__name__}")
                    continue
                if entry.overlaps_with(int(start.timestamp()), int(end.timestamp())):
                    entries.append(entry)
            entries.sort(key=lambda e: e.start)
            result[channel_id] = entries[: kw.get("limit") or None]
        return result

    def get_epg(
        self,
        channel_id: str,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        **kw: Any,
    ) -> List[EPGEntry]:
        return self.get_epg_grid([channel_id], start_time, end_time, **kw)[str(channel_id)]
