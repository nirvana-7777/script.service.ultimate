# streaming_providers/providers/prime/events.py
"""Live events (sports page). There is no events manager ABC (template README §17)."""

import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ...base.errors import AuthError, ProviderError, RateLimitError
from ...base.models import Event
from ...base.utils.logger import logger
from . import catalog
from .constants import PrimeDefaults


def _timestamp(value: Any) -> Optional[datetime]:
    try:
        number = int(value)
        if number > 10 ** 11:
            number //= 1000
        return datetime.fromtimestamp(number, tz=timezone.utc) if number > 0 else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


class PrimeEvents:
    def __init__(self, api: Any):
        self._api = api
        self._lock = threading.Lock()
        self._cache: Optional[tuple] = None       # (events, fetched_at)

    def clear_cache(self) -> None:
        self._cache = None

    def get(self, start_time: Optional[datetime] = None,
            end_time: Optional[datetime] = None) -> List[Event]:
        with self._lock:
            if not self._cache or time.time() - self._cache[1] > PrimeDefaults.EVENTS_CACHE_TTL:
                self._cache = (self._load(), time.time())
            events = self._cache[0]
        return [
            e for e in events
            if not (start_time and e.end_time and e.end_time < start_time)
            and not (end_time and e.start_time and e.start_time > end_time)
        ]

    def _cards(self) -> List[Dict[str, Any]]:
        first = self._api.landing("home", "Sports")
        found: Dict[str, Dict[str, Any]] = {}

        def collect(resource):
            for model in catalog.models(resource):
                if catalog.kind(model) == "LIVE_EVENT":
                    title = catalog.title_id(model)
                    if title:
                        found.setdefault(title, model)

        collect(first)
        streams = [ref for _, ref in catalog.categories(first)]
        if catalog.next_page(first):
            streams.insert(0, catalog.next_page(first))
        for ref in streams:
            seen = set()
            for _ in range(PrimeDefaults.MAX_EVENT_PAGES):
                if not ref or ref[2] in seen or len(found) >= PrimeDefaults.MAX_EVENTS:
                    break
                seen.add(ref[2])
                try:
                    resource = self._api.landing(ref[0] or "home", ref[1] or "Sports", ref[2])
                except (AuthError, RateLimitError):
                    raise
                except ProviderError as exc:
                    logger.warning(f"prime: sports page skipped: {exc}")
                    break
                collect(resource)
                ref = catalog.next_page(resource)
        return list(found.items())[: PrimeDefaults.MAX_EVENTS]

    @staticmethod
    def _event(card) -> Optional[Event]:
        title, model = card
        if not catalog.entitled(model):
            return None
        times = catalog.event_times(model)
        try:
            art = catalog.images(model)
            return Event(
                name=model.get("title") or title,
                content_id=catalog.EVENT_PREFIX + title,
                provider=PrimeDefaults.PROVIDER_NAME,
                description=catalog.description(model),
                logo_url=(art.thumb if art else None),
                start_time=_timestamp(times.get("startTime")),
                end_time=_timestamp(times.get("endTime")),
            )
        except (ValueError, TypeError, AttributeError) as exc:
            logger.warning(f"prime: skipping malformed event: {exc!r}")
            return None

    def _load(self) -> List[Event]:
        events = [e for e in map(self._event, self._cards()) if e]
        far = datetime.max.replace(tzinfo=timezone.utc)
        return sorted(events, key=lambda e: e.start_time or far)
