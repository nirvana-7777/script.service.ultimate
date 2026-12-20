# streaming_providers/providers/zdf/event_manager.py
"""
ZDF event manager -- one-off live streams (sports, services, galas, news
specials), as opposed to the 24/7 channels.

Source: the SAME persisted query as the channel list (getActiveLiveStreams,
no variables, no paging). Besides the channels it announces every upcoming
event, weeks ahead, and the events that run right now. Real channels are
filtered out (``is_event_node`` is the exact complement of ``is_channel_node``
for the live streams), so nothing shows up twice.

Playback needs nothing new: ``content_id`` is the video's canonical, exactly
like a channel, and ``ZdfChannelManager`` resolves it (VideoByCanonical ->
ptmd -> HLS). Before the event starts there is no live media, so that path
raises NotFoundError -- correct, there is nothing to play yet. Events that
are running already carry their ptmd path in the list; it is put into the
shared ptmd cache so that starting them needs no extra request.

Not a ManagedProvider manager (the base has no event ABC): the provider
exposes ``get_events`` and delegates here.

Pictures: the list has none. They are resolved with the videosByIds
persisted query (the one the bookmarks use) in one request per 50 events,
best effort -- a failure leaves ``logo_url`` empty and never fails the list.
"""

import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from ...base.errors import AuthError, EntitlementError
from ...base.models import Event
from ...base.models.event import EventStatus
from ...base.utils.logger import logger
from ...base.utils.transport import transport_errors
from .constants import ZdfDefaults
from .models import (
    ZdfEventInfo,
    _pick_image,
    extract_video_nodes,
    is_event_node,
    parse_videos_by_ids,
)

_PROVIDER = ZdfDefaults.PROVIDER_LABEL


def _aware_utc(value: Optional[datetime]) -> Optional[datetime]:
    """Naive bounds from the route are local time; aware ones are converted."""
    if value is None:
        return None
    return value.astimezone(timezone.utc)   # naive -> assumed local, per datetime semantics


class ZdfEventManager:
    def __init__(
        self,
        *,
        http_manager: Any,
        auth: Any,
        country: str,
        config: Any,
        ptmd_cache: Optional[Dict[str, Tuple[str, float]]] = None,
    ):
        self.http_manager = http_manager
        self.auth = auth
        self.country = country
        self.config = config
        # Provider-owned dict, borrowed by reference (canonical -> (ptmd path, ts)).
        self._ptmd_cache = ptmd_cache if ptmd_cache is not None else {}
        self._lock = threading.Lock()
        self._list: Optional[Tuple[float, List[ZdfEventInfo]]] = None
        self._images: "OrderedDict[str, Optional[str]]" = OrderedDict()    # uuid -> url / None

    # ------------------------------------------------------------------
    def _send(self, send: Callable[[], Any]) -> Any:
        """One retry after a token rejection, only if the tokens really changed."""
        try:
            return send()
        except (AuthError, EntitlementError):
            if not self.auth.refresh_after_rejection():
                raise
            return send()

    def _fetch_infos(self, force_refresh: bool) -> List[ZdfEventInfo]:
        now = time.time()
        with self._lock:
            cached = self._list
        if cached and not force_refresh and now - cached[0] < ZdfDefaults.EVENT_LIST_TTL:
            return cached[1]

        with transport_errors("get_events", _PROVIDER):
            resp = self._send(lambda: self.http_manager.get(
                self.config.url(ZdfDefaults.PATH_GRAPHQL),
                params=self.config.list_query_params(),
                headers=self.auth.build_list_headers(),
                operation="api",
            ))
            nodes = extract_video_nodes(resp.json())

        infos: List[ZdfEventInfo] = []
        seen = set()
        for node in nodes:
            if not is_event_node(node):
                continue
            try:
                info = ZdfEventInfo.from_api_response(node)
            except (KeyError, TypeError, AttributeError, ValueError) as exc:
                logger.warning(f"{_PROVIDER}: skipping malformed event entry: {exc!r}")
                continue
            if info.canonical in seen:
                continue
            seen.add(info.canonical)
            if info.ptmd_path:
                self._ptmd_cache[info.canonical] = (info.ptmd_path, now)
            infos.append(info)

        with self._lock:
            self._list = (now, infos)
        return infos

    # ------------------------------------------------------------------
    def _resolve_images(self, uuids: List[str]) -> None:
        """Best effort: fill the picture cache for every uuid not known yet."""
        with self._lock:
            todo = [u for u in uuids if u not in self._images]
        size = ZdfDefaults.VIDEOS_BY_IDS_CHUNK
        for i in range(0, len(todo), size):
            chunk = todo[i:i + size]
            try:
                resp = self.http_manager.post(
                    self.config.url(ZdfDefaults.PATH_GRAPHQL),
                    json=self.config.videos_by_ids_body(chunk),
                    headers=self.auth.build_list_headers(),
                    operation="api",
                )
                nodes = parse_videos_by_ids(resp.json())
            except Exception as exc:    # pictures are decoration, never fail the list
                logger.warning(f"{_PROVIDER}: event pictures unavailable: {exc!r}")
                return
            with self._lock:
                for uuid in chunk:
                    node = nodes.get(uuid) or {}
                    image = ((node.get("teaser") or {}).get("imageWithoutLogo"))
                    self._images[uuid] = _pick_image(image, ZdfDefaults.EVENT_IMAGE_LAYOUT_ORDER)
                while len(self._images) > ZdfDefaults.EVENT_IMAGE_CACHE_MAX:
                    self._images.popitem(last=False)

    # ------------------------------------------------------------------
    @staticmethod
    def _status(info: ZdfEventInfo, now: datetime) -> EventStatus:
        if info.is_live:
            return EventStatus.LIVE      # the API says it plays; may overrun the planned end
        if info.end and now >= info.end:
            return EventStatus.ENDED
        if info.start and info.start <= now:
            return EventStatus.LIVE
        return EventStatus.SCHEDULED

    def get_events(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        force_refresh: bool = False,
    ) -> List[Event]:
        """
        Upcoming and running events, soonest first. Ended events are dropped.

        start_time: only events ending after this time; end_time: only events
        starting before it (the base contract). Naive bounds are local time.
        """
        infos = self._fetch_infos(force_refresh)
        lower, upper = _aware_utc(start_time), _aware_utc(end_time)
        now = datetime.now(timezone.utc)

        selected: List[Tuple[ZdfEventInfo, EventStatus]] = []
        for info in infos:
            status = self._status(info, now)
            if status == EventStatus.ENDED:
                continue
            if lower and info.end and info.end <= lower and not info.is_live:
                continue
            if upper and info.start and info.start >= upper:
                continue
            selected.append((info, status))

        if selected:
            self._resolve_images([info.uuid for info, _ in selected])

        events: List[Event] = []
        for info, status in selected:
            with self._lock:
                logo = self._images.get(info.uuid)
            events.append(Event(
                name=info.title,
                content_id=info.canonical,
                provider=ZdfDefaults.PROVIDER_NAME,
                start_time=info.start,
                end_time=info.end,
                status=status,
                logo_url=logo,
                genre=info.genre,
                subtitle=info.show,
                channel=None,
            ))
        events.sort(key=lambda e: e.start_time or datetime.max.replace(tzinfo=timezone.utc))
        return events

    def clear_cache(self) -> None:
        with self._lock:
            self._list = None
