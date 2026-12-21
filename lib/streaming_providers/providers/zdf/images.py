# streaming_providers/providers/zdf/images.py
"""
ZDF pictures by video UUID, shared by the channel and the event manager.

The list query (getActiveLiveStreams) carries no pictures, so they are
resolved with the videosByIds persisted query (the one the bookmarks use), one
request per 50 videos. Best effort: resolve() never raises, a failure only
leaves the URLs empty and is retried on the next call.
"""

import threading
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

from ...base.utils.logger import logger
from .constants import ZdfDefaults
from .models import _pick_image, parse_videos_by_ids

_PROVIDER = ZdfDefaults.PROVIDER_LABEL


class ZdfImageResolver:
    def __init__(self, *, http_manager: Any, auth: Any, config: Any,
                 timeout: Optional[float] = None):
        self.http_manager = http_manager
        self.auth = auth
        self.config = config
        self.timeout = timeout      # None -> the http manager's default
        self._lock = threading.Lock()
        # uuid -> raw imageWithoutLogo dict (None: ZDF has no picture)
        self._cache: "OrderedDict[str, Any]" = OrderedDict()

    def resolve(self, uuids: List[str], order: Tuple[str, ...]) -> Dict[str, Optional[str]]:
        """{uuid: best url in `order`, or None}."""
        wanted = list(dict.fromkeys(u for u in uuids if u))
        with self._lock:
            found = {u: self._cache[u] for u in wanted if u in self._cache}
        todo = [u for u in wanted if u not in found]
        size = ZdfDefaults.VIDEOS_BY_IDS_CHUNK
        kwargs = {} if self.timeout is None else {"timeout": self.timeout}
        for i in range(0, len(todo), size):
            chunk = todo[i:i + size]
            try:
                resp = self.http_manager.post(
                    self.config.url(ZdfDefaults.PATH_GRAPHQL),
                    json=self.config.videos_by_ids_body(chunk),
                    headers=self.auth.build_list_headers(),
                    operation="api",
                    **kwargs,
                )
                nodes = parse_videos_by_ids(resp.json())
                images = {
                    u: ((nodes.get(u) or {}).get("teaser") or {}).get("imageWithoutLogo")
                    for u in chunk
                }
            except Exception as exc:    # pictures are decoration, never fail the list
                logger.warning(f"{_PROVIDER}: pictures unavailable: {exc!r}")
                break
            found.update(images)
            with self._lock:
                self._cache.update(images)
                while len(self._cache) > ZdfDefaults.EVENT_IMAGE_CACHE_MAX:
                    self._cache.popitem(last=False)

        result: Dict[str, Optional[str]] = {}
        for u in wanted:
            try:
                result[u] = _pick_image(found.get(u), order)
            except (AttributeError, TypeError):    # unexpected shape
                result[u] = None
        return result
