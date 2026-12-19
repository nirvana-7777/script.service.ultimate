# streaming_providers/providers/zdf/bookmarks_manager.py
"""
ZDF bookmarks = the account's playback history ("Weiterschauen"). Needs the
optional login; anonymous: get_bookmarks() is [] and writes are refused.

    read    GET   /usage-data/user-histories/<userId>/seamless-view-entries
                  -> currentPosition / duration in seconds, externalId = video UUID
    resolve POST  /graphql getNotificationsForBookmarks (videosByIds) UUID -> canonical,
                  title, image
    write   PATCH /usage-data/user-histories/<userId>/playbackHistory/entries -> 204
                  {"entries":[{externalId, duration, eventDate, currentPosition}]}

content_id is ``video:<canonical>`` like the VOD tree; the UUID is only the
history's key. Live and non-VOD content has no history.

NOT YET IMPLEMENTED: delete_bookmark (request not captured yet).
"""

import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ...base.errors import AuthError, OperationFailedError
from ...base.managers import BookmarksManager
from ...base.models.bookmark import Bookmark, ContentType
from ...base.utils.logger import logger
from ...base.utils.transport import transport_errors
from . import vod_ids
from .constants import VIDEO_BY_CANONICAL_QUERY, ZdfDefaults
from .models import bookmark_from_entry, parse_seamless_entries, parse_videos_by_ids

_PROVIDER = ZdfDefaults.PROVIDER_LABEL
_NAME = ZdfDefaults.PROVIDER_NAME
_SKIP = (KeyError, TypeError, AttributeError, ValueError)


class ZdfBookmarksManager(BookmarksManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._nodes: Dict[str, Dict[str, Any]] = {}      # uuid -> resolved video node
        self._uuids: Dict[str, str] = {}                 # canonical -> uuid
        self._durations: Dict[str, int] = {}             # uuid -> seconds
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    def _with_relogin(self, send):
        try:
            return send()
        except AuthError:
            self.auth.invalidate_user()
            return send()

    def _resolve(self, uuids: List[str]) -> None:
        """Fill the node cache for every uuid that is not known yet (chunked)."""
        todo = [u for u in uuids if u not in self._nodes]
        size = ZdfDefaults.VIDEOS_BY_IDS_CHUNK
        for i in range(0, len(todo), size):
            chunk = todo[i:i + size]
            resp = self.http_manager.post(
                self.config.url(ZdfDefaults.PATH_GRAPHQL),
                json=self.config.videos_by_ids_body(chunk),
                headers=self.auth.build_list_headers(),
                operation="api",
            )
            nodes = parse_videos_by_ids(resp.json())
            with self._lock:
                for uuid, node in nodes.items():
                    self._nodes[uuid] = node
                    self._uuids[node["canonical"]] = uuid

    def _uuid_for(self, canonical: str) -> str:
        with self._lock:
            known = self._uuids.get(canonical)
        if known:
            return known
        resp = self.http_manager.post(
            self.config.url(ZdfDefaults.PATH_GRAPHQL),
            json={
                "operationName": "VideoByCanonical",
                "query": VIDEO_BY_CANONICAL_QUERY,
                "variables": {"canonical": canonical},
            },
            headers=self.auth.build_headers(),
            operation="api",
        )
        video = ((resp.json() or {}).get("data") or {}).get("videoByCanonical") or {}
        if not video.get("id"):
            raise OperationFailedError(f"{_PROVIDER}: unknown video {canonical!r}")
        with self._lock:
            self._uuids[canonical] = video["id"]
        return video["id"]

    # ------------------------------------------------------------------
    def get_bookmarks(self, **kw: Any) -> List[Bookmark]:
        if not self.auth.has_user_credentials:
            return []
        with transport_errors("playback history", _PROVIDER):
            def send():
                return self.http_manager.get(
                    self.config.url(
                        ZdfDefaults.PATH_SEAMLESS, user_id=self.auth.get_user_id()
                    ),
                    params={"limit": ZdfDefaults.SEAMLESS_LIMIT, "includeNestedObjects": "false"},
                    headers=self.auth.build_user_headers(),
                    operation="api",
                )
            entries = [
                e for e in parse_seamless_entries(self._with_relogin(send).json())
                if e["position"] >= ZdfDefaults.MIN_BOOKMARK_SECONDS
            ]
            for e in entries:
                if e["duration"]:
                    self._durations[e["external_id"]] = e["duration"]
            try:
                self._resolve([e["external_id"] for e in entries])
            except Exception as exc:     # no titles is worse than no list, but not an error
                logger.warning(f"{_PROVIDER}: could not resolve history ids: {exc!r}")

        bookmarks: List[Bookmark] = []
        for entry in entries:
            node = self._nodes.get(entry["external_id"])
            if node is None:
                logger.debug(f"{_PROVIDER}: history entry {entry['external_id']} not resolvable, skipped")
                continue
            try:
                bookmarks.append(bookmark_from_entry(entry, node, _NAME))
            except _SKIP as exc:
                logger.warning(f"{_PROVIDER}: skipping history entry: {exc!r}")
        return bookmarks

    def update_bookmark(
        self,
        content_id: str,
        position_seconds: int,
        content_type: ContentType,
        duration_seconds: Optional[int] = None,
        title: Optional[str] = None,
        **kw: Any,
    ) -> Bookmark:
        if content_type != ContentType.VOD:
            raise OperationFailedError(f"{_PROVIDER}: only VOD has a history, got {content_type.value}")
        kind, canonical = vod_ids.parse(content_id)
        if kind != "video" or not canonical:
            raise OperationFailedError(f"{_PROVIDER}: not a video id: {content_id!r}")
        if not self.auth.has_user_credentials:
            raise OperationFailedError(f"{_PROVIDER}: bookmarks need a ZDF account")

        try:
            uuid = self._uuid_for(canonical)
            duration = duration_seconds or self._durations.get(uuid)
            if not duration:
                raise OperationFailedError(f"{_PROVIDER}: duration unknown for {canonical!r}")
            position = duration if position_seconds < 0 else min(position_seconds, duration)
            now = datetime.now(timezone.utc)
            body = {"entries": [{
                "externalId": uuid,
                "duration": int(duration),
                "eventDate": now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z",
                "currentPosition": int(position),
            }]}

            def send():
                return self.http_manager.patch(
                    self.config.url(
                        ZdfDefaults.PATH_PLAYBACK, user_id=self.auth.get_user_id()
                    ),
                    json=body,
                    headers=self.auth.build_user_headers(),
                    operation="api",
                )
            self._with_relogin(send)
        except OperationFailedError:
            raise
        except Exception as exc:
            raise OperationFailedError(f"{_PROVIDER}: saving position failed: {exc}") from exc

        self._durations[uuid] = int(duration)
        return Bookmark.create(
            provider=_NAME,
            content_id=content_id,
            content_type=ContentType.VOD,
            position_seconds=int(position),
            duration_seconds=int(duration),
            title=title,
        )

    def delete_bookmark(self, content_id: str, **kw: Any) -> None:
        raise OperationFailedError(f"{_PROVIDER}: removing a history entry is not implemented yet")
