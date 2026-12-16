"""
Magenta2 bookmarks (resume positions) via the theplatform bookmark service.

    GET  {base}/bookmarks?percentComplete=0~100&schema=1.1&cid=...
    POST {base}/bookmark?cid=...   {subjectId, time, duration[, seriesId, seasonId]}  -> 204

time and duration are milliseconds. Auth is "Basic <persona token>".
Deletion has not been captured and is therefore unsupported.
"""

from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from ...base.errors import OperationFailedError, UnsupportedOperationError
from ...base.managers import BookmarksManager
from ...base.models.bookmark import Bookmark, ContentType
from ...base.utils.logger import logger
from .bookmark_ids import BookmarkIdIndex

DEFAULT_BOOKMARK_BASE_URL = "https://bookmark.api.eu.theplatform.com"


def _parse_timestamp(value: Optional[str]) -> datetime:
    """'2026-09-12T13:51:14.884+0000' -> naive local time, as Bookmark expects."""
    if not value:
        return datetime.now()
    if value.endswith("+0000"):
        value = value[:-5] + "+00:00"
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone().replace(tzinfo=None)
    return parsed


def _public_content_id(entry: Dict) -> str:
    """Match the ids used by VOD listings."""
    subject = entry["subjectId"]
    is_episode = subject.startswith("GN_EP") or bool(entry.get("seriesId"))
    return f"{'episode' if is_episode else 'movie'}:{subject}"


class Magenta2BookmarksManager(BookmarksManager):
    def __init__(
        self,
        http_manager,
        provider_name: str,
        provider_config=None,
        auth_headers_callback: Optional[Callable[[], Dict[str, str]]] = None,
        id_index: Optional[BookmarkIdIndex] = None,
    ):
        self._http = http_manager
        self._provider = provider_name
        self._provider_config = provider_config
        self._auth_headers_callback = auth_headers_callback
        self._ids = id_index or BookmarkIdIndex()

    # -- public API ---------------------------------------------------------

    def get_bookmarks(self, **kw: Any) -> List[Bookmark]:
        bookmarks = []
        for entry in self._fetch_entries():
            try:
                if entry.get("expired") or not entry.get("time"):
                    continue
                duration = int(entry.get("duration") or 0) // 1000
                bookmarks.append(Bookmark(
                    bookmark_id=f"{self._provider}:{_public_content_id(entry)}",
                    provider=self._provider,
                    content_id=_public_content_id(entry),
                    content_type=ContentType.VOD,
                    position_seconds=int(entry["time"]) // 1000,
                    duration_seconds=duration or None,
                    last_updated=_parse_timestamp(entry.get("updated")),
                    created_at=_parse_timestamp(entry.get("added")),
                ))
            except (KeyError, TypeError, ValueError) as exc:
                logger.warning(f"{self._provider}: skipping malformed bookmark: {exc}")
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
            raise OperationFailedError(f"Only VOD bookmarks are supported, got {content_type.value}")
        subject = self._ids.subject_id(content_id)
        if not subject:
            raise OperationFailedError(
                f"No Gracenote id known for '{content_id}'; use the listing id (movie:/episode:)"
            )

        context = self._ids.context(subject)
        duration_ms = duration_seconds * 1000 if duration_seconds else None
        if duration_ms is None or (subject.startswith(("GN_EP", "DMM_")) and len(context) < 2):
            existing = next(
                (e for e in self._fetch_entries() if e.get("subjectId") == subject), {}
            )
            duration_ms = duration_ms or existing.get("duration")
            for key in ("seriesId", "seasonId"):
                if existing.get(key):
                    context.setdefault(key, existing[key])
        if not duration_ms:
            raise OperationFailedError("duration_seconds is required for a new bookmark")

        # -1 means completed; the service only knows positions.
        time_ms = duration_ms if position_seconds < 0 else min(position_seconds * 1000, duration_ms)
        body = {"subjectId": subject, "duration": duration_ms, "time": time_ms, **context}

        url, headers = self._request_parts("bookmark")
        try:
            self._http.post(url, operation="api", json=body, headers=headers)
        except Exception as exc:
            raise OperationFailedError(f"Bookmark write failed: {exc}") from exc

        return Bookmark.create(
            provider=self._provider,
            content_id=content_id,
            content_type=ContentType.VOD,
            position_seconds=position_seconds,
            duration_seconds=duration_ms // 1000,
            title=title,
        )

    def delete_bookmark(self, content_id: str, **kw: Any) -> None:
        raise UnsupportedOperationError("Magenta2: removing bookmarks is not implemented yet")

    # -- internals ----------------------------------------------------------

    def _base_url(self) -> str:
        manifest = getattr(self._provider_config, "manifest", None)
        mpx = getattr(manifest, "mpx", None)
        base = (getattr(mpx, "bookmark_base_url", None) or DEFAULT_BOOKMARK_BASE_URL).rstrip("/")
        for suffix in ("/bookmarks", "/bookmark"):
            if base.endswith(suffix):
                return base[:-len(suffix)]
        return base

    def _request_parts(self, path: str):
        if self._auth_headers_callback is None:
            raise OperationFailedError("Magenta2 bookmarks require authentication")
        headers = dict(self._auth_headers_callback())
        cid = headers.pop("CID", "")
        url = f"{self._base_url()}/{path}?cid={cid}"
        return url, headers

    def _fetch_entries(self) -> List[Dict]:
        url, headers = self._request_parts("bookmarks")
        try:
            response = self._http.get(
                url,
                operation="api",
                params={"percentComplete": "0~100", "schema": "1.1"},
                headers=headers,
            )
            data = response.json()
        except Exception as exc:
            raise OperationFailedError(f"Bookmark list failed: {exc}") from exc
        if not isinstance(data, list):
            raise OperationFailedError("Bookmark list: unexpected response format")
        return data
