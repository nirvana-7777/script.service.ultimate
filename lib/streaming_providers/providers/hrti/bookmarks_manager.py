# streaming_providers/providers/hrti/bookmarks_manager.py
"""
Bookmarks = HRTi watch positions of VOD titles. content_id: video_<video_id>.

Read and write go through user_content. A position is saved with create, type
"watched", offset and max_offset as HH:MM:SS. Entries with an epg_program_id
are TV positions; how they are saved was not captured, so they are left alone.
"""

import re
from typing import Any, Callable, Dict, List, Optional

from ...base.errors import ItemNotFoundError, OperationFailedError, ProviderError
from ...base.managers import BookmarksManager
from ...base.models.bookmark import Bookmark, ContentType
from ...base.utils.logger import logger
from .constants import HRTiDefaults

_LABEL = HRTiDefaults.PROVIDER_LABEL
_CONTENT_ID = re.compile(r"video_(\d+)")


def _seconds(value: Any) -> Optional[int]:
    parts = str(value or "").split(":")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    return int(parts[0]) * 3600 + int(parts[1]) * 60 + int(parts[2])


def _clock(seconds: int) -> str:
    return f"{seconds // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}"


def _is_vod_position(entry: Dict[str, Any]) -> bool:
    return entry.get("epg_program_id") is None and _seconds(entry.get("offset")) is not None


class HRTiBookmarksManager(BookmarksManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any,
                 titles: Callable[[List[str]], Dict[str, str]],
                 duration: Callable[[str], Optional[int]]):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._titles = titles
        self._duration = duration

    def get_bookmarks(self, **kw: Any) -> List[Bookmark]:
        latest: Dict[str, Dict[str, Any]] = {}
        entries = self.auth.user_content("get", "list")
        for entry in sorted(entries, key=lambda e: int(e["id"])):
            if _is_vod_position(entry):
                latest[str(entry["video_id"])] = entry
        try:
            titles = self._titles(list(latest))
        except ProviderError as exc:  # names are optional, positions are not
            logger.warning(f"{_LABEL}: bookmark titles unavailable: {exc}")
            titles = {}
        return [
            Bookmark.create(
                HRTiDefaults.PROVIDER_NAME, f"video_{video_id}", ContentType.VOD,
                position_seconds=_seconds(entry["offset"]),
                duration_seconds=_seconds(entry.get("max_offset")) or None,
                title=titles.get(video_id),
            )
            for video_id, entry in latest.items()
        ]

    def update_bookmark(self, content_id: str, position_seconds: int,
                        content_type: ContentType, duration_seconds: Optional[int] = None,
                        title: Optional[str] = None, **kw: Any) -> Bookmark:
        match = _CONTENT_ID.fullmatch(str(content_id))
        if not match:
            raise OperationFailedError(f"{_LABEL}: positions are saved for VOD titles only")
        duration_seconds = duration_seconds or self._duration(match[1])
        if not duration_seconds:
            raise OperationFailedError(f"{_LABEL}: a position needs the duration")
        duration = int(duration_seconds)
        position = int(position_seconds)
        # -1 = completed; HRTi has no flag for it, the end position says the same
        offset = duration if position < 0 else min(position, duration)
        self.auth.user_content("post", "create", json=[{
            "max_offset": _clock(duration), "offset": _clock(offset),
            "type": "watched", "video_id": int(match[1]),
        }])
        return Bookmark.create(HRTiDefaults.PROVIDER_NAME, content_id, ContentType.VOD,
                               position_seconds=position, duration_seconds=duration,
                               title=title)

    def delete_bookmark(self, content_id: str, **kw: Any) -> None:
        match = _CONTENT_ID.fullmatch(str(content_id))
        entry_ids = [
            str(e["id"]) for e in self.auth.user_content("get", "list")
            if match and str(e.get("video_id")) == match[1] and _is_vod_position(e)
        ]
        if not entry_ids:
            raise ItemNotFoundError(f"{_LABEL}: no bookmark for {content_id}")
        for entry_id in entry_ids:
            self.auth.user_content("delete", "delete",
                                   f"/format/json/response/true/id/{entry_id}")
