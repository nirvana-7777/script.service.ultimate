# streaming_providers/providers/rtlplus/bookmarks_manager.py
"""
RTL+ resume positions ("Jetzt weiterschauen").

    GET  {layout_base}/frontspace/bookmarks/layout?blockPage=N&nbPages=1
    POST .../watched_contents_visibility   {"<program_id>": true}   -> 204 (remove)
    POST .../notify/view   {clipId, tc, tcRelative, ...}            -> 200 (save)

The list only carries a percentage, so the clip duration comes from the video
layout. Removing works per program, not per clip. "tc" is the position in
seconds, "tcRelative" the seconds played since the previous report.

Unrelated to RTL+ "bookmarks" in favorite_manager.py, which are favorites.
"""

import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from ...base.errors import (
    ItemNotFoundError,
    OperationFailedError,
)
from ...base.managers import BookmarksManager
from ...base.models.bookmark import Bookmark, ContentType
from ...base.utils.logger import logger

VISIBILITY_URL = (
    "https://heartbeat-v3.rtlde.bedrock.tech/v3/rtlde/m6group_web/watched_contents_visibility"
)
VIEW_URL = "https://heartbeat-v2.rtlde.bedrock.tech/v2/platforms/m6group_web/notify/view"
_SESSION_TIMEOUT = 600
_CONTINUE_WATCHING = "feature.recommended_videos_by_user"
_REMOVE_REFERENCE = "remove_from_continuous_watching"
_MAX_PAGES = 10


def _video_url(base: str, program_id, program_slug, clip_id: str, clip_slug) -> str:
    """Web player URL, e.g. .../lets-dance-p_10438/video/<slug>-c_126035"""
    number = clip_id.split("_", 1)[-1]
    return (
        f"{base.rstrip('/')}/{program_slug or 'programm'}-p_{program_id}"
        f"/video/{clip_slug or 'video'}-c_{number}"
    )


def _program_id(item_content: Dict) -> Optional[str]:
    """The id the remove call expects, preferably from the remove action itself."""
    for action in item_content.get("secondaryActions") or []:
        value = ((action or {}).get("target") or {}).get("value_app") or {}
        if value.get("reference") == _REMOVE_REFERENCE:
            program_id = (value.get("details") or {}).get("id")
            if program_id:
                return str(program_id)
    target = (item_content.get("action") or {}).get("target") or {}
    parent = (target.get("value_layout") or {}).get("parent") or {}
    return str(parent["id"]) if parent.get("id") else None


class RTLPlusBookmarksManager(BookmarksManager):
    def __init__(self, provider):
        self._provider = provider
        self._durations: Dict[str, int] = {}
        self._programs: Dict[str, str] = {}  # clip_id -> program_id
        self._urls: Dict[str, str] = {}  # clip_id -> web player URL
        self._sessions: Dict[str, Dict] = {}  # clip_id -> playback report state

    def reset_sessions(self) -> None:
        self._sessions.clear()

    # -- public API ---------------------------------------------------------

    def get_bookmarks(self, **kw: Any) -> List[Bookmark]:
        now = datetime.now()
        bookmarks: List[Bookmark] = []
        for index, item in enumerate(self._fetch_items()):
            clip_id = item["clip_id"]
            percent = item["percent"]
            if percent <= 0:  # "next episode" suggestion, not started
                continue
            duration = self._duration(clip_id)
            if not duration:
                logger.warning(f"RTL+ bookmarks: no duration for {clip_id}, skipping")
                continue
            # No timestamps upstream; keep the order of the list.
            updated = now - timedelta(seconds=index)
            bookmarks.append(Bookmark(
                bookmark_id=f"{self._provider.provider_name}:{clip_id}",
                provider=self._provider.provider_name,
                content_id=clip_id,
                content_type=ContentType.VOD,
                position_seconds=round(duration * percent / 100),
                duration_seconds=duration,
                last_updated=updated,
                created_at=updated,
                title=item["title"],
                series_title=item["title"],
                episode_name=item["subtitle"],
            ))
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
        number = content_id[len("clip_"):] if content_id.startswith("clip_") else ""
        if not number.isdigit():
            raise OperationFailedError(f"RTL+: expected a clip_<id> content_id, got '{content_id}'")
        uid = self._provider.authenticator.get_user_id_from_token()
        if not uid:
            raise OperationFailedError("RTL+ bookmarks require a user login")

        duration = duration_seconds or self._duration(content_id)
        position = position_seconds
        if position < 0:  # completed
            if not duration:
                raise OperationFailedError("RTL+: duration unknown, cannot mark as completed")
            position = duration

        now = time.monotonic()
        session = self._sessions.get(content_id)
        if not session or now - session["at"] > _SESSION_TIMEOUT:
            session = {"id": str(uuid.uuid4()), "sequence": 0, "position": None, "at": now}
        # Zero after a seek or on the first report, like the web player.
        played = 0
        if session["position"] is not None:
            delta = position - session["position"]
            if 0 < delta <= now - session["at"] + 10:
                played = delta

        body = {
            "platformCode": "m6group_web",
            "uid": str(uid),
            "uidType": "gigya",
            "clipId": int(number),
            "file": self._url_for(content_id),
            "tc": position,
            "tcRelative": played,
            "sequenceNumber": session["sequence"] + 1,
            "sessionId": session["id"],
        }
        headers = self._headers()
        headers["content-type"] = "application/json"
        try:
            response = self._provider.http_manager.post(
                VIEW_URL, headers=headers, json=body, operation="api"
            )
            response.raise_for_status()
        except Exception as exc:
            raise OperationFailedError(f"RTL+: saving position failed: {exc}") from exc

        session.update(sequence=session["sequence"] + 1, position=position, at=now)
        self._sessions[content_id] = session
        return Bookmark.create(
            provider=self._provider.provider_name,
            content_id=content_id,
            content_type=ContentType.VOD,
            position_seconds=position_seconds,
            duration_seconds=duration,
            title=title,
        )

    def delete_bookmark(self, content_id: str, **kw: Any) -> None:
        program_id = self._programs.get(content_id)
        if not program_id:
            self._fetch_items()
            program_id = self._programs.get(content_id)
        if not program_id:
            raise ItemNotFoundError(f"RTL+: '{content_id}' is not in continue watching")

        headers = self._headers()
        headers["content-type"] = "application/json"
        try:
            response = self._provider.http_manager.post(
                VISIBILITY_URL, headers=headers, json={program_id: True}, operation="api"
            )
            response.raise_for_status()
        except Exception as exc:
            raise OperationFailedError(f"RTL+: removing bookmark failed: {exc}") from exc

    # -- internals ----------------------------------------------------------

    def _headers(self) -> Dict[str, str]:
        oauth_token = self._provider.get_user_bearer_token()
        if not oauth_token:
            raise OperationFailedError("RTL+ bookmarks require a user login")
        bedrock_token = self._provider.authenticator.get_bedrock_token()
        if not bedrock_token:
            raise OperationFailedError("RTL+: no Bedrock token")
        config = self._provider.rtl_config
        return config.get_layout_headers(oauth_token, bedrock_token, config.base_website)

    def _fetch_items(self) -> List[Dict]:
        """Continue-watching entries, uncached because progress changes."""
        url = f"{self._provider.rtl_config.bedrock_layout_base}/frontspace/bookmarks/layout"
        items: Dict[str, Dict] = {}
        for page in range(1, _MAX_PAGES + 1):
            try:
                response = self._provider.http_manager.get(
                    url,
                    headers=self._headers(),
                    params={"blockPage": page, "nbPages": 1},
                    operation="api",
                )
                response.raise_for_status()
                layout = response.json()
            except Exception as exc:
                if page == 1:
                    raise OperationFailedError(f"RTL+: bookmark list failed: {exc}") from exc
                logger.warning(f"RTL+ bookmarks: page {page} failed: {exc}")
                break

            added = 0
            for entry in self._parse(layout):
                if entry["clip_id"] not in items:
                    items[entry["clip_id"]] = entry
                    added += 1
            if not added:
                break
        return list(items.values())

    def _parse(self, layout: Dict) -> List[Dict]:
        entries = []
        for block in layout.get("blocks") or []:
            tealium = ((block.get("analytics") or {}).get("tealium")) or {}
            if tealium.get("from") != _CONTINUE_WATCHING:
                continue
            for item in (block.get("content") or {}).get("items") or []:
                content = item.get("itemContent") or {}
                target = (content.get("action") or {}).get("target") or {}
                clip_id = (target.get("value_layout") or {}).get("id") or ""
                if not clip_id.startswith("clip_"):
                    continue
                program_id = _program_id(content)
                if program_id:
                    self._programs[clip_id] = program_id
                    value = target["value_layout"]
                    self._urls[clip_id] = _video_url(
                        self._provider.rtl_config.base_website, program_id,
                        (value.get("parent") or {}).get("seo"), clip_id, value.get("seo"),
                    )
                entries.append({
                    "clip_id": clip_id,
                    "percent": content.get("progress") or 0,
                    "title": content.get("title"),
                    "subtitle": content.get("highlight"),
                })
        return entries

    def _url_for(self, clip_id: str) -> str:
        if clip_id not in self._urls:
            layout = self._provider.fetch_layout("video", clip_id) or {}
            parent = layout.get("parent") or {}
            if not parent.get("id"):
                return self._provider.rtl_config.base_website
            self._urls[clip_id] = _video_url(
                self._provider.rtl_config.base_website, parent["id"],
                parent.get("seo"), clip_id, None,
            )
        return self._urls[clip_id]

    def _duration(self, clip_id: str) -> Optional[int]:
        if clip_id not in self._durations:
            try:
                layout = self._provider.fetch_layout("video", clip_id) or {}
                duration = int(((layout.get("seo") or {}).get("video") or {}).get("duration") or 0)
            except (TypeError, ValueError) as exc:
                logger.warning(f"RTL+ bookmarks: bad duration for {clip_id}: {exc}")
                return None
            if duration <= 0:
                return None
            self._durations[clip_id] = duration
        return self._durations[clip_id]
