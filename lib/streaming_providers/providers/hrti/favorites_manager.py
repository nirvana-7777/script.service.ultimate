# streaming_providers/providers/hrti/favorites_manager.py
"""
Favorites = the HRTi video watchlist ("Watch later", listing 356).

content_id: series_<video_id> | video_<video_id>, as in the VOD manager.

Read: the personal listing on the website host. It needs the profile id only,
no session and no token.
Write: user_content/create and user_content/delete on the API host. Delete
takes the id of the list entry, not the video id. Both answer with all entries
of the user (watchlist and watch positions, no type field).
"""

import re
from typing import Any, Dict, List, Optional

from ...base.errors import (
    ItemNotFoundError,
    OperationFailedError,
    RateLimitError,
    ServerError,
    SessionExpiredError,
)
from ...base.managers import FavoritesManager
from ...base.models.favorite import Favorite, FavoriteType
from .constants import HRTiDefaults
from .errors import safe_errors
from .metadata import images

_LABEL = HRTiDefaults.PROVIDER_LABEL
_CONTENT_ID = re.compile(r"(?:series|video)_(\d+)")


class HRTiFavoritesManager(FavoritesManager):
    def _json(self, method: str, url: str, **kw: Any) -> Any:
        """The decoded answer, or None when the server refused the session."""
        with safe_errors("watchlist"):
            resp = getattr(self.http_manager, method)(
                url, operation="api", raise_for_status=False, **kw
            )
            if resp.status_code == 429:
                raise RateLimitError(f"{_LABEL}: watchlist rate limited")
            if resp.status_code in (401, 403, 406):
                return None
            if resp.status_code >= 400:
                raise ServerError(f"{_LABEL}: watchlist HTTP {resp.status_code}")
            return resp.json()

    def _listing(self) -> Dict[str, Any]:
        self.auth.get_access_token()  # raises AuthError when logged out
        profile_id = self.auth.profile_id
        if not profile_id:
            raise OperationFailedError(f"{_LABEL}: the profile id is unknown")
        url = HRTiDefaults.PERSONAL_LISTING_URL.format(
            listing_id=HRTiDefaults.WATCHLIST_LISTING_ID, profile_id=profile_id
        )
        data = self._json("get", url, headers=HRTiDefaults.api_headers())
        if not isinstance(data, dict) or not data.get("video_listings"):
            raise ServerError(f"{_LABEL}: unexpected watchlist answer")
        return data

    def _listed_ids(self, data: Dict[str, Any]) -> List[str]:
        return [
            str(i)
            for row in data["video_listings"]
            for a in row.get("alternatives") or []
            for i in a.get("list") or []
        ]

    def _favorite(self, video_id: str, video: Dict[str, Any]) -> Favorite:
        title = video.get("title") or {}
        pictures = images(video) if video else None
        kind = "series" if video.get("series") is True else "video"
        return Favorite.create(
            HRTiDefaults.PROVIDER_NAME,
            f"{kind}_{video_id}",
            FavoriteType.PROGRAM,
            title=title.get("title_long") or title.get("default_language_title"),
            thumbnail_url=(pictures.thumb or pictures.poster) if pictures else None,
        )

    def get_favorites(self, **kw: Any) -> List[Favorite]:
        data = self._listing()
        videos = {str(v["id"]): v for v in data.get("videos") or [] if v.get("id")}
        return [self._favorite(i, videos.get(i) or {}) for i in self._listed_ids(data)]

    # -- writes ----------------------------------------------------------
    def _write(self, method: str, action: str, suffix: str = "", **kw: Any) -> List[Dict]:
        for force in (False, True):
            session_id = self.auth.session_id(force=force)
            url = (
                f"{HRTiDefaults.API_URL}/user_content/{action}/session_id/{session_id}"
                f"/access_token/{self.auth.get_access_token()}/format/json{suffix}"
            )
            data = self._json(method, url, headers=self.auth.build_headers(), **kw)
            if data is None:
                continue
            if not isinstance(data, list):
                raise OperationFailedError(f"{_LABEL}: watchlist {action} rejected")
            return data
        raise SessionExpiredError(f"{_LABEL}: the server refused the session. Log in again.")

    def _create(self, video_id: str) -> List[Dict]:
        """All user entries after adding video_id to the watchlist."""
        return self._write(
            "post", "create", json={"type": "watchlist", "video_id": int(video_id)}
        )

    @staticmethod
    def _video_id(content_id: str) -> Optional[str]:
        match = _CONTENT_ID.fullmatch(str(content_id))
        return match[1] if match else None

    def add_favorite(self, content_id: str, favorite_type: FavoriteType = FavoriteType.PROGRAM,
                     title: Optional[str] = None, **kw: Any) -> Favorite:
        video_id = self._video_id(content_id)
        if not video_id:
            raise OperationFailedError(f"{_LABEL}: only VOD titles and series can be saved")
        if video_id not in self._listed_ids(self._listing()):
            self._create(video_id)
        return Favorite.create(HRTiDefaults.PROVIDER_NAME, content_id,
                               FavoriteType.PROGRAM, title=title)

    def remove_favorite(self, content_id: str, **kw: Any) -> None:
        video_id = self._video_id(content_id)
        if not video_id or video_id not in self._listed_ids(self._listing()):
            raise ItemNotFoundError(f"{_LABEL}: not on the watchlist")
        # The listing has no entry ids. create answers with them.
        entry_ids = [
            str(e["id"]) for e in self._create(video_id)
            if e.get("id") and str(e.get("video_id")) == video_id
            # watch positions share the list and must survive
            and e.get("offset") is None and e.get("epg_program_id") is None
        ]
        if not entry_ids:
            raise OperationFailedError(f"{_LABEL}: watchlist entry not found")
        for entry_id in entry_ids:
            self._write("delete", "delete", f"/response/true/id/{entry_id}")
