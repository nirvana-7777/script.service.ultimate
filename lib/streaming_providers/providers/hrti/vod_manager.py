# streaming_providers/providers/hrti/vod_manager.py
"""
VOD: rows of one catalogue category -> series -> seasons -> episodes.

content_id grammar
    row_<offset_y>_<listing_id>
    series_<video_id>
    season_<video_id>_<listing_id>
    video_<video_id>              playable

The catalogue is public (no tokens). Playback needs the login and uses
video/get_streaming_url; the manifest URL in the catalogue is only a template.
"""

import re
import threading
import time
from typing import Any, Dict, List, Optional

from ...base.errors import RateLimitError, ServerError, SessionExpiredError
from ...base.managers import VodManager
from ...base.models import DRMConfig
from ...base.models.vod import VodCategory, VodItem
from ...base.vod import VodPage
from .constants import HRTiDefaults
from .drm import build_widevine_config
from .errors import safe_errors

_LABEL = HRTiDefaults.PROVIDER_LABEL
_ROW = re.compile(r"row_(\d+)_(\d+)")
_SERIES = re.compile(r"series_(\d+)")
_SEASON = re.compile(r"season_(\d+)_(\d+)")
_VIDEO = re.compile(r"video_(\d+)")
_NUMBERS = re.compile(r"\|\s*S(\d+)\s*E(\d+)")


def _int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _videos(data: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    found = (data.get("video") or []) + (data.get("videos") or [])
    return {str(v["id"]): v for v in found if isinstance(v, dict) and v.get("id")}


class HRTiVodManager(VodManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any,
                 clock=time.time):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._clock = clock
        self._details: Dict[str, Dict[str, Any]] = {}
        self._streams: Dict[str, Any] = {}
        self._lock = threading.RLock()

    def handles_content_id(self, content_id: str) -> bool:
        return any(p.fullmatch(str(content_id)) for p in (_ROW, _SERIES, _SEASON, _VIDEO))

    # -- catalogue -------------------------------------------------------
    def _catalogue(self, path: str) -> Dict[str, Any]:
        with safe_errors("catalogue"):
            resp = self.http_manager.get(
                f"{HRTiDefaults.CATALOGUE_URL}/{path}",
                headers=HRTiDefaults.api_headers(),
                operation="api",
                raise_for_status=False,
            )
            if resp.status_code == 429:
                raise RateLimitError(f"{_LABEL}: catalogue rate limited")
            if resp.status_code >= 400:
                raise ServerError(f"{_LABEL}: catalogue HTTP {resp.status_code}")
            data = resp.json()
        if not isinstance(data, dict):
            raise ServerError(f"{_LABEL}: unexpected catalogue answer")
        return data

    def _rows(self, offset_y: int) -> Dict[str, Any]:
        return self._catalogue(
            f"category_id/{HRTiDefaults.VOD_CATEGORY_ID}"
            f"/limit/{HRTiDefaults.VOD_ROW_LIMIT}/offset/0"
            f"/limit_y/{HRTiDefaults.VOD_ROWS_PER_PAGE}/offset_y/{offset_y}"
        )

    def _detail(self, video_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            if video_id not in self._details:
                data = self._catalogue(f"video_id/{video_id}/include_listings/none")
                video = _videos(data).get(video_id)
                if video is None:
                    return None
                self._details[video_id] = video
            return self._details[video_id]

    def _entry(self, video: Dict[str, Any]):
        video_id = str(video["id"])
        title = video.get("title") or {}
        name = title.get("title_long") or title.get("default_language_title")
        text = title.get("summary_long") or title.get("summary_short") or None
        if video.get("series") is True:
            return VodCategory(name=name, content_id=f"series_{video_id}",
                               provider=HRTiDefaults.PROVIDER_NAME, description=text)
        props = video.get("properties") or {}
        movie = ((video.get("video_assets") or {}).get("movie") or [{}])[0]
        hours = str(props.get("display_run_time") or "").split(":")
        seconds = _int(movie.get("duration"))
        if not seconds and len(hours) == 3 and all(p.isdigit() for p in hours):
            seconds = int(hours[0]) * 3600 + int(hours[1]) * 60 + int(hours[2])
        genres = [g["name"] for g in props.get("genres") or [] if g.get("name")]
        kwargs = dict(
            description=text,
            duration_seconds=seconds or None,
            release_year=_int(props.get("year")),
            genre=genres[0] if genres else None,
            genres=genres or None,
            rating=(video.get("parental_control") or {}).get("rating"),
        )
        season, episode = _int(video.get("season_number")), _int(video.get("episode_number"))
        match = _NUMBERS.search(name or "")
        if match:
            season = season if season is not None else int(match[1])
            episode = episode if episode is not None else int(match[2])
        if season is None and episode is None:
            return VodItem.create_movie(name, f"video_{video_id}",
                                        HRTiDefaults.PROVIDER_NAME, **kwargs)
        return VodItem.create_episode(
            name, f"video_{video_id}", HRTiDefaults.PROVIDER_NAME, season, episode,
            series_id=f"series_{video['serie_id']}" if video.get("serie_id") else None,
            **kwargs,
        )

    def get_vod_category(self, content_id: str = "", cursor: Optional[str] = None,
                         page_size: int = 24, **kw: Any) -> VodPage:
        offset = _int(cursor) or 0
        if not content_id:
            listings = self._rows(offset).get("video_listings") or []
            size = HRTiDefaults.VOD_ROWS_PER_PAGE
            return VodPage(
                entries=[
                    VodCategory(name=r.get("name"), content_id=f"row_{offset}_{r['id']}",
                                provider=HRTiDefaults.PROVIDER_NAME,
                                logo_url=r.get("thumbnail_url") or None)
                    for r in listings if r.get("id")
                ],
                next_cursor=str(offset + size) if len(listings) >= size else None,
            )

        match = _ROW.fullmatch(content_id)
        if match:
            data = self._rows(int(match[1]))
            row = next((r for r in data.get("video_listings") or []
                        if str(r.get("id")) == match[2]), None)
            if row is None:
                return VodPage()
            ids = [str(i) for a in row.get("alternatives") or [] for i in a.get("list") or []]
            known = _videos(data)
            videos = (known.get(i) or self._detail(i) for i in ids[offset:offset + page_size])
            return VodPage(
                entries=[self._entry(v) for v in videos if v],
                next_cursor=str(offset + page_size) if offset + page_size < len(ids) else None,
                total=len(ids),
            )

        match = _SERIES.fullmatch(content_id)
        if match:
            data = self._catalogue(
                f"video_id/{match[1]}/include_listings/seasons/listing_id/-1/content/false"
            )
            return VodPage(entries=[
                VodCategory(name=s.get("name"), content_id=f"season_{match[1]}_{s['id']}",
                            provider=HRTiDefaults.PROVIDER_NAME)
                for s in data.get("video_listings") or [] if s.get("id")
            ])

        match = _SEASON.fullmatch(content_id)
        if match:
            data = self._catalogue(
                f"video_id/{match[1]}/include_listings/seasons/listing_id/-1"
                f"/season_id/{match[2]}/limit/{page_size}/offset/{offset}"
            )
            videos = data.get("videos") or []
            return VodPage(
                entries=[self._entry(v) for v in videos if v.get("id")],
                next_cursor=str(offset + page_size) if len(videos) >= page_size else None,
            )
        return VodPage()

    # -- playback --------------------------------------------------------
    def _request_stream(self, video_id: str, force_session: bool) -> Optional[Dict[str, Any]]:
        """The streaming answer, or None when the server refused the session."""
        if not self.auth.is_logged_in:
            self.auth.get_access_token()          # raises AuthError, no network
        session_id = self.auth.session_id(force=force_session)
        url = (
            f"{HRTiDefaults.API_URL}/video/get_streaming_url/session_id/{session_id}"
            f"/access_token/{self.auth.get_access_token()}/format/json"
            f"/video_id/{video_id}/asset_type/Movie/format/json"
        )
        with safe_errors("streaming URL"):
            resp = self.http_manager.get(url, headers=self.auth.build_headers(),
                                         operation="api", raise_for_status=False)
            if resp.status_code == 429:
                raise RateLimitError(f"{_LABEL}: streaming URL rate limited")
            if resp.status_code in (401, 403, 406):
                return None
            if resp.status_code >= 400:
                raise ServerError(f"{_LABEL}: streaming URL HTTP {resp.status_code}")
            data = resp.json()
        if not isinstance(data, dict) or not data.get("url"):
            raise ServerError(f"{_LABEL}: no stream for this title")
        return data

    def _stream(self, content_id: str) -> Optional[Dict[str, Any]]:
        match = _VIDEO.fullmatch(str(content_id))
        if not match:
            return None
        with self._lock:
            loaded_at, data = self._streams.get(match[1], (0.0, None))
            if data and self._clock() - loaded_at < HRTiDefaults.CHANNEL_CACHE_TTL:
                return data
            data = self._request_stream(match[1], False) or self._request_stream(match[1], True)
            if data is None:
                raise SessionExpiredError(
                    f"{_LABEL}: the server refused the session. Log in again."
                )
            self._streams[match[1]] = (self._clock(), data)
            return data

    def get_vod_manifest(self, content_id: str, **kw: Any) -> Optional[str]:
        data = self._stream(content_id)
        return data["url"] if data else None

    def get_vod_manifest_headers(self, content_id: str, **kw: Any) -> Dict[str, str]:
        return HRTiDefaults.stream_headers()  # never the API headers

    def get_vod_drm(self, content_id: str, **kw: Any) -> List[DRMConfig]:
        drm = (self._stream(content_id) or {}).get("drm") or {}
        if not drm.get("protected"):
            return []
        license_url = drm.get("widevine_la_url")
        if not license_url:
            raise ServerError(f"{_LABEL}: protected title without a Widevine URL")
        return [build_widevine_config(license_url)]
