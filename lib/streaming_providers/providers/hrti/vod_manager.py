# streaming_providers/providers/hrti/vod_manager.py
"""
VOD: categories -> rows -> series -> seasons -> episodes.

content_id grammar
    category_<category_id>
    row_<category_id>_<offset_y>_<listing_id>
    series_<video_id>
    season_<video_id>_<listing_id>
    video_<video_id>              playable

The catalogue is public (no tokens). Playback needs the login and uses
video/get_streaming_url; the manifest URL in the catalogue is only a template.
"""

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from ...base.errors import (
    ProviderError,
    RateLimitError,
    ServerError,
    SessionExpiredError,
)
from ...base.managers import VodManager
from ...base.models import DRMConfig
from ...base.models.vod import VodCategory, VodItem
from ...base.utils.logger import logger
from ...base.vod import VodPage
from .constants import HRTiDefaults
from .drm import build_widevine_config
from .errors import safe_errors
from .metadata import images, item_fields, to_int

_LABEL = HRTiDefaults.PROVIDER_LABEL
_CATEGORY = re.compile(r"category_(\d+)")
_ROW = re.compile(r"row_(\d+)_(\d+)_(\d+)")
_SERIES = re.compile(r"series_(\d+)")
_SEASON = re.compile(r"season_(\d+)_(\d+)")
_VIDEO = re.compile(r"video_(\d+)")
_SEARCH_CURSOR = re.compile(r"(\d+):(\d+)")
# one request per type, in this order; "linear" hits are channels, not VOD
_SEARCH_TYPES = ("serie", "vod", "episode")
_SEARCH_OPTIONS = (
    "legacy_search/false/exact_match/true/kids_mode/false/advanced_search/true"
    "/epg_program_sort_catchup/true/split_content/true"
)
_NUMBERS = re.compile(r"\|\s*S(\d+)\s*E(\d+)")


def _videos(data: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    found = (data.get("video") or []) + (data.get("videos") or [])
    return {str(v["id"]): v for v in found if isinstance(v, dict) and v.get("id")}


def _count(listing: Dict[str, Any]) -> Optional[int]:
    return sum(len(a.get("list") or []) for a in listing.get("alternatives") or []) or None


class HRTiVodManager(VodManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any,
                 clock=time.time):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._clock = clock
        self._details: Dict[str, Any] = {}       # id -> (loaded_at, video)
        self._streams: Dict[str, Any] = {}       # id -> (loaded_at, answer)
        self._generation = 0                     # bumped by login/logout
        self._lock = threading.Lock()            # dicts only, never over HTTP
        # one request per title for manifest + DRM; a fixed set stays bounded
        self._stream_locks = [threading.Lock() for _ in range(16)]

    def clear_cache(self) -> None:
        """Forget stream answers (they carry the account's token)."""
        with self._lock:
            self._generation += 1
            self._streams.clear()

    def handles_content_id(self, content_id: str) -> bool:
        return any(p.fullmatch(str(content_id)) for p in (_CATEGORY, _ROW, _SERIES, _SEASON, _VIDEO))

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

    def _rows(self, category_id: str, offset_y: int) -> Dict[str, Any]:
        return self._catalogue(
            f"category_id/{category_id}"
            f"/limit/{HRTiDefaults.VOD_ROW_LIMIT}/offset/0"
            f"/limit_y/{HRTiDefaults.VOD_ROWS_PER_PAGE}/offset_y/{offset_y}"
        )

    def _detail(self, video_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            loaded_at, video = self._details.get(video_id, (0.0, None))
        if video and self._clock() - loaded_at < HRTiDefaults.DETAIL_CACHE_TTL:
            return video
        data = self._catalogue(f"video_id/{video_id}/include_listings/none")
        video = _videos(data).get(video_id)
        if video:
            with self._lock:
                self._details.pop(video_id, None)    # re-insert as newest
                self._details[video_id] = (self._clock(), video)
                while len(self._details) > HRTiDefaults.DETAIL_CACHE_SIZE:
                    del self._details[next(iter(self._details))]
        return video

    def _collect(self, ids: List[str], known: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Videos in the order of ids. Single failures are left out; a rate
        limit, or nothing but failures, is an error."""
        errors: List[ProviderError] = []

        def fetch(video_id: str) -> Optional[Dict[str, Any]]:
            try:
                return known.get(video_id) or self._detail(video_id)
            except RateLimitError:
                raise
            except ProviderError as exc:
                logger.warning(f"{_LABEL}: title {video_id} left out: {exc}")
                errors.append(exc)
                return None

        with ThreadPoolExecutor(max_workers=HRTiDefaults.DETAIL_WORKERS) as pool:
            videos = [v for v in pool.map(fetch, ids) if v]
        if errors and not videos:
            raise errors[0]
        return videos

    def titles(self, video_ids: List[str]) -> Dict[str, str]:
        """video id -> name, from the public catalogue."""
        return {
            str(v["id"]): (v.get("title") or {}).get("title_long")
            for v in self._collect(video_ids, {})
        }

    def duration(self, video_id: str) -> Optional[int]:
        video = self._detail(video_id)
        return item_fields(video)["duration_seconds"] if video else None

    def _entry(self, video: Dict[str, Any]):
        video_id = str(video["id"])
        title = video.get("title") or {}
        name = title.get("title_long") or title.get("default_language_title")
        text = title.get("summary_long") or title.get("summary_short") or None
        if video.get("series") is True:
            return VodCategory(name=name, content_id=f"series_{video_id}",
                               provider=HRTiDefaults.PROVIDER_NAME, description=text,
                               images=images(video))
        # "0" means "not set" (series and single titles carry it)
        season = to_int(video.get("season_number")) or None
        episode = to_int(video.get("episode_number")) or None
        match = _NUMBERS.search(name or "")
        if match:
            season = season or int(match[1])
            episode = episode or int(match[2])
        fields = item_fields(video)
        if season is None and episode is None:
            return VodItem.create_movie(name, f"video_{video_id}",
                                        HRTiDefaults.PROVIDER_NAME, **fields)
        return VodItem.create_episode(
            name, f"video_{video_id}", HRTiDefaults.PROVIDER_NAME, season, episode,
            series_id=f"series_{video['serie_id']}" if video.get("serie_id") else None,
            series_title=name.split("|")[0].strip() if match else None,
            **fields,
        )

    def get_vod_category(self, content_id: str = "", cursor: Optional[str] = None,
                         page_size: int = 24, **kw: Any) -> VodPage:
        offset = to_int(cursor) or 0
        if not content_id:
            return VodPage(entries=[
                VodCategory(name=name, content_id=f"category_{category_id}",
                            provider=HRTiDefaults.PROVIDER_NAME)
                for category_id, name in HRTiDefaults.VOD_CATEGORIES
            ])

        match = _CATEGORY.fullmatch(content_id)
        if match:
            listings = self._rows(match[1], offset).get("video_listings") or []
            size = HRTiDefaults.VOD_ROWS_PER_PAGE
            return VodPage(
                entries=[
                    VodCategory(name=r.get("name"),
                                content_id=f"row_{match[1]}_{offset}_{r['id']}",
                                provider=HRTiDefaults.PROVIDER_NAME,
                                logo_url=r.get("thumbnail_url") or None,
                                child_count=_count(r))
                    for r in listings if r.get("id")
                ],
                next_cursor=str(offset + size) if len(listings) >= size else None,
            )

        match = _ROW.fullmatch(content_id)
        if match:
            data = self._rows(match[1], int(match[2]))
            row = next((r for r in data.get("video_listings") or []
                        if str(r.get("id")) == match[3]), None)
            if row is None:
                return VodPage()
            ids = [str(i) for a in row.get("alternatives") or [] for i in a.get("list") or []]
            known = _videos(data)
            videos = self._collect(ids[offset:offset + page_size], known)
            return VodPage(
                entries=[self._entry(v) for v in videos],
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
                            provider=HRTiDefaults.PROVIDER_NAME,
                            logo_url=s.get("thumbnail_url") or None, child_count=_count(s))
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

    # -- search ----------------------------------------------------------
    def _search_type(self, content_type: str, term: str, offset: int, limit: int):
        """(videos in relevance order, ids consumed, total hits) of one type."""
        data = self._catalogue(
            f"limit/{limit}/offset/{offset}/{_SEARCH_OPTIONS}"
            f"/content_types/{content_type}/all/{term}"
        )
        known = _videos(data)
        ids = [
            str(i)
            for row in data.get("video_listings") or []
            for a in row.get("alternatives") or []
            for i in a.get("list") or []
        ] or list(known)
        videos = [known[i] for i in ids if i in known]
        if content_type == "serie":
            videos = [{**v, "series": True} for v in videos]
        return videos, len(ids), to_int(data.get("total_results")) or 0

    def search_vod(self, query: str, cursor: Optional[str] = None,
                   page_size: int = 24, **kw: Any) -> VodPage:
        """Series, then videos, then episodes. Cursor: "<type index>:<offset>"."""
        # the term is a path segment; an encoded slash is not safe there either
        term = quote(" ".join(str(query).replace("/", " ").split()), safe="")
        if not term:
            return VodPage()
        match = _SEARCH_CURSOR.fullmatch(cursor or "")
        index, offset = (int(match[1]), int(match[2])) if match else (0, 0)
        page_size = max(1, page_size)

        entries: List[Any] = []
        while index < len(_SEARCH_TYPES) and len(entries) < page_size:
            videos, count, total = self._search_type(
                _SEARCH_TYPES[index], term, offset, page_size - len(entries)
            )
            entries.extend(self._entry(v) for v in videos)
            offset += count
            if not count or offset >= total:
                index, offset = index + 1, 0

        more = index < len(_SEARCH_TYPES)
        return VodPage(entries=entries, next_cursor=f"{index}:{offset}" if more else None)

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

    def _cached_stream(self, video_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            loaded_at, data = self._streams.get(video_id, (0.0, None))
        fresh = self._clock() - loaded_at < HRTiDefaults.CHANNEL_CACHE_TTL
        return data if fresh else None

    def _stream(self, content_id: str) -> Optional[Dict[str, Any]]:
        match = _VIDEO.fullmatch(str(content_id))
        if not match:
            return None
        video_id = match[1]
        with self._stream_locks[int(video_id) % len(self._stream_locks)]:
            data = self._cached_stream(video_id)
            if data:
                return data
            with self._lock:
                generation = self._generation
            data = (self._request_stream(video_id, False)
                    or self._request_stream(video_id, True))
            if data is None:
                raise SessionExpiredError(
                    f"{_LABEL}: the server refused the session. Log in again."
                )
            with self._lock:
                if generation == self._generation:   # no logout meanwhile
                    now = self._clock()
                    self._streams = {
                        k: v for k, v in self._streams.items()
                        if now - v[0] < HRTiDefaults.CHANNEL_CACHE_TTL
                    }
                    self._streams[video_id] = (now, data)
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
