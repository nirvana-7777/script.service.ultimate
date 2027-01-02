# streaming_providers/providers/prime/vod_manager.py
"""
Lazy VOD browse (no full crawl) and playback for every Prime title id,
including live events.

Node ids: "movies", "tvshows", "cat_<ref>", "series_<gti>", "season_<gti>".
Anything else is a playable title id. Only the last path segment counts.
"""

import time
from typing import Any, Dict, List, Optional, Tuple

from ...base.errors import BadRequestError
from ...base.managers import VodManager
from ...base.models import DRMConfig
from ...base.models.vod import VodCategory, VodItem
from ...base.utils.logger import logger
from ...base.vod import VodPage
from . import catalog
from .constants import PrimeDefaults
from .drm import build_widevine

_NAME = PrimeDefaults.PROVIDER_NAME


class PrimeVodManager(VodManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any,
                 api: Any, manifest_cache: Dict):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._api = api
        self._manifest_cache = manifest_cache

    def handles_content_id(self, content_id: str) -> bool:
        return catalog.is_playable_id(content_id)

    # -- browse ------------------------------------------------------------
    def get_vod_category(self, content_id: str = "", cursor: Optional[str] = None,
                         page_size: int = 24, **kw: Any) -> VodPage:
        node = (content_id or "").rstrip("/").split("/")[-1]
        if not node:
            return VodPage(entries=[
                VodCategory(name="Filme", content_id=catalog.MOVIES_ID, provider=_NAME),
                VodCategory(name="Serien", content_id=catalog.SERIES_ID, provider=_NAME),
            ])
        if node in (catalog.MOVIES_ID, catalog.SERIES_ID):
            page = "movie" if node == catalog.MOVIES_ID else "tv"
            return self._listing((page, "home", ""), cursor, with_categories=True)
        if node.startswith(catalog.CATEGORY_PREFIX):
            ref = catalog.decode_ref(node[len(catalog.CATEGORY_PREFIX):])
            if ref is None:
                raise BadRequestError("prime: malformed category id")
            return self._listing(ref, cursor)
        if node.startswith(catalog.SHOW_PREFIX):
            return self._show(node[len(catalog.SHOW_PREFIX):])
        if node.startswith(catalog.SEASON_PREFIX):
            title = node[len(catalog.SEASON_PREFIX):]
            return self._episodes(title, self._api.detail(title))
        if catalog.is_playable_id(node):
            return self._single(node)
        raise BadRequestError(f"prime: unknown node {node!r}")

    def _listing(self, ref: catalog.PageRef, cursor: Optional[str],
                 with_categories: bool = False) -> VodPage:
        if cursor:
            decoded = catalog.decode_ref(cursor)
            if decoded is None:
                raise BadRequestError("prime: malformed cursor")
            ref, with_categories = decoded, False
        page_type, page_id, token = ref
        resource = self._api.landing(page_type, page_id, token or None)

        entries: List[Any] = []
        if with_categories:
            entries += [
                VodCategory(name=label, provider=_NAME,
                            content_id=catalog.CATEGORY_PREFIX + catalog.encode_ref(cat_ref))
                for label, cat_ref in catalog.categories(resource)
            ]
        seen = set()
        for model in catalog.models(resource):
            title = catalog.title_id(model)
            if not title or title in seen or not catalog.included(model):
                continue
            seen.add(title)
            entry = self._card(title, model)
            if entry is not None:
                entries.append(entry)

        following = catalog.next_page(resource)
        next_cursor = None
        if following and following[2] != token:
            following = (following[0] or page_type, following[1] or page_id, following[2])
            next_cursor = catalog.encode_ref(following)
        return VodPage(entries=entries, next_cursor=next_cursor)

    def _card(self, title: str, model: Dict[str, Any]) -> Optional[Any]:
        try:
            name = model.get("title") or ""
            if catalog.kind(model) == "MOVIE":
                return VodItem.create_movie(
                    name, title, _NAME,
                    description=catalog.description(model),
                    images=catalog.images(model),
                    release_year=catalog.year(model.get("releaseYear")),
                )
            if catalog.kind(model) in catalog.SHOW_TYPES:
                return VodCategory(
                    name=name, content_id=catalog.SHOW_PREFIX + title, provider=_NAME,
                    images=catalog.images(model), description=catalog.description(model),
                )
        except (ValueError, TypeError, AttributeError) as exc:
            logger.warning(f"prime: skipping malformed title: {exc!r}")
        return None

    def _show(self, title: str) -> VodPage:
        resource = self._api.detail(title)
        found = catalog.seasons(resource)
        if len(found) <= 1:
            season = found[0]["titleId"] if found else title
            if season != title:
                resource = self._api.detail(season)
            return self._episodes(season, resource)
        entries = []
        for season in sorted(found, key=lambda s: int(s.get("seasonNumber") or 0)):
            number = int(season.get("seasonNumber") or 0)
            entries.append(VodCategory(
                name=season.get("title") or f"Staffel {number}", provider=_NAME,
                content_id=catalog.SEASON_PREFIX + season["titleId"],
            ))
        return VodPage(entries=entries, total=len(entries))

    def _episodes(self, season_id: str, resource: Dict[str, Any]) -> VodPage:
        meta = catalog.header(resource)
        number = next((int(s.get("seasonNumber") or 0) for s in catalog.seasons(resource)
                       if s.get("titleId") == season_id), None)
        entries: List[VodItem] = []
        for raw in (resource.get("related") or {}).get("episodes") or []:
            try:
                data = raw.get("metadata") or {}
                episode_id = data.get("titleId") or raw.get("titleId")
                episode = int(raw.get("episodeNumber") or 0)
                if not episode_id or episode < 1:       # trailers / bonus entries
                    continue
                entries.append(VodItem.create_episode(
                    data.get("title"), episode_id, _NAME, number, episode,
                    description=catalog.description(data),
                    images=catalog.images(data),
                    duration_seconds=int(data.get("runtimeSeconds") or 0) or None,
                    release_year=catalog.year(data.get("releaseDate")),
                    series_title=meta.get("title"),
                ))
            except (ValueError, TypeError, AttributeError) as exc:
                logger.warning(f"prime: skipping malformed episode: {exc!r}")
        entries.sort(key=lambda e: e.episode_number)
        return VodPage(entries=entries, total=len(entries))

    def _single(self, title: str) -> VodPage:
        """Detail view of one movie or episode, with cast and crew."""
        resource = self._api.detail(title)
        people = catalog.credits(resource)
        # an episode id may answer with its whole season
        episode = next((e for e in self._episodes(title, resource).entries
                        if e.content_id == title), None)
        if episode is not None:
            for field, persons in people.items():
                setattr(episode, field, persons)
            episode.cast = [p.name for p in people.get("cast_details", [])] or None
            episode.director = ", ".join(
                p.name for p in people.get("directors_details", [])) or None
            return VodPage(entries=[episode], total=1)

        meta = catalog.header(resource)
        if not meta.get("title"):
            return VodPage(entries=[], total=0)
        item = VodItem.create_movie(
            meta["title"], title, _NAME,
            description=catalog.description(meta),
            images=catalog.images(meta),
            duration_seconds=int(meta.get("runtimeSeconds") or 0) or None,
            release_year=catalog.year(meta.get("releaseDate") or meta.get("releaseYear")),
            **people,
        )
        return VodPage(entries=[item], total=1)

    # -- playback --------------------------------------------------------
    def _resolution(self, kw: Dict[str, Any]) -> str:
        # a software CDM gets SD, whatever is preferred
        if kw.get("drm_variant") == "software":
            return "SD"
        return self.config.resolution

    @staticmethod
    def _playback_target(content_id: str) -> Tuple[str, str]:
        """(asin, videoMaterialType): Amazon rejects "Feature" for a running event."""
        if content_id.startswith(catalog.EVENT_PREFIX):
            return content_id[len(catalog.EVENT_PREFIX):], "LiveStreaming"
        return content_id, "Feature"

    def get_vod_manifest(self, content_id: str, **kw: Any) -> Optional[str]:
        if not self.handles_content_id(content_id):
            return None
        key: Tuple[str, str] = (content_id, self._resolution(kw))
        cached = self._manifest_cache.get(key)
        if cached and time.time() - cached[1] < PrimeDefaults.MANIFEST_CACHE_TTL:
            return cached[0]
        asin, material = self._playback_target(content_id)
        url = self._api.manifest_url(asin, key[1], material)
        self._manifest_cache[key] = (url, time.time())
        return url

    def get_vod_manifest_headers(self, content_id: str, **kw: Any) -> Dict[str, str]:
        return self.config.stream_headers()

    def get_vod_drm(self, content_id: str, **kw: Any) -> List[DRMConfig]:
        if not self.handles_content_id(content_id):
            return []
        token = self.auth.get_access_token()
        asin, material = self._playback_target(content_id)
        license_url = self._api.resources_url(
            asin, "Widevine2License", self._resolution(kw), material)
        return [build_widevine(self.config, token, license_url)]
