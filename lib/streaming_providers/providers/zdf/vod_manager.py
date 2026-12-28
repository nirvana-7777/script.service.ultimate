# streaming_providers/providers/zdf/vod_manager.py
"""
ZDF VOD manager (clear HLS, no DRM, no account).

Tree (content_id grammar: see vod_ids.py):

    ""                root: Serien, Filme, Dokus, ... + "Sender" + "Genres & mehr"
    root:channels     content-owner collections (ZDF, ZDFneo, 3sat, ...)
    root:genres       genre / publication-form / fsk collections
    root:kinder       lanes of zdf.de/kinder -> kinder:<laneKey> (server-rendered page)
    meta:<id>         list of a MetaCollection: movies (VodItem) and series (VodCategory)
    series:<canonical>
                      several seasons -> one VodCategory per season;
                      exactly one season -> its episodes directly
    season:<canonical>~<seasonId>
                      the episodes of that season
    video:<canonical> playable

Upstream (api.zdf.de, no account):
  * lists     GET  /graphql  getMetaCollectionContent (persisted query, appToken)
  * seasons   POST /graphql  SEASONS_QUERY          (videoToken)
  * episodes  POST /graphql  SEASON_EPISODES_QUERY  (videoToken)
  * search    GET  /graphql  getSearchResults (persisted query, appToken)
  * playback  ptmd path from the list (or VideoByCanonical), then the same
              PTMD + HLS selection as live (ZdfPlayout).

Paging: the cursor is the upstream `endCursor`; None = last page. The one
exception is a single-season series shown flat: its cursor is
"<seasonId>~<endCursor>", because the later pages arrive on the series node.

Failure semantics follow the channel manager: a 401/403 may mean an expired
web-client token -> one refetch and one retry, only if the tokens changed.
"""

import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from ...base.errors import AuthError, EntitlementError, NotFoundError
from ...base.managers import VodManager
from ...base.models.vod import VodCategory
from ...base.utils.logger import logger
from ...base.utils.transport import transport_errors
from ...base.vod import VodPage
from . import vod_ids
from .constants import (
    SEASON_EPISODES_QUERY,
    SEASONS_QUERY,
    VIDEO_BY_CANONICAL_QUERY,
    ZdfDefaults,
)
from .models import (
    ZdfPlayout,
    parse_curated_lanes,
    parse_meta_collection,
    parse_search_results,
    parse_season_episodes,
    parse_seasons,
    ptmd_path_from_video,
    vod_entry_from_lane_node,
    vod_entry_from_smart_collection,
    vod_item_from_episode,
)

_PROVIDER = ZdfDefaults.PROVIDER_LABEL
_NAME = ZdfDefaults.PROVIDER_NAME
_SKIP = (KeyError, TypeError, AttributeError, ValueError)


class ZdfVodManager(VodManager):
    def __init__(
        self,
        *,
        http_manager: Any,
        auth: Any,
        country: str,
        config: Any,
        ptmd_cache: Optional[Dict[str, Tuple[str, float]]] = None,
        kids_cache: Optional[Dict[str, Tuple[float, list]]] = None,
    ):
        super().__init__(
            http_manager=http_manager, auth=auth, country=country, config=config
        )
        # Provider-owned dict, borrowed by reference: content_id -> (ptmd path, ts).
        self._ptmd_cache = ptmd_cache if ptmd_cache is not None else {}
        self._cache_lock = threading.Lock()
        # Provider-owned too: "lanes" -> (ts, lanes) of the Kinder page.
        self._kids_cache = kids_cache if kids_cache is not None else {}

    # ------------------------------------------------------------------
    # Routing
    # ------------------------------------------------------------------
    def handles_content_id(self, content_id: str) -> bool:
        return content_id == "" or vod_ids.is_vod_id(content_id)

    # ------------------------------------------------------------------
    # Request helper: one retry after a token rejection (see channel manager)
    # ------------------------------------------------------------------
    def _send(self, send: Callable[[], Any]) -> Any:
        try:
            return send()
        except (AuthError, EntitlementError):
            if not self.auth.refresh_after_rejection():
                raise
            return send()

    def _post(self, operation: str, query: str, variables: Dict[str, Any]) -> Any:
        resp = self._send(lambda: self.http_manager.post(
            self.config.url(ZdfDefaults.PATH_GRAPHQL),
            json={"operationName": operation, "query": query, "variables": variables},
            headers=self.auth.build_headers(),
            operation="api",
        ))
        return resp.json()

    # ------------------------------------------------------------------
    # ptmd cache (bounded, keyed by content_id)
    # ------------------------------------------------------------------
    def _remember(self, hint: Optional[Tuple[str, str]]) -> None:
        if not hint:
            return
        content_id, path = hint
        with self._cache_lock:
            self._ptmd_cache[content_id] = (path, time.time())
            overflow = len(self._ptmd_cache) - ZdfDefaults.VOD_PTMD_CACHE_MAX
            if overflow > 0:
                oldest = sorted(self._ptmd_cache.items(), key=lambda kv: kv[1][1])
                for key, _ in oldest[: overflow + ZdfDefaults.VOD_PTMD_CACHE_MAX // 10]:
                    del self._ptmd_cache[key]

    def _cached_path(self, content_id: str) -> Optional[str]:
        with self._cache_lock:
            entry = self._ptmd_cache.get(content_id)
        if entry and time.time() - entry[1] < ZdfDefaults.VOD_PTMD_CACHE_TTL:
            return entry[0]
        return None

    # ------------------------------------------------------------------
    # Browsing
    # ------------------------------------------------------------------
    def get_vod_category(
        self,
        content_id: str = "",
        cursor: Optional[str] = None,
        page_size: int = 24,
        **kw: Any,
    ) -> VodPage:
        kind, value = vod_ids.parse(content_id)
        if kind == "":
            return self._root_page()
        if content_id == vod_ids.ROOT_KIDS:
            return self._kids_page()
        if kind == "kinder":
            return self._kids_lane_page(value, cursor, page_size)
        if kind == "root":
            return self._static_page(content_id)
        if kind == "meta":
            return self._meta_page(value, cursor, page_size)
        if kind == "series":
            return self._series_page(value, cursor, page_size)
        if kind == "season":
            parts = vod_ids.split_season(value)
            if parts is None:
                raise NotFoundError(f"{_PROVIDER}: malformed season id {content_id!r}")
            return self._episodes_page(parts[0], parts[1], cursor, page_size)
        if kind == "video":
            return VodPage()                      # a leaf has no children
        raise NotFoundError(f"{_PROVIDER}: unknown VOD id {content_id!r}")

    @staticmethod
    def _folder(name: str, content_id: str) -> VodCategory:
        return VodCategory(name=name, content_id=content_id, provider=_NAME)

    def _root_page(self) -> VodPage:
        entries: List[Any] = [
            self._folder(title, vod_ids.meta_id(collection_id))
            for collection_id, title in ZdfDefaults.VOD_ROOT_COLLECTIONS
        ]
        entries.append(self._folder("Kinder", vod_ids.ROOT_KIDS))
        entries.append(self._folder("Sender", vod_ids.ROOT_CHANNELS))
        entries.append(self._folder("Genres & mehr", vod_ids.ROOT_GENRES))
        return VodPage(entries=entries, total=len(entries))

    def _static_page(self, content_id: str) -> VodPage:
        if content_id == vod_ids.ROOT_CHANNELS:
            source = ZdfDefaults.VOD_CHANNEL_COLLECTIONS
        elif content_id == vod_ids.ROOT_GENRES:
            source = ZdfDefaults.VOD_GENRE_COLLECTIONS
        else:
            raise NotFoundError(f"{_PROVIDER}: unknown VOD folder {content_id!r}")
        entries = [self._folder(t, vod_ids.meta_id(cid)) for cid, t in source]
        return VodPage(entries=entries, total=len(entries))

    # ------------------------------------------------------------------
    # Kinder (curated page)
    # ------------------------------------------------------------------
    def _kids_lanes(self) -> list:
        with self._cache_lock:
            cached = self._kids_cache.get("lanes")
        if cached and time.time() - cached[0] < ZdfDefaults.KIDS_PAGE_TTL:
            return cached[1]
        with transport_errors("Kinder page", _PROVIDER):
            resp = self.http_manager.get(
                ZdfDefaults.KIDS_URL,
                headers=self.config.page_headers(),
                operation="api",
            )
            lanes = parse_curated_lanes(resp.text, ZdfDefaults.KIDS_PAGE_CANONICAL)
        with self._cache_lock:
            self._kids_cache["lanes"] = (time.time(), lanes)
        return lanes

    def _kids_page(self) -> VodPage:
        entries = [
            self._folder(title, vod_ids.PREFIX_KIDS + key)
            for key, title, _nodes in self._kids_lanes()
        ]
        return VodPage(entries=entries, total=len(entries))

    def _kids_lane_page(self, key: str, cursor: Optional[str], page_size: int) -> VodPage:
        nodes = next((n for k, _t, n in self._kids_lanes() if k == key), None)
        if nodes is None:
            raise NotFoundError(f"{_PROVIDER}: unknown Kinder lane {key!r}")
        entries: List[Any] = []
        for node in nodes:
            try:
                result = vod_entry_from_lane_node(node, _NAME)
            except _SKIP as exc:
                logger.warning(f"{_PROVIDER}: skipping malformed lane entry: {exc!r}")
                continue
            if result is None:
                continue
            entry, hint = result
            self._remember(hint)
            entries.append(entry)
        # The page carries the whole lane; paging is local (cursor = offset).
        offset = int(cursor) if cursor and cursor.isdigit() else 0
        end = offset + max(1, page_size)
        return VodPage(
            entries=entries[offset:end],
            next_cursor=str(end) if end < len(entries) else None,
            total=len(entries),
        )

    def _meta_page(self, collection_id: str, cursor: Optional[str], page_size: int) -> VodPage:
        first = max(1, min(page_size, ZdfDefaults.META_PAGE_SIZE))
        with transport_errors(f"list {collection_id}", _PROVIDER):
            resp = self._send(lambda: self.http_manager.get(
                self.config.url(ZdfDefaults.PATH_GRAPHQL),
                params=self.config.meta_query_params(collection_id, cursor, first),
                headers=self.auth.build_list_headers(),
                operation="api",
            ))
            nodes, next_cursor = parse_meta_collection(resp.json())

        entries: List[Any] = []
        for node in nodes:
            try:
                entry, hint = vod_entry_from_smart_collection(node, _NAME)
            except _SKIP as exc:
                logger.warning(f"{_PROVIDER}: skipping malformed list entry: {exc!r}")
                continue
            self._remember(hint)
            entries.append(entry)
        return VodPage(entries=entries, next_cursor=next_cursor)

    def search_vod(
        self,
        query: str,
        cursor: Optional[str] = None,
        page_size: int = 24,
        **kw: Any,
    ) -> VodPage:
        query = (query or "").strip()
        if not query:
            return VodPage()
        first = max(1, min(page_size, ZdfDefaults.SEARCH_PAGE_SIZE))
        with transport_errors(f"search {query!r}", _PROVIDER):
            resp = self._send(lambda: self.http_manager.get(
                self.config.url(ZdfDefaults.PATH_GRAPHQL),
                params=self.config.search_query_params(query, cursor, first),
                headers=self.auth.build_list_headers(),
                operation="api",
            ))
            nodes, next_cursor = parse_search_results(resp.json())

        entries: List[Any] = []
        for node in nodes:
            try:
                entry, hint = vod_entry_from_smart_collection(node, _NAME)
            except _SKIP as exc:
                logger.warning(f"{_PROVIDER}: skipping malformed search result: {exc!r}")
                continue
            self._remember(hint)
            entries.append(entry)
        return VodPage(entries=entries, next_cursor=next_cursor)

    # ------------------------------------------------------------------
    # Series -> seasons -> episodes
    # ------------------------------------------------------------------
    def _series_page(self, canonical: str, cursor: Optional[str], page_size: int) -> VodPage:
        if cursor:
            # Later page of a flat single-season series: "<seasonId>~<endCursor>".
            season, _, after = cursor.partition(vod_ids.SEASON_SEP)
            if season and after:
                return self._episodes_page(
                    canonical, season, after, page_size, flat_cursor=True
                )

        with transport_errors(f"seasons of {canonical}", _PROVIDER):
            payload = self._post(
                "seasonsByCanonical",
                SEASONS_QUERY,
                {
                    "canonical": canonical,
                    "first": ZdfDefaults.SEASONS_PAGE_SIZE,
                    "seasonFilterBy": {"availableStreamTypesIn": ["VOD"]},
                },
            )
            try:
                _title, seasons = parse_seasons(payload)
            except LookupError as exc:
                raise NotFoundError(f"{_PROVIDER}: {exc} ({canonical})") from exc

        if not seasons:
            return VodPage()
        if len(seasons) == 1:
            return self._episodes_page(
                canonical, seasons[0]["id"], None, page_size, flat_cursor=True
            )
        entries = [
            VodCategory(
                name=(s.get("title") or f"Staffel {s.get('number')}").strip(),
                content_id=vod_ids.season_id(canonical, s["id"]),
                provider=_NAME,
                child_count=s.get("countEpisodes"),
            )
            for s in seasons
        ]
        return VodPage(entries=entries, total=len(entries))

    def _episodes_page(
        self,
        canonical: str,
        season_id: str,
        after: Optional[str],
        page_size: int,
        flat_cursor: bool = False,
    ) -> VodPage:
        size = max(1, min(page_size, ZdfDefaults.META_PAGE_SIZE))
        variables: Dict[str, Any] = {
            "canonical": canonical,
            "episodesPageSize": size,
            "seasonFilterBy": {
                "availableStreamTypesIn": ["VOD"],
                "idIn": [season_id],
            },
            "episodesSortBy": {"field": "EPISODE_NUMBER", "direction": "ASC"},
            "episodesFilterBy": {"availableStreamTypeIn": ["VOD"]},
        }
        if after:
            variables["episodesAfter"] = after
        with transport_errors(f"episodes of {canonical}/{season_id}", _PROVIDER):
            payload = self._post("seasonByCanonical", SEASON_EPISODES_QUERY, variables)
            try:
                series_title, nodes, next_cursor = parse_season_episodes(payload)
            except LookupError as exc:
                raise NotFoundError(f"{_PROVIDER}: {exc} ({canonical})") from exc

        entries: List[Any] = []
        for node in nodes:
            try:
                item, hint = vod_item_from_episode(node, _NAME, canonical, series_title)
            except _SKIP as exc:
                logger.warning(f"{_PROVIDER}: skipping malformed episode: {exc!r}")
                continue
            self._remember(hint)
            entries.append(item)
        if next_cursor and flat_cursor:
            next_cursor = f"{season_id}{vod_ids.SEASON_SEP}{next_cursor}"
        return VodPage(entries=entries, next_cursor=next_cursor)

    # ------------------------------------------------------------------
    # Playback
    # ------------------------------------------------------------------
    def _ptmd_path(self, content_id: str, canonical: str) -> str:
        cached = self._cached_path(content_id)
        if cached:
            return cached
        with transport_errors(f"VideoByCanonical {canonical}", _PROVIDER):
            payload = self._post(
                "VideoByCanonical", VIDEO_BY_CANONICAL_QUERY, {"canonical": canonical}
            )
            path = ptmd_path_from_video(payload)
        if path is None:
            raise NotFoundError(f"{_PROVIDER}: no stream for {canonical}")
        self._remember((content_id, path))
        return path

    def get_vod_manifest(self, content_id: str, **kw: Any) -> Optional[str]:
        kind, canonical = vod_ids.parse(content_id)
        if kind != "video" or not canonical:
            return None
        ptmd_path = self._ptmd_path(content_id, canonical)
        with transport_errors(f"ptmd for {content_id}", _PROVIDER):
            resp = self._send(lambda: self.http_manager.get(
                self.config.url(ptmd_path),
                headers=self.auth.build_ptmd_headers(),
                operation="api",
            ))
            playout = ZdfPlayout.from_api_response(resp.json())
        return playout.manifest_url

    def get_vod_manifest_headers(self, content_id: str, **kw: Any) -> Dict[str, str]:
        # CDN headers (no api-auth); segments inherit them.
        return self.config.stream_headers()
