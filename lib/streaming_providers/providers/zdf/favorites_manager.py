# streaming_providers/providers/zdf/favorites_manager.py
"""
ZDF favourites ("Merkliste", https://www.zdf.de/mein-zdf/merkliste).

Needs the optional user login; without an account get_favorites() is [] and the
provider stays fully anonymous otherwise.

    GET /identity/userdetails
        -> {"favourites": [{"id": "p12_sendebereich_5989212",
                            "type": "SMART_COLLECTION", "eventDate": 1797501645}]}
    GET /graphql  getSCTeaserDataById  (persisted query, appToken)
        -> title / canonical / images of that smart collection

A favourite is a smart collection (series, show, ...), i.e. a PROGRAM; its
content_id is the browsable ``series:<canonical>`` of the VOD tree.

    PATCH /identity/userdetails   {"favourites": [<the WHOLE list>]} -> 204
        The write REPLACES the list, so add / remove read the current list,
        change one entry and send everything back (entries of other types are
        kept untouched). An entry is {"eventDate": <unix s>, "id": <smart
        collection id>, "type": "SMART_COLLECTION"}.

add / remove take ``series:<canonical>`` (id from a seasonsByCanonical lookup,
cached) or, for movies, ``video:<canonical>``.

Movies: their smart collection id is "<uuid>-movie". Listing resolves them
with the videosFromSmartCollections part of getNotificationsForBookmarks (the
teaser has no video canonical) to ``video:<canonical>``; the id for add /
remove comes from videoByCanonical.smartCollection.
"""

import threading
import time
from typing import Any, Dict, List, Optional

from ...base.errors import AuthError, ItemNotFoundError, OperationFailedError
from ...base.managers import FavoritesManager
from ...base.models.favorite import Favorite, FavoriteType
from ...base.utils.logger import logger
from ...base.utils.transport import transport_errors
from . import vod_ids
from .constants import SEASONS_QUERY, VIDEO_SMART_COLLECTION_QUERY, ZdfDefaults
from .models import (
    favorite_from_teaser,
    favorite_from_video,
    is_movie_collection_id,
    parse_favourites,
    parse_sc_teaser,
    parse_videos_from_collections,
)

_PROVIDER = ZdfDefaults.PROVIDER_LABEL
_NAME = ZdfDefaults.PROVIDER_NAME
_SKIP = (KeyError, TypeError, AttributeError, ValueError, LookupError)


class ZdfFavoritesManager(FavoritesManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._teasers: Dict[str, Dict[str, Any]] = {}     # smart collection id -> teaser node
        self._ids: Dict[str, str] = {}                    # canonical -> smart collection id
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    def _user_get(self, url: str, **kw: Any) -> Any:
        """GET with the user's headers; one re-login if the token was refused."""
        def send():
            return self.http_manager.get(
                url, headers=self.auth.build_user_headers(), operation="api", **kw
            )
        try:
            return send()
        except AuthError:
            self.auth.invalidate_user()
            return send()

    def _teaser(self, smart_collection_id: str) -> Dict[str, Any]:
        with self._lock:
            cached = self._teasers.get(smart_collection_id)
        if cached:
            return cached
        resp = self.http_manager.get(
            self.config.url(ZdfDefaults.PATH_GRAPHQL),
            params=self.config.sc_teaser_query_params(smart_collection_id),
            headers=self.auth.build_list_headers(),
            operation="api",
        )
        node = parse_sc_teaser(resp.json())
        with self._lock:
            self._teasers[smart_collection_id] = node
        return node

    # ------------------------------------------------------------------
    def get_favorites(self, **kw: Any) -> List[Favorite]:
        if not self.auth.has_user_credentials:
            return []
        with transport_errors("favourites", _PROVIDER):
            resp = self._user_get(self.config.url(ZdfDefaults.PATH_USERDETAILS))
            entries = parse_favourites(resp.json())

        movies = {}
        movie_ids = [e["id"] for e in entries if is_movie_collection_id(e["id"])]
        if movie_ids:
            try:
                resp = self.http_manager.post(
                    self.config.url(ZdfDefaults.PATH_GRAPHQL),
                    json=self.config.videos_from_collections_body(movie_ids),
                    headers=self.auth.build_list_headers(),
                    operation="api",
                )
                movies = parse_videos_from_collections(resp.json())
            except Exception as exc:      # series still work; VERIFY: movies answer here
                logger.warning(f"{_PROVIDER}: favourite movies not resolvable: {exc!r}")

        favorites: List[Favorite] = []
        for entry in entries:
            try:
                if is_movie_collection_id(entry["id"]):
                    node = movies.get(entry["id"])
                    if node is None:
                        logger.warning(f"{_PROVIDER}: no video for favourite {entry['id']!r}")
                        continue
                    favorite = favorite_from_video(node, entry, _NAME)
                else:
                    favorite = favorite_from_teaser(self._teaser(entry["id"]), entry, _NAME)
            except _SKIP as exc:
                logger.warning(f"{_PROVIDER}: skipping favourite {entry.get('id')!r}: {exc!r}")
                continue
            except Exception as exc:        # one unreachable teaser must not hide the others
                logger.warning(f"{_PROVIDER}: favourite {entry.get('id')!r} not resolvable: {exc!r}")
                continue
            if favorite is not None:
                favorites.append(favorite)
        return favorites

    # ------------------------------------------------------------------
    # Writes: read-modify-write of the whole Merkliste
    # ------------------------------------------------------------------
    def _raw_favourites(self) -> List[Dict[str, Any]]:
        resp = self._user_get(self.config.url(ZdfDefaults.PATH_USERDETAILS))
        return list((resp.json() or {}).get("favourites") or [])

    def _save(self, favourites: List[Dict[str, Any]]) -> None:
        def send():
            return self.http_manager.patch(
                self.config.url(ZdfDefaults.PATH_USERDETAILS),
                json={"favourites": favourites},
                headers=self.auth.build_user_headers(),
                operation="api",
            )
        try:
            self._send_write(send)
        except OperationFailedError:
            raise
        except Exception as exc:
            raise OperationFailedError(f"{_PROVIDER}: saving the Merkliste failed: {exc}") from exc

    def _send_write(self, send):
        try:
            return send()
        except AuthError:
            self.auth.invalidate_user()
            return send()

    def _smart_collection_id(self, content_id: str) -> str:
        """Merkliste id of a ``series:<canonical>`` or ``video:<canonical>`` content id (cached)."""
        kind, canonical = vod_ids.parse(content_id)
        if kind not in ("series", "video") or not canonical:
            raise OperationFailedError(
                f"{_PROVIDER}: only series, shows and movies can be favourites, got {content_id!r}"
            )
        with self._lock:
            cached = self._ids.get(content_id)
        if cached:
            return cached
        if kind == "series":
            body = {
                "operationName": "seasonsByCanonical",
                "query": SEASONS_QUERY,
                "variables": {
                    "canonical": canonical,
                    "first": 1,
                    "seasonFilterBy": {"availableStreamTypesIn": ["VOD"]},
                },
            }
            pick = lambda d: d.get("smartCollectionByCanonical") or {}
        else:
            body = {
                "operationName": "VideoSmartCollection",
                "query": VIDEO_SMART_COLLECTION_QUERY,
                "variables": {"canonical": canonical},
            }
            pick = lambda d: (d.get("videoByCanonical") or {}).get("smartCollection") or {}
        resp = self.http_manager.post(
            self.config.url(ZdfDefaults.PATH_GRAPHQL),
            json=body,
            headers=self.auth.build_headers(),
            operation="api",
        )
        sc_id = pick((resp.json() or {}).get("data") or {}).get("id")
        if not sc_id:
            raise OperationFailedError(f"{_PROVIDER}: unknown content {content_id!r}")
        with self._lock:
            self._ids[content_id] = sc_id
        return sc_id

    def _require_account(self) -> None:
        if not self.auth.has_user_credentials:
            raise OperationFailedError(f"{_PROVIDER}: the Merkliste needs a ZDF account")

    def add_favorite(
        self,
        content_id: str,
        favorite_type: FavoriteType = FavoriteType.PROGRAM,
        title: Optional[str] = None,
        **kw: Any,
    ) -> Favorite:
        self._require_account()
        with transport_errors(f"add favourite {content_id}", _PROVIDER):
            sc_id = self._smart_collection_id(content_id)
            current = self._raw_favourites()
            if not any(f.get("id") == sc_id for f in current):    # already there: nothing to write
                current.append({
                    "eventDate": int(time.time()),
                    "id": sc_id,
                    "type": ZdfDefaults.FAVOURITE_TYPE_SMART_COLLECTION,
                })
                self._save(current)
        return Favorite.create(_NAME, content_id, FavoriteType.PROGRAM, title, series_title=title)

    def remove_favorite(self, content_id: str, **kw: Any) -> None:
        self._require_account()
        with transport_errors(f"remove favourite {content_id}", _PROVIDER):
            sc_id = self._smart_collection_id(content_id)
            current = self._raw_favourites()
            kept = [f for f in current if f.get("id") != sc_id]
            if len(kept) == len(current):
                raise ItemNotFoundError(f"{_PROVIDER}: {content_id!r} is not on the Merkliste")
            self._save(kept)
