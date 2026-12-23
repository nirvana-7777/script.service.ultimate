# streaming_providers/providers/joyn/favorites_manager.py
# -*- coding: utf-8 -*-
"""
Joyn favourites ("Merkliste"; "bookmark items" in Joyn's API -- not to be
confused with this backend's bookmarks, which are resume positions).

add / remove are GraphQL mutations taking the ASSET id (b_... or d_...). Listing is the
persisted query LaneBookmark. Series are returned with their path as content id,
movies with their video id (both as in the VOD tree).

Needs a user login; the anonymous token has no Merkliste.
"""

from typing import Any, Dict, List, Optional

from ...base.auth.base_auth import TokenAuthLevel
from ...base.auth.credentials import UserPasswordCredentials
from ...base.errors import AuthError, OperationFailedError, ServerError
from ...base.managers import FavoritesManager
from ...base.models.favorite import Favorite, FavoriteType
from ...base.utils.logger import logger
from ...base.utils.transport import transport_errors
from .constants import (
    BOOKMARK_LANE_BLOCK_ID,
    DEFAULT_REQUEST_TIMEOUT,
    GRAPHQL_MUTATIONS,
    PROVIDER_NAME,
)
from .graphql import build_mutation_url, build_url
from .images import extract_image_set


class JoynFavoritesManager(FavoritesManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any,
                 authenticator: Any, vod: Any):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._authenticator = authenticator
        self._vod = vod

    def get_favorites(self, **kw: Any) -> List[Favorite]:
        url = build_url("LANE_BOOKMARK", {"blockId": BOOKMARK_LANE_BLOCK_ID})
        with transport_errors("LaneBookmark", "Joyn"):
            try:
                headers = self._user_headers()
            except AuthError:
                # No account configured: there is no Merkliste. With an
                # account configured, a failed login must stay visible.
                if isinstance(self._authenticator.credentials, UserPasswordCredentials):
                    raise
                return []
            payload = self._send(
                "LaneBookmark",
                lambda: self.http_manager.get(
                    url, operation="api", headers=headers,
                    timeout=DEFAULT_REQUEST_TIMEOUT,
                ),
            )

        data = payload.get("data") or {}
        total = (data.get("bookmarks") or {}).get("totalCount")
        if payload.get("errors"):
            raise ServerError(f"Joyn: LaneBookmark failed: {payload['errors']}")
        if total == 0:
            return []
        assets = (data.get("block") or {}).get("assets")
        if assets is None:
            raise ServerError("Joyn: LaneBookmark returned no Merkliste block")
        if total and len(assets) < total:
            logger.warning(f"Joyn: Merkliste truncated, got {len(assets)} of {total}")

        return [f for f in map(self._to_favorite, assets) if f is not None]

    def _to_favorite(self, asset: Dict[str, Any]) -> Optional[Favorite]:
        asset_id, title = asset.get("id"), asset.get("title")
        if not asset_id:
            logger.warning(f"Joyn: skipping Merkliste entry without id: {title!r}")
            return None
        is_series = asset.get("__typename") == "Series"
        content_id = asset_id
        if is_series and asset.get("path"):
            content_id = asset["path"]
            # Lets remove work on the path without a prior VOD listing.
            self._vod.remember_bookmark_id(content_id, asset_id)
        elif asset.get("__typename") == "Movie":
            # The list has no video id, but the VOD tree knows movies by it.
            content_id = self._vod.movie_video_id(asset_id, asset.get("path")) or asset_id
        images = extract_image_set(asset)
        return Favorite.create(
            PROVIDER_NAME, content_id, FavoriteType.PROGRAM, title,
            thumbnail_url=images.thumb if images else None,
            series_title=title if is_series else None,
        )

    def add_favorite(
        self,
        content_id: str,
        favorite_type: FavoriteType = FavoriteType.PROGRAM,
        title: Optional[str] = None,
        **kw: Any,
    ) -> Favorite:
        self._mutate("ADD_BOOKMARK", content_id)
        return Favorite.create(
            PROVIDER_NAME, content_id, favorite_type, title,
            thumbnail_url=kw.get("thumbnail_url"),
            series_title=kw.get("series_title"),
        )

    def remove_favorite(self, content_id: str, **kw: Any) -> None:
        self._mutate("REMOVE_BOOKMARK", content_id)

    # ------------------------------------------------------------------
    def _mutate(self, key: str, content_id: str) -> None:
        operation_name, field, query = GRAPHQL_MUTATIONS[key]
        asset_id = self._vod.bookmark_id(content_id)
        if not asset_id:
            raise OperationFailedError(
                f"Joyn: no Merkliste id known for {content_id!r}; only movies and "
                f"series can be favourites (open their listing first)"
            )

        with transport_errors(operation_name, "Joyn"):
            headers = self._user_headers()
            payload = self._send(
                operation_name,
                lambda: self.http_manager.post(
                    build_mutation_url(operation_name),
                    operation="api",
                    headers=headers,
                    json_data={
                        "operationName": operation_name,
                        "variables": {"id": asset_id},
                        "query": query,
                    },
                    timeout=DEFAULT_REQUEST_TIMEOUT,
                ),
            )

        # GraphQL reports failures with HTTP 200.
        result = (payload.get("data") or {}).get(field)
        if payload.get("errors") or not result:
            raise OperationFailedError(
                f"Joyn: {operation_name} failed for {asset_id}: "
                f"{payload.get('errors') or 'empty result'}"
            )

    # ------------------------------------------------------------------
    def _user_headers(self) -> Dict[str, str]:
        token = self.auth.get_access_token()
        current = self._authenticator.current_token
        if getattr(current, "auth_level", None) == TokenAuthLevel.CLIENT_CREDENTIALS:
            raise AuthError("Joyn: the Merkliste needs a Joyn account login")
        headers = self.config.graphql_headers(token=token, authenticated=True)
        headers["Origin"] = self.config.website()
        return headers

    @staticmethod
    def _send(operation_name: str, request: Any) -> Dict[str, Any]:
        try:
            response = request()
            response.raise_for_status()
        except Exception as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status in (401, 403):
                raise AuthError(f"Joyn: {operation_name} refused (HTTP {status})") from exc
            raise
        return response.json()
