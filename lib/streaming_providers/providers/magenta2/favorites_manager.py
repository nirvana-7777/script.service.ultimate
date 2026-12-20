# streaming_providers/providers/magenta2/favorites_manager.py
"""
Magenta2 favorites = the "Meine Merkliste" (watchlist) of MagentaTV+.

Endpoints (all on the tvhubs host, all authenticated like the other VOD calls)::

    GET    {host}/v3/{clientModel}/DocumentGroupRedirect/TVHS_DG_Einstieg_Meine-Inhalte
               -> {"$type": "redirect", "redirectUrl": ".../StructuredGrid/<id>?..."}
    GET    <redirectUrl>
               -> lanes; the lane with type "MyWatchlist" carries
                  showAllUrl.href        ".../MyWatchlistGrid/<watchlist_id>"
                  laneContentLink.href   ".../MyWatchlistLane/<lane_id>"  (metadata)
    GET    {host}/uscb/v1/default/MyWatchlists/<watchlist_id>
               -> {"$type": "mywatchlist",
                   "watchlistEntries": [{"id": "GN_MV…"}, {"id": "GN_SERIES_…"}],
                   "isLastPage": true}                      (IDs only, no metadata)
    PUT    {host}/uscb/v1/default/MyWatchlists/<watchlist_id>/Assets/<asset_id>   body {} -> 204
    DELETE {host}/uscb/v1/default/MyWatchlists/<watchlist_id>/Assets/<asset_id>           -> 204

The watchlist lane (GET laneContentLink) returns the full asset metadata
(title, posters, ...) but may be truncated to a handful of tiles followed by an
"Alle anzeigen" Teaser, so the IDs always come from MyWatchlists/<id> and the
lane is only used to enrich them. IDs missing from the lane keep a minimal
Favorite (title = asset id).

Content ids follow the VOD tree: ``series:GN_SERIES_<n>`` and ``movie:GN_MV<n>``
(the bare asset id is accepted too). Seasons and episodes cannot be favourites.

NOT VERIFIED (no capture yet): pagination of MyWatchlists/<id> when
isLastPage is false, and whether DELETE of an asset that is not on the list
answers 404 (mapped to ItemNotFoundError) or 204.
"""

import re
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ...base.errors import ItemNotFoundError, OperationFailedError
from ...base.managers import FavoritesManager
from ...base.models.favorite import Favorite, FavoriteType
from ...base.utils.logger import logger

FAVORITES_DOCUMENT_GROUP = "TVHS_DG_Einstieg_Meine-Inhalte"
WATCHLIST_LANE_TYPE = "MyWatchlist"
DEFAULT_USCB_BASE_URL = "https://tvhubs.t-online.de/uscb/v1/default"

SERIES_PREFIX = "GN_SERIES_"
_PUBLIC_SERIES = "series:"
_PUBLIC_MOVIE = "movie:"
_NOT_FAVORITABLE = ("episode:", "season:", "lane:", "grid:", "GN_EP", "GN_SEASON_", "DMM_")

_WATCHLIST_GRID_RE = re.compile(r"/MyWatchlistGrid/(\d+)")
# Query keys a write needs; the browser sends exactly these on PUT / DELETE.
_WRITE_PARAM_KEYS = ("$redirect", "sid", "$cid")


def _asset_id(content_id: str) -> str:
    """Public content id (``series:…`` / ``movie:…`` / bare ``GN_…``) -> watchlist asset id."""
    cid = (content_id or "").strip()
    if not cid:
        raise OperationFailedError("Magenta2: empty content id")
    if cid.startswith(_NOT_FAVORITABLE):
        raise OperationFailedError(
            f"Magenta2: only series and movies can be favourites, got {content_id!r}"
        )
    for prefix in (_PUBLIC_SERIES, _PUBLIC_MOVIE):
        if cid.startswith(prefix):
            cid = cid[len(prefix):]
            break
    if not cid.startswith("GN_"):
        raise OperationFailedError(f"Magenta2: unknown content id {content_id!r}")
    return cid


def _public_id(asset_id: str) -> str:
    """Watchlist asset id -> the id the VOD listing uses."""
    return (_PUBLIC_SERIES if asset_id.startswith(SERIES_PREFIX) else _PUBLIC_MOVIE) + asset_id


def _thumbnail(item: Dict[str, Any]) -> Optional[str]:
    for image in item.get("assetImages") or []:
        if isinstance(image, dict) and image.get("imageType") == "poster" and image.get("href"):
            return image["href"]
    for key in ("image", "backgroundImage"):
        href = (item.get(key) or {}).get("href")
        if href:
            return href
    return None


class Magenta2FavoritesManager(FavoritesManager):
    """
    Args:
        http_manager:         the provider's HTTPManager.
        provider_name:        "magenta2".
        provider_config:      ProviderConfig (unused for now, kept for symmetry).
        auth_headers_callback: callable() -> headers for authenticated tvhubs calls
                              (the VOD headers: Bearer, x-mpx-authorization, ...).
        params_callback:      callable() -> the common tvhubs query params
                              (VodManager._base_params: device model, profile, theme,
                              $redirect=false, sid/t or $cid).
        base_url_callback:    callable() -> tvhubs root ``https://host/v3/<clientModel>``
                              (VodManager._base_url). The uscb root is derived from its host.

    Like Magenta2BookmarksManager this does not call ManagerBase.__init__: the
    provider has no AuthProtocol object, it hands out header callbacks instead.
    """

    def __init__(
        self,
        http_manager,
        provider_name: str,
        provider_config=None,
        auth_headers_callback: Optional[Callable[[], Dict[str, str]]] = None,
        params_callback: Optional[Callable[[], Dict[str, str]]] = None,
        base_url_callback: Optional[Callable[[], str]] = None,
    ):
        self._http = http_manager
        self._provider = provider_name
        self._provider_config = provider_config
        self._auth_headers_callback = auth_headers_callback
        self._params_callback = params_callback
        self._base_url_callback = base_url_callback
        self._lock = threading.Lock()
        # (watchlist_id, lane_url) – discovered once per manager generation.
        self._watchlist: Optional[Tuple[str, Optional[str]]] = None

    # -- public API ------------------------------------------------------------

    def get_favorites(self, **kw: Any) -> List[Favorite]:
        watchlist_id, lane_url = self._discover()
        asset_ids = self._fetch_asset_ids(watchlist_id)
        items = self._fetch_lane_items(lane_url) if asset_ids and lane_url else {}

        favorites: List[Favorite] = []
        for asset_id in asset_ids:
            item = items.get(asset_id) or {}
            if not item:
                logger.debug(f"{self._provider}: no lane metadata for favourite {asset_id}")
            content_id = _public_id(asset_id)
            favorites.append(Favorite(
                favorite_id=f"{self._provider}:{content_id}",
                provider=self._provider,
                content_id=content_id,
                favorite_type=FavoriteType.PROGRAM,
                title=(item.get("title") or "").strip() or asset_id,
                thumbnail_url=_thumbnail(item),
                series_title=item.get("seriesTitle") or None,
            ))
        return favorites

    def add_favorite(
        self,
        content_id: str,
        favorite_type: FavoriteType = FavoriteType.PROGRAM,
        title: Optional[str] = None,
        **kw: Any,
    ) -> Favorite:
        asset_id = _asset_id(content_id)
        watchlist_id, _ = self._discover()
        self._write("PUT", watchlist_id, asset_id, f"add favourite {asset_id}")
        return Favorite.create(
            self._provider, _public_id(asset_id), FavoriteType.PROGRAM, title or asset_id
        )

    def remove_favorite(self, content_id: str, **kw: Any) -> None:
        asset_id = _asset_id(content_id)
        watchlist_id, _ = self._discover()
        self._write("DELETE", watchlist_id, asset_id, f"remove favourite {asset_id}")

    # -- internals -------------------------------------------------------------

    def _tvhubs_base(self) -> str:
        if self._base_url_callback is None:
            raise OperationFailedError("Magenta2 favourites: no tvhubs base URL available")
        return self._base_url_callback().rstrip("/")

    def _uscb_base(self) -> str:
        try:
            parsed = urlparse(self._tvhubs_base())
        except OperationFailedError:
            return DEFAULT_USCB_BASE_URL
        if not (parsed.scheme and parsed.netloc):
            return DEFAULT_USCB_BASE_URL
        return f"{parsed.scheme}://{parsed.netloc}/uscb/v1/default"

    def _headers(self) -> Dict[str, str]:
        if self._auth_headers_callback is None:
            raise OperationFailedError("Magenta2 favourites require authentication")
        try:
            return dict(self._auth_headers_callback())
        except Exception as exc:
            raise OperationFailedError(f"Magenta2 favourites: authentication failed: {exc}") from exc

    def _params(self, **extra: str) -> Dict[str, str]:
        params = dict(self._params_callback()) if self._params_callback else {"$redirect": "false"}
        params.update(extra)
        return params

    def _get_json(self, url: str, params: Optional[Dict[str, str]], what: str) -> Dict[str, Any]:
        try:
            data = self._http.get(url, operation="api", params=params, headers=self._headers()).json()
        except OperationFailedError:
            raise
        except Exception as exc:
            raise OperationFailedError(f"Magenta2: {what} failed: {exc}") from exc
        if not isinstance(data, dict):
            raise OperationFailedError(f"Magenta2: {what}: unexpected response format")
        return data

    def _discover(self) -> Tuple[str, Optional[str]]:
        """(watchlist_id, lane_url) from the "Meine Inhalte" page; cached after success."""
        with self._lock:
            if self._watchlist:
                return self._watchlist

        url = f"{self._tvhubs_base()}/DocumentGroupRedirect/{FAVORITES_DOCUMENT_GROUP}"
        page = self._get_json(url, self._params(), "Merkliste discovery")
        if page.get("$type") == "redirect" and page.get("redirectUrl"):
            # redirectUrl already carries device model, profile, theme and sid.
            page = self._get_json(page["redirectUrl"], None, "Merkliste page")

        for lane in (page.get("content") or {}).get("lanes") or []:
            if not isinstance(lane, dict) or lane.get("type") != WATCHLIST_LANE_TYPE:
                continue
            match = _WATCHLIST_GRID_RE.search((lane.get("showAllUrl") or {}).get("href") or "")
            if not match:
                continue
            found = (match.group(1), (lane.get("laneContentLink") or {}).get("href"))
            with self._lock:
                self._watchlist = found
            logger.debug(f"{self._provider}: Merkliste id {found[0]}")
            return found
        raise OperationFailedError("Magenta2: no Merkliste found for this account")

    def _fetch_asset_ids(self, watchlist_id: str) -> List[str]:
        url = f"{self._uscb_base()}/MyWatchlists/{watchlist_id}"
        data = self._get_json(url, self._params(**{"$reloadAfterChange": "true"}), "Merkliste")
        ids: List[str] = []
        for entry in data.get("watchlistEntries") or []:
            if isinstance(entry, dict) and entry.get("id") and entry["id"] not in ids:
                ids.append(entry["id"])
        if data.get("isLastPage") is False:
            logger.warning(
                f"{self._provider}: Merkliste has more than one page; pagination is not "
                f"implemented, returning the first page only"
            )
        return ids

    def _fetch_lane_items(self, lane_url: str) -> Dict[str, Dict[str, Any]]:
        """Asset metadata by id. Best effort: favourites still list without it."""
        try:
            data = self._get_json(
                lane_url, self._params(**{"$reloadAfterChange": "true"}), "Merkliste lane"
            )
        except OperationFailedError as exc:
            logger.warning(f"{self._provider}: favourites without metadata: {exc}")
            return {}
        return {
            item["id"]: item
            for item in (data.get("content") or {}).get("items") or []
            if isinstance(item, dict) and item.get("type") == "Asset" and item.get("id")
        }

    def _write(self, method: str, watchlist_id: str, asset_id: str, what: str) -> None:
        url = f"{self._uscb_base()}/MyWatchlists/{watchlist_id}/Assets/{asset_id}"
        params = {k: v for k, v in self._params().items() if k in _WRITE_PARAM_KEYS}
        headers = self._headers()
        try:
            if method == "PUT":
                self._http.put(url, operation="api", params=params, headers=headers, json={})
            else:
                self._http.delete(url, operation="api", params=params, headers=headers)
        except Exception as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if method == "DELETE" and status == 404:
                raise ItemNotFoundError(f"Magenta2: {asset_id!r} is not on the Merkliste") from exc
            raise OperationFailedError(f"Magenta2: {what} failed: {exc}") from exc
