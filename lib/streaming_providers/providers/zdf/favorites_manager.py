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

NOT YET IMPLEMENTED (no capture yet): add_favorite / remove_favorite, and
favourited movies (the teaser carries no video canonical).
"""

import threading
from typing import Any, Dict, List, Optional

from ...base.errors import AuthError, ItemNotFoundError, OperationFailedError
from ...base.managers import FavoritesManager
from ...base.models.favorite import Favorite, FavoriteType
from ...base.utils.logger import logger
from ...base.utils.transport import transport_errors
from .constants import ZdfDefaults
from .models import favorite_from_teaser, parse_favourites, parse_sc_teaser

_PROVIDER = ZdfDefaults.PROVIDER_LABEL
_NAME = ZdfDefaults.PROVIDER_NAME
_SKIP = (KeyError, TypeError, AttributeError, ValueError, LookupError)


class ZdfFavoritesManager(FavoritesManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._teasers: Dict[str, Dict[str, Any]] = {}     # smart collection id -> teaser node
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

        favorites: List[Favorite] = []
        for entry in entries:
            try:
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

    def add_favorite(
        self,
        content_id: str,
        favorite_type: FavoriteType = FavoriteType.PROGRAM,
        title: Optional[str] = None,
        **kw: Any,
    ) -> Favorite:
        raise OperationFailedError(f"{_PROVIDER}: adding favourites is not implemented yet")

    def remove_favorite(self, content_id: str, **kw: Any) -> None:
        raise OperationFailedError(f"{_PROVIDER}: removing favourites is not implemented yet")
