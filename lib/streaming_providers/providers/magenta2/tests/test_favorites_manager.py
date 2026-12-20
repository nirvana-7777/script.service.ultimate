"""Magenta2 Merkliste: discovery, listing (IDs + lane metadata), PUT / DELETE."""

import pytest

from streaming_providers.base.errors import ItemNotFoundError, OperationFailedError
from streaming_providers.base.models.favorite import FavoriteType
from streaming_providers.providers.magenta2.favorites_manager import Magenta2FavoritesManager

TVHUBS = "https://tvhubs.t-online.de/v3/ftv-web"
USCB = "https://tvhubs.t-online.de/uscb/v1/default"
REDIRECT_TARGET = f"{TVHUBS}/StructuredGrid/245848?$deviceModel=WEB2_FTV&sid=s1&$redirect=false"
LANE_URL = f"{TVHUBS}/StructuredGrid/245848/MyWatchlistLane/245314"
SERIES = "GN_SERIES_10826553"
MOVIE = "GN_MV021957210000"


class Resp:
    def __init__(self, payload=None, status=200):
        self._payload = payload
        self.status_code = status

    def json(self):
        return self._payload


class HttpError(Exception):
    def __init__(self, status):
        super().__init__(f"{status} error")
        self.response = Resp(None, status)


class FakeHttp:
    def __init__(self):
        self.calls = []
        self.watchlist = [{"id": MOVIE}, {"id": SERIES}]
        self.lane_items = [
            {"id": MOVIE, "type": "Asset", "title": "The Dead Don't Hurt", "vodType": "Movie",
             "image": {"href": "http://img/wide.png"},
             "assetImages": [{"imageType": "posterWide", "href": "http://img/pw.png"},
                             {"imageType": "poster", "href": "http://img/poster-movie.jpg"}]},
            {"id": SERIES, "type": "Asset", "title": "Barbapapa", "seriesTitle": "Barbapapa",
             "image": {"href": "http://img/series-wide.png"}},
            {"type": "Teaser", "id": 245315, "title": "Alle anzeigen"},
        ]
        self.lanes = [
            {"type": "Special", "title": "Meine Aufnahmen"},
            {"type": "MyWatchlist", "flexId": 245314, "title": "Meine Merkliste",
             "showAllUrl": {"href": f"{TVHUBS}/MyWatchlistGrid/241132"},
             "laneContentLink": {"href": LANE_URL}},
        ]
        self.delete_status = 204
        self.fail_lane = False

    def get(self, url, operation="api", params=None, headers=None, **kw):
        self.calls.append(("GET", url, params, headers, None))
        if url.endswith("/DocumentGroupRedirect/TVHS_DG_Einstieg_Meine-Inhalte"):
            return Resp({"$type": "redirect", "redirectUrl": REDIRECT_TARGET})
        if url == REDIRECT_TARGET:
            return Resp({"$type": "structuredgrid", "content": {"lanes": self.lanes}})
        if url == f"{USCB}/MyWatchlists/241132":
            return Resp({"$type": "mywatchlist", "watchlistEntries": self.watchlist,
                         "isLastPage": True})
        if url == LANE_URL:
            if self.fail_lane:
                raise HttpError(500)
            return Resp({"$type": "mywatchlistlane", "content": {"items": self.lane_items}})
        raise AssertionError(url)

    def put(self, url, operation="api", params=None, headers=None, json=None, **kw):
        self.calls.append(("PUT", url, params, headers, json))
        return Resp(None, 204)

    def delete(self, url, operation="api", params=None, headers=None, **kw):
        self.calls.append(("DELETE", url, params, headers, None))
        if self.delete_status >= 400:
            raise HttpError(self.delete_status)
        return Resp(None, self.delete_status)


@pytest.fixture
def env():
    http = FakeHttp()
    manager = Magenta2FavoritesManager(
        http_manager=http,
        provider_name="magenta2",
        auth_headers_callback=lambda: {"Authorization": "Bearer t", "x-mpx-authorization": "Basic p"},
        params_callback=lambda: {"$deviceModel": "WEB2_FTV", "$profile": "stageExt",
                                 "$theme": "hdr-ui2", "$redirect": "false",
                                 "sid": "s1", "t": "123"},
        base_url_callback=lambda: TVHUBS,
    )
    return manager, http


def _calls(http, method):
    return [c for c in http.calls if c[0] == method]


def test_get_favorites_lists_movie_and_series_in_order_with_metadata(env):
    manager, http = env
    favs = manager.get_favorites()
    assert [f.content_id for f in favs] == [f"movie:{MOVIE}", f"series:{SERIES}"]
    assert [f.favorite_id for f in favs] == [f"magenta2:movie:{MOVIE}", f"magenta2:series:{SERIES}"]
    assert [f.title for f in favs] == ["The Dead Don't Hurt", "Barbapapa"]
    assert all(f.favorite_type == FavoriteType.PROGRAM for f in favs)
    assert favs[0].thumbnail_url == "http://img/poster-movie.jpg"      # portrait poster wins
    assert favs[1].thumbnail_url == "http://img/series-wide.png"       # falls back to image
    assert favs[1].series_title == "Barbapapa"


def test_get_favorites_discovers_via_redirect_and_sends_auth(env):
    manager, http = env
    manager.get_favorites()
    urls = [c[1] for c in _calls(http, "GET")]
    assert urls[0].endswith("/DocumentGroupRedirect/TVHS_DG_Einstieg_Meine-Inhalte")
    assert urls[1] == REDIRECT_TARGET and _calls(http, "GET")[1][2] is None   # redirectUrl is complete
    ids_call = next(c for c in _calls(http, "GET") if c[1] == f"{USCB}/MyWatchlists/241132")
    assert ids_call[2]["$reloadAfterChange"] == "true" and ids_call[2]["sid"] == "s1"
    assert all(c[3]["Authorization"] == "Bearer t" for c in http.calls)


def test_entry_missing_from_lane_gets_minimal_favorite(env):
    manager, http = env
    http.watchlist = [{"id": MOVIE}, {"id": "GN_MV999"}]
    favs = manager.get_favorites()
    assert favs[1].content_id == "movie:GN_MV999" and favs[1].title == "GN_MV999"
    assert favs[1].thumbnail_url is None


def test_lane_failure_still_lists_ids(env):
    manager, http = env
    http.fail_lane = True
    favs = manager.get_favorites()
    assert [f.title for f in favs] == [MOVIE, SERIES]


def test_empty_watchlist_skips_lane(env):
    manager, http = env
    http.watchlist = []
    assert manager.get_favorites() == []
    assert not [c for c in http.calls if c[1] == LANE_URL]


def test_add_puts_asset_with_empty_body_and_minimal_query(env):
    manager, http = env
    fav = manager.add_favorite(f"series:{SERIES}", FavoriteType.PROGRAM, title="Barbapapa")
    method, url, params, headers, body = _calls(http, "PUT")[0]
    assert url == f"{USCB}/MyWatchlists/241132/Assets/{SERIES}"
    assert params == {"$redirect": "false", "sid": "s1"}
    assert body == {} and headers["x-mpx-authorization"] == "Basic p"
    assert fav.content_id == f"series:{SERIES}" and fav.title == "Barbapapa"


def test_add_accepts_movie_and_bare_asset_ids(env):
    manager, http = env
    manager.add_favorite(f"movie:{MOVIE}")
    manager.add_favorite(SERIES)
    assert [c[1].rsplit("/", 1)[1] for c in _calls(http, "PUT")] == [MOVIE, SERIES]


def test_remove_deletes_asset(env):
    manager, http = env
    manager.remove_favorite(f"series:{SERIES}")
    method, url, params, headers, body = _calls(http, "DELETE")[0]
    assert url == f"{USCB}/MyWatchlists/241132/Assets/{SERIES}"
    assert params == {"$redirect": "false", "sid": "s1"}


def test_remove_404_is_item_not_found_and_keyerror(env):
    manager, http = env
    http.delete_status = 404
    with pytest.raises(ItemNotFoundError) as exc:
        manager.remove_favorite(f"movie:{MOVIE}")
    assert isinstance(exc.value, KeyError)


def test_remove_server_error_is_operation_failed(env):
    manager, http = env
    http.delete_status = 500
    with pytest.raises(OperationFailedError):
        manager.remove_favorite(f"movie:{MOVIE}")


@pytest.mark.parametrize("bad", ["episode:GN_EP123", "season:GN_SEASON_1_DE_1", "lane:5",
                                 "GN_EP9", "", "foo", "series:notgn"])
def test_rejects_non_favoritable_ids_without_network(env, bad):
    manager, http = env
    with pytest.raises(OperationFailedError):
        manager.add_favorite(bad)
    with pytest.raises(OperationFailedError):
        manager.remove_favorite(bad)
    assert http.calls == []


def test_discovery_is_cached_across_calls(env):
    manager, http = env
    manager.add_favorite(f"series:{SERIES}")
    manager.remove_favorite(f"series:{SERIES}")
    manager.get_favorites()
    discoveries = [c for c in _calls(http, "GET") if c[1] == REDIRECT_TARGET]
    assert len(discoveries) == 1


def test_account_without_watchlist_lane_raises(env):
    manager, http = env
    http.lanes = [{"type": "Special"}]
    with pytest.raises(OperationFailedError):
        manager.get_favorites()
    # a failed discovery must not be cached
    http.lanes = [{"type": "MyWatchlist", "showAllUrl": {"href": f"{TVHUBS}/MyWatchlistGrid/241132"},
                   "laneContentLink": {"href": LANE_URL}}]
    assert len(manager.get_favorites()) == 2


def test_uscb_host_follows_tvhubs_host(env):
    manager, http = env
    manager._base_url_callback = lambda: "https://prod.tvhubs.ng.telekom.net/v3/ftv-web"
    assert manager._uscb_base() == "https://prod.tvhubs.ng.telekom.net/uscb/v1/default"
