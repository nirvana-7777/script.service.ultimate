# -*- coding: utf-8 -*-
"""Offline tests for the Joyn Merkliste writes."""
import types

import pytest

from streaming_providers.base.auth.base_auth import TokenAuthLevel
from streaming_providers.base.errors import AuthError, OperationFailedError, ServerError
from streaming_providers.providers.joyn.config import JoynConfig
from streaming_providers.providers.joyn.favorites_manager import JoynFavoritesManager
from streaming_providers.providers.joyn.vod_manager import JoynVodManager


class Http:
    def __init__(self, body):
        self.body, self.calls = body, []

    def post(self, url, **kw):
        self.calls.append((url, kw))
        return types.SimpleNamespace(raise_for_status=lambda: None, json=lambda: self.body)

    get = post


def make(body, level=TokenAuthLevel.USER_AUTHENTICATED):
    http, config = Http(body), JoynConfig(country="de")
    auth = types.SimpleNamespace(get_access_token=lambda: "tok", build_headers=dict,
                                 invalidate=lambda: None)
    vod = JoynVodManager(http_manager=http, auth=auth, country="de", config=config,
                         entitlement=None)
    authenticator = types.SimpleNamespace(current_token=types.SimpleNamespace(auth_level=level),
                                          credentials=None)
    favorites = JoynFavoritesManager(http_manager=http, auth=auth, country="de", config=config,
                                     authenticator=authenticator, vod=vod)
    return favorites, vod, http


@pytest.mark.parametrize("method,field", [("add_favorite", "addBookmarkItem"),
                                          ("remove_favorite", "removeBookmarkItem")])
def test_mutation_request(method, field):
    favorites, _, http = make({"data": {field: {"id": "b_x"}}})
    getattr(favorites, method)("b_x")
    url, kw = http.calls[0]
    assert kw["json_data"]["variables"] == {"id": "b_x"}
    assert kw["json_data"]["operationName"] in url
    assert kw["headers"]["Authorization"] == "Bearer tok"


def test_listed_ids_are_translated_to_asset_ids():
    favorites, vod, http = make({"data": {"addBookmarkItem": {"id": "b_s"}}})
    vod._parse_asset({"__typename": "Series", "id": "b_s", "path": "/serien/x", "title": "X"})
    vod._parse_asset({"__typename": "Movie", "id": "b_m", "title": "M", "video": {"id": "a_m"}})
    favorites.add_favorite("/serien/x")
    favorites.add_favorite("a_m")
    assert [c[1]["json_data"]["variables"]["id"] for c in http.calls] == ["b_s", "b_m"]


def test_unknown_id_sends_nothing():
    favorites, _, http = make({})
    with pytest.raises(OperationFailedError):
        favorites.add_favorite("a_unknown")
    assert not http.calls


def test_anonymous_token_sends_nothing():
    favorites, _, http = make({}, TokenAuthLevel.CLIENT_CREDENTIALS)
    with pytest.raises(AuthError):
        favorites.add_favorite("b_x")
    assert not http.calls


def test_graphql_error_is_not_silent():
    favorites, _, _ = make({"errors": [{"message": "nope"}]})
    with pytest.raises(OperationFailedError):
        favorites.remove_favorite("b_x")


def test_listing_maps_ids_and_enables_removal():
    favorites, _, http = make({"data": {
        "bookmarks": {"totalCount": 2},
        "block": {"assets": [
            {"__typename": "Movie", "id": "b_m", "title": "M", "path": "/filme/m",
             "primaryImage": {"url": "u"}},
            {"__typename": "Series", "id": "b_s", "title": "S", "path": "/serien/s"},
        ]},
    }})
    result = favorites.get_favorites()
    assert [f.content_id for f in result] == ["b_m", "/serien/s"]
    assert result[0].thumbnail_url == "u"
    http.body = {"data": {"removeBookmarkItem": {"id": "b_s"}}}
    favorites.remove_favorite("/serien/s")
    assert http.calls[-1][1]["json_data"]["variables"] == {"id": "b_s"}


def test_empty_merkliste():
    favorites, _, _ = make({"data": {"bookmarks": {"totalCount": 0}, "block": None}})
    assert favorites.get_favorites() == []


def test_missing_block_is_not_an_empty_list():
    favorites, _, _ = make({"data": {"block": None}})
    with pytest.raises(ServerError):
        favorites.get_favorites()


def test_anonymous_listing_is_empty_without_request():
    favorites, _, http = make({}, TokenAuthLevel.CLIENT_CREDENTIALS)
    assert favorites.get_favorites() == []
    assert not http.calls


def test_series_with_d_id():
    favorites, _, http = make({"data": {"addBookmarkItem": {"id": "d_pjh5tvdmc8v"}}})
    favorites.add_favorite("d_pjh5tvdmc8v")
    assert http.calls[0][1]["json_data"]["variables"] == {"id": "d_pjh5tvdmc8v"}
    http.body = {"data": {"bookmarks": {"totalCount": 1}, "block": {"assets": [
        {"__typename": "Series", "id": "d_pjh5tvdmc8v", "title": "Monk",
         "path": "/serien/monk"}]}}}
    assert [f.content_id for f in favorites.get_favorites()] == ["/serien/monk"]


def test_listed_movie_gets_the_video_id_of_the_vod_tree(monkeypatch):
    # LaneBookmark names a movie by asset id and path only.
    favorites, vod, http = make({"data": {"bookmarks": {"totalCount": 1}, "block": {"assets": [
        {"__typename": "Movie", "id": "b_p4geuyjpvo5", "title": "Tatsächlich Liebe",
         "path": "/filme/tatsaechlich-liebe"}]}}})
    lookups = []
    monkeypatch.setattr(vod, "get_playable_asset",
                        lambda i, **kw: lookups.append(i) or {"video": {"id": "a_tl"}})
    assert [f.content_id for f in favorites.get_favorites()] == ["a_tl"]
    favorites.get_favorites()
    assert lookups == ["b_p4geuyjpvo5"]  # looked up once

    opened = []
    monkeypatch.setattr(vod, "_get_movie_items_fallback", lambda path, *a, **kw: opened.append(path) or [])
    vod.get_vod_category("a_tl")
    assert opened == ["/filme/tatsaechlich-liebe"]

    http.body = {"data": {"removeBookmarkItem": {"id": "b_p4geuyjpvo5"}}}
    favorites.remove_favorite("a_tl")
    assert http.calls[-1][1]["json_data"]["variables"] == {"id": "b_p4geuyjpvo5"}
