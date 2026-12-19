"""ZDF Merkliste writes: whole-list PATCH of /identity/userdetails (fake HTTP)."""

import time
from types import SimpleNamespace

import pytest

from streaming_providers.base.errors import ItemNotFoundError, OperationFailedError
from streaming_providers.base.models.favorite import FavoriteType
from streaming_providers.providers.zdf.provider import ZdfProvider
from test_zdf_account import Resp, _jwt

HS = {"eventDate": 1797501645, "id": "p12_sendebereich_5989212", "type": "SMART_COLLECTION"}
OTHER = {"eventDate": 1, "id": "some-video", "type": "VIDEO"}      # unknown kind: must survive


MOVIE_ID = "9fa3ed7b-eec4-45c6-b8f6-cc03ea2f7d4f-movie"
MOVIE_VIDEOS = [{
    "id": "vid-1", "title": "Ein Film", "canonical": "ein-film-102", "editorialDate": "2026-01-01T00:00:00Z",
    "teaser": {"imageWithoutLogo": {"layouts": {"dim768X432": "https://img/film~768x432"}}},
    "smartCollection": {"id": MOVIE_ID, "title": "Ein Film", "canonical": "ein-film-movie-100"},
}]


class FakeHttp:
    def __init__(self):
        self.calls = []
        self.favourites = [dict(OTHER)]
        self.series = {"heute-show-104": "p12_sendebereich_5989212"}
        self.videos = {"ein-film-102": MOVIE_ID}

    def get(self, url, params=None, headers=None, operation=None):
        self.calls.append(("GET", url, params, headers))
        if url.endswith("/identity/userdetails"):
            return Resp({"favourites": [dict(f) for f in self.favourites]})
        raise AssertionError(url)

    def post(self, url, data=None, json=None, headers=None, operation=None):
        self.calls.append(("POST", url, data or json, headers))
        if url.endswith("/identity/login"):
            return Resp({"token": _jwt(time.time() + 3600)})
        op = json["operationName"]
        if op == "getNotificationsForBookmarks":
            wanted = json["variables"]["videoFilterFromSmartCollections"]["smartCollectionIdIn"]
            nodes = [n for n in MOVIE_VIDEOS if n["smartCollection"]["id"] in wanted]
            return Resp({"data": {"videosFromSmartCollections": {"nodes": nodes}, "videosByIds": []}})
        canonical = json["variables"]["canonical"]
        if op == "VideoSmartCollection":
            sc = self.videos.get(canonical)
            return Resp({"data": {"videoByCanonical": {"id": "u", "canonical": canonical,
                                                       "smartCollection": {"id": sc}} if sc else None}})
        sc = self.series.get(canonical)
        return Resp({"data": {"smartCollectionByCanonical": {"id": sc, "title": "t"} if sc else None}})

    def patch(self, url, json=None, headers=None, operation=None):
        self.calls.append(("PATCH", url, json, headers))
        self.favourites = json["favourites"]
        return Resp(None)


@pytest.fixture
def zdf(monkeypatch):
    fake = FakeHttp()
    monkeypatch.setattr(ZdfProvider, "_setup_http_manager", lambda self, **kw: fake, raising=False)
    provider = ZdfProvider()
    provider.auth._fetch_tokens = lambda: None
    provider.auth.set_credentials(SimpleNamespace(username="u", password="p"))
    return provider, fake


def _patches(fake):
    return [c for c in fake.calls if c[0] == "PATCH"]


def test_add_sends_whole_list_and_keeps_foreign_entries(zdf):
    provider, fake = zdf
    fav = provider.favorites.add_favorite(
        content_id="series:heute-show-104", favorite_type=FavoriteType.PROGRAM, title="heute-show"
    )
    assert fav.content_id == "series:heute-show-104" and fav.title == "heute-show"
    body = _patches(fake)[0][2]["favourites"]
    assert OTHER in body
    added = [f for f in body if f["id"] == HS["id"]][0]
    assert added["type"] == "SMART_COLLECTION" and added["eventDate"] > 1_700_000_000
    assert _patches(fake)[0][1].endswith("/identity/userdetails")
    assert _patches(fake)[0][3]["authorization"].startswith("Bearer ")


def test_add_twice_writes_once(zdf):
    provider, fake = zdf
    provider.favorites.add_favorite(content_id="series:heute-show-104")
    provider.favorites.add_favorite(content_id="series:heute-show-104")
    assert len(_patches(fake)) == 1


def test_remove_drops_only_that_entry(zdf):
    provider, fake = zdf
    fake.favourites = [dict(HS), dict(OTHER)]
    provider.favorites.remove_favorite(content_id="series:heute-show-104")
    assert _patches(fake)[0][2] == {"favourites": [OTHER]}


def test_remove_missing_raises_item_not_found_and_is_a_keyerror(zdf):
    provider, fake = zdf
    with pytest.raises(ItemNotFoundError) as exc:
        provider.favorites.remove_favorite(content_id="series:heute-show-104")
    assert isinstance(exc.value, KeyError)
    assert _patches(fake) == []


def test_refuses_non_series_unknown_series_and_anonymous(zdf, monkeypatch):
    provider, fake = zdf
    with pytest.raises(OperationFailedError):
        provider.favorites.add_favorite(content_id="video:some-film-100")
    with pytest.raises(OperationFailedError):
        provider.favorites.add_favorite(content_id="series:does-not-exist")
    provider.auth.set_credentials(None)
    provider.auth._credentials_loader = None
    with pytest.raises(OperationFailedError):
        provider.favorites.add_favorite(content_id="series:heute-show-104")
    assert _patches(fake) == []


def test_add_and_remove_movie_use_the_movie_suffix_id(zdf):
    provider, fake = zdf
    provider.favorites.add_favorite(content_id="video:ein-film-102", title="Ein Film")
    body = _patches(fake)[0][2]["favourites"]
    assert [f["id"] for f in body if f["type"] == "SMART_COLLECTION"] == [MOVIE_ID]
    provider.favorites.remove_favorite(content_id="video:ein-film-102")
    assert _patches(fake)[1][2] == {"favourites": [OTHER]}


def test_get_favorites_lists_movie_as_video_and_series_together(zdf):
    provider, fake = zdf
    fake.favourites = [
        {"eventDate": 1797680376, "id": MOVIE_ID, "type": "SMART_COLLECTION"},
        {"eventDate": 1797679713, "id": HS["id"], "type": "SMART_COLLECTION"},
    ]
    # series teaser lookup goes through GET graphql; give the fake that route
    orig_get = fake.get

    def get(url, params=None, headers=None, operation=None):
        if params and params.get("operationName") == "getSCTeaserDataById":
            return Resp({"data": {"smartCollectionById": {
                "title": "heute-show", "canonical": "heute-show-104", "collectionType": "DEFAULT_WITH_SECTIONS"}}})
        return orig_get(url, params, headers, operation)
    fake.get = get
    favs = provider.favorites.get_favorites()
    assert [f.content_id for f in favs] == ["video:ein-film-102", "series:heute-show-104"]
    assert favs[0].title == "Ein Film" and favs[0].thumbnail_url.endswith("768x432")
