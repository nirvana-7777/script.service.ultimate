"""
ZDF VOD tests: fake HTTP, no network. Payloads are trimmed copies of real
api.zdf.de responses (Filme list, Heidi / Rosenheim-Cops seasons, VOD ptmd).

Run:  PYTHONPATH=lib pytest lib/streaming_providers/providers/zdf/tests
"""

import pytest

from streaming_providers.base.errors import NotFoundError
from streaming_providers.base.models.vod import VodCategory, VodItem
from streaming_providers.base.testing.provider_contract import check_provider
from streaming_providers.providers.zdf import vod_ids
from streaming_providers.providers.zdf.models import parse_long_info
from streaming_providers.providers.zdf.provider import ZdfProvider


class Resp:
    def __init__(self, data):
        self._d = data

    def json(self):
        return self._d


def _episode(canonical, number, season=1, ptmd="/tmd/2/{playerId}/vod/ptmd/tivi/x_hdi", long_info=None):
    return {
        "id": f"id-{canonical}",
        "canonical": canonical,
        "title": f"Folge {number} ",
        "productionYear": 2015,
        "availability": {"fskBlocked": False, "vod": {
            "visibleTo": None, "visibleFrom": "2026-03-17T09:00:00.000000+00:00",
            "endDate": "2027-02-10T22:59:00.000000+00:00", "fsk": "none"}},
        "teaser": {"title": f"Folge {number} ", "description": "Beschreibung",
                   "imageWithoutLogo": {"layouts": {"dim1280X720": None, "dim768X432": "https://img/768.jpg"}}},
        "episodeInfo": {"seasonNumber": season, "episodeNumber": number},
        "structuralMetadata": {"isChildrenContent": True},
        "streamingOptions": {"fskMetaCollection": {"id": "fsk-fsk6", "canonical": "x", "title": "FSK 6"}},
        "currentMedia": {"nodes": [{"ptmdTemplate": ptmd, "duration": 1296, "geoLocation": "DACH"}]},
        "longInfoText": long_info,
    }


LONG_INFO = {"items": [{"paragraph": [
    {"text": "Die Handlung", "style": "subheadline"},
    {"text": "Erster Absatz.<br/>Zweite Zeile.", "style": "paragraph"},
    {"text": "Darsteller", "style": "headline"},
    {"text": "<ul><li>Sven Hansen - Igor Jeftić</li><li>und andere - </li></ul>", "style": "paragraph"},
    {"text": "Stab", "style": "headline"},
    {"text": "<ul><li>Regie - Irene Graef</li><li>Kamera - Sabine Berchter</li></ul>", "style": "paragraph"},
]}]}

MOVIE = {
    "id": "bond-movie", "title": "James Bond 007 - Die Welt ist nicht genug",
    "canonical": "james-bond-007---die-welt-ist-nicht-genug-movie-100",
    "collectionType": "MOVIE",
    "teaser": {"imageWithoutLogo": {"layouts": {"dim1280X720": "https://img/bond.jpg"}}},
    "streamingOptions": {"fskMetaCollection": {"id": "fsk-fsk12", "canonical": "a", "title": "FSK 12"}},
    "structuralMetadata": {"isChildrenContent": False,
                           "genreMetaCollection": {"title": "Action"}},
    "video": {"canonical": "james-bond-007---die-welt-ist-nicht-genug-102",
              "availability": {"vod": {"endDate": "2027-07-02T02:10:00.000000+00:00"}},
              "currentMedia": {"nodes": [{
                  "ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/mediathek/261201_007_spf/4",
                  "duration": 7369}]}},
}
SERIES = {"id": "s", "title": "Film Club", "canonical": "film-club-100",
          "collectionType": "SEASON_SERIES", "countEpisodes": 6,
          "teaser": {"imageWithoutLogo": {"layouts": {"dim768X432": "https://img/fc.jpg"}}}}

PTMD = {
    "attributes": {},
    "priorityList": [
        {"formitaeten": [{"mimeType": "application/x-mpegURL", "type": "h264_aac_ts_http_m3u8_http",
                          "qualities": [{"quality": "auto", "audio": {"tracks": [
                              {"class": "main", "language": "deu", "uri": "https://zdfvod.akamaized.net/m/master.m3u8"}]}}]}]},
        {"formitaeten": [{"mimeType": "video/mp4", "type": "h264_aac_mp4_http_na_na",
                          "qualities": [{"quality": "hd", "audio": {"tracks": [
                              {"class": "main", "language": "deu", "uri": "https://x/a.mp4"}]}}]}]},
    ],
}


SEARCH_MOVIE = {
    "title": "Löwenzahn-Film: Abenteuer in Südafrika",
    "canonical": "film-abenteuer-in-suedafrika-movie-100", "collectionType": "MOVIE",
    "teaser": {"imageWithoutLogo": {"layouts": {"dim1280X720": "https://img/lz.jpg"}}},
    "streamingOptions": {"fskMetaCollection": {"title": "FSK 0"}},
    "structuralMetadata": {"isChildrenContent": True, "genreMetaCollection": {"title": "Abenteuer"}},
    "video": {"canonical": "abenteuer-suedafrika-102",
              "availability": {"vod": {"endDate": "2030-06-09T21:59:00.000000+00:00"}},
              "currentMedia": {"nodes": [
                  {"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/mediathek/x_dgs/3",
                   "vodMediaType": "DGS", "duration": 5199},
                  {"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/tivi/x_low/7",
                   "vodMediaType": "DEFAULT", "duration": 5199}]}},
}


class FakeHttp:
    def __init__(self):
        self.calls = []
        self.seasons = [{"id": "s1", "number": 1, "title": "Staffel 1", "countEpisodes": 2}]
        self.episode_pages = {None: ([_episode("e1", 1), _episode("e2", 2)], None)}
        self.list_nodes = [MOVIE, SERIES, {"collectionType": "MOVIE", "title": "kaputt"}]
        self.list_cursor = None

    def get(self, url, params=None, headers=None, operation=None):
        self.calls.append(("GET", url, params, headers))
        if "/tmd/" in url:
            return Resp(PTMD)
        if params["operationName"] == "getSearchResults":
            return Resp({"data": {"searchDocuments": {
                "pageInfo": {"hasNextPage": True, "endCursor": "MjQ="}, "suggestions": [],
                "results": [{"item": SEARCH_MOVIE}, {"item": SERIES}, {"item": None}]}}})
        return Resp({"data": {"metaCollectionContent": {
            "smartCollections": self.list_nodes,
            "pageInfo": {"hasNextPage": bool(self.list_cursor), "endCursor": self.list_cursor}}}})

    def post(self, url, json=None, headers=None, operation=None):
        self.calls.append(("POST", url, json, headers))
        op = json["operationName"]
        if op == "seasonsByCanonical":
            return Resp({"data": {"smartCollectionByCanonical": {
                "id": "x", "title": "Heidi", "seasons": {"nodes": self.seasons}}}})
        if op == "seasonByCanonical":
            nodes, cursor = self.episode_pages[json["variables"].get("episodesAfter")]
            return Resp({"data": {"smartCollectionByCanonical": {"id": "x", "title": "Heidi",
                "seasons": {"nodes": [{"id": "s1", "episodes": {
                    "nodes": nodes,
                    "pageInfo": {"hasNextPage": bool(cursor), "endCursor": cursor}}}]}}}})
        if op == "VideoByCanonical":
            return Resp({"data": {"videoByCanonical": {"currentMedia": {"nodes": [
                {"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/mediathek/lookup/1"}]}}}})
        raise AssertionError(op)


def page(provider, content_id, **kw):
    """Provider result: {"entries": [VodItem | VodCategory], "next_cursor", "total"}."""
    return provider.get_vod_category(content_id=content_id, **kw)


@pytest.fixture
def zdf(monkeypatch):
    fake = FakeHttp()
    monkeypatch.setattr(ZdfProvider, "_setup_http_manager", lambda self, **kw: fake, raising=False)
    provider = ZdfProvider()
    # never touch the network for tokens
    provider.auth._fetch_tokens = lambda: None
    return provider, fake


def test_contract():
    problems, _warnings = check_provider(ZdfProvider, "zdf")
    assert problems == []


def test_vod_capability(zdf):
    provider, _ = zdf
    assert provider.implements_vod


def test_root_and_static_folders(zdf):
    provider, _ = zdf
    root = page(provider, "")
    names = [e.name for e in root["entries"]]
    assert names[:2] == ["Serien", "Filme"] and names[-2:] == ["Sender", "Genres & mehr"]
    assert root["next_cursor"] is None
    genres = page(provider, vod_ids.ROOT_GENRES)
    assert len(genres["entries"]) == 41
    assert all(e.content_id.startswith("meta:") for e in genres["entries"])


def test_meta_list_maps_movie_series_and_skips_malformed(zdf):
    provider, fake = zdf
    fake.list_cursor = "CURSOR2"
    result = page(provider, "meta:pub-form-10004", page_size=99)
    movie, series = result["entries"]                      # malformed one skipped
    assert isinstance(movie, VodItem) and isinstance(series, VodCategory)
    assert movie.content_id == "video:james-bond-007---die-welt-ist-nicht-genug-102"
    assert movie.duration_seconds == 7369 and movie.rating == "FSK 12" and movie.genre == "Action"
    assert movie.logo_url == "https://img/bond.jpg" and movie.available_until.year == 2027
    assert series.content_id == "series:film-club-100" and series.child_count == 6
    assert result["next_cursor"] == "CURSOR2"
    method, _url, params, headers = fake.calls[-1]
    assert '"first":48' in params["variables"] and "persistedQuery" in params["extensions"]
    assert headers["api-auth"].startswith("Bearer ") and "zdf-app-id" in headers


def test_meta_cursor_is_sent_and_last_page_has_none(zdf):
    provider, fake = zdf
    page(provider, "meta:genre-10028", cursor="AFTER")
    assert '"after":"AFTER"' in fake.calls[-1][2]["variables"]
    assert page(provider, "meta:genre-10028")["next_cursor"] is None


def test_single_season_series_is_flat_and_pages_with_season_cursor(zdf):
    provider, fake = zdf
    fake.episode_pages = {None: ([_episode("e1", 1)], "C1"), "C1": ([_episode("e2", 2)], None)}
    first = page(provider, "series:heidi-114")
    assert [e.content_id for e in first["entries"]] == ["video:e1"]
    assert first["next_cursor"] == "s1~C1"
    second = page(provider, "series:heidi-114", cursor=first["next_cursor"])
    assert [e.content_id for e in second["entries"]] == ["video:e2"]
    assert second["next_cursor"] is None


def test_multi_season_series_lists_seasons_then_episodes(zdf):
    provider, fake = zdf
    fake.seasons = [
        {"id": "uuid-26", "number": 26, "title": "Staffel 26", "countEpisodes": 12},
        {"id": "uuid-25", "number": 25, "title": None, "countEpisodes": 15},
    ]
    seasons = page(provider, "series:die-rosenheim-cops-104")["entries"]
    assert [s.content_id for s in seasons] == [
        "season:die-rosenheim-cops-104~uuid-26", "season:die-rosenheim-cops-104~uuid-25"]
    assert seasons[1].name == "Staffel 25"
    episodes = page(provider, seasons[0].content_id)["entries"]
    assert len(episodes) == 2
    variables = fake.calls[-1][2]["variables"]
    assert variables["seasonFilterBy"]["idIn"] == ["uuid-26"]
    assert variables["episodesSortBy"] == {"field": "EPISODE_NUMBER", "direction": "ASC"}


def test_episode_fields(zdf):
    provider, fake = zdf
    fake.episode_pages = {None: ([_episode("e1", 7, season=25, long_info=LONG_INFO)], None)}
    item = page(provider, "series:heidi-114")["entries"][0]
    assert item.name == "Folge 7" and item.season_number == 25 and item.episode_number == 7
    assert item.series_id == "series:heidi-114" and item.series_title == "Heidi"
    assert item.director == "Irene Graef" and item.cast == ["Igor Jeftić"]
    assert item.long_description == "Erster Absatz.\nZweite Zeile."
    assert item.min_age == 6 and item.logo_url == "https://img/768.jpg"
    assert item.available_until.year == 2027 and item.duration_seconds == 1296


def test_parse_long_info_is_forgiving():
    assert parse_long_info(None) == (None, [], None)
    assert parse_long_info({"items": [None, {"paragraph": None}]}) == (None, [], None)


def test_unknown_or_malformed_ids(zdf):
    provider, _ = zdf
    with pytest.raises(NotFoundError):
        page(provider, "season:no-separator")
    with pytest.raises(NotFoundError):
        page(provider, "root:nope")


def test_manifest_uses_list_hint_without_lookup(zdf):
    provider, fake = zdf
    page(provider, "meta:pub-form-10004")
    fake.calls.clear()
    url = provider.get_manifest("video:james-bond-007---die-welt-ist-nicht-genug-102")
    assert url == "https://zdfvod.akamaized.net/m/master.m3u8"
    assert [c[0] for c in fake.calls] == ["GET"]
    assert fake.calls[0][1].endswith("/vod/ptmd/mediathek/261201_007_spf/4")
    assert "api-auth" in fake.calls[0][3]


def test_manifest_lookup_on_cache_miss_and_cdn_headers(zdf):
    provider, fake = zdf
    assert provider.get_manifest("video:unknown-100") == "https://zdfvod.akamaized.net/m/master.m3u8"
    assert [c[0] for c in fake.calls] == ["POST", "GET"]
    headers = provider.get_manifest_headers("video:unknown-100")
    assert "api-auth" not in headers and headers["Origin"] == "https://www.zdf.de"


def test_live_and_vod_ids_do_not_collide(zdf):
    provider, fake = zdf
    assert provider.channels.handles_content_id("zdf-live-beitrag-100")
    assert not provider.channels.handles_content_id("video:zdf-live-beitrag-100")
    assert not provider.vod.handles_content_id("zdf-live-beitrag-100")
    assert provider.get_manifest("video:x-100")      # routed to VOD, not the live path


def test_search_maps_results_and_pages(zdf):
    provider, fake = zdf
    result = provider.search_vod("Löwenzahn", cursor="AFTER", page_size=99)
    movie, series = result["entries"]
    assert movie.content_id == "video:abenteuer-suedafrika-102" and series.content_id == "series:film-club-100"
    assert result["next_cursor"] == "MjQ="
    params, headers = fake.calls[-1][2], fake.calls[-1][3]
    assert params["operationName"] == "getSearchResults"
    assert '"query":"Löwenzahn"' in params["variables"] and '"after":"AFTER"' in params["variables"]
    assert '"first":24' in params["variables"] and '"mode":"TOP_RESULTS"' in params["variables"]
    assert headers["api-auth"].startswith("Bearer ")


def test_blank_search_makes_no_request(zdf):
    provider, fake = zdf
    assert len(provider.search_vod("  ")["entries"]) == 0 and fake.calls == []


def test_default_media_wins_over_sign_language_variant(zdf):
    provider, fake = zdf
    result = provider.search_vod("x")
    assert result["entries"][0].duration_seconds == 5199
    fake.calls.clear()
    provider.get_manifest("video:abenteuer-suedafrika-102")
    assert fake.calls[0][1].endswith("/vod/ptmd/tivi/x_low/7")       # not .../x_dgs/3
