"""Offline tests for HRTi VOD."""

import pytest

from streaming_providers.base.errors import ServerError
from streaming_providers.providers.hrti.vod_manager import HRTiVodManager

from streaming_providers.providers.hrti.tests.test_hrti import Http, Resp


class Auth:
    is_logged_in = True

    def session_id(self, force=False):
        return "SID"

    def get_access_token(self):
        return "AT"

    def build_headers(self):
        return {}


def manager(*responses):
    http = Http(*responses)
    return http, HRTiVodManager(http_manager=http, auth=Auth(), country="hr", config={})


SERIES = {"id": "10814", "series": True, "title": {"title_long": "Bitange i princeze"}}
EPISODE = {"id": "16814", "title": {"title_long": "Bitange i princeze | S01 E01"},
           "properties": {"display_run_time": "00:30:47"}}
STREAM = {"url": "https://vod/manifest.mpd",
          "drm": {"protected": True, "widevine_la_url": "https://drm/widevine?token=t"}}


def test_rows_and_row_content():
    rows = {"video_listings": [{"id": "69", "name": "Top 5",
                                "alternatives": [{"list": ["10814"]}]}]}
    _, vod = manager(Resp(rows), Resp(rows), Resp({"video": [SERIES]}))
    page = vod.get_vod_category("category_87")
    assert page.entries[0].content_id == "row_87_0_69" and not page.has_more
    assert vod.get_vod_category("row_87_0_69").entries[0].content_id == "series_10814"


def test_root_lists_categories_without_a_request():
    http, vod = manager()
    page = vod.get_vod_category()
    assert [e.content_id for e in page][:2] == ["category_5", "category_87"]
    assert not http.calls


def test_category_id_goes_into_the_request():
    http = CatalogueHttp()
    catalogue_manager(http).get_vod_category("category_88")
    assert "/category_id/88/" in http.calls[0]


def test_season_episodes():
    _, vod = manager(Resp({"video": [SERIES], "videos": [EPISODE]}))
    item = vod.get_vod_category("season_10814_53").entries[0]
    assert (item.season_number, item.episode_number, item.duration_seconds) == (1, 1, 1847)


def test_manifest_and_drm_share_one_request():
    http, vod = manager(Resp(STREAM))
    assert vod.get_vod_manifest("video_16814") == STREAM["url"]
    assert vod.get_vod_drm("video_16814")[0].license.server_url.endswith("token=t")
    assert len(http.calls) == 1


def test_refused_session_is_renewed_once():
    http, vod = manager(Resp({}, 403), Resp(STREAM))
    assert vod.get_vod_manifest("video_16814") == STREAM["url"]
    assert len(http.calls) == 2


def test_channel_ids_are_not_vod():
    _, vod = manager()
    assert not vod.handles_content_id("5978")
    assert vod.get_vod_manifest("5978") is None and vod.get_vod_drm("5978") == []


def test_metadata_and_zero_numbers_are_not_an_episode():
    video = {
        "id": "350493", "season_number": "0", "episode_number": "0",
        "title": {"title_long": "Film", "summary_long": "Long"},
        "available_still_images": ["poster"],
        "parental_control": {"rating": "12+"},
        "user_rating": "5.0", "number_of_ratings": "1",
        "availability": {"start_date_tz": "2026-12-20T18:08:00+01:00"},
        "credits": {"directors": [{"id": "1", "name": "A"}]},
        "video_assets": {"movie": [{"duration": "3608",
                                    "url": "https://v/x_,480p,1080p,.mp4.urlset/m.mpd"}]},
    }
    _, vod = manager()
    item = vod._entry(video)
    assert not item.is_episode
    assert (item.min_age, item.community_rating, item.director) == (12, 5.0, "A")
    assert item.available_from.hour == 17
    assert item.video_qualities == ["480p", "1080p"]
    assert item.images.poster.endswith("/format/poster/width/600")
    assert item.images.thumb is None and item.to_dict()["duration_seconds"] == 3608


class CatalogueHttp:
    """Answers by URL, so parallel requests do not depend on their order."""

    def __init__(self, broken=()):
        self.broken, self.calls = set(broken), []

    def get(self, url, **kw):
        self.calls.append(url)
        if "category_id/" in url:
            return Resp({"video_listings": [
                {"id": "1", "alternatives": [{"list": ["10", "11", "12"]}]}]})
        video_id = url.split("video_id/")[1].split("/")[0]
        if video_id in self.broken:
            return Resp({}, 500)
        return Resp({"video": [{"id": video_id, "title": {"title_long": video_id}}]})


def catalogue_manager(http, clock=lambda: 1000.0):
    return HRTiVodManager(http_manager=http, auth=Auth(), country="hr",
                          config={}, clock=clock)


def test_one_broken_title_does_not_break_the_row():
    page = catalogue_manager(CatalogueHttp(broken={"11"})).get_vod_category("row_87_0_1")
    assert [e.content_id for e in page] == ["video_10", "video_12"]
    assert page.total == 3


def test_all_titles_broken_is_an_error():
    vod = catalogue_manager(CatalogueHttp(broken={"10", "11", "12"}))
    with pytest.raises(ServerError):
        vod.get_vod_category("row_87_0_1")


def test_details_expire():
    now = [1000.0]
    http = CatalogueHttp()
    vod = catalogue_manager(http, clock=lambda: now[0])
    vod._detail("10")
    vod._detail("10")
    assert len(http.calls) == 1
    now[0] += 3601
    vod._detail("10")
    assert len(http.calls) == 2


def test_clear_cache_drops_stream_answers():
    http, vod = manager(Resp(STREAM), Resp(STREAM))
    vod.get_vod_manifest("video_1")
    vod.clear_cache()
    vod.get_vod_manifest("video_1")
    assert len(http.calls) == 2
