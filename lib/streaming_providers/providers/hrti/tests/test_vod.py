"""Offline tests for HRTi VOD."""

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
    page = vod.get_vod_category()
    assert page.entries[0].content_id == "row_0_69" and not page.has_more
    assert vod.get_vod_category("row_0_69").entries[0].content_id == "series_10814"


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
