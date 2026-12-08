"""Timeshift = the live manifest URL plus the origin's DVR window parameter.

Plain live must stay untouched; only an explicit ``timeshift=True`` changes the URL.
"""
from urllib.parse import parse_qs, urlparse

from streaming_providers.providers.magenta2.constants import (
    CONTENT_TYPE_LIVE,
    CONTENT_TYPE_VOD,
    DVR_WINDOW_PARAM,
    DVR_WINDOW_SECONDS,
)
from streaming_providers.providers.magenta2.playback_manager import PlaybackManager

LIVE_URL = "https://svc45.main.sl.t-online.de/bpk-tv/das_erste_hd/DASH/index.mpd?AppVersion=1.2.3"


def _manager(url=LIVE_URL):
    """PlaybackManager with URL resolution stubbed; records what it was asked."""
    pm = PlaybackManager.__new__(PlaybackManager)
    seen = []

    def fake_get_manifest(content_id, content_type=CONTENT_TYPE_LIVE, **kwargs):
        seen.append({"content_type": content_type, **kwargs})
        return url

    pm._get_manifest = fake_get_manifest
    return pm, seen


def _query(url):
    return {k: v[0] for k, v in parse_qs(urlparse(url).query, keep_blank_values=True).items()}


def test_with_dvr_window_appends_and_keeps_existing_params():
    out = PlaybackManager._with_dvr_window(LIVE_URL)
    assert _query(out) == {"AppVersion": "1.2.3", DVR_WINDOW_PARAM: str(DVR_WINDOW_SECONDS)}
    assert out.startswith("https://svc45.main.sl.t-online.de/bpk-tv/das_erste_hd/DASH/index.mpd?")


def test_with_dvr_window_replaces_existing_value_and_handles_no_query():
    assert _query(PlaybackManager._with_dvr_window(LIVE_URL + "&dvr_window_length=60"))[
        DVR_WINDOW_PARAM
    ] == str(DVR_WINDOW_SECONDS)
    bare = "https://example.test/live/index.mpd"
    assert PlaybackManager._with_dvr_window(bare, 600) == bare + "?dvr_window_length=600"


def test_plain_live_is_untouched():
    pm, seen = _manager()
    assert pm.get_manifest("123") == LIVE_URL
    assert "timeshift" not in seen[0]


def test_timeshift_appends_window_and_never_reaches_resolution():
    pm, seen = _manager()
    out = pm.get_manifest("123", CONTENT_TYPE_LIVE, timeshift=True, country="de")
    assert _query(out)[DVR_WINDOW_PARAM] == str(DVR_WINDOW_SECONDS)
    assert "timeshift" not in seen[0] and seen[0]["country"] == "de"


def test_timeshift_ignored_for_catchup_and_non_live():
    pm, _ = _manager()
    catchup = pm.get_manifest("123", CONTENT_TYPE_LIVE, timeshift=True,
                              start_time=1_700_000_000, end_time=1_700_003_600)
    assert DVR_WINDOW_PARAM not in _query(catchup)
    assert DVR_WINDOW_PARAM not in _query(pm.get_manifest("v1", CONTENT_TYPE_VOD, timeshift=True))


def test_missing_manifest_stays_none():
    pm, _ = _manager(url=None)
    assert pm.get_manifest("123", CONTENT_TYPE_LIVE, timeshift=True) is None
