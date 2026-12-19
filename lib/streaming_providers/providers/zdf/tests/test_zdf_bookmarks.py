"""ZDF bookmarks (playback history) tests: fake HTTP, payloads from real captures."""

import time
from types import SimpleNamespace

import pytest

from streaming_providers.base.errors import OperationFailedError
from streaming_providers.base.models.bookmark import ContentType
from streaming_providers.providers.zdf.provider import ZdfProvider
from test_zdf_account import Resp, _jwt

UUID = "134dbdae-e00e-4491-a926-46f7494ff01b"
CANON = "heute-show-vom-11-dezember-2026-100"
NODE = {
    "id": UUID, "title": "WETTEN, HASS..? in Sachsen-Anhalt", "canonical": CANON,
    "teaser": {"imageWithoutLogo": {"layouts": {"dim768X432": "https://img/hs11~768x432"}}},
    "smartCollection": {"id": "p12", "title": "heute-show", "canonical": "heute-show-104"},
}


def _entry(uuid, pos, dur, deleted=False, ts="2026-12-19T10:36:53.000+00:00"):
    return {"eventType": "play", "duration": dur, "currentPosition": pos, "lastUpdate": ts,
            "deletedByUser": deleted, "externalId": uuid, "eventDate": ts}


class FakeHttp:
    def __init__(self):
        self.calls = []
        self.entries = [
            _entry(UUID, 772, 2125),
            _entry("060c27bd-ad49-42fd-beba-f29ca5c3a049", 3, 2155),        # just opened
            _entry("gone", 500, 900, deleted=True),
            _entry("unknown-id", 400, 900, ts="2026-12-18T08:00:00.000+00:00"),   # not resolvable
        ]

    def get(self, url, params=None, headers=None, operation=None):
        self.calls.append(("GET", url, params, headers))
        if url.endswith("/identity/userinfo"):
            return Resp({"id": "user-1"})
        if url.endswith("/seamless-view-entries"):
            return Resp({"seamlessViewEntries": self.entries})
        raise AssertionError(url)

    def post(self, url, data=None, json=None, headers=None, operation=None):
        self.calls.append(("POST", url, data or json, headers))
        if url.endswith("/identity/login"):
            return Resp({"token": _jwt(time.time() + 3600)})
        if json and json.get("operationName") == "getNotificationsForBookmarks":
            wanted = json["variables"]["videoIds"]
            return Resp({"data": {"videosFromSmartCollections": {"nodes": []},
                                  "videosByIds": [NODE] if UUID in wanted else []}})
        if json and json.get("operationName") == "VideoByCanonical":
            return Resp({"data": {"videoByCanonical": {"id": UUID, "canonical": CANON}}})
        raise AssertionError(url)

    def patch(self, url, json=None, headers=None, operation=None):
        self.calls.append(("PATCH", url, json, headers))
        return Resp(None)


@pytest.fixture
def zdf(monkeypatch):
    fake = FakeHttp()
    monkeypatch.setattr(ZdfProvider, "_setup_http_manager", lambda self, **kw: fake, raising=False)
    provider = ZdfProvider()
    provider.auth._fetch_tokens = lambda: None
    provider.auth.set_credentials(SimpleNamespace(username="u", password="p"))
    return provider, fake


def test_anonymous_has_no_bookmarks(monkeypatch):
    fake = FakeHttp()
    monkeypatch.setattr(ZdfProvider, "_setup_http_manager", lambda self, **kw: fake, raising=False)
    provider = ZdfProvider()
    provider.auth._fetch_tokens = lambda: None
    assert provider.bookmarks.get_bookmarks() == []
    assert fake.calls == []
    with pytest.raises(OperationFailedError):
        provider.bookmarks.update_bookmark(f"video:{CANON}", 10, ContentType.VOD, 100)


def test_get_bookmarks_filters_and_resolves(zdf):
    provider, fake = zdf
    marks = provider.bookmarks.get_bookmarks()
    assert [m.content_id for m in marks] == [f"video:{CANON}"]      # short, deleted, unresolvable dropped
    m = marks[0]
    assert (m.position_seconds, m.duration_seconds) == (772, 2125)
    assert m.series_title == "heute-show" and m.title.startswith("WETTEN")
    assert m.thumbnail_url.endswith("768x432")
    seamless = [c for c in fake.calls if c[1].endswith("/seamless-view-entries")][0]
    assert "user-histories/user-1/" in seamless[1]
    assert seamless[3]["authorization"].startswith("Bearer ")


def test_update_bookmark_sends_the_captured_payload(zdf):
    provider, fake = zdf
    provider.bookmarks.update_bookmark(f"video:{CANON}", 771, ContentType.VOD, 2125, title="x")
    patch = [c for c in fake.calls if c[0] == "PATCH"][0]
    assert patch[1].endswith("/user-histories/user-1/playbackHistory/entries")
    entry = patch[2]["entries"][0]
    assert entry["externalId"] == UUID
    assert (entry["duration"], entry["currentPosition"]) == (2125, 771)
    assert entry["eventDate"].endswith("Z") and len(entry["eventDate"]) == 24


def test_completed_marks_position_at_duration_and_duration_is_remembered(zdf):
    provider, fake = zdf
    provider.bookmarks.get_bookmarks()                      # learns duration 2125
    provider.bookmarks.update_bookmark(f"video:{CANON}", -1, ContentType.VOD)
    entry = [c for c in fake.calls if c[0] == "PATCH"][0][2]["entries"][0]
    assert entry["currentPosition"] == 2125


def test_update_rejects_live_unknown_duration_and_non_video(zdf):
    provider, _ = zdf
    with pytest.raises(OperationFailedError):
        provider.bookmarks.update_bookmark("some-live", 5, ContentType.LIVE, 10)
    with pytest.raises(OperationFailedError):
        provider.bookmarks.update_bookmark("series:x", 5, ContentType.VOD, 10)
    with pytest.raises(OperationFailedError):
        provider.bookmarks.update_bookmark(f"video:{CANON}", 5, ContentType.VOD)   # no duration anywhere
