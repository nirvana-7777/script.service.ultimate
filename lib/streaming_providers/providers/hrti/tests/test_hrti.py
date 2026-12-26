"""Offline tests for the HRTi provider (scripted HTTP, in-memory store)."""

import hashlib
from datetime import datetime, timezone

import pytest

from streaming_providers.base.errors import (
    AuthError,
    CredentialsError,
    RateLimitError,
    ServerError,
    SessionExpiredError,
)
from streaming_providers.base.testing.provider_contract import check_provider
from streaming_providers.providers.hrti import HRTiProvider
from streaming_providers.providers.hrti.auth import HRTiAuth
from streaming_providers.providers.hrti.catchup_manager import HRTiCatchupManager
from streaming_providers.providers.hrti.channel_manager import HRTiChannelManager
from streaming_providers.providers.hrti.epg_manager import HRTiEpgManager


class Resp:
    def __init__(self, data, status=200):
        self.data, self.status_code = data, status

    def json(self):
        return self.data


class Http:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def _call(self, method, url, **kw):
        self.calls.append((method, url, kw))
        return self.responses.pop(0)

    def get(self, url, **kw):
        return self._call("GET", url, **kw)

    def post(self, url, **kw):
        return self._call("POST", url, **kw)

    def put(self, url, **kw):
        return self._call("PUT", url, **kw)


class Store:
    def __init__(self, **data):
        self.data = data

    def load(self):
        return dict(self.data)

    def save(self, changes):
        for key, value in changes.items():
            if value is None:
                self.data.pop(key, None)
            else:
                self.data[key] = value


UUID = Resp({"uuid": "dev-1"})
SID = Resp({"session_id": "sid1"})
TOKENS = Resp({"error": {"@attributes": {"status": "0"}},
               "session_token": "sess", "secure_streaming_token": "stream"})
ENTRY = {
    "id": "5978", "name": "HRT 1 ", "number": "1", "audio_only": False,
    "url": "https://live/cenc_manifest.mpd?x=1",
    "drm": {"protected": True, "widevine_la_url": "https://drm/widevine?token=t"},
}


def logged_in(http):
    store = Store(spectar_device_id="dev-1", session_token="sess",
                  api_sid_token="sid1", api_sid_time="1000")
    return HRTiAuth(http_manager=http, store=store, clock=lambda: 1001.0)


def test_login_flow_and_token():
    http = Http(UUID, SID, Resp({"message": "verification_code_sent", "error": ""}), TOKENS)
    auth = HRTiAuth(http_manager=http, store=Store())
    auth.request_code("a@b.c")
    auth.submit_code("a@b.c", "012345")
    assert http.calls[-1][2]["json_data"]["verification_code"] == "012345"
    assert auth.get_access_token() == hashlib.sha1(b"dev-1sess").hexdigest()


def test_no_login_means_no_request():
    http = Http()
    with pytest.raises(AuthError):
        HRTiAuth(http_manager=http, store=Store()).get_access_token()
    assert http.calls == []


def test_wrong_code_and_cooldown():
    wrong = Resp({"error": {"message": "incorrect", "status": 9}}, 406)
    sent = Resp({"message": "verification_code_sent", "error": ""})
    auth = HRTiAuth(http_manager=Http(UUID, SID, sent, wrong), store=Store())
    auth.request_code("a@b.c")
    with pytest.raises(RateLimitError):
        auth.request_code("a@b.c")
    with pytest.raises(CredentialsError):
        auth.submit_code("a@b.c", "000000")
    assert not auth.is_logged_in


def test_rejected_uuid_is_replaced():
    http = Http(Resp({}, 406), Resp({"uuid": "dev-2"}), SID)
    auth = HRTiAuth(http_manager=http, store=Store(spectar_device_id="old"))
    assert auth.session_id() == "sid1"
    assert http.calls[-1][2]["json"]["uuid"] == "dev-2"


def test_channels_manifest_drm_share_one_call():
    http = Http(Resp([ENTRY]))
    manager = HRTiChannelManager(http_manager=http, auth=logged_in(http),
                                 country="hr", config={})
    channel = manager.get_channels()[0]
    assert (channel.content_id, channel.name) == ("5978", "HRT 1")
    assert manager.get_channel_manifest("5978") == ENTRY["url"]
    assert manager.get_channel_drm("5978")[0].license.server_url.startswith("https://drm/")
    assert manager.get_channel_manifest("1") is None
    assert len(http.calls) == 1


def test_refused_session_retries_once_and_keeps_login():
    http = Http(Resp({}, 403), SID, Resp({}, 403))
    auth = logged_in(http)
    manager = HRTiChannelManager(http_manager=http, auth=auth, country="hr", config={})
    with pytest.raises(SessionExpiredError):
        manager.get_channels()
    assert auth.is_logged_in


def test_rate_limit_is_not_a_session_problem():
    http = Http(Resp({}, 429))
    auth = logged_in(http)
    manager = HRTiChannelManager(http_manager=http, auth=auth, country="hr", config={})
    with pytest.raises(RateLimitError):
        manager.get_channels()
    assert len(http.calls) == 1


def test_errors_never_quote_the_url():
    class Failing(Http):
        def get(self, url, **kw):
            raise ConnectionError(f"Max retries exceeded with url: {url}")

    http = Failing()
    manager = HRTiChannelManager(http_manager=http, auth=logged_in(http),
                                 country="hr", config={})
    with pytest.raises(ServerError) as info:
        manager.get_channels()
    assert "access_token" not in str(info.value)


def test_malformed_entry_is_skipped():
    http = Http(Resp([{"id": "2"}, "junk", ENTRY]))
    manager = HRTiChannelManager(http_manager=http, auth=logged_in(http),
                                 country="hr", config={})
    assert [c.content_id for c in manager.get_channels()] == ["5978"]


def test_new_login_and_logout_clear_the_channel_cache(monkeypatch):
    http = Http(Resp([ENTRY]), TOKENS, Resp([ENTRY]), Resp({}))
    monkeypatch.setattr(HRTiProvider, "_setup_http_manager", lambda self, **kw: http)
    provider = HRTiProvider()
    provider.auth._store, provider.auth._clock = logged_in(http)._store, lambda: 1001.0
    provider.get_channels()
    provider.submit_login_code("a@b.c", "1")
    provider.get_channels()
    assert len(http.calls) == 3
    provider.logout()
    with pytest.raises(AuthError):
        provider.get_channels()


def test_contract_and_country():
    assert check_provider(HRTiProvider, "hrti")[0] == []
    with pytest.raises(NotImplementedError):
        HRTiProvider(country="DE")


def _programme(pid, start, stop, channel="5978"):
    return {
        "@attributes": {"channel": channel, "id": pid, "start": start, "stop": stop},
        "title": f"T{pid}", "desc": "d", "episode": {"value": "3"},
        "rating": {"value": "12+"}, "credits": {"actor": ["A"]}, "updated_at": 1,
    }


def _epg(*responses):
    http = Http(*responses)
    return HRTiEpgManager(http_manager=http, auth=None, country="hr", config={},
                          clock=lambda: 1000.0), http


def test_epg_merges_days_filters_and_caches():
    day = Resp({"programme": [
        _programme("2", "20261226150000 +0100", "20261226160000 +0100"),
        _programme("1", "20261226140000 +0100", "20261226150000 +0100"),
        _programme("9", "20261227140000 +0100", "20261227150000 +0100"),
    ]})
    epg, http = _epg(Resp(None, 404), day, day)
    start = datetime(2026, 12, 26, 0, tzinfo=timezone.utc)
    end = datetime(2026, 12, 26, 23, tzinfo=timezone.utc)
    entries = epg.get_epg("5978", start, end)
    assert [e.program_id for e in entries] == ["1", "2"]
    assert entries[0].start == int(datetime(2026, 12, 26, 13, tzinfo=timezone.utc).timestamp())
    assert (entries[0].parental_rating, entries[0].episode_number) == (12, 3)
    assert epg.get_epg("5978", start, end, limit=1)[0].program_id == "1"
    assert [c[1][-17:] for c in http.calls] == [
        "25-12-2026_1.json", "26-12-2026_1.json", "27-12-2026_1.json"]


def test_epg_without_any_file_is_an_error():
    epg, _ = _epg(*[Resp(None, 404)] * 3)
    now = datetime(2026, 12, 26, tzinfo=timezone.utc)
    with pytest.raises(ServerError):
        epg.get_epg("5978", now, now)


def test_catchup_uses_server_url_and_window():
    def info(enabled, days):
        return {"enabled": enabled, "duration": days, "duration_unit": "days",
                "url": "https://catchup/p.m3u8?x=1&ps=ab" if enabled else ""}

    entries = [{**ENTRY, "catchup": info(1, 3)},
               {**ENTRY, "id": "202903", "catchup": info(0, 0)}]
    http = Http(Resp(entries))
    channels = HRTiChannelManager(http_manager=http, auth=logged_in(http), country="hr",
                                  config={}, clock=lambda: 500000.0)
    catchup = HRTiCatchupManager(http_manager=http, auth=None, country="hr", config={},
                                 channels=channels, clock=lambda: 500000.0)
    assert catchup.get_catchup_manifest("5978", 500000 - 188810) == (
        "https://catchup/p.m3u8?delay=188810&x=1&ps=ab")
    assert catchup.catchup_window_for_channel("5978") == 72
    assert [c.catchup_hours for c in channels.get_channels()] == [72, 0]
    assert catchup.get_catchup_manifest("5978", 500000 - 4 * 86400) is None
    assert catchup.get_catchup_manifest("5978", 500060) is None
    assert catchup.get_catchup_manifest("202903", 499000) is None
    assert catchup.get_catchup_manifest("999", 499000) is None
