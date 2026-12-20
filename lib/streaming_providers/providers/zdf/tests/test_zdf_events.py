"""ZDF events tests: fake HTTP, node shapes taken from real getActiveLiveStreams captures.

Run:  cd lib && pytest streaming_providers/providers/zdf/tests
"""

from datetime import datetime, timedelta, timezone

import pytest

from streaming_providers.base.models.event import EventStatus
from streaming_providers.providers.zdf.models import ZdfEventInfo, is_channel_node, is_event_node
from streaming_providers.providers.zdf.provider import ZdfProvider
from test_zdf_account import Resp


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000000+00:00")


def _event(uuid, canonical, title, start, end, *, show=None, genre="Gesellschaft",
           live=False, hidden=False, ptmd=None):
    node = {
        "id": uuid, "canonical": canonical, "excludeFromIndex": hidden,
        "currentMediaType": "LIVE" if live else "NOVIDEO",
        "editorialDate": _iso(start),
        "scheduledMedia": {
            "videoType": "LIVE",
            "availableFrom": _iso(start - timedelta(minutes=5)),
            "availableTo": _iso(end + timedelta(minutes=30)),
            "editorialStart": None, "editorialStop": _iso(end),
        },
        "currentMedia": {"nodes": [{
            "ptmdTemplate": ptmd, "state": "onair", "start": _iso(start),
        }] if live else []},
        "teaser": {"title": title},
        "smartCollection": {"title": show, "canonical": "x-104"} if show else None,
        "tracking": {"piano": {"click": {"target_genre": genre}}},
    }
    return node


CHANNEL = {
    "id": "292d05da", "canonical": "phoenix-live-beitrag-100", "currentMediaType": "LIVE",
    "excludeFromIndex": False, "scheduledMedia": None,
    "currentMedia": {"nodes": [{
        "ptmdTemplate": "/tmd/2/{playerId}/live/ptmd/247onAir-205", "state": "onair",
        "tvService": "PHOENIX", "start": "2025-10-03T03:16:00.000000+00:00",
    }]},
    "teaser": {"title": "phoenix im Livestream"},
}

NOW = datetime.now(timezone.utc).replace(microsecond=0)
SOON = NOW + timedelta(hours=3)
LATER = NOW + timedelta(days=10)


class FakeHttp:
    def __init__(self, nodes, fail_images=False):
        self.nodes, self.fail_images, self.calls = nodes, fail_images, []

    def get(self, url, params=None, headers=None, operation=None):
        self.calls.append(("GET", params["operationName"]))
        return Resp({"data": {"videos": {"nodes": self.nodes}}})

    def post(self, url, json=None, headers=None, operation=None):
        self.calls.append(("POST", json["operationName"]))
        if self.fail_images:
            raise RuntimeError("boom")
        ids = json["variables"]["videoIds"]
        return Resp({"data": {"videosFromSmartCollections": {"nodes": []}, "videosByIds": [
            {"id": u, "canonical": f"c-{u}", "teaser": {"imageWithoutLogo": {"layouts": {
                "dim768X432": f"https://img/{u}~768x432", "dim1280X720": f"https://img/{u}~1280x720"}}}}
            for u in ids if u != "no-image"
        ]}})


def _provider(monkeypatch, nodes, **kw):
    fake = FakeHttp(nodes, **kw)
    monkeypatch.setattr(ZdfProvider, "_setup_http_manager", lambda self, **k: fake, raising=False)
    provider = ZdfProvider()
    provider.auth._fetch_tokens = lambda: None
    return provider, fake


def test_channels_are_not_events_and_vice_versa():
    event = _event("u1", "gottesdienst-704", "Mit dir", SOON, SOON + timedelta(hours=1))
    assert is_channel_node(CHANNEL) and not is_event_node(CHANNEL)
    assert is_event_node(event) and not is_channel_node(event)
    assert not is_event_node(_event("u2", "t", "Test", SOON, LATER, hidden=True))


def test_events_listed_sorted_without_channels_and_images(monkeypatch):
    nodes = [
        CHANNEL,
        _event("late", "late-100", "Später", LATER, LATER + timedelta(hours=2), genre="Sport"),
        _event("soon", "soon-100", "Gala", SOON, SOON + timedelta(hours=2), show="Sportler des Jahres"),
        _event("soon", "soon-100", "Gala doppelt", SOON, SOON + timedelta(hours=2)),
    ]
    provider, fake = _provider(monkeypatch, nodes)
    events = provider.get_events()
    assert [e.content_id for e in events] == ["soon-100", "late-100"]
    gala = events[0]
    assert gala.name == "Gala" and gala.subtitle == "Sportler des Jahres"
    assert gala.status == EventStatus.SCHEDULED and gala.genre == "Gesellschaft"
    assert gala.start_time == SOON and gala.end_time == SOON + timedelta(hours=2)
    assert gala.logo_url == "https://img/soon~768x432"
    # one list request + ONE image request for both events
    assert fake.calls == [("GET", "getActiveLiveStreams"), ("POST", "getNotificationsForBookmarks")]


def test_running_and_ended_events(monkeypatch):
    nodes = [
        _event("run", "run-100", "Läuft", NOW - timedelta(minutes=20), NOW + timedelta(hours=1),
               live=True, ptmd="/tmd/2/{playerId}/live/ptmd/event-77"),
        _event("over", "over-100", "Überzieht", NOW - timedelta(hours=2), NOW - timedelta(minutes=10),
               live=True, ptmd="/tmd/2/{playerId}/live/ptmd/event-78"),
        _event("done", "done-100", "Vorbei", NOW - timedelta(hours=3), NOW - timedelta(hours=1)),
    ]
    provider, _ = _provider(monkeypatch, nodes)
    events = {e.content_id: e for e in provider.get_events()}
    assert set(events) == {"run-100", "over-100"}            # ended one dropped
    assert events["run-100"].status == EventStatus.LIVE
    assert events["over-100"].status == EventStatus.LIVE     # API says it still plays
    # a running event's ptmd path is cached, so playback needs no VideoByCanonical
    assert provider._ptmd_cache["run-100"][0] == "/tmd/2/ngplayer_2_5/live/ptmd/event-77"


def test_time_window_follows_base_contract(monkeypatch):
    nodes = [
        _event("a", "a-100", "A", SOON, SOON + timedelta(hours=1)),
        _event("b", "b-100", "B", LATER, LATER + timedelta(hours=1)),
    ]
    provider, _ = _provider(monkeypatch, nodes)
    only_a = provider.get_events(end_time=NOW + timedelta(days=1))
    assert [e.content_id for e in only_a] == ["a-100"]
    only_b = provider.get_events(start_time=NOW + timedelta(days=5))
    assert [e.content_id for e in only_b] == ["b-100"]
    # naive bounds (as the route passes them) must not blow up the aware comparison
    assert len(provider.get_events(start_time=datetime.now(), end_time=datetime.now() + timedelta(days=30))) == 2


def test_missing_image_and_image_failure_do_not_fail_the_list(monkeypatch):
    nodes = [_event("no-image", "n-100", "N", SOON, SOON + timedelta(hours=1))]
    provider, _ = _provider(monkeypatch, nodes)
    assert provider.get_events()[0].logo_url is None

    provider, _ = _provider(monkeypatch, nodes, fail_images=True)
    events = provider.get_events()
    assert len(events) == 1 and events[0].logo_url is None


def test_malformed_entry_is_skipped_and_list_is_cached(monkeypatch):
    broken = {"scheduledMedia": {"videoType": "LIVE"}, "id": "x"}       # no canonical
    nodes = [broken, _event("ok", "ok-100", "OK", SOON, SOON + timedelta(hours=1))]
    provider, fake = _provider(monkeypatch, nodes)
    assert [e.content_id for e in provider.get_events()] == ["ok-100"]
    provider.get_events()
    assert [c for c in fake.calls if c[0] == "GET"] == [("GET", "getActiveLiveStreams")]   # TTL cache
    provider.get_events(force_refresh=True)
    assert len([c for c in fake.calls if c[0] == "GET"]) == 2


def test_event_info_from_real_capture_shapes():
    node = _event("g", "gala-100", "Die Gala", datetime(2026, 12, 20, 19, 0, tzinfo=timezone.utc),
                  datetime(2026, 12, 20, 21, 15, tzinfo=timezone.utc), show="Sportler des Jahres", genre="Sport")
    info = ZdfEventInfo.from_api_response(node)
    assert info.start == datetime(2026, 12, 20, 19, 0, tzinfo=timezone.utc)      # editorialDate, not availableFrom
    assert info.end == datetime(2026, 12, 20, 21, 15, tzinfo=timezone.utc)       # editorialStop, not availableTo
    assert info.show == "Sportler des Jahres" and not info.is_live and info.ptmd_path is None
    # show title already part of the title is not repeated
    node2 = _event("h", "hj-100", "heute journal vom 20. Dezember 2026", NOW, SOON, show="heute journal")
    assert ZdfEventInfo.from_api_response(node2).show is None
