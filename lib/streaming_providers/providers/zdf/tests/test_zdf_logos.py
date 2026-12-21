"""ZDF channel logo tests: fake HTTP, no network.

Run:  cd lib && pytest streaming_providers/providers/zdf/tests
"""

from streaming_providers.providers.zdf.provider import ZdfProvider
from test_zdf_account import Resp
from test_zdf_events import CHANNEL, SOON, LATER, _event


def _channel(uuid, canonical, service):
    media = dict(CHANNEL["currentMedia"]["nodes"][0], tvService=service)
    return dict(CHANNEL, id=uuid, canonical=canonical, currentMedia={"nodes": [media]})


NODES = [
    _channel("u1", "zdf-live-beitrag-100", "ZDF"),
    _channel("u2", "phoenix-live-beitrag-100", "PHOENIX"),
    _event("e1", "event-100", "Event", SOON, LATER),
    dict(_channel("t1", "test-100", "TEST"), excludeFromIndex=True),
]


class Http:
    def __init__(self, fail=False, omit=()):
        self.fail, self.omit, self.posts = fail, omit, []

    def get(self, url, params=None, headers=None, operation=None):
        return Resp({"data": {"videos": {"nodes": NODES}}})

    def post(self, url, json=None, headers=None, operation=None, timeout=None):
        ids = json["variables"]["videoIds"]
        self.posts.append((ids, timeout))
        if self.fail:
            raise RuntimeError("boom")
        return Resp({"data": {"videosByIds": [
            {"id": u, "canonical": f"c-{u}", "teaser": {"imageWithoutLogo": {"layouts": {
                "dim768X432": f"https://img/{u}~768", "dim384X216": f"https://img/{u}~384"}}}}
            for u in ids if u not in self.omit
        ]}})


def _channels(monkeypatch, http):
    provider = ZdfProvider()
    manager = provider._build_channels()
    manager.http_manager = manager._images.http_manager = http
    monkeypatch.setattr(manager.auth, "build_list_headers", lambda: {})
    return manager


def _logos(channels):
    return {c.content_id: c.logo_url for c in channels}


def test_logos_resolved_in_one_request_and_cached(monkeypatch):
    http = Http()
    manager = _channels(monkeypatch, http)
    expected = {"zdf-live-beitrag-100": "https://img/u1~384",
                "phoenix-live-beitrag-100": "https://img/u2~384"}
    assert _logos(manager.get_channels()) == expected
    assert _logos(manager.get_channels()) == expected
    assert http.posts == [(["u1", "u2"], 5)]


def test_failure_keeps_channels_and_retries(monkeypatch):
    http = Http(fail=True)
    manager = _channels(monkeypatch, http)
    assert _logos(manager.get_channels()) == {
        "zdf-live-beitrag-100": None, "phoenix-live-beitrag-100": None}
    http.fail = False
    assert all(_logos(manager.get_channels()).values())


def test_missing_uuid_only_affects_that_channel(monkeypatch):
    manager = _channels(monkeypatch, Http(omit=("u2",)))
    assert _logos(manager.get_channels()) == {
        "zdf-live-beitrag-100": "https://img/u1~384", "phoenix-live-beitrag-100": None}
