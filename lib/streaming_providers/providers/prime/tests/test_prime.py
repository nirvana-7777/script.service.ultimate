from urllib.parse import parse_qs, urlsplit

import pytest

from streaming_providers.base.errors import AuthError, BadRequestError
from streaming_providers.base.testing.provider_contract import check_provider
from streaming_providers.providers.prime import PrimeProvider, catalog


class Resp:
    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body

    @property
    def text(self):
        return self._body


class HttpError(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.response = type("R", (), {"status_code": status, "headers": {}})()


class FakeHttp:
    def __init__(self):
        self.calls, self.routes = [], {}

    def _do(self, method, url, **kw):
        self.calls.append((method, url, kw))
        for fragment, answer in self.routes.items():
            if fragment in url:
                if isinstance(answer, list):
                    answer = answer.pop(0)
                if isinstance(answer, Exception):
                    raise answer
                return Resp(answer)
        raise AssertionError(f"unexpected {url}")

    def get(self, url, **kw):
        return self._do("get", url, **kw)

    def post(self, url, **kw):
        return self._do("post", url, **kw)


class Store:
    def __init__(self):
        self.data = {}

    def load(self):
        return dict(self.data)

    def save(self, data):
        self.data = dict(data)


TOKEN = {"/auth/token": {"access_token": "AT", "expires_in": 3600}}
MANIFEST = {"playbackUrls": {"defaultUrlSetId": "a", "urlSets": {
    "a": {"urls": {"manifest": {"url": "https://cdn/x.mpd"}}}}}}


@pytest.fixture
def env(monkeypatch):
    http, store = FakeHttp(), Store()
    monkeypatch.setattr(PrimeProvider, "_setup_http_manager", lambda self, **kw: http)
    provider = PrimeProvider(token_store=store)
    http.routes.update(TOKEN)
    return provider, http, store


def signed_in(env):
    provider, http, store = env
    provider.import_tokens({"refresh": "RT", "deviceid": "ABC", "adp_token": "secret"})
    return provider, http, store


def test_contract():
    errors, _ = check_provider(PrimeProvider, "prime")
    assert errors == []


def test_no_network_in_init(env):
    assert env[1].calls == []


def test_import_keeps_only_what_is_needed(env):
    _, _, store = signed_in(env)
    assert store.data["refresh_token"] == "RT" and store.data["device_id"] == "abc"
    assert "adp_token" not in store.data


def test_rejected_import_keeps_old_session(env):
    provider, http, store = signed_in(env)
    http.routes["/auth/token"] = HttpError(400)
    with pytest.raises(AuthError):
        provider.import_tokens({"refresh_token": "bad", "device_id": "x"})
    assert store.data["refresh_token"] == "RT"
    with pytest.raises(BadRequestError):
        provider.import_tokens({"refresh_token": "only"})


def test_rejected_refresh_is_not_retried(env):
    provider, http, _ = signed_in(env)
    provider.auth.invalidate()
    http.routes["/auth/token"] = HttpError(400)
    before = len(http.calls)
    for _ in range(3):
        with pytest.raises(AuthError):
            provider.auth.get_access_token()
    assert len(http.calls) == before + 1


def test_manifest_headers_drm(env):
    provider, http, _ = signed_in(env)
    http.routes["GetPlaybackResources"] = MANIFEST
    assert provider.get_manifest(content_id="amzn1.dv.gti.1", drm_variant="auto") == "https://cdn/x.mpd"
    assert "Authorization" not in provider.get_manifest_headers("amzn1.dv.gti.1")
    drm = provider.get_drm(content_id="amzn1.dv.gti.1", drm_variant="software")
    assert "deviceVideoQualityOverride=SD" in drm[0].license.server_url


def test_401_refreshes_once(env):
    provider, http, _ = signed_in(env)
    http.routes["GetPlaybackResources"] = [HttpError(401), MANIFEST]
    assert provider.get_manifest(content_id="g1") == "https://cdn/x.mpd"


def test_browse_paging_and_filter(env):
    provider, http, _ = signed_in(env)
    http.routes["landing"] = {"resource": {
        "collections": [{"collectionItemList": [
            {"model": {"contentType": "MOVIE", "titleId": "m1", "title": "A", "showPrimeEmblem": True}},
            {"model": {"contentType": "MOVIE", "titleId": "m2", "title": "B"}},
            {"model": "broken"},
        ]}],
        "paginationModel": {"pageContext": {"parameters": {"serviceToken": "t/+="}}},
    }}
    page = provider.get_vod_category(content_id="movies")
    assert [e["id"] if isinstance(e, dict) else e.content_id for e in page["entries"]] == ["m1"]
    again = provider.get_vod_category(content_id="movies", cursor=page["next_cursor"])
    assert again["next_cursor"] is None


def _event_card(title_id, entitled, benefit="PRIME_SUBSCRIPTION"):
    return {"model": {
        "contentType": "LIVE_EVENT", "id": title_id, "title": title_id,
        "cardDecoration": {
            "entitlement": {"isEntitled": entitled, "benefitType": benefit},
            "beardItems": [{"type": "DYNAMIC_LIVE", "data": {
                "liveState": "UPCOMING", "startTime": 1799433000000,
                "endTime": 1799448300000}}]}}}


def test_events_come_from_the_cards(env):
    provider, http, _ = signed_in(env)
    http.routes["landing"] = {"resource": {"collections": [{"collectionItemList": [
        _event_card("e1", True), _event_card("e2", False),
        _event_card("e3", True, "THIRD_PARTY_SUBSCRIPTION_FREE_WITH_ADS"), _event_card("e1", True)]}]}}
    events = provider.get_events()
    assert [e.content_id for e in events] == ["event_e1"]
    assert events[0].start_time.year == 2027 and events[0].end_time > events[0].start_time
    assert not [c for c in http.calls if "detail" in c[1]]


def test_event_playback_is_live(env):
    provider, http, _ = signed_in(env)
    http.routes["GetPlaybackResources"] = MANIFEST
    assert provider.get_manifest(content_id="event_e1") == "https://cdn/x.mpd"
    license_url = provider.get_drm(content_id="event_e1")[0].license.server_url
    for url in (http.calls[-1][1], license_url):
        query = parse_qs(urlsplit(url).query)
        assert query["asin"] == ["e1"] and query["videoMaterialType"] == ["LiveStreaming"]


def test_logout_clears(env):
    provider, _, store = signed_in(env)
    provider.logout()
    assert store.data == {}
    with pytest.raises(AuthError):
        provider.get_manifest(content_id="g1")


def _register_routes(http):
    from Crypto.PublicKey import RSA
    key = RSA.generate(2048).export_key("PEM", pkcs=8).decode()
    http.routes["/auth/register"] = {"response": {"success": {"tokens": {
        "mac_dms": {"adp_token": "A", "device_private_key": key}}}}}
    http.routes["FirsProxy"] = (
        f"<response><adp_token>B</adp_token><device_private_key>{key}</device_private_key></response>")
    http.routes["/auth/token"] = {"access_token": "AT", "refresh_token": "RT", "expires_in": 3600}


def test_url_sign_in_is_gone(env):
    with pytest.raises(BadRequestError):
        env[0].start_link("url")
    assert env[1].calls == []


def test_code_sign_in_polls(env):
    provider, http, store = env
    _register_routes(http)
    success = http.routes["/auth/register"]
    pending = HttpError(401)
    http.routes["/auth/register"] = [pending, success]
    http.routes["codepair"] = {"public_code": "ABCDE", "private_code": "p",
                               "expires_in": 600, "polling_interval_in_seconds": "5"}
    assert provider.start_link("code")["code"] == "ABCDE"
    assert provider.complete_link() == "pending"
    calls = len(http.calls)
    assert provider.complete_link() == "pending" and len(http.calls) == calls   # throttled
    provider._pending_link["polled_at"] = 0
    assert provider.complete_link() == "logged_in"
    with pytest.raises(BadRequestError):
        provider.complete_link()
    assert set(store.data) == {"link_device_id", "device_id", "refresh_token",
                               "access_token", "expires_at"}
    device = store.data["device_id"]
    provider.logout()
    assert store.data == {"link_device_id": device}


def test_playback_query_matches_source_script(env):
    """Pin every parameter: one mistyped value is answered PRS.InvalidRequest."""
    provider, _, _ = signed_in(env)
    query = parse_qs(urlsplit(provider._api.resources_url("g1", "PlaybackUrls", "UHD")).query)
    assert {k: v[0] for k, v in query.items()} == {
        "asin": "g1", "deviceTypeID": "A43PXU4ZN2AL1", "firmware": "1", "deviceID": "abc",
        "marketplaceID": "A1PA6795UKMFR9", "format": "json", "version": "2",
        "gascEnabled": "false", "resourceUsage": "ImmediateConsumption",
        "consumptionType": "Streaming", "deviceDrmOverride": "CENC",
        "deviceStreamingTechnologyOverride": "DASH", "deviceProtocolOverride": "Https",
        "deviceBitrateAdaptationsOverride": "CVBR,CBR", "audioTrackId": "all",
        "languageFeature": "MLFv2", "videoMaterialType": "Feature",
        "desiredResources": "PlaybackUrls", "supportedDRMKeyScheme": "DUAL_KEY",
        "deviceVideoCodecOverride": "H264,H265", "deviceVideoQualityOverride": "UHD",
    }


def test_images_fill_roles():
    base = "https://m.media-amazon.com/images/S/x/"
    card = catalog.images({"titleImageUrls": {
        "COVER": base + "c.jpg", "HERO": base + "h.jpg", "POSTER": base + "p.jpg",
        "BOX_ART": base + "b.jpg", "TITLE_LOGO": base + "l.png"}})
    assert card.to_dict() == {
        "thumb": base + "c._SX640_.jpg", "fanart": base + "h._SX1920_.jpg",
        "poster": base + "p._SX600_.jpg", "clearlogo": base + "l._SX800_.png"}

    header = catalog.images({
        "coverImageUrl": base + "p._UY2000_.jpg", "coverImageUrl16x9": base + "w.jpg",
        "imageUrl": base + "w.jpg", "heroImageUrl": base + "w.jpg"})
    assert header.thumb == base + "w._SX640_.jpg"
    assert header.poster == base + "p._SX600_.jpg"
    assert header.fanart is None
    assert catalog.images({}) is None


def test_credits_map_to_person_data():
    url = "http://ecx.images-amazon.com/images/M/abc@._V1_.jpg"
    people = catalog.credits({"related": {"contributors": {
        "cast": [{"id": "/name/nm1423955/", "name": "Lucy Hale", "image": {"url": url}},
                 {"id": "/name/nm1423955/", "name": "Lucy Hale"},
                 {"id": "/name/nm1/", "name": ""}],
        "directors": [{"id": "/name/nm0513598/", "name": "David Lipper"}]}}})
    assert [p.to_dict() for p in people["cast_details"]] == [{
        "id": "nm1423955", "name": "Lucy Hale",
        "image": "http://ecx.images-amazon.com/images/M/abc@._SX300_.jpg"}]
    assert people["directors_details"][0].image is None
    assert catalog.credits({}) == {}


def _station(sid, title, icon="ENTITLED_ICON", schedule=()):
    return {"model": {
        "stationId": sid, "stationTitle": title, "stationImageUrl": "https://logo/x.png",
        "messagePresentation": {"entitlementMessageSlot": [{"imageId": icon}]},
        "schedule": list(schedule)}}


def _airing(start_ms):
    return {"startTime": start_ms, "endTime": start_ms + 900000,
            "airingAttributes": ["LIVE", "NOW"],
            "titleModel": {"id": "p1", "title": "20 Uhr", "seriesTitle": "Tagesschau",
                           "contentType": "EPISODE", "regulatoryRating": "0"}}


def test_live_tv(env):
    provider, http, _ = signed_in(env)
    first, later = _airing(1798830000000), _airing(1798830900000)
    http.routes["landing"] = {"resource": {"collections": [
        {"collectionItemList": [_station("s1", "Das Erste ", schedule=[later])]},
        {"collectionItemList": [_station("s1", "Das Erste ", schedule=[first, later]),
                                _station("s2", "Add-on", icon="OTHER")]},
    ]}}
    channels = provider.get_channels()
    assert [(c.name, c.content_id) for c in channels] == [("Das Erste", "station_s1")]
    entries = provider.get_epg("station_s1")
    assert [e.start for e in entries] == [1798830000, 1798830900]
    assert (entries[0].title, entries[0].episode_name) == ("Tagesschau", "20 Uhr")
    assert list(provider.get_epg_grid()) == ["station_s1"]

    http.routes["GetPlaybackResources"] = MANIFEST
    assert provider.get_manifest(content_id="station_s1") == "https://cdn/x.mpd"
    query = parse_qs(urlsplit(http.calls[-1][1]).query)
    assert query["asin"] == ["s1"] and query["videoMaterialType"] == ["LiveStreaming"]
    license_url = provider.get_drm(content_id="station_s1")[0].license.server_url
    assert "videoMaterialType=LiveStreaming" in license_url and "asin=s1" in license_url
    assert "Authorization" not in provider.get_manifest_headers("station_s1")


def test_live_tv_signed_out(env):
    assert env[0].get_channels() == []
    assert env[1].calls == []
