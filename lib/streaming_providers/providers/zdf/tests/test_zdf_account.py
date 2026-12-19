"""
ZDF optional-account tests (login, favourites) and the sign-language (DGS)
default-media fix. Fake HTTP, no network.

Run:  cd lib && pytest streaming_providers/providers/zdf/tests
(needs an empty streaming_providers/providers/__init__.py only if your pytest
collects `zdf/` as a top-level package; see the VOD tests for the same setup)
"""

import base64
import json
import time
from types import SimpleNamespace

import pytest

from streaming_providers.base.errors import AuthError
from streaming_providers.base.models.favorite import FavoriteType
from streaming_providers.providers.zdf.models import (
    jwt_expiry,
    pick_media,
    ptmd_path_from_video,
)
from streaming_providers.providers.zdf.provider import ZdfProvider


def _jwt(exp):
    def b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{b64({'alg': 'none'})}.{b64({'exp': exp})}.sig"


class Resp:
    def __init__(self, data):
        self._d = data

    def json(self):
        return self._d


class Rejected(Exception):
    def __init__(self, status):
        self.response = SimpleNamespace(status_code=status)


HEUTE_SHOW = {
    "id": "p12_sendebereich_5989212", "title": "heute-show", "canonical": "heute-show-104",
    "collectionType": "DEFAULT_WITH_SECTIONS",
    "teaser": {"title": "heute-show", "imageWithoutLogo": {"layouts": {
        "dim768X432": "https://www.zdf.de/assets/hero-heute-show-100~768x432"}}},
}
SOME_MOVIE = {"id": "movie-1", "title": "Ein Film", "canonical": "ein-film-100", "collectionType": "MOVIE"}


class FakeHttp:
    def __init__(self, token):
        self.token = token
        self.calls = []
        self.login_error = None
        self.favourites = [
            {"id": "p12_sendebereich_5989212", "type": "SMART_COLLECTION", "eventDate": 1797501645},
            {"id": "movie-1", "type": "SMART_COLLECTION", "eventDate": 1797000000},
            {"id": "x", "type": "SOMETHING_ELSE", "eventDate": 1},
        ]

    def post(self, url, data=None, json=None, headers=None, operation=None):
        self.calls.append(("POST", url, data, headers))
        if url.endswith("/identity/login"):
            if self.login_error:
                raise self.login_error
            return Resp({"token": self.token, "profile": "x", "token_type": "Bearer"})
        raise AssertionError(url)

    def get(self, url, params=None, headers=None, operation=None):
        self.calls.append(("GET", url, params, headers))
        if url.endswith("/identity/userinfo"):
            return Resp({"id": "user-1", "name": "Sebastian"})
        if url.endswith("/identity/userdetails"):
            return Resp({"favourites": self.favourites})
        if params and params.get("operationName") == "getSCTeaserDataById":
            sc_id = json.loads(params["variables"])["smartCollectionId"]
            node = {"p12_sendebereich_5989212": HEUTE_SHOW, "movie-1": SOME_MOVIE}[sc_id]
            return Resp({"data": {"smartCollectionById": node}})
        raise AssertionError(url)


@pytest.fixture
def zdf(monkeypatch):
    fake = FakeHttp(_jwt(time.time() + 3600))
    monkeypatch.setattr(ZdfProvider, "_setup_http_manager", lambda self, **kw: fake, raising=False)
    provider = ZdfProvider()
    provider.auth._fetch_tokens = lambda: None          # fallback tokens, no network
    return provider, fake


# ---------------------------------------------------------------- DGS fix
def test_pick_media_prefers_default_over_leading_dgs():
    nodes = [
        {"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/x_dgs/3", "vodMediaType": "DGS"},
        {"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/x_low/7", "vodMediaType": "DEFAULT"},
    ]
    assert pick_media(nodes)["vodMediaType"] == "DEFAULT"


def test_pick_media_without_type_skips_dgs_by_path():
    nodes = [{"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/x_dgs/3"},
             {"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/x_low/7"}]
    assert pick_media(nodes)["ptmdTemplate"].endswith("x_low/7")
    assert pick_media([]) == {}
    only_dgs = [{"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/x_dgs/3", "vodMediaType": "DGS"}]
    assert pick_media(only_dgs) is only_dgs[0]           # better than nothing


def test_video_by_canonical_resolves_default_not_first_node():
    payload = {"data": {"videoByCanonical": {"currentMedia": {"nodes": [
        {"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/x_dgs/3", "vodMediaType": "DGS"},
        {"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/x_low/7", "vodMediaType": "DEFAULT"},
    ]}}}}
    assert ptmd_path_from_video(payload).endswith("/x_low/7")


def test_live_single_node_unchanged():
    payload = {"data": {"videoByCanonical": {"currentMedia": {"nodes": [
        {"ptmdTemplate": "/tmd/2/{playerId}/live/ptmd/247onAir-203"}]}}}}
    assert ptmd_path_from_video(payload) == "/tmd/2/ngplayer_2_5/live/ptmd/247onAir-203"


# ---------------------------------------------------------------- JWT
def test_jwt_expiry():
    assert jwt_expiry(_jwt(1234)) == 1234.0
    assert jwt_expiry("not-a-jwt") is None
    assert jwt_expiry("a.b.c") is None


# ---------------------------------------------------------------- account
def test_anonymous_provider_never_logs_in(zdf):
    provider, fake = zdf
    assert provider.favorites.get_favorites() == []
    assert fake.calls == []


def test_login_and_favorites(zdf):
    provider, fake = zdf
    assert provider.set_user_credentials("user@example.de", "pw") is True

    login = [c for c in fake.calls if c[0] == "POST"][0]
    assert login[2] == {"grant_type": "password", "username": "user@example.de", "password": "pw"}
    assert login[3]["Content-Type"] == "application/x-www-form-urlencoded"
    assert login[3]["api-auth"].startswith("Bearer ")
    assert "authorization" not in login[3]              # no user token on the login itself

    favorites = provider.favorites.get_favorites()
    assert [f.content_id for f in favorites] == ["series:heute-show-104"]   # newest first, movie skipped
    show = favorites[0]
    assert show.favorite_type == FavoriteType.PROGRAM
    assert show.title == "heute-show"
    assert show.thumbnail_url.endswith("768x432")
    assert show.created_at.year == 2026

    details = [c for c in fake.calls if c[1].endswith("/identity/userdetails")][0]
    assert details[3]["authorization"] == f"Bearer {fake.token}"
    assert details[3]["api-auth"].startswith("Bearer ")
    assert sum(1 for c in fake.calls if c[0] == "POST") == 1      # one login only


def test_user_id_comes_from_userinfo_and_is_cached(zdf):
    provider, fake = zdf
    provider.auth.set_credentials(SimpleNamespace(username="u", password="p"))
    assert provider.auth.get_user_id() == "user-1"
    assert provider.auth.get_user_id() == "user-1"
    assert sum(1 for c in fake.calls if c[1].endswith("/identity/userinfo")) == 1


def test_rejected_login_is_permanent_until_credentials_change(zdf):
    provider, fake = zdf
    fake.login_error = Rejected(401)
    assert provider.set_user_credentials("u", "wrong") is False
    posts = sum(1 for c in fake.calls if c[0] == "POST")
    with pytest.raises(AuthError):
        provider.auth.get_user_token()
    assert sum(1 for c in fake.calls if c[0] == "POST") == posts      # no retry storm

    fake.login_error = None
    assert provider.set_user_credentials("u", "right") is True


def test_expired_token_triggers_relogin(zdf):
    provider, fake = zdf
    fake.token = _jwt(time.time() - 10)
    provider.auth.set_credentials(SimpleNamespace(username="u", password="p"))
    provider.auth.get_user_token()
    provider.auth.get_user_token()
    assert sum(1 for c in fake.calls if c[0] == "POST") == 2
