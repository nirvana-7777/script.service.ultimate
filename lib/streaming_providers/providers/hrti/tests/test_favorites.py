"""Offline tests for the HRTi watchlist."""

import pytest

from streaming_providers.base.errors import ItemNotFoundError, OperationFailedError
from streaming_providers.providers.hrti.favorites_manager import HRTiFavoritesManager
from streaming_providers.providers.hrti.tests.test_hrti import Resp
from streaming_providers.providers.hrti.tests.test_vod import Auth


class ProfileAuth(Auth):
    profile_id = "73017"


class Http:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def _next(self, method, url, **kw):
        self.calls.append((method, url, kw))
        return self.responses.pop(0)

    def get(self, url, **kw):
        return self._next("get", url, **kw)

    def post(self, url, **kw):
        return self._next("post", url, **kw)

    def delete(self, url, **kw):
        return self._next("delete", url, **kw)


def listing(*ids):
    return Resp({
        "video_listings": [{"id": "356", "alternatives": [{"list": list(ids)}]}],
        "videos": [{"id": i, "series": True, "title": {"title_long": "T"}} for i in ids],
    })


def manager(*responses, auth=None):
    http = Http(*responses)
    return http, HRTiFavoritesManager(
        http_manager=http, auth=auth or ProfileAuth(), country="hr", config={})


def test_read():
    http, fav = manager(listing("15491"))
    assert [(f.content_id, f.title) for f in fav.get_favorites()] == [("series_15491", "T")]
    assert http.calls[0][1].endswith("/personal_listing_id/356/profile_id/73017")


def test_missing_profile_id_is_an_error_not_an_empty_list():
    _, fav = manager(auth=Auth.__new__(type("A", (Auth,), {"profile_id": None})))
    with pytest.raises(OperationFailedError):
        fav.get_favorites()


def test_add_posts_the_captured_body():
    http, fav = manager(listing(), Resp([]))
    fav.add_favorite("series_15491")
    assert http.calls[1][2]["json"] == {"type": "watchlist", "video_id": 15491}


def test_remove_deletes_the_watchlist_entry_only():
    entries = [
        {"id": "1", "video_id": "15491", "offset": "00:01:00", "epg_program_id": None},
        {"id": "362796", "video_id": "15491", "offset": None, "epg_program_id": None},
    ]
    http, fav = manager(listing("15491"), Resp(entries), Resp([]))
    fav.remove_favorite("series_15491")
    assert [c[0] for c in http.calls] == ["get", "post", "delete"]
    assert http.calls[2][1].endswith("/response/true/id/362796")


def test_remove_of_unlisted_title_writes_nothing():
    http, fav = manager(listing())
    with pytest.raises(ItemNotFoundError):
        fav.remove_favorite("series_15491")
    assert len(http.calls) == 1
