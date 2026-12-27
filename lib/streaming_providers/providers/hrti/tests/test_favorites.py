"""Offline tests for the HRTi watchlist."""

import time

import pytest

from streaming_providers.base.errors import ItemNotFoundError, OperationFailedError
from streaming_providers.providers.hrti.auth import HRTiAuth
from streaming_providers.providers.hrti.favorites_manager import HRTiFavoritesManager
from streaming_providers.providers.hrti.profile_manager import HRTiProfileManager
from streaming_providers.providers.hrti.tests.test_hrti import Resp, Store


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

    def put(self, url, **kw):
        return self._next("put", url, **kw)

    def delete(self, url, **kw):
        return self._next("delete", url, **kw)


PROFILES = {"profile": [
    {"id": "73017", "first_name": "Owner", "last_name": {}, "is_default": "1",
     "is_kids": "0", "profile_lock": "0", "rating": "15+", "avatar": {}},
    {"id": "73020", "first_name": "Juhuhu", "is_default": {}, "is_kids": "1",
     "profile_lock": "0"},
]}


def auth_for(http, **extra):
    store = Store(spectar_device_id="dev-1", session_token="sess",
                  api_sid_token="SID", api_sid_time=str(time.time()), **extra)
    return HRTiAuth(http_manager=http, store=store)


def listing(*ids):
    return Resp({
        "video_listings": [{"id": "356", "alternatives": [{"list": list(ids)}]}],
        "videos": [{"id": i, "series": True, "title": {"title_long": "T"}} for i in ids],
    })


def manager(*responses, **stored):
    http = Http(*responses)
    return http, HRTiFavoritesManager(
        http_manager=http, auth=auth_for(http, **stored), country="hr", config={})


def profiles(*responses, **stored):
    http = Http(*responses)
    return http, HRTiProfileManager(auth_for(http, **stored))


def test_read_uses_the_default_profile():
    http, fav = manager(Resp(PROFILES), listing("15491"))
    assert [(f.content_id, f.title) for f in fav.get_favorites()] == [("series_15491", "T")]
    assert http.calls[1][1].endswith("/personal_listing_id/356/profile_id/73017")


def test_add_posts_the_captured_body():
    http, fav = manager(Resp(PROFILES), listing(), Resp([]))
    fav.add_favorite("series_15491")
    assert http.calls[2][2]["json"] == {"type": "watchlist", "video_id": 15491}


def test_remove_deletes_the_watchlist_entry_only():
    entries = [
        {"id": "1", "video_id": "15491", "offset": "00:01:00", "epg_program_id": None},
        {"id": "362899", "video_id": "15491", "offset": None, "epg_program_id": None},
    ]
    http, fav = manager(Resp(entries), Resp([]))
    fav.remove_favorite("series_15491")
    assert [c[0] for c in http.calls] == ["get", "delete"]
    assert http.calls[1][1].endswith("/response/true/id/362899")


def test_remove_of_unlisted_title_deletes_nothing():
    http, fav = manager(Resp([]))
    with pytest.raises(ItemNotFoundError):
        fav.remove_favorite("series_15491")
    assert len(http.calls) == 1


def test_no_writes_for_another_profile():
    http, fav = manager(Resp(PROFILES), profile_id="73020")
    with pytest.raises(OperationFailedError):
        fav.add_favorite("series_15491")
    assert [c[0] for c in http.calls] == ["get"]


def test_profile_list_and_select():
    _, manager_ = profiles(Resp(PROFILES), Resp(PROFILES))
    assert [(p.profile_id, p.profile_type) for p in manager_.get_profiles()] == [
        ("73017", "adult"), ("73020", "kids")]
    manager_.select_profile("73020")
    assert manager_.get_active_profile_id() == "73020"


def test_rename_sends_the_whole_profile():
    http, manager_ = profiles(Resp(PROFILES), Resp({"message": "ok", "error": ""}),
                              Resp(PROFILES))
    manager_.update_profile("73017", name="New")
    assert http.calls[1][2]["json"] == {
        "id": "73017", "is_kids": False, "profile_lock": False, "first_name": "New",
        "last_name": "", "rating": "15+", "avatar": ""}


def test_default_profile_cannot_be_deleted():
    http, manager_ = profiles(Resp(PROFILES))
    with pytest.raises(OperationFailedError):
        manager_.delete_profile("73017")
    assert len(http.calls) == 1
