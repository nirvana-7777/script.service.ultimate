"""Offline tests for HRTi watch positions."""

import pytest

from streaming_providers.base.errors import ItemNotFoundError, OperationFailedError
from streaming_providers.base.models.bookmark import ContentType
from streaming_providers.providers.hrti.bookmarks_manager import HRTiBookmarksManager
from streaming_providers.providers.hrti.tests.test_favorites import Http, auth_for
from streaming_providers.providers.hrti.tests.test_hrti import Resp


def entry(entry_id, video_id, offset, epg=None):
    return {"id": entry_id, "video_id": video_id, "epg_program_id": epg,
            "offset": offset, "max_offset": "00:28:58" if offset else None}


ENTRIES = [
    entry("169196", "5978", "00:01:45", epg="3347906"),
    entry("362899", "15491", None),
    entry("365624", "100013", "00:13:50"),
]


def manager(*responses, duration=None):
    http = Http(*responses)
    return http, HRTiBookmarksManager(
        http_manager=http, auth=auth_for(http), country="hr", config={},
        titles=lambda ids: {i: "T" for i in ids}, duration=lambda i: duration)


def test_read_takes_vod_positions_only():
    _, bookmarks = manager(Resp(ENTRIES))
    assert [(b.content_id, b.position_seconds, b.duration_seconds, b.title)
            for b in bookmarks.get_bookmarks()] == [("video_100013", 830, 1738, "T")]


def test_save_posts_the_captured_body():
    http, bookmarks = manager(Resp(ENTRIES))
    bookmarks.update_bookmark("video_100013", 830, ContentType.VOD, duration_seconds=1738)
    assert http.calls[0][2]["json"] == [
        {"max_offset": "00:28:58", "offset": "00:13:50", "type": "watched",
         "video_id": 100013}]


def test_save_without_duration_writes_nothing():
    http, bookmarks = manager()
    with pytest.raises(OperationFailedError):
        bookmarks.update_bookmark("video_100013", 830, ContentType.VOD)
    assert not http.calls


def test_delete_removes_the_position():
    http, bookmarks = manager(Resp(ENTRIES), Resp([]))
    bookmarks.delete_bookmark("video_100013")
    assert http.calls[1][1].endswith("/id/365624")


def test_delete_leaves_the_watchlist_alone():
    http, bookmarks = manager(Resp(ENTRIES))
    with pytest.raises(ItemNotFoundError):
        bookmarks.delete_bookmark("video_15491")
    assert len(http.calls) == 1


def test_completed_without_duration_uses_the_catalogue():
    http, bookmarks = manager(Resp(ENTRIES), duration=1738)
    bookmarks.update_bookmark("video_100013", -1, ContentType.VOD)
    assert http.calls[0][2]["json"][0]["offset"] == "00:28:58"
