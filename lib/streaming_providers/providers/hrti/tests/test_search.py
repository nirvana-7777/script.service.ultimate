"""Offline tests for HRTi VOD search."""

from streaming_providers.providers.hrti.tests.test_hrti import Resp
from streaming_providers.providers.hrti.tests.test_vod import manager


def answer(ids, total):
    videos = [{"id": i, "title": {"title_long": f"T{i}"}} for i in sorted(ids, reverse=True)]
    return Resp({"videos": videos, "total_results": total,
                 "video_listings": [{"alternatives": [{"list": ids}]}]})


def test_types_are_chained_in_relevance_order():
    http, vod = manager(answer(["1"], 1), answer(["3", "2"], 2), answer(["4"], 5))
    page = vod.search_vod("Dubrovnik", page_size=4)
    assert [e.content_id for e in page] == ["series_1", "video_3", "video_2", "video_4"]
    assert page.next_cursor == "2:1"
    assert "/limit/1/offset/0/" in http.calls[2][1]


def test_cursor_continues_and_ends():
    http, vod = manager(answer(["5"], 2))
    page = vod.search_vod("Dubrovnik", cursor="2:1")
    assert [e.content_id for e in page] == ["video_5"] and page.next_cursor is None
    assert "/offset/1/" in http.calls[0][1]


def test_no_hits_and_query_encoding():
    http, vod = manager(Resp({}), Resp({}), Resp({}))
    page = vod.search_vod(" Najljep\u0161i  vrtovi/? ")
    assert not page.entries and page.next_cursor is None
    assert http.calls[0][1].endswith("/all/Najljep%C5%A1i%20vrtovi%20%3F")


def test_blank_query_makes_no_request():
    http, vod = manager()
    assert not vod.search_vod("  ").entries and not http.calls
