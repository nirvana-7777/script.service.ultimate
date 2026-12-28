import json
from unittest.mock import MagicMock

import pytest

from streaming_providers.base.errors import ServerError
from streaming_providers.providers.zdf import vod_ids
from streaming_providers.providers.zdf.constants import ZdfDefaults
from streaming_providers.providers.zdf.vod_manager import ZdfVodManager

MEDIA = {"nodes": [{"ptmdTemplate": "/tmd/2/{playerId}/vod/ptmd/tivi/x/1",
                    "vodMediaType": "DEFAULT", "duration": 60}]}


def _page():
    items = [
        {"collectionType": "MOVIE", "title": "Heidi",
         "video": {"canonical": "heidi-film-100", "currentMedia": MEDIA}},
        {"collectionType": "SEASON_SERIES", "title": "Zogg", "canonical": "zogg-104"},
        {"contentType": "EPISODE", "canonical": "logo-1", "currentMedia": MEDIA},
        {"contentType": "LIVE", "canonical": "kika-live"},
        {"__typename": "CuratedCollection", "canonical": "kinder-zdfchen-100"},
    ]
    lane = {"__typename": "StaticHorizontalCluster", "id": "curated_collection#a#lane_1",
            "title": "Filme", "items": {"nodes": items}}
    collection = {"canonical": ZdfDefaults.KIDS_PAGE_CANONICAL,
                  "modules": {"nodes": [lane, {"__typename": "StaticContentPromo"}]}}
    flight = '3d:["$",{"collection":%s}]' % json.dumps(collection, separators=(",", ":"))
    half = len(flight) // 2
    return "".join("<script>self.__next_f.push([1,%s])</script>" % json.dumps(p)
                   for p in (flight[:half], flight[half:]))


def _manager():
    http = MagicMock()
    http.get.return_value.text = _page()
    return ZdfVodManager(http_manager=http, auth=MagicMock(), country="DE",
                         config=MagicMock()), http


def test_root_has_kids_folder_without_request():
    manager, http = _manager()
    ids = [e.content_id for e in manager.get_vod_category("").entries]
    assert vod_ids.ROOT_KIDS in ids
    http.get.assert_not_called()


def test_lanes_items_paging_and_cache():
    manager, http = _manager()
    lanes = manager.get_vod_category(vod_ids.ROOT_KIDS).entries
    assert [(e.name, e.content_id) for e in lanes] == [("Filme", "kinder:lane_1")]
    first = manager.get_vod_category("kinder:lane_1", page_size=2)
    assert [e.content_id for e in first.entries] == ["video:heidi-film-100", "series:zogg-104"]
    rest = manager.get_vod_category("kinder:lane_1", cursor=first.next_cursor, page_size=2)
    assert [e.content_id for e in rest.entries] == ["video:logo-1"]
    assert rest.next_cursor is None
    assert http.get.call_count == 1


def test_unreadable_page_raises_and_is_not_cached():
    manager, http = _manager()
    http.get.return_value.text = "<html></html>"
    with pytest.raises(ServerError):
        manager.get_vod_category(vod_ids.ROOT_KIDS)
    http.get.return_value.text = _page()
    assert manager.get_vod_category(vod_ids.ROOT_KIDS).entries


def test_kids_ids_belong_to_vod_only():
    for content_id in (vod_ids.ROOT_KIDS, "kinder:lane_1"):
        assert vod_ids.is_vod_id(content_id)
