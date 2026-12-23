from streaming_providers.providers.magenta2.vod_links import (
    map_launch_link,
    vod_id_from_program,
)

ZDF = (
    "https://www.zdf.de/video/serien/friesland-102/"
    "friesland---moerderische-bescherung-100?at_medium=StreamingGuide"
)


def test_vod_id_needs_an_offer_and_an_id():
    raw = {
        "dt$originalIds": {"ftvRelatedVODContentID": "GN_EP019130580028"},
        "dt$relatedVODSubscriptions": {"FTV_OTT_DT": "ftv-web"},
    }
    assert vod_id_from_program(raw) == "GN_EP019130580028"
    assert vod_id_from_program({**raw, "dt$relatedVODSubscriptions": {}}) is None
    assert vod_id_from_program({**raw, "dt$originalIds": {}}) is None


def test_zdf_link():
    assert map_launch_link("zdf", ZDF) == {
        "provider": "zdf",
        "content_id": "video:friesland---moerderische-bescherung-100",
    }


def test_unknown_links_are_rejected():
    assert map_launch_link("ard", "https://www.ardmediathek.de/video/x") is None
    assert map_launch_link("zdf", "https://evil.example/video/x") is None
    assert map_launch_link("zdf", "https://www.zdf.de/serien/friesland-102") is None
