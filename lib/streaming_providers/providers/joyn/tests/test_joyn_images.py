from streaming_providers.providers.joyn.images import extract_image_set

I = "https://img.joyn.de/x"


def test_lane_asset_separates_thumb_and_poster():
    images = extract_image_set({
        "primaryImage": {"url": f"{I}/a.jpg/profile:nextgen-web-heroportrait-243x365",
                         "defaultIconicImageUrl": f"{I}/a.jpg/profile:nextgen-web-primary-503x"},
        "heroPortrait": {"url": f"{I}/p.jpg/profile:nextgen-web-heroportrait-243x365"},
        "artLogoImage": {"url": f"{I}/l.png/profile:nextgen-web-artlogo-210x86"},
        "iconicImage": None,
    })
    assert images.thumb.endswith("primary-503x")
    assert "/p.jpg/" in images.poster
    assert "/l.png/" in images.clearlogo
    assert images.fanart is None


def test_detail_asset_has_fanart_and_largest_logo():
    images = extract_image_set({
        "primaryImage": {"url": f"{I}/a.jpg/profile:nextgen-web-primarycut-1920x1080"},
        "cardImage": {"url": f"{I}/a.jpg/profile:nextgen-web-livestill-503x283"},
        "heroImageDesktop": {"url": f"{I}/h.jpg/profile:nextgen-web-herolandscape-1920x"},
        "artLogoImage": {"s": f"{I}/l.png/s", "xl": f"{I}/l.png/xl"},
    })
    assert images.thumb.endswith("livestill-503x283")
    assert "/h.jpg/" in images.fanart
    assert images.clearlogo.endswith("/xl")
    assert images.poster is None


def test_no_artwork():
    assert extract_image_set({"primaryImage": None, "iconicImage": None}) is None
