# streaming_providers/providers/joyn/images.py
"""
Joyn artwork → ImageSet.

Which keys are present depends on the query (lane, movie detail, search ...):

    primaryImage.defaultIconicImageUrl   16:9 (lanes)
    cardImage.url                        16:9 (detail pages)
    primaryImage.url                     profile varies: 16:9 on detail pages,
                                         a portrait crop in lanes
    heroPortrait.url                     dedicated portrait artwork
    heroImageDesktop.url                 wide key art (detail pages)
    artLogoImage                         title logo

URLs are used as delivered; no CDN profile is rewritten.
"""

from typing import Any, Dict, Optional

from ...base.models.images import ImageSet


def _get(asset: Dict[str, Any], key: str, *fields: str) -> Optional[str]:
    """First non-empty field of an image block. Joyn sends null for missing blocks."""
    block = asset.get(key) or {}
    for name in fields or ("url",):
        if block.get(name):
            return block[name]
    return None


def _source(url: Optional[str]) -> Optional[str]:
    """The underlying file, ignoring the CDN profile."""
    return url.split("/profile:")[0] if url else None


def extract_image_set(asset: Dict[str, Any]) -> Optional[ImageSet]:
    primary = _get(asset, "primaryImage")
    thumb = (
        _get(asset, "primaryImage", "defaultIconicImageUrl")
        or _get(asset, "cardImage")
        or primary
        or _get(asset, "heroImageDesktop")
        or _get(asset, "iconicImage")
        or _get(asset, "heroPortrait")
    )

    poster = _get(asset, "heroPortrait")
    if not poster and primary and "heroportrait" in primary:
        poster = primary

    fanart = _get(asset, "heroImageDesktop")
    if _source(fanart) == _source(thumb):
        fanart = None

    images = ImageSet(
        thumb=thumb,
        fanart=fanart,
        poster=poster,
        clearlogo=_get(asset, "artLogoImage", "xl", "l", "url", "m", "original"),
    )
    return None if images.is_empty else images
