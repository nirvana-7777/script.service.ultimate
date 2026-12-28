# streaming_providers/providers/zdf/vod_ids.py
"""
VOD content_id grammar of the ZDF provider (the ONE place that knows it).

    ""                       root
    root:channels            "Sender" folder (content-owner collections)
    root:genres              "Genres & mehr" folder (genre / pub-form / fsk collections)
    root:kinder              "Kinder" folder (lanes of the curated page zdf.de/kinder)
    kinder:<laneKey>         the entries of one of those lanes
    meta:<collectionId>      MetaCollection list, e.g. meta:pub-form-10004 (Filme)
    series:<canonical>       a series: seasons (or, with one season, its episodes)
    season:<canonical>~<id>  the episodes of one season (<id> = season id, NOT its number)
    video:<canonical>        playable video (movie or episode)

Live channel ids are bare canonicals ("zdf-live-beitrag-100"); every VOD id
carries a prefix, so the router can tell them apart without any I/O
(ZdfChannelManager.handles_content_id rejects prefixed ids).

Season ids are UUIDs or editorial ids like "heidi_season_1"; canonicals are
[a-z0-9-]. Neither contains "~", which is therefore the separator.
"""

from typing import Optional, Tuple

ROOT_CHANNELS = "root:channels"
ROOT_GENRES = "root:genres"

ROOT_KIDS = "root:kinder"

PREFIX_ROOT = "root:"
PREFIX_KIDS = "kinder:"
PREFIX_META = "meta:"
PREFIX_SERIES = "series:"
PREFIX_SEASON = "season:"
PREFIX_VIDEO = "video:"

_PREFIXES = (PREFIX_ROOT, PREFIX_META, PREFIX_SERIES, PREFIX_SEASON, PREFIX_VIDEO, PREFIX_KIDS)
SEASON_SEP = "~"


def is_vod_id(content_id: str) -> bool:
    """True for every prefixed VOD id (the empty root id is NOT included)."""
    return bool(content_id) and content_id.startswith(_PREFIXES)


def meta_id(collection_id: str) -> str:
    return PREFIX_META + collection_id


def series_id(canonical: str) -> str:
    return PREFIX_SERIES + canonical


def season_id(canonical: str, season: str) -> str:
    return f"{PREFIX_SEASON}{canonical}{SEASON_SEP}{season}"


def video_id(canonical: str) -> str:
    return PREFIX_VIDEO + canonical


def parse(content_id: str) -> Tuple[str, str]:
    """
    ("root"|"meta"|"series"|"season"|"video"|"", value) or ("unknown", content_id).
    The empty id is the root: ("", "").
    """
    if not content_id:
        return "", ""
    for prefix in _PREFIXES:
        if content_id.startswith(prefix):
            return prefix[:-1], content_id[len(prefix):]
    return "unknown", content_id


def split_season(value: str) -> Optional[Tuple[str, str]]:
    """'heidi-114~heidi_season_1' -> ('heidi-114', 'heidi_season_1'); None if malformed."""
    canonical, sep, season = value.partition(SEASON_SEP)
    if not sep or not canonical or not season:
        return None
    return canonical, season
