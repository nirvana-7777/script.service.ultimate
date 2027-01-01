# streaming_providers/providers/prime/catalog.py
"""Pure parsers and the node-id grammar. No network, no state."""

import base64
import json
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

from ...base.models.epg_models import PersonData
from ...base.models.images import ImageSet

PageRef = Tuple[str, str, str]          # pageType, pageId, serviceToken

MOVIES_ID = "movies"
SERIES_ID = "tvshows"
SHOW_PREFIX = "series_"
SEASON_PREFIX = "season_"
CATEGORY_PREFIX = "cat_"
STATION_PREFIX = "station_"        # linear channels
SHOW_TYPES = ("SEASON", "TV_SHOW", "SHOW")

_BLOCK_MARKERS = (
    "wow", "dazn", "rtl+", "hbo max", "nba league pass", "apple tv", "eurosport",
    "pay-per-view", "buchen", "gratiszeitraum", "leihen", "kaufen", "\u20ac",
)


def encode_ref(ref: PageRef) -> str:
    return base64.urlsafe_b64encode(json.dumps(list(ref)).encode()).decode().rstrip("=")


def decode_ref(value: str) -> Optional[PageRef]:
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        page_type, page_id, token = json.loads(raw)
        return str(page_type), str(page_id), str(token)
    except (ValueError, TypeError):
        return None


def is_playable_id(content_id: str) -> bool:
    return bool(content_id) and content_id not in (MOVIES_ID, SERIES_ID) and not (
        content_id.startswith((SHOW_PREFIX, SEASON_PREFIX, CATEGORY_PREFIX, STATION_PREFIX))
    )


def models(resource: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
    for collection in resource.get("collections") or []:
        for item in collection.get("collectionItemList") or []:
            model = item.get("model")
            if isinstance(model, dict):
                yield model


def title_id(model: Dict[str, Any]) -> str:
    link = model.get("linkAction") or {}
    return link.get("titleId") or model.get("titleId") or model.get("id") or ""


def kind(model: Dict[str, Any]) -> str:
    return str(model.get("contentType") or "").upper()


def included(model: Dict[str, Any]) -> bool:
    cues = model.get("entitlementCues")
    if isinstance(cues, dict) and cues.get("entitlementType"):
        return cues["entitlementType"] == "Entitled"
    return model.get("showPrimeEmblem") is True or model.get("imageNeedsPrimeSash") is True


def stations(resource: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
    """linearStationCard models that the account may watch."""
    for model in models(resource):
        if not model.get("stationId") or not model.get("stationTitle"):
            continue
        slot = (model.get("messagePresentation") or {}).get("entitlementMessageSlot") or []
        if any(m.get("imageId") == "ENTITLED_ICON" for m in slot if isinstance(m, dict)):
            yield model


def next_page(resource: Dict[str, Any]) -> Optional[PageRef]:
    params = ((resource.get("paginationModel") or {}).get("pageContext") or {}).get("parameters") or {}
    if not params.get("serviceToken"):
        return None
    return params.get("pageType") or "", params.get("pageId") or "", params["serviceToken"]


def categories(resource: Dict[str, Any]) -> List[Tuple[str, PageRef]]:
    found: List[Tuple[str, PageRef]] = []
    for group in resource.get("categoryGroups") or []:
        for category in group.get("categories") or []:
            action = category.get("action") or {}
            params = (action.get("pageContext") or {}).get("parameters") or {}
            if not params.get("serviceToken"):
                continue
            # label field not confirmed against a capture: see README
            label = next(
                (str(src[key]) for src in (category, action)
                 for key in ("name", "title", "displayText", "text", "label")
                 if isinstance(src.get(key), str) and src.get(key)),
                f"Kategorie {len(found) + 1}",
            )
            ref = (params.get("pageType") or "genre", params.get("pageId") or "home",
                   params["serviceToken"])
            found.append((label, ref))
    return found


def sized(url: Any, width: int) -> Optional[str]:
    """Replace Amazon's size modifiers ("._XX.._") with a plain width."""
    if not isinstance(url, str) or not url.startswith("http"):
        return None
    base = re.sub(r"\._[^/]*_(?=\.(?:jpe?g|png)$)", "", url, flags=re.I)
    head, dot, ext = base.rpartition(".")
    if ext.lower() not in ("jpg", "jpeg", "png"):
        return url
    return f"{head}._SX{width}_{dot}{ext}"


def images(data: Dict[str, Any]) -> Optional[ImageSet]:
    """
    Artwork of a catalogue card ("titleImageUrls") or detail header (flat keys).
    Not used: BOX_ART (ratio varies: 3:4 or 4:3), PROVIDER_LOGO, share images.
    """
    titled = data.get("titleImageUrls")
    titled = titled if isinstance(titled, dict) else {}

    def first(width: int, *values: Any) -> Optional[str]:
        return next((u for u in (sized(v, width) for v in values) if u), None)

    poster = first(600, titled.get("POSTER"), data.get("coverImageUrl"))
    thumb = first(640, titled.get("COVER"), data.get("coverImageUrl16x9"),
                  data.get("imageUrl"), titled.get("HERO"), data.get("heroImageUrl"))
    fanart = first(1920, titled.get("HERO"), data.get("heroImageUrl"))
    if fanart and thumb and fanart.rsplit("._SX", 1)[0] == thumb.rsplit("._SX", 1)[0]:
        fanart = None

    result = ImageSet(
        thumb=thumb or poster,
        fanart=fanart,
        poster=poster,
        clearlogo=first(800, titled.get("TITLE_LOGO"), data.get("titleImageUrl")),
    )
    return None if result.is_empty else result


def description(data: Dict[str, Any]) -> Optional[str]:
    return data.get("synopsis") or data.get("accessibilityDescription") or data.get("text") or None


def year(value: Any) -> Optional[int]:
    text = str(value or "")[:4]
    return int(text) if text.isdigit() and 1888 <= int(text) <= 2100 else None


def header(resource: Dict[str, Any]) -> Dict[str, Any]:
    return (resource.get("header") or {}).get("metadata") or {}


def seasons(resource: Dict[str, Any]) -> List[Dict[str, Any]]:
    data = (resource.get("header") or {}).get("seasonSelectorData") or {}
    return [s for s in data.get("seasons") or [] if s.get("titleId")]


def credits(resource: Dict[str, Any]) -> Dict[str, List[PersonData]]:
    """
    Cast and crew of a detail response as VodItem "<bucket>_details" kwargs.
    Prime sends IMDb ids ("/name/nm123/") and no character names.
    """
    contributors = (resource.get("related") or {}).get("contributors") or {}
    result: Dict[str, List[PersonData]] = {}
    for bucket in ("cast", "directors", "writers", "producers"):
        persons: Dict[str, PersonData] = {}
        for raw in contributors.get(bucket) or []:
            if not isinstance(raw, dict):
                continue
            person_id = str(raw.get("id") or "").strip("/").split("/")[-1]
            name = str(raw.get("name") or "").strip()
            if person_id and name:
                image = (raw.get("image") or {}).get("url")
                persons.setdefault(person_id, PersonData(
                    id=person_id, name=name, image=sized(image, 300)))
        if persons:
            result[f"{bucket}_details"] = list(persons.values())
    return result


def is_blocked_event(resource: Dict[str, Any]) -> bool:
    """Heuristic from the source script: needs an add-on channel or a purchase."""
    texts: List[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            message = node.get("message")
            if isinstance(message, dict) and message.get("text"):
                texts.append(str(message["text"]))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(resource)
    blob = " ".join(texts).lower()
    return any(marker in blob for marker in _BLOCK_MARKERS)
