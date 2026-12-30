# streaming_providers/providers/prime/catalog.py
"""Pure parsers and the node-id grammar. No network, no state."""

import base64
import json
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

PageRef = Tuple[str, str, str]          # pageType, pageId, serviceToken

MOVIES_ID = "movies"
SERIES_ID = "tvshows"
SHOW_PREFIX = "series_"
SEASON_PREFIX = "season_"
CATEGORY_PREFIX = "cat_"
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
        content_id.startswith((SHOW_PREFIX, SEASON_PREFIX, CATEGORY_PREFIX))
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


def small_image(url: Any) -> str:
    if not isinstance(url, str):
        return ""
    stripped = re.sub(r"\._[A-Z]{2}[0-9].*?_(?=\.jpg$)", "", url, flags=re.I)
    if stripped.lower().endswith(".jpg"):
        return stripped[:-4] + "._SX400_.jpg"
    return url


def image(data: Dict[str, Any]) -> str:
    for key in ("coverImageUrl", "imageUrl"):
        if data.get(key):
            return small_image(data[key])
    urls = data.get("titleImageUrls")
    values = urls.values() if isinstance(urls, dict) else (urls or [])
    for value in values:
        url = value.get("url") if isinstance(value, dict) else value
        if isinstance(url, str) and url.startswith("http"):
            return small_image(url)
    return ""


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
