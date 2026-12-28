# streaming_providers/providers/zdf/models.py
"""
Provider-local data models and pure parsers. No business logic, no network.

Parsing is STRICT on purpose (KeyError on missing required fields); the manager
parses entry-by-entry and skips malformed entries, so one bad channel cannot
take the whole list down.

The channel list of ZDF contains MANY non-channels (test items, event streams,
scheduled shows); `is_channel_node` is the one place that decides what counts
as a channel.
"""

import base64
import html
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ...base.models import Channel, ContentType
from ...base.models.pricing import AccessType, Pricing
from ...base.models.vod import VodCategory, VodItem
from . import vod_ids
from .constants import ZdfDefaults


# ----------------------------------------------------------------------
# Web-client tokens (parsed from the zdf.de page, see auth.py)
# ----------------------------------------------------------------------
_FLIGHT_CHUNK = re.compile(r'self\.__next_f\.push\(\[1,\s*"((?:[^"\\]|\\.)*)"\]\)')


def _parse_expiry(value: str) -> float:
    """ISO-8601 with offset ('2026-10-18T05:21:01+02:00', also 'Z') -> unix seconds."""
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def _join_flight(html: str) -> str:
    """All ``self.__next_f.push([1,"..."])`` chunks, unescaped and joined."""
    chunks: List[str] = []
    for raw in _FLIGHT_CHUNK.findall(html or ""):
        try:
            chunks.append(json.loads('"' + raw + '"'))
        except ValueError:
            continue
    return "".join(chunks)


def parse_curated_lanes(html: str, canonical: str) -> List[Tuple[str, str, List[Dict[str, Any]]]]:
    """
    [(lane key, title, item nodes)] of a curated collection page.

    Only titled horizontal lanes with items; promos, dynamic and grid modules
    are left out. The lane key is the last "#" part of the module id.
    """
    flight = _join_flight(html)
    marker = '"collection":{"canonical":%s' % json.dumps(canonical)
    start = flight.find(marker)
    if start < 0:
        raise ValueError(f"page data of {canonical} not found")
    collection, _ = json.JSONDecoder().raw_decode(flight, start + len('"collection":'))

    lanes: List[Tuple[str, str, List[Dict[str, Any]]]] = []
    for module in (collection.get("modules") or {}).get("nodes") or []:
        if module.get("__typename") != ZdfDefaults.KIDS_LANE_TYPE:
            continue
        key = str(module.get("id") or "").rsplit("#", 1)[-1]
        title = (module.get("title") or "").strip()
        nodes = (module.get("items") or {}).get("nodes") or []
        if key and title and nodes:
            lanes.append((key, title, nodes))
    if not lanes:
        raise ValueError(f"no lanes in page data of {canonical} (layout changed?)")
    return lanes


def vod_entry_from_lane_node(node: Dict[str, Any], provider_name: str):
    """
    (entry, ptmd hint) for one lane item, or None for what is not VOD (live
    stream, links to other curated / brand pages).
    """
    if node.get("collectionType"):
        return vod_entry_from_smart_collection(node, provider_name)
    if node.get("contentType") not in ("EPISODE", "CLIP"):
        return None
    series = node.get("smartCollection") or {}
    item, hint = vod_item_from_episode(
        node, provider_name, series.get("canonical") or "", series.get("title") or ""
    )
    if not series.get("canonical"):
        item.series_id = None
    return item, hint


def parse_flight_tokens(html: str) -> Dict[str, Tuple[str, float]]:
    """
    {kind: (token, expires_at_unix)} from the zdf.de start page.

    Joins every ``self.__next_f.push([1,"..."])`` chunk (JSON-string
    unescaped) and reads the ``videoToken`` / ``appToken`` objects out of the
    result. Kinds that are missing or malformed are simply absent; the caller
    decides what an incomplete result means.
    """
    flight = _join_flight(html)

    tokens: Dict[str, Tuple[str, float]] = {}
    for name, kind in ZdfDefaults.FLIGHT_TOKEN_NAMES.items():
        match = re.search(
            r'"%s":\{"apiToken":"([^"]+)","expiresAt":"([^"]+)"\}' % re.escape(name),
            flight,
        )
        if not match:
            continue
        try:
            tokens[kind] = (match.group(1), _parse_expiry(match.group(2)))
        except ValueError:
            continue
    return tokens


# ----------------------------------------------------------------------
# GraphQL helpers
# ----------------------------------------------------------------------
def _raise_on_graphql_errors(payload: Any) -> Dict[str, Any]:
    """Return payload["data"] or raise ValueError (-> ServerError via transport_errors)."""
    if not isinstance(payload, dict):
        raise ValueError("GraphQL response is not a JSON object")
    data = payload.get("data")
    errors = payload.get("errors")
    if errors and not data:
        first = errors[0] if isinstance(errors, list) and errors else errors
        message = first.get("message") if isinstance(first, dict) else str(first)
        raise ValueError(f"GraphQL error: {message}")
    if not isinstance(data, dict):
        raise ValueError("GraphQL response has no data")
    return data


def extract_video_nodes(payload: Any) -> List[Dict[str, Any]]:
    """data.videos.nodes of the getActiveLiveStreams response."""
    data = _raise_on_graphql_errors(payload)
    nodes = (data.get("videos") or {}).get("nodes")
    if not isinstance(nodes, list):
        raise ValueError("channel list response is missing data.videos.nodes")
    return nodes


def resolve_ptmd_path(template: str) -> str:
    """'/tmd/2/{playerId}/live/ptmd/247onAir-203' -> '/tmd/2/ngplayer_2_5/live/ptmd/247onAir-203'."""
    path = template.replace(ZdfDefaults.PLAYER_ID_PLACEHOLDER, ZdfDefaults.PLAYER_ID)
    if not path.startswith("/tmd/"):
        raise ValueError(f"unexpected ptmdTemplate: {template!r}")
    return path


def _is_dgs(media: Dict[str, Any]) -> bool:
    template = (media.get("ptmdTemplate") or "").lower()
    return (
        media.get("vodMediaType") == ZdfDefaults.VOD_MEDIA_DGS
        or ZdfDefaults.DGS_PATH_MARKER in template
    )


def pick_media(nodes: Any) -> Dict[str, Any]:
    """
    The plain media out of `currentMedia.nodes`.

    A video can list a sign-language variant ("DGS") BEFORE the default one, so
    "first node" is wrong. Order: explicit DEFAULT -> first untyped node that
    does not look like DGS -> first node that does not look like DGS -> first
    node. {} for an empty list. Live media has a single node and no
    vodMediaType, so it is unaffected.
    """
    items = [m for m in nodes or [] if isinstance(m, dict)]
    for media in items:
        if media.get("vodMediaType") == ZdfDefaults.VOD_MEDIA_PREFERRED:
            return media
    for media in items:
        if not media.get("vodMediaType") and not _is_dgs(media):
            return media
    for media in items:
        if not _is_dgs(media):
            return media
    return items[0] if items else {}


def ptmd_path_from_video(payload: Any) -> Optional[str]:
    """
    ptmd path from a VideoByCanonical response.

    None  = the video does not exist or currently has no live media
            (the manager turns that into NotFoundError).
    raise = malformed payload.
    """
    data = _raise_on_graphql_errors(payload)
    video = data.get("videoByCanonical")
    if not video:
        return None
    nodes = [
        m for m in (video.get("currentMedia") or {}).get("nodes") or []
        if isinstance(m, dict) and m.get("ptmdTemplate")
    ]
    media = pick_media(nodes)
    return resolve_ptmd_path(media["ptmdTemplate"]) if media else None


# ----------------------------------------------------------------------
# Channels
# ----------------------------------------------------------------------
def is_channel_node(node: Dict[str, Any]) -> bool:
    """
    True for a real 24/7 channel of the getActiveLiveStreams list.

    A channel is: currently LIVE, not hidden from the index (all "Testsammlung"
    / smoke-test items are), on air, and backed by a 24/7 ptmd id. Scheduled
    shows (currentMediaType NOVIDEO) and event streams fail this on purpose.
    """
    if not isinstance(node, dict):
        return False
    if node.get("currentMediaType") != "LIVE" or node.get("excludeFromIndex"):
        return False
    media = (node.get("currentMedia") or {}).get("nodes") or []
    if not media or not isinstance(media[0], dict):
        return False
    first = media[0]
    template = first.get("ptmdTemplate") or ""
    return first.get("state") == "onair" and ZdfDefaults.LIVE247_MARKER in template


@dataclass
class ZdfChannel:
    canonical: str          # content_id: stable editorial id, e.g. "zdfinfo-live-beitrag-100"
    name: str
    ptmd_path: str          # resolved, ready for config.url()
    geo_location: Optional[str] = None
    uuid: str = ""          # video id, only used to look up the logo
    logo_url: Optional[str] = None

    @classmethod
    def from_api_response(cls, node: Dict[str, Any]) -> "ZdfChannel":
        media = node["currentMedia"]["nodes"][0]
        service = media.get("tvService") or node["teaser"]["title"]
        name = ZdfDefaults.CHANNEL_NAME_OVERRIDES.get(service, service)
        return cls(
            canonical=node["canonical"],
            name=name,
            ptmd_path=resolve_ptmd_path(media["ptmdTemplate"]),
            geo_location=media.get("geoLocation"),
            uuid=node.get("id") or "",
        )

    def to_channel(self, provider_name: str) -> Channel:
        # NOTE the factory parameter names: create_live_channel takes
        # `channel_id`, create_vod_channel takes `content_id`.
        channel = Channel.create_live_channel(
            name=self.name, channel_id=self.canonical, provider=provider_name
        )
        channel.catchup_hours = 0   # set only when catchup is really offered
        channel.logo_url = self.logo_url
        return channel


# ----------------------------------------------------------------------
# Events (scheduled / running one-off live streams of the same list)
# ----------------------------------------------------------------------
def _parse_utc(value: Any) -> Optional[datetime]:
    """ISO-8601 -> timezone-AWARE UTC (Event.__post_init__ compares with aware now)."""
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _first_media(node: Dict[str, Any]) -> Dict[str, Any]:
    media = (node.get("currentMedia") or {}).get("nodes") or []
    return media[0] if media and isinstance(media[0], dict) else {}


def is_event_node(node: Dict[str, Any]) -> bool:
    """
    True for an event of the getActiveLiveStreams list: a one-off live stream
    that is announced (``scheduledMedia.videoType == "LIVE"``) or already
    running with a non-24/7 ptmd id. Real channels never count (they are the
    channel list's business, so nothing is listed twice); test items are
    hidden by ``excludeFromIndex``.
    """
    if not isinstance(node, dict) or node.get("excludeFromIndex"):
        return False
    if is_channel_node(node):
        return False
    scheduled = node.get("scheduledMedia")
    if isinstance(scheduled, dict) and scheduled.get("videoType") == "LIVE":
        return True
    # Running event whose scheduledMedia is already gone (not seen yet; defensive).
    return node.get("currentMediaType") == "LIVE" and bool(_first_media(node).get("ptmdTemplate"))


@dataclass
class ZdfEventInfo:
    uuid: str
    canonical: str          # content_id; playable through the channel manager's manifest path
    title: str
    show: Optional[str]     # smartCollection title ("Gottesdienste", "heute journal", ...)
    genre: Optional[str]    # tracking target_genre ("Sport", "Nachrichten", ...)
    start: Optional[datetime]
    end: Optional[datetime]
    is_live: bool           # the API says the stream is playing right now
    ptmd_path: Optional[str] = None     # only once the event runs

    @classmethod
    def from_api_response(cls, node: Dict[str, Any]) -> "ZdfEventInfo":
        scheduled = node.get("scheduledMedia") if isinstance(node.get("scheduledMedia"), dict) else {}
        media = _first_media(node)
        teaser_title = ((node.get("teaser") or {}).get("title") or "").strip()
        title = teaser_title or (node.get("title") or "").strip() or node["canonical"]
        show = (((node.get("smartCollection") or {}).get("title")) or "").strip() or None
        click = (((node.get("tracking") or {}).get("piano") or {}).get("click")) or {}
        # editorialDate is the planned start (availableFrom has a few minutes of lead-in);
        # editorialStop the planned end (availableTo has a trailing buffer).
        start = _parse_utc(node.get("editorialDate")) or _parse_utc(scheduled.get("availableFrom")) \
            or _parse_utc(media.get("start"))
        end = _parse_utc(scheduled.get("editorialStop")) or _parse_utc(scheduled.get("availableTo"))
        template = media.get("ptmdTemplate")
        return cls(
            uuid=node["id"],
            canonical=node["canonical"],
            title=title,
            show=show if show and show.lower() not in title.lower() else None,
            genre=click.get("target_genre") or None,
            start=start,
            end=end,
            is_live=node.get("currentMediaType") == "LIVE" and bool(template),
            ptmd_path=resolve_ptmd_path(template) if template else None,
        )


# ----------------------------------------------------------------------
# Playout (PTMD)
# ----------------------------------------------------------------------
def _attr(attributes: Dict[str, Any], name: str) -> Optional[str]:
    entry = attributes.get(name)
    return entry.get("value") if isinstance(entry, dict) else None


def _is_hls(formitaet: Dict[str, Any]) -> bool:
    mime = (formitaet.get("mimeType") or "").lower()
    kind = (formitaet.get("type") or "").lower()
    return ZdfDefaults.HLS_MIME_MARKER in mime or ZdfDefaults.HLS_TYPE_MARKER in kind


def _rank(order: Tuple[str, ...], value: Optional[str]) -> int:
    return order.index(value) if value in order else len(order)


def pick_hls_url(priority_list: Iterable[Dict[str, Any]]) -> Tuple[Optional[str], List[str]]:
    """
    Choose ONE HLS master playlist URL. Returns (url or None, offered formats).

    Order of preference: earlier priorityList item, then quality
    (HLS_QUALITY_ORDER, "auto" first), then main-class German audio track,
    then https. DASH and everything else is ignored.
    """
    offered: List[str] = []
    best: Optional[Tuple[Tuple[int, int, int, int], str]] = None
    for p_idx, item in enumerate(priority_list or []):
        for formitaet in item.get("formitaeten") or []:
            offered.append(formitaet.get("mimeType") or formitaet.get("type") or "?")
            if not _is_hls(formitaet):
                continue
            for quality in formitaet.get("qualities") or []:
                q_rank = _rank(ZdfDefaults.HLS_QUALITY_ORDER, quality.get("quality"))
                for track in (quality.get("audio") or {}).get("tracks") or []:
                    uri = track.get("uri")
                    if not uri:
                        continue
                    t_rank = 0 if (
                        track.get("class") == ZdfDefaults.AUDIO_CLASS_PREFERRED
                        and track.get("language") == ZdfDefaults.AUDIO_LANGUAGE_PREFERRED
                    ) else 1
                    key = (p_idx, q_rank, t_rank, 0 if uri.startswith("https://") else 1)
                    if best is None or key < best[0]:
                        best = (key, uri)
    return (best[1] if best else None), offered


@dataclass
class ZdfPlayout:
    """Response of the ptmd endpoint, reduced to what playback needs."""

    manifest_url: str
    ptmd_id: str
    station: Optional[str] = None

    @classmethod
    def from_api_response(cls, data: Dict[str, Any]) -> "ZdfPlayout":
        if not isinstance(data, dict):
            raise ValueError("ptmd response is not a JSON object")
        attributes = data.get("attributes") or {}
        encryption = _attr(attributes, "encryption")
        if encryption not in (None, "none"):
            raise ValueError(f"encrypted stream ({encryption}) is not supported")
        url, offered = pick_hls_url(data.get("priorityList") or [])
        if not url:
            raise ValueError(
                f"ptmd response offers no HLS stream (offered: {sorted(set(offered))})"
            )
        return cls(
            manifest_url=url,
            ptmd_id=data.get("id") or "",
            station=_attr(attributes, "station"),
        )


# ----------------------------------------------------------------------
# VOD
# ----------------------------------------------------------------------
# (content_id, ptmd path) pairs found while parsing a list; the manager puts
# them into its cache so playback needs no VideoByCanonical round-trip.
PtmdHint = Optional[Tuple[str, str]]

_FSK = re.compile(r"FSK\s*(\d+)", re.IGNORECASE)
_LI = re.compile(r"<li>(.*?)</li>", re.IGNORECASE | re.DOTALL)
_TAG = re.compile(r"<[^>]+>")
_BR = re.compile(r"<br\s*/?>", re.IGNORECASE)
_MOVIE = "MOVIE"


def _pick_image(image: Any, order: Optional[Tuple[str, ...]] = None) -> Optional[str]:
    """Best URL of an ImagePropertyConnection ({"layouts": {...}}), or None."""
    layouts = (image or {}).get("layouts") or {}
    for key in order or ZdfDefaults.IMAGE_LAYOUT_ORDER:
        if layouts.get(key):
            return layouts[key]
    return None


def _parse_dt(value: Any) -> Optional[datetime]:
    """ISO-8601 -> naive UTC (the VodItem convention); None for empty/garbage."""
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _fsk(streaming_options: Any) -> Tuple[Optional[str], Optional[int]]:
    """('FSK 12', 12) from streamingOptions.fskMetaCollection; (None, None) for 'none'."""
    title = ((streaming_options or {}).get("fskMetaCollection") or {}).get("title") or ""
    match = _FSK.search(title)
    if not match:
        return None, None
    age = int(match.group(1))
    return f"FSK {age}", age


def _text(raw: str) -> str:
    """Small HTML fragment (<br/>, tags, entities) -> plain text."""
    return html.unescape(_TAG.sub("", _BR.sub("\n", raw))).strip()


def _first(items: Any) -> Dict[str, Any]:
    return items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else {}


def _first_media(node: Dict[str, Any]) -> Dict[str, Any]:
    """Plain (non sign-language) media of a video node, see pick_media()."""
    return pick_media((node.get("currentMedia") or {}).get("nodes"))


def _ptmd_hint(content_id: str, media: Dict[str, Any]) -> PtmdHint:
    template = media.get("ptmdTemplate")
    return (content_id, resolve_ptmd_path(template)) if template else None


def _free() -> Pricing:
    return Pricing(access_type=AccessType.FREE)


def parse_long_info(long_info: Any) -> Tuple[Optional[str], List[str], Optional[str]]:
    """
    (long description, cast names, director) from a video's `longInfoText`.

    The text is a list of styled blocks: plain paragraphs (the plot), then a
    "Darsteller" and a "Stab" headline each followed by an HTML <li> list of
    "Role - Person" entries. Anything unexpected is ignored, never raised.
    """
    description: List[str] = []
    cast: List[str] = []
    directors: List[str] = []
    section = ""
    for item in (long_info or {}).get("items") or []:
        for block in (item or {}).get("paragraph") or []:
            style, raw = block.get("style"), block.get("text") or ""
            if style == "headline":
                section = raw.strip().lower()
            elif style == "subheadline":
                continue                      # "Die Handlung": a label, not content
            elif section in ("darsteller", "stab"):
                for entry in _LI.findall(raw):
                    role, sep, person = _text(entry).rpartition(" - ")
                    person = person.strip()
                    if not sep or not person or person.lower() == "und andere":
                        continue
                    if section == "darsteller":
                        cast.append(person)
                    elif role.strip().lower() == "regie":
                        directors.append(person)
            elif not section and raw.strip():
                description.append(_text(raw))
    return ("\n\n".join(description) or None), cast, (", ".join(directors) or None)


def parse_meta_collection(payload: Any) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """(smartCollections nodes, next cursor or None) of a getMetaCollectionContent response."""
    data = _raise_on_graphql_errors(payload)
    content = data.get("metaCollectionContent")
    if not isinstance(content, dict) or not isinstance(content.get("smartCollections"), list):
        raise ValueError("response is missing data.metaCollectionContent.smartCollections")
    page = content.get("pageInfo") or {}
    cursor = page.get("endCursor") if page.get("hasNextPage") else None
    return content["smartCollections"], cursor


def parse_search_results(payload: Any) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """(result items, next cursor or None) of a getSearchResults response."""
    data = _raise_on_graphql_errors(payload)
    search = data.get("searchDocuments")
    if not isinstance(search, dict) or not isinstance(search.get("results"), list):
        raise ValueError("response is missing data.searchDocuments.results")
    items = [r["item"] for r in search["results"] if isinstance(r, dict) and r.get("item")]
    page = search.get("pageInfo") or {}
    return items, (page.get("endCursor") if page.get("hasNextPage") else None)


def vod_entry_from_smart_collection(
    node: Dict[str, Any], provider_name: str
) -> Tuple[Any, PtmdHint]:
    """
    One entry of a list -> (VodItem | VodCategory, ptmd hint).

    collectionType MOVIE is a playable film (its `video` carries the ptmd
    template); every other type (SEASON_SERIES, ENDLESS_SERIES,
    HYBRID_BINGE_SERIES, ...) is a series container.
    """
    title = (node.get("title") or (node.get("teaser") or {}).get("title") or "").strip()
    logo = _pick_image((node.get("teaser") or {}).get("imageWithoutLogo"))
    if node.get("collectionType") != _MOVIE:
        category = VodCategory(
            name=title or node["canonical"],
            content_id=vod_ids.series_id(node["canonical"]),
            provider=provider_name,
            logo_url=logo,
            child_count=node.get("countEpisodes"),
        )
        return category, None

    video = node["video"]
    content_id = vod_ids.video_id(video["canonical"])
    media = _first_media(video)
    rating, min_age = _fsk(node.get("streamingOptions"))
    structural = node.get("structuralMetadata") or {}
    genre = (structural.get("genreMetaCollection") or {}).get("title")
    vod = (video.get("availability") or {}).get("vod") or {}
    item = VodItem(
        name=title or video["canonical"],
        content_id=content_id,
        provider=provider_name,
        logo_url=logo,
        mode="vod",
        content_type=ContentType.MOVIE,
        pricing=_free(),
        genre=genre,
        genres=[genre] if genre else None,
        duration_seconds=media.get("duration"),
        rating=rating,
        min_age=min_age,
        is_kids_content=structural.get("isChildrenContent"),
        available_until=_parse_dt(vod.get("endDate")),
    )
    return item, _ptmd_hint(content_id, media)


def parse_seasons(payload: Any) -> Tuple[str, List[Dict[str, Any]]]:
    """(series title, season dicts {id, number, title, countEpisodes}) of a SEASONS_QUERY response."""
    data = _raise_on_graphql_errors(payload)
    collection = data.get("smartCollectionByCanonical")
    if not collection:
        raise LookupError("series not found")
    nodes = (collection.get("seasons") or {}).get("nodes") or []
    return (collection.get("title") or "").strip(), [n for n in nodes if n.get("id")]


def parse_season_episodes(payload: Any) -> Tuple[str, List[Dict[str, Any]], Optional[str]]:
    """(series title, episode nodes, next cursor or None) of a SEASON_EPISODES_QUERY response."""
    data = _raise_on_graphql_errors(payload)
    collection = data.get("smartCollectionByCanonical")
    if not collection:
        raise LookupError("series not found")
    season = _first((collection.get("seasons") or {}).get("nodes"))
    episodes = season.get("episodes") or {}
    page = episodes.get("pageInfo") or {}
    cursor = page.get("endCursor") if page.get("hasNextPage") else None
    return (collection.get("title") or "").strip(), episodes.get("nodes") or [], cursor


def vod_item_from_episode(
    node: Dict[str, Any], provider_name: str, series_canonical: str, series_title: str
) -> Tuple[VodItem, PtmdHint]:
    """One episode node of SEASON_EPISODES_QUERY -> (VodItem, ptmd hint)."""
    content_id = vod_ids.video_id(node["canonical"])
    media = _first_media(node)
    teaser = node.get("teaser") or {}
    info = node.get("episodeInfo") or {}
    rating, min_age = _fsk(node.get("streamingOptions"))
    vod = (node.get("availability") or {}).get("vod") or {}
    long_description, cast, director = parse_long_info(node.get("longInfoText"))
    item = VodItem(
        name=(teaser.get("title") or node.get("title") or node["canonical"]).strip(),
        content_id=content_id,
        provider=provider_name,
        logo_url=_pick_image(teaser.get("imageWithoutLogo")),
        description=teaser.get("description"),
        mode="vod",
        content_type=ContentType.SERIES,
        pricing=_free(),
        duration_seconds=media.get("duration"),
        release_year=node.get("productionYear"),
        rating=rating,
        min_age=min_age,
        long_description=long_description,
        cast=cast or None,
        director=director,
        season_number=info.get("seasonNumber"),
        episode_number=info.get("episodeNumber"),
        series_id=vod_ids.series_id(series_canonical),
        series_title=series_title or None,
        is_kids_content=(node.get("structuralMetadata") or {}).get("isChildrenContent"),
        available_from=_parse_dt(vod.get("visibleFrom")),
        available_until=_parse_dt(vod.get("endDate")),
    )
    return item, _ptmd_hint(content_id, media)


# ----------------------------------------------------------------------
# User account (optional login, favourites)
# ----------------------------------------------------------------------
def jwt_expiry(token: str) -> Optional[float]:
    """``exp`` (unix seconds) of a JWT, None if it has none or is not a JWT. Never verifies."""
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        exp = json.loads(base64.urlsafe_b64decode(part)).get("exp")
        return float(exp) if exp else None
    except (IndexError, ValueError, TypeError, AttributeError):
        return None


def parse_login_token(payload: Any) -> str:
    """Bearer token of a /identity/login answer; ValueError if it is not one."""
    if not isinstance(payload, dict) or not payload.get("token"):
        raise ValueError("login answer has no token")
    return payload["token"]


def parse_favourites(payload: Any) -> List[Dict[str, Any]]:
    """SMART_COLLECTION entries ({id, type, eventDate}) of /identity/userdetails, newest first."""
    entries = [
        f for f in (payload or {}).get("favourites") or []
        if isinstance(f, dict) and f.get("id")
        and f.get("type") == ZdfDefaults.FAVOURITE_TYPE_SMART_COLLECTION
    ]
    return sorted(entries, key=lambda f: f.get("eventDate") or 0, reverse=True)


def parse_sc_teaser(payload: Any) -> Dict[str, Any]:
    """smartCollectionById node of a getSCTeaserDataById answer; LookupError if absent."""
    data = _raise_on_graphql_errors(payload)
    node = data.get("smartCollectionById")
    if not node or not node.get("canonical"):
        raise LookupError("smart collection not found")
    return node


def favorite_from_teaser(node: Dict[str, Any], entry: Dict[str, Any], provider_name: str):
    """(Favorite or None) for one favourite; None for kinds without a browsable id (movies)."""
    from ...base.models.favorite import Favorite, FavoriteType

    if node.get("collectionType") == ZdfDefaults.MOVIE_COLLECTION_TYPE:
        return None     # the teaser has no video canonical; needs a capture (see TODO)
    title = (node.get("title") or (node.get("teaser") or {}).get("title") or "").strip()
    created = None
    if entry.get("eventDate"):
        created = datetime.fromtimestamp(float(entry["eventDate"]))
    content_id = vod_ids.series_id(node["canonical"])
    return Favorite(
        favorite_id=f"{provider_name}:{content_id}",
        provider=provider_name,
        content_id=content_id,
        favorite_type=FavoriteType.PROGRAM,
        created_at=created or datetime.now(),
        title=title or node["canonical"],
        thumbnail_url=_pick_image((node.get("teaser") or {}).get("imageWithoutLogo")),
        series_title=title or None,
    )


# ----------------------------------------------------------------------
# Bookmarks (playback history)
# ----------------------------------------------------------------------
def parse_seamless_entries(payload: Any) -> List[Dict[str, Any]]:
    """
    Live entries of a seamless-view-entries answer, newest first, as
    {external_id, position, duration, updated}. Entries the user deleted and
    malformed ones are dropped.
    """
    out: List[Dict[str, Any]] = []
    for raw in (payload or {}).get("seamlessViewEntries") or []:
        try:
            if raw.get("deletedByUser"):
                continue
            out.append({
                "external_id": raw["externalId"],
                "position": int(raw.get("currentPosition") or 0),
                "duration": int(raw.get("duration") or 0),
                "updated": _parse_dt(raw.get("lastUpdate") or raw.get("eventDate")),
            })
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return sorted(out, key=lambda e: e["updated"] or datetime.min, reverse=True)


def parse_videos_by_ids(payload: Any) -> Dict[str, Dict[str, Any]]:
    """{video uuid: node} of the videosByIds part of a getNotificationsForBookmarks answer."""
    data = _raise_on_graphql_errors(payload)
    return {
        n["id"]: n
        for n in (data.get("videosByIds") or [])
        if isinstance(n, dict) and n.get("id") and n.get("canonical")
    }


def bookmark_from_entry(entry: Dict[str, Any], node: Dict[str, Any], provider_name: str):
    """Bookmark for one history entry whose video node was resolved."""
    from ...base.models.bookmark import Bookmark, ContentType as BookmarkType

    content_id = vod_ids.video_id(node["canonical"])
    updated = entry.get("updated") or datetime.now()
    show = ((node.get("smartCollection") or {}).get("title") or "").strip() or None
    return Bookmark(
        bookmark_id=f"{provider_name}:{content_id}",
        provider=provider_name,
        content_id=content_id,
        content_type=BookmarkType.VOD,
        position_seconds=entry["position"],
        duration_seconds=entry["duration"] or None,
        last_updated=updated,
        created_at=updated,
        title=(node.get("title") or "").strip() or node["canonical"],
        thumbnail_url=_pick_image((node.get("teaser") or {}).get("imageWithoutLogo")),
        series_title=show,
        episode_name=(node.get("title") or "").strip() or None,
    )


def is_movie_collection_id(smart_collection_id: str) -> bool:
    return str(smart_collection_id).endswith(ZdfDefaults.MOVIE_ID_SUFFIX)


def parse_videos_from_collections(payload: Any) -> Dict[str, Dict[str, Any]]:
    """{smart collection id: video node} of videosFromSmartCollections (newest video per collection)."""
    data = _raise_on_graphql_errors(payload)
    out: Dict[str, Dict[str, Any]] = {}
    nodes = ((data.get("videosFromSmartCollections") or {}).get("nodes")) or []
    for node in sorted(nodes, key=lambda n: (n or {}).get("editorialDate") or "", reverse=True):
        try:
            sc_id = node["smartCollection"]["id"]
            node["canonical"]
        except (KeyError, TypeError):
            continue
        out.setdefault(sc_id, node)
    return out


def favorite_from_video(node: Dict[str, Any], entry: Dict[str, Any], provider_name: str):
    """Favorite for a favourited MOVIE (content_id = the playable video)."""
    from ...base.models.favorite import Favorite, FavoriteType

    title = (node.get("title") or "").strip() or node["canonical"]
    content_id = vod_ids.video_id(node["canonical"])
    created = datetime.fromtimestamp(float(entry["eventDate"])) if entry.get("eventDate") else None
    return Favorite(
        favorite_id=f"{provider_name}:{content_id}",
        provider=provider_name,
        content_id=content_id,
        favorite_type=FavoriteType.PROGRAM,
        created_at=created or datetime.now(),
        title=title,
        thumbnail_url=_pick_image((node.get("teaser") or {}).get("imageWithoutLogo")),
    )
