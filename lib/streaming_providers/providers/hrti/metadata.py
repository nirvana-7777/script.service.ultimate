# streaming_providers/providers/hrti/metadata.py
"""Catalogue video object -> model fields. Missing or empty values stay None."""

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ...base.models.epg_models import PersonData
from ...base.models.images import ImageSet
from .constants import HRTiDefaults

# HRTi still type -> (ImageSet role, width). Only "poster" was seen as a URL.
_STILLS = {
    "thumbnail": ("thumb", 640),
    "poster": ("poster", 600),
    "cover": ("fanart", 1920),
    "title_logo": ("clearlogo", 600),
}
_CREDITS = {
    "actors": "cast_details",
    "directors": "directors_details",
    "writers": "writers_details",
    "producers": "producers_details",
    "presenter": "presenter_details",
}
_QUALITIES = re.compile(r"_,((?:\d+p,)+)\.mp4")


def to_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def images(video: Dict[str, Any]) -> Optional[ImageSet]:
    available = video.get("available_still_images") or []
    urls = {
        role: HRTiDefaults.IMAGE_URL.format(video_id=video["id"], kind=kind, width=width)
        for kind, (role, width) in _STILLS.items() if kind in available
    }
    return ImageSet.from_dict(urls)


def _date(value: Any) -> Optional[datetime]:
    """ISO time with offset -> naive UTC."""
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    if parsed.tzinfo:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _duration(video: Dict[str, Any], movie: Dict[str, Any]) -> Optional[int]:
    seconds = to_int(movie.get("duration"))
    if seconds:
        return seconds
    parts = str((video.get("properties") or {}).get("display_run_time") or "").split(":")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    return int(parts[0]) * 3600 + int(parts[1]) * 60 + int(parts[2]) or None


def _names(entries: Any) -> List[str]:
    return [e["name"] for e in entries or [] if e.get("name")]


def item_fields(video: Dict[str, Any]) -> Dict[str, Any]:
    """Keyword arguments for a playable VodItem."""
    title = video.get("title") or {}
    props = video.get("properties") or {}
    movie = ((video.get("video_assets") or {}).get("movie") or [{}])[0]
    genres = _names(props.get("genres")) + _names(props.get("subgenres"))
    rating = (video.get("parental_control") or {}).get("rating") or None
    age = re.match(r"(\d+)", rating or "")
    availability = video.get("availability") or {}
    country = props.get("country_of_origin")
    qualities = _QUALITIES.search(movie.get("url") or "")

    fields: Dict[str, Any] = {
        "description": title.get("summary_short") or title.get("summary_medium")
        or title.get("summary_long") or None,
        "long_description": title.get("summary_long") or None,
        "original_title": title.get("original_title") or None,
        "duration_seconds": _duration(video, movie),
        "release_year": to_int(props.get("year")),
        "genre": genres[0] if genres else None,
        "genres": genres or None,
        "rating": rating,
        "min_age": int(age[1]) if age else None,
        "countries": [country] if country else None,
        "community_rating": float(video["user_rating"])
        if to_int(video.get("number_of_ratings")) and video.get("user_rating") else None,
        "available_from": _date(availability.get("start_date_tz")),
        "available_until": _date(availability.get("end_date_tz")),
        "video_qualities": qualities[1].rstrip(",").split(",") if qualities else None,
        "images": images(video),
    }
    credits = video.get("credits") or {}
    for source, target in _CREDITS.items():
        fields[target] = [
            PersonData(id=str(p["id"]), name=p["name"])
            for p in credits.get(source) or [] if p.get("id") and p.get("name")
        ] or None
    return fields
