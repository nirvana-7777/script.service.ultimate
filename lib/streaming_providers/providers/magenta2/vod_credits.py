# streaming_providers/providers/magenta2/vod_credits.py
"""
Parsing of the TVHubs ``CastAndCrewLane`` (``$type: personlane``) for VOD.

The lane is the VOD counterpart of the ``credits[]`` array the EPG feed
carries. Both resolve to the same ``gnp_<digits>`` Gracenote person ids and
the same shared :class:`PersonData`, so a person found on a movie can be
looked up through the existing persons endpoint (``get_person_details``)
exactly like one found on a broadcast.

Differences to the EPG credit path worth knowing:
  * ``role`` is a localised display label ("Regie", "Besetzung"), not a
    ``creditType`` like "director"/"actor" -- hence its own label map.
  * ``role`` is per credit, not per person. It decides the bucket and is
    deliberately NOT written to ``PersonData.roles`` (that field means "what
    this person does in general", as filled by the person-details endpoint).
"""
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from ...base.models.epg_models import PersonData
from ...base.utils.logger import logger

_PERSON_ID_RE = re.compile(r"^gnp_\d+$")

# Bucket names match EPGProgramDetails / VodItem (<bucket>_details).
# Only "Regie" and "Besetzung" are confirmed against a real payload; the other
# labels are best-effort. Unknown labels are skipped (debug-logged once per
# label) rather than guessed into cast.
ROLE_LABEL_TO_BUCKET: Dict[str, str] = {
    "regie": "directors",       # confirmed
    "besetzung": "cast",        # confirmed
    "drehbuch": "writers",      # unverified
    "autor": "writers",         # unverified
    "autorin": "writers",       # unverified
    "produktion": "producers",  # unverified
    "produzent": "producers",   # unverified
    "moderation": "presenter",  # unverified
}

BUCKETS: Tuple[str, ...] = ("cast", "directors", "writers", "producers", "presenter")

_logged_unknown_labels: Set[str] = set()


def parse_person_lane_items(
        items: Iterable[Dict[str, Any]],
        scale_image: Optional[Callable[[Optional[str]], Optional[str]]] = None,
) -> Dict[str, List[PersonData]]:
    """
    Map ``personlane`` items to ``{bucket: [PersonData, ...]}``.

    Every bucket in :data:`BUCKETS` is always present (possibly empty).
    Items without a valid ``gnp_`` id or without any name are skipped; exact
    duplicates (same person, bucket and character) are dropped, the first
    occurrence wins and lane order is preserved.
    """
    result: Dict[str, List[PersonData]] = {b: [] for b in BUCKETS}
    seen: Set[Tuple[str, str, Optional[str]]] = set()

    for item in items or []:
        if not isinstance(item, dict):
            continue

        person_id = (item.get("id") or "").strip()
        if not _PERSON_ID_RE.match(person_id):
            continue

        name = (item.get("fullName") or "").strip()
        if not name:
            name = " ".join(
                part for part in (
                    (item.get("firstName") or "").strip(),
                    (item.get("lastName") or "").strip(),
                ) if part
            )
        if not name:
            continue

        label = (item.get("role") or "").strip()
        bucket = ROLE_LABEL_TO_BUCKET.get(label.casefold())
        if not bucket:
            if label.casefold() not in _logged_unknown_labels:
                _logged_unknown_labels.add(label.casefold())
                logger.debug(f"magenta2: unmapped person-lane role label {label!r}, skipping")
            continue

        character = (item.get("characterName") or "").strip() or None
        key = (person_id, bucket, character)
        if key in seen:
            continue
        seen.add(key)

        image = (item.get("image") or {}).get("href") \
            or (item.get("backgroundImage") or {}).get("href")
        if image and scale_image is not None:
            image = scale_image(image) or image

        result[bucket].append(
            PersonData(
                id=person_id,
                name=name,
                image=image or None,
                character_name=character if bucket == "cast" else None,
            )
        )

    return result
