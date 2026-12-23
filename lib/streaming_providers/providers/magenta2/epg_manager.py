# streaming_providers/providers/magenta2/epg_manager.py
# -*- coding: utf-8 -*-
"""
EPG manager for the Magenta2 provider.

Uses the ThePlatform API:
- Schedule: mdeprod-all-channel-schedules
- Details:  mdeprod-all-programs
- Person Details: tvHubUrls.personDetailsUrl

Design:
- Single-shot window fetching for schedules (byListingTime=ISO~ISO)
- No authentication required (guest access) — only device/session IDs
- Bounded LRU caching for person name lookups (and, since F3, programme
  detail lookups keyed on program guid)
- Per-listing channel resolution (F1) — a programme simulcast on HD + SD
  yields one grid entry per station, each with its own broadcast_id.
- The schedule feed projection requests listings.guid (G2) so EPGEntry.
  epg_event_id (the nPVR recording-slot guid) is populated on the real
  feed path, not only from fully-shaped test fixtures.
"""

from __future__ import annotations

import re
import time
import uuid
from urllib.parse import quote
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from ...base.models.epg_models import EPGCategory, EPGEntry, EPGProgramDetails, PersonData
from ...base.utils.logger import logger
from ..lib_theplatform import paginate_feed, PaginationError
from .vod_links import vod_id_from_program
from .constants import DEFAULT_REQUEST_TIMEOUT


class Magenta2EpgManager:
    """
    Fetches and normalises EPG grid + programme-details data from the
    Magenta2 ThePlatform API.
    """

    _NO_RETRY_STATUSES: Set[int] = {400, 401, 403, 404}

    _STATION_ID_PATTERN = re.compile(r"/Station/(\d+)$")
    _CREDIT_ROLE_PATTERN = re.compile(r"-[a-z0-9]+-([a-z0-9]+)-")
    # F2: the previous pattern was $-anchored and therefore never matched
    # actor credit ids, which carry a character-name suffix
    # (...-actor-gnp_230637-max-black). Drop the anchor and take the first
    # match. 'gnp_' is unique enough within these id formats that a first-
    # match scan cannot collide with the role segment.
    _PERSON_ID_PATTERN = re.compile(r"(gnp_\d+)")
    # Whole-string variant for IDs coming in from the API (no URI / suffix).
    _PERSON_ID_FULL_PATTERN = re.compile(r"gnp_\d+$")

    _ROLE_MAP = {
        # Text role names (from dt$creditIds role segment and credits[].creditType)
        "director": "directors",
        "scriptwriter": "writers",
        "writer": "writers",
        "producer": "producers",
        "cast": "cast",
        "actor": "cast",
        "presenter": "presenter",
        "host": "presenter",
        "composer": "composers",
        "contributor": "contributors",
        # ThePlatform AD-series numeric credit type codes (lowercase)
        "ad1": "cast",        # Cast Member
        "ad2": "directors",   # Director
        "ad3": "producers",   # Producer
        "ad4": "writers",     # Writer / Scriptwriter
        "ad5": "composers",   # Composer
        "ad6": "presenter",   # Host / Moderator / Quizmaster
        "ad7": "cast",        # Guest (treated as cast)
    }

    # Single canonical list of all credit buckets the manager tracks. Used
    # to build the empty credit-map dicts in both parsers so the two stay
    # in sync (previous code listed 5 buckets in one place, 7 in another,
    # causing silent drops on the grid path).
    _CREDIT_BUCKETS: Tuple[str, ...] = (
        "cast", "directors", "producers", "writers",
        "presenter", "composers", "contributors",
    )

    # Telekom's ``category`` tag is a catalogue grouping with a numeric sort
    # prefix ("200-Serie"), i.e. the KIND of programme, not a genre. It maps
    # onto EPGCategory; genres come from genre-primary/-secondary only.
    # Keys are the label with the numeric prefix stripped, casefolded.
    # Only "serie" is confirmed against real payloads so far; the remaining
    # keys are best-effort and unmapped labels yield category=None (logged
    # once at debug level) instead of a guess.
    _CATEGORY_PREFIX_PATTERN = re.compile(r"^\s*\d+\s*[-_.:]\s*")
    _CATEGORY_MAP: Dict[str, str] = {
        "serie": EPGCategory.SERIES,
        "serien": EPGCategory.SERIES,
        "film": EPGCategory.MOVIE,
        "filme": EPGCategory.MOVIE,
        "spielfilm": EPGCategory.MOVIE,
        "show": EPGCategory.SHOW,
        "shows": EPGCategory.SHOW,
        "unterhaltung": EPGCategory.SHOW,
        "sport": EPGCategory.SPORT,
        "information": EPGCategory.INFORMATION,
        "informationen": EPGCategory.INFORMATION,
        "info": EPGCategory.INFORMATION,
        "nachrichten": EPGCategory.INFORMATION,
        "news": EPGCategory.INFORMATION,
    }
    _unmapped_categories_logged: Set[str] = set()

    _CACHE_MAX_SIZE = 1000
    # F3: programme-detail responses are the bulk of the fetch volume in a
    # full multi-day import, so size this above the person cache.
    _PROGRAM_CACHE_MAX_SIZE = 2048

    def __init__(
            self,
            endpoint_manager: Any,
            provider_config: Any,
            http_manager: Any,
            authenticator: Any,
            fetch_details: bool = True,
            default_past_days: int = 7,
            default_future_days: int = 13,
            build_scaled_image_url: Optional[Callable[[str], Optional[str]]] = None,
    ) -> None:
        self._endpoint_manager = endpoint_manager
        self._provider_config = provider_config
        self._http = http_manager
        self._auth = authenticator
        self._fetch_details = fetch_details
        self._default_past_days = default_past_days
        self._default_future_days = default_future_days
        # Routes EPG image URLs (icon, backdrop, person portraits) through
        # the provider's image scaling service. None = pass URLs unchanged.
        self._build_scaled_image_url = build_scaled_image_url

        self._schedule_feed_url = self._resolve_feed_url("allChannelSchedulesFeed")
        self._programs_feed_url = self._resolve_feed_url("allProgramsFeedUrl")
        self._location_id = self._get_location_id()

        self._person_details_template = self._resolve_person_details_template()
        self._person_cache: OrderedDict[str, Optional[PersonData]] = OrderedDict()
        # F3: caches both successful and failed detail fetches (None) to
        # prevent retry storms across repeated listings of the same episode.
        self._program_cache: OrderedDict[str, Optional[Dict[str, Any]]] = OrderedDict()

        logger.info(
            f"[Magenta2EpgManager] Initialised: "
            f"schedule_feed={self._schedule_feed_url is not None}, "
            f"programs_feed={self._programs_feed_url is not None}, "
            f"location_id={self._location_id is not None}, "
            f"person_details={self._person_details_template is not None}, "
            f"fetch_details={fetch_details}"
        )

    # ------------------------------------------------------------------
    # URL resolution helpers
    # ------------------------------------------------------------------

    def _resolve_feed_url(self, feed_name: str) -> Optional[str]:
        if not self._provider_config or not self._provider_config.manifest:
            return None

        feed_template = self._provider_config.manifest.mpx.feeds.get(feed_name)
        if not feed_template:
            return None

        account_pid = self._provider_config.manifest.mpx.account_pid
        if not account_pid:
            return None

        return feed_template.replace("{MpxAccountPid}", account_pid)

    def _get_location_id(self) -> Optional[str]:
        if not self._provider_config or not self._provider_config.manifest:
            return None
        return self._provider_config.manifest.mpx.location_id_uri

    def _resolve_person_details_template(self) -> Optional[str]:
        if not self._provider_config or not self._provider_config.manifest:
            return None

        person_details_url = self._provider_config.manifest.tv_hubs.base_urls.get("personDetailsUrl")
        if not person_details_url:
            logger.debug("[Magenta2EpgManager] personDetailsUrl not found in tvHubUrls")
            return None

        if "{clientModel}" not in person_details_url or "{id}" not in person_details_url:
            logger.warning(
                f"[Magenta2EpgManager] personDetailsUrl template missing placeholders: {person_details_url}"
            )
            return None

        return person_details_url

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    def _current_ids(self) -> Tuple[str, str]:
        token = getattr(self._auth, "current_token", None)
        device_id = getattr(token, "device_id", "") or ""
        session_id = getattr(token, "session_id", "") or ""
        return device_id, session_id

    def _guest_headers(self) -> Dict[str, str]:
        device_id, session_id = self._current_ids()
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            ),
            "Accept": "application/json",
            "Content-Type": "application/json",
            "x-dt-session-id": session_id,
            "x-dt-call-id": str(uuid.uuid4()),
        }
        if device_id:
            headers["x-dt-device-id"] = device_id
        return headers

    def _get_with_retry(self, url: str, operation: str) -> Optional[Dict[str, Any]]:
        headers = self._guest_headers()
        max_retries = 3

        for attempt in range(max_retries):
            headers["x-dt-call-id"] = str(uuid.uuid4())
            try:
                response = self._http.get(
                    url,
                    operation=operation,
                    headers=headers,
                    timeout=DEFAULT_REQUEST_TIMEOUT,
                )
                response.raise_for_status()
                return response.json()
            except Exception as exc:
                status = getattr(getattr(exc, "response", None), "status_code", None)

                if status in self._NO_RETRY_STATUSES:
                    logger.warning(
                        f"[Magenta2EpgManager] {operation} failed with non-retryable "
                        f"status {status}, giving up: {exc}"
                    )
                    return None

                if status == 429:
                    retry_after_val = None
                    exc_response = getattr(exc, "response", None)
                    if exc_response and hasattr(exc_response, "headers"):
                        retry_after_val = exc_response.headers.get("Retry-After")

                    if isinstance(retry_after_val, str) and retry_after_val.isdigit():
                        wait_time = int(retry_after_val)
                    else:
                        wait_time = 2 ** attempt

                    logger.warning(
                        f"[Magenta2EpgManager] {operation} rate limited (429), "
                        f"retrying in {wait_time}s: {exc}"
                    )
                    time.sleep(wait_time)
                elif attempt < max_retries - 1:
                    wait_time = 2 ** attempt
                    logger.warning(
                        f"[Magenta2EpgManager] {operation} attempt {attempt + 1} "
                        f"failed, retrying in {wait_time}s: {exc}"
                    )
                    time.sleep(wait_time)
                else:
                    logger.error(
                        f"[Magenta2EpgManager] {operation} failed after "
                        f"{max_retries} attempts: {exc}"
                    )

        return None

    # ------------------------------------------------------------------
    # Parsing helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _ensure_tz(dt: datetime) -> datetime:
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt

    @staticmethod
    def _parse_timestamp(ts: Optional[Any]) -> Optional[int]:
        if ts is None:
            return None
        if isinstance(ts, (int, str, float)):
            try:
                return int(ts) // 1000
            except (ValueError, TypeError):
                return None
        return None

    @staticmethod
    def _parse_episode_number(value: Any) -> Optional[int]:
        if value is None:
            return None
        try:
            n = int(value)
            return n if n > 0 else None
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _extract_station_id(station_uri: str) -> Optional[str]:
        if not station_uri:
            return None
        match = Magenta2EpgManager._STATION_ID_PATTERN.search(station_uri)
        return match.group(1) if match else None

    @staticmethod
    def _extract_person_id_from_credit(credit_id: str) -> Optional[str]:
        if not credit_id:
            return None
        # F2: no end-anchor; first match wins.
        match = Magenta2EpgManager._PERSON_ID_PATTERN.search(credit_id)
        return match.group(1) if match else None

    # ------------------------------------------------------------------
    # Credit parsing from credit IDs
    # ------------------------------------------------------------------

    @classmethod
    def _parse_credit_role(cls, credit_id: str) -> Optional[str]:
        if not credit_id:
            return None
        match = cls._CREDIT_ROLE_PATTERN.search(credit_id)
        return match.group(1) if match else None

    def _get_client_model(self) -> Optional[str]:
        if not self._provider_config or not self._provider_config.bootstrap:
            return None
        return self._provider_config.bootstrap.client_model

    def _fetch_person_details(self, person_id: str) -> Optional[Dict[str, Any]]:
        if not person_id or not self._person_details_template:
            return None

        client_model = self._get_client_model()
        if not client_model:
            logger.warning("[Magenta2EpgManager] Cannot fetch person details: no client_model")
            return None

        url = self._person_details_template.replace("{clientModel}", client_model).replace("{id}", person_id)
        url = f"{url}?cid={uuid.uuid4()}"

        data = self._get_with_retry(url, operation="person_details")
        if not data:
            return None

        return data.get("content", {})

    def _get_person_data(self, person_id: str) -> Optional[PersonData]:
        """
        Resolve a person ID to a PersonData object, with bounded LRU caching.
        Caches None results to prevent repeated failures.
        """
        if person_id in self._person_cache:
            self._person_cache.move_to_end(person_id)
            return self._person_cache[person_id]

        details = self._fetch_person_details(person_id)
        person_data = None
        if details:
            image_url = None
            image_data = details.get("image")
            if image_data and isinstance(image_data, dict):
                image_url = self._scale_image(image_data.get("href"))

            person_data = PersonData(
                id=person_id,
                name=details.get("fullName", person_id),
                image=image_url,
                roles=details.get("roles"),
            )

        self._person_cache[person_id] = person_data
        if len(self._person_cache) > self._CACHE_MAX_SIZE:
            self._person_cache.popitem(last=False)

        return person_data

    def get_person_details(self, person_id: str) -> Optional[PersonData]:
        """Public person lookup (name, image, roles) for ``gnp_<digits>`` IDs.

        Shares the bounded LRU cache with the credit resolvers. The returned
        object never carries ``character_name``: the cache may hold one from
        an earlier programme (F4 enrichment), but a character is
        programme-specific and does not belong to the person.
        """
        if not person_id or not self._PERSON_ID_FULL_PATTERN.match(person_id):
            return None

        person = self._get_person_data(person_id)
        if person is None:
            return None
        if person.character_name:
            person = PersonData(
                id=person.id, name=person.name,
                image=person.image, roles=person.roles,
            )
        return person

    def _resolve_credits_from_list(
            self, credits: List[Dict[str, Any]]
    ) -> Tuple[Dict[str, Optional[List[str]]], Dict[str, Optional[List[PersonData]]]]:
        """Parse the ``credits`` array that ThePlatform includes on detail responses.

        Preferred over ``_resolve_credit_names`` because ``personName`` is
        already resolved (no person-details API call needed) and
        ``creditType`` is a clean string. Enriches ``PersonData`` with
        ``characterName`` when present. Falls back to ``_get_person_data``
        only when ``personName`` is absent.
        """
        string_buckets: Dict[str, Set[str]] = {b: set() for b in self._CREDIT_BUCKETS}
        detail_buckets: Dict[str, List[PersonData]] = {b: [] for b in self._CREDIT_BUCKETS}

        for credit in credits or []:
            credit_type = (credit.get("creditType") or "").lower()
            bucket = self._ROLE_MAP.get(credit_type)
            if not bucket:
                continue

            person_name = credit.get("personName", "").strip()
            person_id_uri = credit.get("personId", "")
            person_id = self._extract_person_id_from_credit(person_id_uri) if person_id_uri else None
            character_name = (credit.get("characterName") or "").strip() or None

            if not person_name and person_id:
                person_data = self._get_person_data(person_id)
                if person_data:
                    if character_name and not person_data.character_name:
                        # F4: write the enriched copy back to the cache so
                        # subsequent resolutions don't rebuild it.
                        person_data = PersonData(
                            id=person_data.id,
                            name=person_data.name,
                            image=person_data.image,
                            roles=person_data.roles,
                            character_name=character_name,
                        )
                        self._person_cache[person_id] = person_data
                    string_buckets[bucket].add(person_data.name)
                    detail_buckets[bucket].append(person_data)
                continue

            if not person_name:
                continue

            string_buckets[bucket].add(person_name)

            if person_id and person_id in self._person_cache:
                cached = self._person_cache[person_id]
                if cached and character_name and not cached.character_name:
                    # F4: persist the enrichment in the cache, then move to
                    # end for LRU bookkeeping.
                    cached = PersonData(
                        id=cached.id, name=cached.name, image=cached.image,
                        roles=cached.roles, character_name=character_name,
                    )
                    self._person_cache[person_id] = cached
                self._person_cache.move_to_end(person_id)
                if cached:
                    detail_buckets[bucket].append(cached)
                    continue

            detail_buckets[bucket].append(PersonData(
                id=person_id or person_name,
                name=person_name,
                character_name=character_name,
            ))

        final_strings = {
            key: sorted(values) if values else None
            for key, values in string_buckets.items()
        }
        final_details = {
            key: values if values else None
            for key, values in detail_buckets.items()
        }
        return final_strings, final_details

    def _resolve_credit_names(
            self, credit_ids: List[str]
    ) -> Tuple[Dict[str, Optional[List[str]]], Dict[str, Optional[List[PersonData]]]]:
        """
        Parse credit IDs into role buckets, resolving person names via API.
        Returns a tuple of: (string_buckets, person_data_buckets).
        """
        string_buckets: Dict[str, Set[str]] = {b: set() for b in self._CREDIT_BUCKETS}
        detail_buckets: Dict[str, List[PersonData]] = {b: [] for b in self._CREDIT_BUCKETS}

        for credit_id in credit_ids or []:
            role = self._parse_credit_role(credit_id)
            if not role:
                continue

            bucket = self._ROLE_MAP.get(role)
            if bucket:
                person_id = self._extract_person_id_from_credit(credit_id)
                if person_id:
                    person_data = self._get_person_data(person_id)
                    if person_data:
                        string_buckets[bucket].add(person_data.name)
                        detail_buckets[bucket].append(person_data)
                    else:
                        string_buckets[bucket].add(credit_id)
                else:
                    string_buckets[bucket].add(credit_id)

        final_strings = {
            key: sorted(values) if values else None
            for key, values in string_buckets.items()
        }
        final_details = {
            key: values if values else None
            for key, values in detail_buckets.items()
        }
        return final_strings, final_details

    # ------------------------------------------------------------------
    # Programme details fetching
    # ------------------------------------------------------------------

    def _fetch_program_details(self, program_guid: str) -> Dict[str, Any]:
        if not program_guid or not self._programs_feed_url:
            return {}

        # F3: cache per program guid (including None for failed fetches) so
        # a programme repeated across HD/SD/Timeshift listings is fetched
        # once per grid import rather than once per listing.
        if program_guid in self._program_cache:
            self._program_cache.move_to_end(program_guid)
            return self._program_cache[program_guid] or {}

        url = (
            f"{self._programs_feed_url}"
            f"?byGuid={program_guid}"
            f"&cid={uuid.uuid4()}"
        )

        data = self._get_with_retry(url, operation="epg_program_details")
        entry: Optional[Dict[str, Any]] = None
        if data:
            entries = data.get("entries", [])
            entry = entries[0] if entries else None

        self._program_cache[program_guid] = entry
        if len(self._program_cache) > self._PROGRAM_CACHE_MAX_SIZE:
            self._program_cache.popitem(last=False)

        return entry or {}

    # Set to False at runtime if the feed turns out to ignore a comma list
    # in byGuid (see _fetch_program_details_batch).
    _batch_supported = True

    def _fetch_program_details_batch(self, guids: List[str]) -> Dict[str, Dict[str, Any]]:
        """Raw feed entries for many guids, one request for all cache misses.

        Uses ``byGuid=a|b|c&range=1-`` (ThePlatform's OR syntax, the same
        ``|`` separator the other magenta2 managers use for their filters).
        Misses are cached (including ``None``) exactly like single fetches.
        If the feed returns nothing for a multi-guid query, the guids are
        retried one by one; if that finds entries, the feed does not support
        lists here and batching is switched off for this manager so later
        calls go straight to singles.
        """
        result: Dict[str, Dict[str, Any]] = {}
        missing: List[str] = []
        for guid in guids:
            if guid in self._program_cache:
                self._program_cache.move_to_end(guid)
                result[guid] = self._program_cache[guid] or {}
            else:
                missing.append(guid)

        if not missing or not self._programs_feed_url:
            return result

        if len(missing) == 1 or not self._batch_supported:
            for guid in missing:
                result[guid] = self._fetch_program_details(guid)
            return result

        url = (
            f"{self._programs_feed_url}"
            f"?byGuid={quote('|'.join(missing), safe='')}"
            f"&range=1-"
            f"&cid={uuid.uuid4()}"
        )
        data = self._get_with_retry(url, operation="epg_program_details_batch")
        if data is None:
            # Request failed after retries: report as not fetched, do not
            # cache, and do not multiply the load with N single retries.
            for guid in missing:
                result[guid] = {}
            return result

        entries = data.get("entries") or []
        by_guid = {
            entry["guid"]: entry
            for entry in entries
            if isinstance(entry, dict) and entry.get("guid")
        }

        if not by_guid:
            found_single = False
            for guid in missing:
                single = self._fetch_program_details(guid)
                result[guid] = single
                found_single = found_single or bool(single)
            if found_single:
                logger.warning(
                    "[Magenta2EpgManager] Feed ignored byGuid=a|b|c; "
                    "disabling program-detail batching"
                )
                self._batch_supported = False
            return result

        for guid in missing:
            entry = by_guid.get(guid)
            self._program_cache[guid] = entry
            result[guid] = entry or {}
        while len(self._program_cache) > self._PROGRAM_CACHE_MAX_SIZE:
            self._program_cache.popitem(last=False)

        return result

    # ------------------------------------------------------------------
    # Schedule fetching
    # ------------------------------------------------------------------

    def _fetch_schedule(self, date_from: datetime, date_to: datetime) -> Dict[str, Any]:
        if not self._schedule_feed_url or not self._location_id:
            return {}

        utc_from = self._ensure_tz(date_from).astimezone(timezone.utc)
        utc_to = self._ensure_tz(date_to).astimezone(timezone.utc)
        start_iso = utc_from.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        end_iso = utc_to.strftime("%Y-%m-%dT%H:%M:%S.000Z")

        logger.debug(f"[Magenta2EpgManager] Fetching schedule window {start_iso} ~ {end_iso} (UTC)")

        fields = (
            "listings.guid,"
            "listings.stationId,"
            "listings.program.guid,listings.program.title,"
            "listings.startTime,listings.endTime"
        )

        def _fetch_page(start_index: int, page_size: int) -> Optional[Dict[str, Any]]:
            url = (
                f"{self._schedule_feed_url}"
                f"?byListingTime={start_iso}~{end_iso}"
                f"&byLocationId={self._location_id}"
                f"&fields={fields}"
                f"&range={start_index}-{start_index + page_size - 1}"
                f"&cid={uuid.uuid4()}"
            )
            return self._get_with_retry(url, operation="epg_schedule_window")

        try:
            entries = paginate_feed(
                _fetch_page, items_per_page=200, max_pages=10, feed_name="epg_schedule_window"
            )
        except PaginationError as exc:
            logger.error(
                f"[Magenta2EpgManager] {exc} — EPG grid will be INCOMPLETE "
                f"({len(exc.partial_entries)} stations fetched before failure)"
            )
            entries = exc.partial_entries

        return {"entries": entries} if entries else {}

    # ------------------------------------------------------------------
    # Listing -> EPGEntry
    # ------------------------------------------------------------------

    def _scale_image(self, url: Optional[str]) -> Optional[str]:
        """Return ``url`` routed through the scaling service.

        Never raises and never drops an image: on any failure (or when no
        scaler is configured) the original URL is returned.
        """
        if not url or self._build_scaled_image_url is None:
            return url
        try:
            return self._build_scaled_image_url(url) or url
        except Exception as exc:
            logger.warning(f"[Magenta2EpgManager] Image scaling failed for {url}: {exc}")
            return url

    @staticmethod
    def _extract_icon(thumbnails: Dict[str, Any]) -> Optional[str]:
        """Return the best available poster/icon URL from a thumbnails dict.

        The API appends dimension suffixes to keys (e.g. ``posterWideNoTitle-0x0``),
        so we match by prefix rather than exact key equality.
        """
        for preferred in ("posterWideNoTitle", "mainWide", "HighResLandscape"):
            for key, entry in thumbnails.items():
                if key.startswith(preferred) and isinstance(entry, dict):
                    url = entry.get("url")
                    if url:
                        return url
        return None

    @staticmethod
    def _extract_backdrop(thumbnails: Dict[str, Any]) -> Optional[str]:
        """Return a wide/landscape backdrop URL from a thumbnails dict.

        Prefers the production-still variant over the generic landscape image.
        Keys have dimension suffixes, so we match by prefix.

        G1: 'HighResLandscape' is a prefix of 'HighResLandscapeProductionStill',
        so iterating the generic prefix first let dict order decide which image
        won. Iterate the specific prefix first; startswith() then naturally
        prefers the production still and falls back to the generic landscape
        only when no production still exists.
        """
        for preferred in ("HighResLandscapeProductionStill", "HighResLandscape"):
            for key, entry in thumbnails.items():
                if key.startswith(preferred) and isinstance(entry, dict):
                    url = entry.get("url")
                    if url:
                        return url
        return None

    @staticmethod
    def _extract_genre(tags: List[Dict[str, Any]]) -> Optional[str]:
        """Return the best single genre string (used by EPGEntry grid path).

        genre-primary is preferred over genre-secondary regardless of tag
        order. The ``category`` tag ("200-Serie") is deliberately NOT a
        genre: it is the kind of programme and is exposed via
        ``_extract_category`` / ``EPGEntry.category`` instead.
        """
        for preferred in ("genre-primary", "genre-secondary"):
            for tag in tags or []:
                if tag.get("scheme") == preferred and tag.get("title"):
                    return tag["title"]
        return None

    @staticmethod
    def _extract_genres(tags: List[Dict[str, Any]]) -> Optional[List[str]]:
        """Return all unique genre strings, genre-primary first, then
        genre-secondary. Matches ``_extract_genre``'s priority so the
        single-value and list views agree. Excludes the ``category`` tag
        (see ``_extract_category``).
        """
        seen: Dict[str, None] = {}  # ordered-set via insertion-order dict
        for preferred in ("genre-primary", "genre-secondary"):
            for tag in tags or []:
                if tag.get("scheme") == preferred:
                    title = tag.get("title")
                    if title and title not in seen:
                        seen[title] = None
        return list(seen) if seen else None

    @classmethod
    def _extract_category(cls, tags: List[Dict[str, Any]]) -> Optional[str]:
        """Map the ``category`` tag (e.g. "200-Serie") to an EPGCategory.

        Returns None when there is no category tag or its label is not in
        ``_CATEGORY_MAP``; unknown labels are logged once at debug level so
        the map can be extended from real data.
        """
        for tag in tags or []:
            if tag.get("scheme") != "category":
                continue
            title = tag.get("title")
            if not title:
                continue
            key = cls._CATEGORY_PREFIX_PATTERN.sub("", str(title)).strip().casefold()
            category = cls._CATEGORY_MAP.get(key)
            if category:
                return category
            if title not in cls._unmapped_categories_logged:
                cls._unmapped_categories_logged.add(title)
                logger.debug(
                    f"[Magenta2EpgManager] Unmapped category tag {title!r}; "
                    f"leaving EPG category unset"
                )
        return None

    @staticmethod
    def _parse_parental_rating(ratings: List[Dict[str, Any]]) -> Optional[int]:
        """Extract a numeric parental rating from the ratings array.

        The API sends string values like ``"FSK12"`` or ``"UNKNOWN"``;
        we extract the trailing integer when present and return None otherwise.
        """
        for rating_obj in ratings or []:
            raw = rating_obj.get("rating", "")
            if not raw or raw.upper() == "UNKNOWN":
                continue
            digits = "".join(ch for ch in raw if ch.isdigit())
            if digits:
                return int(digits)
        return None

    @staticmethod
    def _parse_parental_rating_code(ratings: List[Dict[str, Any]]) -> Optional[str]:
        """Return the raw rating string (e.g. 'FSK12', 'TV-PG') when present."""
        for rating_obj in ratings or []:
            raw = rating_obj.get("rating", "")
            if raw and str(raw).upper() != "UNKNOWN":
                return str(raw)
        return None

    @staticmethod
    def _parse_languages(values: Any) -> Optional[List[str]]:
        """Normalise a language value that may be a str or list."""
        if not values:
            return None
        if isinstance(values, str):
            return [values]
        if isinstance(values, list):
            cleaned = [str(v) for v in values if v]
            return cleaned or None
        return None

    @staticmethod
    def _parse_av_attributes(raw: Dict[str, Any]) -> Dict[str, Any]:
        """Map ThePlatform A/V attributes onto EPGProgramDetails fields.

        Sources: ``dt$avAttributes`` (dict of strings) and
        ``dt$audioCompression`` (list, occasionally a plain string).
        Values are kept raw; anything missing or malformed becomes None so
        a bad feed value can never break the entry.
        """
        av = raw.get("dt$avAttributes")
        if not isinstance(av, dict):
            av = {}

        def _text(value: Any) -> Optional[str]:
            return value.strip() or None if isinstance(value, str) else None

        channels: Optional[int] = None
        try:
            n = int(av.get("audio-NumOfChannels"))
            channels = n if n >= 1 else None
        except (TypeError, ValueError):
            pass

        compression = raw.get("dt$audioCompression")
        if isinstance(compression, str):
            compression = [compression]
        codec = next(
            (c for c in map(_text, compression or []) if c), None
        ) if isinstance(compression, list) else None

        return {
            "video_aspect_ratio": _text(av.get("video-AspectRatio")),
            "video_color": _text(av.get("video-Color")),
            "audio_codec": codec,
            "audio_channels": channels,
        }

    def _parse_item_to_entry(
            self,
            item: Dict[str, Any],
            channel_id: str,
            start: int,
            end: int,
            program: Dict[str, Any],
    ) -> Optional[EPGEntry]:
        program_guid = program.get("guid", "")
        # The listing's OWN guid - distinct from program_guid above. This is
        # what the nPVR API needs to schedule a recording for this specific
        # broadcast slot (see EPGEntry.epg_event_id docstring).
        listing_guid = item.get("guid") or None
        title = program.get("title", "Unknown")

        # F1: channel_id is now resolved per-listing by get_epg_grid, so
        # broadcast_id is unique per (station, start) even when the same
        # programme airs simultaneously on HD and SD stations.
        broadcast_id = EPGEntry.encode_broadcast_id("magenta2", channel_id, start)

        details: Dict[str, Any] = {}
        # Initialise ALL buckets (not a subset) so composers/contributors
        # resolved by _resolve_credits_from_list are never silently dropped.
        credit_map: Dict[str, Optional[List[str]]] = {b: None for b in self._CREDIT_BUCKETS}

        if self._fetch_details and program_guid:
            details = self._fetch_program_details(program_guid)
            # Prefer the credits[] array (names already resolved, clean
            # creditType). Fall back to dt$creditIds regex parsing only when
            # credits[] is absent.
            credits_list = details.get("credits") or []
            if credits_list:
                credit_map, _ = self._resolve_credits_from_list(credits_list)
            else:
                credit_ids = details.get("dt$creditIds", [])
                if credit_ids:
                    credit_map, _ = self._resolve_credit_names(credit_ids)

        title = details.get("title") or title
        description = details.get("description")
        # secondaryTitle is the episode subtitle/guest line, not an alternate
        # language title
        episode_name = details.get("secondaryTitle") or None
        year_raw = details.get("year")
        year = None
        if isinstance(year_raw, (int, str, float)):
            try:
                year = int(year_raw)
            except (ValueError, TypeError):
                year = None

        season_number = self._parse_episode_number(details.get("tvSeasonNumber"))
        episode_number = self._parse_episode_number(details.get("tvSeasonEpisodeNumber"))

        thumbnails = details.get("thumbnails", {}) or {}
        icon = self._scale_image(self._extract_icon(thumbnails))

        tags = details.get("tags", []) or []
        genre_description = self._extract_genre(tags)
        genres = self._extract_genres(tags)
        category = self._extract_category(tags)

        ratings = details.get("ratings") or []
        parental_rating = self._parse_parental_rating(ratings)
        parental_rating_code = self._parse_parental_rating_code(ratings)

        series_id = details.get("seriesId") or None
        is_adult = details.get("isAdult") if isinstance(details.get("isAdult"), bool) else None
        audio_languages = self._parse_languages(details.get("languages"))
        subtitle_languages = self._parse_languages(details.get("dt$captionLanguages"))

        return EPGEntry(
            broadcast_id=broadcast_id,
            title=title,
            start=start,
            end=end,
            program_id=program_guid,
            epg_event_id=listing_guid,
            description=description,
            plot_outline=None,
            episode_name=episode_name,
            original_title=None,
            year=year,
            icon=icon,
            cast=credit_map["cast"],
            directors=credit_map["directors"],
            writers=credit_map["writers"],
            producers=credit_map["producers"],
            presenter=credit_map["presenter"],
            composers=credit_map["composers"],
            contributors=credit_map["contributors"],
            genre=None,
            genre_sub_type=None,
            genre_description=genre_description,
            genres=genres,
            category=category,
            season_number=season_number,
            episode_number=episode_number,
            episode_part_number=None,
            series_id=series_id,
            star_rating=None,
            parental_rating=parental_rating,
            parental_rating_code=parental_rating_code,
            is_adult=is_adult,
            audio_languages=audio_languages,
            subtitle_languages=subtitle_languages,
            first_aired=None,
            imdb_number=None,
            series_link=None,
            flags=None,
        )

    # ------------------------------------------------------------------
    # Window resolution
    # ------------------------------------------------------------------

    def _resolve_window(
            self,
            start_time: Optional[datetime],
            end_time: Optional[datetime],
    ) -> Tuple[datetime, datetime]:
        def _to_utc(dt: datetime) -> datetime:
            return self._ensure_tz(dt).astimezone(timezone.utc)

        now_utc = datetime.now(tz=timezone.utc)

        if start_time is None and end_time is None:
            date_from = (now_utc - timedelta(days=self._default_past_days)).replace(
                hour=0, minute=0, second=0, microsecond=0
            )
            date_to = (now_utc + timedelta(days=self._default_future_days)).replace(
                hour=23, minute=59, second=59, microsecond=0
            )
        elif start_time is not None and end_time is None:
            date_from = _to_utc(start_time)
            date_to = date_from.replace(hour=23, minute=59, second=59, microsecond=0)
        elif start_time is None and end_time is not None:
            date_to = _to_utc(end_time)
            date_from = date_to.replace(hour=0, minute=0, second=0, microsecond=0)
        else:
            assert start_time is not None
            assert end_time is not None
            date_from = _to_utc(start_time)
            date_to = _to_utc(end_time)

        if date_to <= date_from:
            logger.warning(
                "[Magenta2EpgManager] end_time is not after start_time — "
                "extending to end of start day"
            )
            date_to = date_from.replace(hour=23, minute=59, second=59, microsecond=0)

        return date_from, date_to

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_epg_grid(
            self,
            start_time: Optional[datetime] = None,
            end_time: Optional[datetime] = None,
            channel_ids: Optional[List[str]] = None,
            **_kwargs: Any,
    ) -> Dict[str, List[EPGEntry]]:
        date_from, date_to = self._resolve_window(start_time, end_time)
        ts_from, ts_to = int(date_from.timestamp()), int(date_to.timestamp())

        schedule_data = self._fetch_schedule(date_from, date_to)

        wanted = set(channel_ids) if channel_ids else None

        if not schedule_data:
            return {cid: [] for cid in wanted} if wanted else {}

        grid: Dict[str, List[EPGEntry]] = {}

        for entry in schedule_data.get("entries", []):
            # F1: resolve the channel from EACH listing's own stationId.
            # Previously the channel was resolved once per entry from
            # listings[0], so an HD/SD simulcast bucketed both listings
            # under the first station with duplicate broadcast_id values.
            for item in entry.get("listings", []):
                channel_id = self._extract_station_id(item.get("stationId", ""))
                if channel_id is None:
                    continue
                if wanted is not None and channel_id not in wanted:
                    continue

                start = self._parse_timestamp(item.get("startTime"))
                end = self._parse_timestamp(item.get("endTime"))
                if start is None or end is None or end <= start:
                    continue
                if end <= ts_from or start >= ts_to:
                    continue

                program = item.get("program", {}) or {}
                parsed = self._parse_item_to_entry(item, channel_id, start, end, program)
                if parsed:
                    grid.setdefault(channel_id, []).append(parsed)

        for entries in grid.values():
            entries.sort(key=lambda p: p.start)

        if wanted is not None:
            for cid in wanted:
                grid.setdefault(cid, [])

        logger.info(
            f"[Magenta2EpgManager] Grid EPG: "
            f"{sum(len(v) for v in grid.values())} programmes across "
            f"{len(grid)} channels"
        )
        return grid

    def get_channel_epg(
            self,
            channel_id: str,
            start_time: Optional[datetime] = None,
            end_time: Optional[datetime] = None,
            **_kwargs: Any,
    ) -> List[EPGEntry]:
        result = self.get_epg_grid(
            start_time=start_time,
            end_time=end_time,
            channel_ids=[channel_id],
            **_kwargs,
        )
        return result.get(channel_id, [])

    def get_program_details(self, program_id: str) -> Optional[EPGProgramDetails]:
        if not program_id:
            return None

        raw = self._fetch_program_details(program_id)
        if not raw:
            return None
        return self._details_from_raw(program_id, raw)

    def get_program_details_batch(
            self, program_ids: List[str]
    ) -> Dict[str, Optional[EPGProgramDetails]]:
        """Details for many programmes using one feed request where possible.

        Returns ``{program_id: details or None}`` for every distinct
        requested id; ``None`` means the feed has no entry for it.
        """
        ids = list(dict.fromkeys(pid for pid in program_ids if pid))
        raws = self._fetch_program_details_batch(ids)

        result: Dict[str, Optional[EPGProgramDetails]] = {}
        for pid in ids:
            raw = raws.get(pid)
            if not raw:
                result[pid] = None
                continue
            try:
                result[pid] = self._details_from_raw(pid, raw)
            except Exception as exc:  # one bad entry must not fail the batch
                logger.warning(
                    f"[Magenta2EpgManager] Could not build details for {pid}: {exc}"
                )
                result[pid] = None
        return result

    def _details_from_raw(self, program_id: str, raw: Dict[str, Any]) -> EPGProgramDetails:
        # Prefer credits[] (names pre-resolved, clean creditType). Fall back
        # to dt$creditIds + person API only when credits[] is absent.
        credits_list = raw.get("credits") or []
        if credits_list:
            credit_map, credit_details = self._resolve_credits_from_list(credits_list)
        else:
            credit_ids = raw.get("dt$creditIds", [])
            if credit_ids:
                credit_map, credit_details = self._resolve_credit_names(credit_ids)
            else:
                credit_map = {b: None for b in self._CREDIT_BUCKETS}
                credit_details = {b: None for b in self._CREDIT_BUCKETS}

        year_raw = raw.get("year")
        year = None
        if isinstance(year_raw, (int, str, float)):
            try:
                year = int(year_raw)
            except (ValueError, TypeError):
                year = None

        thumbnails = raw.get("thumbnails", {}) or {}
        tags = raw.get("tags", []) or []
        ratings = raw.get("ratings") or []

        runtime_raw = raw.get("runtime")
        duration: Optional[int] = None
        if isinstance(runtime_raw, (int, float)):
            duration = int(runtime_raw)
        elif isinstance(runtime_raw, str):
            try:
                duration = int(float(runtime_raw))
            except (ValueError, TypeError):
                pass

        series_id = raw.get("seriesId") or None
        countries_raw = raw.get("dt$countries")
        country_of_origin: Optional[List[str]] = None
        if isinstance(countries_raw, str) and countries_raw:
            country_of_origin = [countries_raw]
        elif isinstance(countries_raw, list) and countries_raw:
            country_of_origin = [str(c) for c in countries_raw if c]

        is_adult = raw.get("isAdult") if isinstance(raw.get("isAdult"), bool) else None
        audio_languages = self._parse_languages(raw.get("languages"))
        subtitle_languages = self._parse_languages(raw.get("dt$captionLanguages"))

        return EPGProgramDetails(
            program_id=program_id,
            description=raw.get("description"),
            episode_name=raw.get("secondaryTitle") or None,
            year=year,
            icon=self._scale_image(self._extract_icon(thumbnails)),
            backdrop=self._scale_image(self._extract_backdrop(thumbnails)),
            cast=credit_map["cast"],
            directors=credit_map["directors"],
            writers=credit_map["writers"],
            producers=credit_map["producers"],
            presenter=credit_map["presenter"],
            composers=credit_map["composers"],
            contributors=credit_map["contributors"],
            cast_details=credit_details["cast"],
            directors_details=credit_details["directors"],
            writers_details=credit_details["writers"],
            producers_details=credit_details["producers"],
            presenter_details=credit_details["presenter"],
            season_number=self._parse_episode_number(raw.get("tvSeasonNumber")),
            episode_number=self._parse_episode_number(raw.get("tvSeasonEpisodeNumber")),
            genres=self._extract_genres(tags),
            category=self._extract_category(tags),
            parental_rating=self._parse_parental_rating(ratings),
            parental_rating_code=self._parse_parental_rating_code(ratings),
            is_adult=is_adult,
            audio_languages=audio_languages,
            subtitle_languages=subtitle_languages,
            **self._parse_av_attributes(raw),
            series_id=series_id,
            provider_vod_id=vod_id_from_program(raw),
            country_of_origin=country_of_origin,
            duration=duration,
        )