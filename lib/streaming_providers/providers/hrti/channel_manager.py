# streaming_providers/providers/hrti/channel_manager.py
"""Live TV and radio from channel/list (one call serves list, manifest, DRM)."""

import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from ...base.errors import RateLimitError, ServerError, SessionExpiredError
from ...base.managers import ChannelManager
from ...base.models import Channel, DRMConfig
from ...base.utils.logger import logger
from .constants import HRTiDefaults
from .drm import build_widevine_config
from .errors import safe_errors

_LABEL = HRTiDefaults.PROVIDER_LABEL


def _catchup(entry: Dict[str, Any]) -> Tuple[str, int]:
    """(url, window in hours) of a channel/list entry; ("", 0) = no catchup."""
    info = entry.get("catchup") or {}
    url = info.get("url")
    if not info.get("enabled") or not url:
        return "", 0
    hours = {"days": 24, "hours": 1}.get(info.get("duration_unit"))
    if hours is None:
        logger.warning(f"{_LABEL}: unknown catchup unit, catchup off for {entry.get('id')}")
        return "", 0
    return url, int(info.get("duration") or 0) * hours


def _to_channel(entry: Dict[str, Any]) -> Channel:
    is_radio = bool(entry.get("audio_only"))
    factory = Channel.create_radio_channel if is_radio else Channel.create_live_channel
    channel = factory(
        name=entry["name"].strip(),
        channel_id=str(entry["id"]),
        provider=HRTiDefaults.PROVIDER_NAME,
    )
    channel.logo_url = entry.get("img") or ""
    number = str(entry.get("number") or "")
    channel.channel_number = int(number) if number.isdigit() else None
    channel.catchup_hours = _catchup(entry)[1]
    channel.country = "HR"
    channel.language = entry.get("default_lang_name") or "hr"
    channel.streaming_format = "hls" if ".m3u8" in entry["url"] else "dash"
    return channel


class HRTiChannelManager(ChannelManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any,
                 clock=time.time):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._clock = clock
        self._entries: Dict[str, Dict[str, Any]] = {}
        self._loaded_at = 0.0
        self._lock = threading.RLock()

    def clear_cache(self) -> None:
        with self._lock:
            self._entries, self._loaded_at = {}, 0.0

    def _fetch(self, force_session: bool) -> Optional[list]:
        """The channel list, or None when the server refused the session."""
        if not self.auth.is_logged_in:
            self.auth.get_access_token()          # raises AuthError, no network
        session_id = self.auth.session_id(force=force_session)
        url = (
            f"{HRTiDefaults.API_URL}/channel/list/session_id/{session_id}"
            f"/access_token/{self.auth.get_access_token()}/format/json"
        )
        with safe_errors("channel list"):
            resp = self.http_manager.get(
                url,
                headers=self.auth.build_headers(),
                operation="api",
                raise_for_status=False,
            )
            if resp.status_code == 429:
                raise RateLimitError(f"{_LABEL}: channel list rate limited")
            if resp.status_code in (401, 403, 406):
                return None
            if resp.status_code >= 400:
                raise ServerError(f"{_LABEL}: channel list HTTP {resp.status_code}")
            data = resp.json()
        return data if isinstance(data, list) else None

    def _channel_entries(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            if self._entries and self._clock() - self._loaded_at < HRTiDefaults.CHANNEL_CACHE_TTL:
                return self._entries
            data = self._fetch(False)
            if data is None:
                data = self._fetch(True)
            if data is None:
                # The expiry signal is unknown, so keep the stored login.
                raise SessionExpiredError(
                    f"{_LABEL}: the server refused the session. Log in again."
                )
            self._entries = {
                str(e["id"]): e
                for e in data
                if isinstance(e, dict) and e.get("id") and e.get("url") and e.get("name")
                and e.get("is_active", 1) and e.get("available", True) and not e.get("hidden")
            }
            self._loaded_at = self._clock()
            return self._entries

    def handles_content_id(self, content_id: str) -> bool:
        return str(content_id).isdigit()

    def get_channels(self, **kw: Any) -> List[Channel]:
        channels = []
        for entry in self._channel_entries().values():
            try:
                channels.append(_to_channel(entry))
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                logger.warning(f"{_LABEL}: skipping malformed channel: {type(exc).__name__}")
        return channels

    def get_channel_manifest(self, content_id: str, **kw: Any) -> Optional[str]:
        entry = self._channel_entries().get(str(content_id))
        return entry["url"] if entry else None

    def get_catchup_source(self, content_id: str) -> Tuple[str, int]:
        entry = self._channel_entries().get(str(content_id))
        return _catchup(entry) if entry else ("", 0)

    def get_channel_manifest_headers(self, content_id: str, **kw: Any) -> Dict[str, str]:
        return HRTiDefaults.stream_headers()

    def get_channel_drm(self, content_id: str, **kw: Any) -> List[DRMConfig]:
        entry = self._channel_entries().get(str(content_id))
        drm = (entry or {}).get("drm") or {}
        if not drm.get("protected"):
            return []
        license_url = drm.get("widevine_la_url")
        if not license_url:
            raise ServerError(f"{_LABEL}: protected channel without a Widevine URL")
        return [build_widevine_config(license_url)]
