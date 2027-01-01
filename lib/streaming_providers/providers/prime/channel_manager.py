# streaming_providers/providers/prime/channel_manager.py
"""Linear channels: list, DASH manifest and Widevine config."""

import time
from typing import Any, Dict, List, Optional

from ...base.managers import ChannelManager
from ...base.models import Channel, DRMConfig
from . import catalog
from .constants import PrimeDefaults
from .drm import build_widevine

_MATERIAL = "LiveStreaming"


class PrimeChannelManager(ChannelManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any,
                 api: Any, stations: Any, manifest_cache: Dict):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._api = api
        self._stations = stations
        self._manifest_cache = manifest_cache

    def handles_content_id(self, content_id: str) -> bool:
        return content_id.startswith(catalog.STATION_PREFIX)

    def get_channels(self, **kw: Any) -> List[Channel]:
        if not self.auth.has_tokens:
            return []
        channels = []
        for station_id, station in self._stations.get().items():
            channel = Channel.create_live_channel(
                name=station["name"], channel_id=catalog.STATION_PREFIX + station_id,
                provider=PrimeDefaults.PROVIDER_NAME,
            )
            channel.logo_url = station["logo"]
            channel.catchup_hours = 0
            channels.append(channel)
        return channels

    def _resolution(self, kw: Dict[str, Any]) -> str:
        return "SD" if kw.get("drm_variant") == "software" else self.config.resolution

    def get_channel_manifest(self, content_id: str, **kw: Any) -> Optional[str]:
        if not self.handles_content_id(content_id):
            return None
        key = (content_id, self._resolution(kw))
        cached = self._manifest_cache.get(key)
        if cached and time.time() - cached[1] < PrimeDefaults.MANIFEST_CACHE_TTL:
            return cached[0]
        url = self._api.manifest_url(
            content_id[len(catalog.STATION_PREFIX):], key[1], _MATERIAL)
        self._manifest_cache[key] = (url, time.time())
        return url

    def get_channel_manifest_headers(self, content_id: str, **kw: Any) -> Dict[str, str]:
        return self.config.stream_headers()

    def get_channel_drm(self, content_id: str, **kw: Any) -> List[DRMConfig]:
        if not self.handles_content_id(content_id):
            return []
        token = self.auth.get_access_token()
        license_url = self._api.resources_url(
            content_id[len(catalog.STATION_PREFIX):], "Widevine2License",
            self._resolution(kw), _MATERIAL)
        return [build_widevine(self.config, token, license_url)]
