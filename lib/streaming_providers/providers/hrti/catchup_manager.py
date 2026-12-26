# streaming_providers/providers/hrti/catchup_manager.py
"""
Catchup is the signed live URL on the catchup host plus delay=<seconds>,
where delay is the time between the programme start and now. There is no
end bound: playback starts at start_time and runs on like a timeshift.
"""

import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit, urlunsplit

from ...base.managers import CatchupManager
from .constants import HRTiDefaults


class HRTiCatchupManager(CatchupManager):
    def __init__(self, *, http_manager: Any, auth: Any, country: str, config: Any,
                 channels: Any, clock=time.time):
        super().__init__(http_manager=http_manager, auth=auth, country=country, config=config)
        self._channels = channels
        self._clock = clock

    @property
    def catchup_window_hours(self) -> int:
        return HRTiDefaults.CATCHUP_TV_HOURS

    def catchup_window_for_channel(self, content_id: str) -> int:
        channel = self._channel(content_id)
        return channel.catchup_hours if channel else 0

    def _channel(self, content_id: str) -> Any:
        return next(
            (c for c in self._channels.get_channels() if c.content_id == str(content_id)), None
        )

    def get_catchup_manifest(
        self,
        content_id: str,
        start_time: int,
        end_time: Optional[int] = None,
        epg_id: Optional[str] = None,
        **kw: Any,
    ) -> Optional[str]:
        delay = int(self._clock() - start_time)
        if not 0 < delay <= self.catchup_window_for_channel(content_id) * 3600:
            return None
        live = self._channels.get_channel_manifest(content_id)
        if not live:
            return None
        parts = urlsplit(live)
        # the query is signed: keep it byte for byte
        query = f"delay={delay}&{parts.query}" if parts.query else f"delay={delay}"
        return urlunsplit(parts._replace(netloc=HRTiDefaults.CATCHUP_HOST, query=query))

    def get_catchup_manifest_headers(
        self,
        content_id: str,
        start_time: int,
        end_time: Optional[int] = None,
        epg_id: Optional[str] = None,
        **kw: Any,
    ) -> Dict[str, str]:
        return HRTiDefaults.stream_headers()  # never the API headers
