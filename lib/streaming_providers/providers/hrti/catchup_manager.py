# streaming_providers/providers/hrti/catchup_manager.py
"""
Catchup is the signed catchup.url from channel/list plus delay=<seconds>,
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
        return HRTiDefaults.CATCHUP_MAX_HOURS

    def catchup_window_for_channel(self, content_id: str) -> int:
        return self._channels.get_catchup_source(content_id)[1]

    def get_catchup_manifest(
        self,
        content_id: str,
        start_time: int,
        end_time: Optional[int] = None,
        epg_id: Optional[str] = None,
        **kw: Any,
    ) -> Optional[str]:
        url, hours = self._channels.get_catchup_source(content_id)
        delay = int(self._clock() - start_time)
        if not url or not 0 < delay <= hours * 3600:
            return None
        parts = urlsplit(url)
        # the query is signed: keep it byte for byte
        query = f"delay={delay}&{parts.query}" if parts.query else f"delay={delay}"
        return urlunsplit(parts._replace(query=query))

    def get_catchup_manifest_headers(
        self,
        content_id: str,
        start_time: int,
        end_time: Optional[int] = None,
        epg_id: Optional[str] = None,
        **kw: Any,
    ) -> Dict[str, str]:
        return HRTiDefaults.stream_headers()  # never the API headers
