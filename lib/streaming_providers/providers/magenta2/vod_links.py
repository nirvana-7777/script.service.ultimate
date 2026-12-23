# streaming_providers/providers/magenta2/vod_links.py
"""
EPG -> VOD references: which programmes have a VOD version, and which of our
providers can play an external "launchApp" link. Pure functions, no I/O.
"""

import re
from typing import Any, Dict, Optional
from urllib.parse import urlparse

_VOD_ID = re.compile(r"GN_[A-Za-z0-9_]+")
_ZDF_SLUG = re.compile(r"[a-z0-9-]+")
_ZDF_HOSTS = ("zdf.de", "www.zdf.de")


def vod_id_from_program(raw: Dict[str, Any]) -> Optional[str]:
    """The GN_ VOD id of a programme feed entry, if a VOD version is offered."""
    if not raw.get("dt$relatedVODSubscriptions"):
        return None
    ids = raw.get("dt$originalIds")
    value = ids.get("ftvRelatedVODContentID") if isinstance(ids, dict) else None
    if not isinstance(value, str):
        return None
    value = value.split(",")[0].strip()
    return value if _VOD_ID.fullmatch(value) else None


def map_launch_link(partner_id: str, href: str) -> Optional[Dict[str, str]]:
    """{provider, content_id} for a partner link we can play, else None."""
    url = urlparse(href or "")
    if partner_id == "zdf" and url.hostname in _ZDF_HOSTS and url.path.startswith("/video/"):
        slug = url.path.rstrip("/").rsplit("/", 1)[-1]
        if _ZDF_SLUG.fullmatch(slug):
            return {"provider": "zdf", "content_id": f"video:{slug}"}
    return None
