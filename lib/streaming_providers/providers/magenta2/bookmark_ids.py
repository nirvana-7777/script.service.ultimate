"""
In-memory ID knowledge shared by VodManager and BookmarksManager.

The bookmark service only knows Gracenote / DMM ids, while a resolved VOD item
carries the theplatform GUID as content_id. Owned by the provider, so it
survives refresh_configuration() rebuilding the managers. Lost on restart.
"""

import re
from typing import Dict, Optional

_GN_SEASON = re.compile(r"^GN_SEASON_(\d+)_DE_\d+$")
_GN_SERIES = re.compile(r"^GN_SERIES_(\d+)$")


class BookmarkIdIndex:
    def __init__(self) -> None:
        self._guid_to_subject: Dict[str, str] = {}
        self._context: Dict[str, Dict[str, str]] = {}

    def remember_guid(self, guid: str, subject_id: str) -> None:
        if guid and subject_id and guid != subject_id:
            self._guid_to_subject[guid] = subject_id

    def remember_season(self, subject_id: str, season_id: str) -> None:
        context = self._context.setdefault(subject_id, {})
        context["seasonId"] = season_id
        match = _GN_SEASON.match(season_id)
        if match:
            context["seriesId"] = f"GN_SERIES_{match.group(1)}"

    def remember_series(
        self, subject_id: str, series_id: Optional[str], season_number: Optional[int]
    ) -> None:
        if not series_id:
            return
        context = self._context.setdefault(subject_id, {})
        context["seriesId"] = series_id
        match = _GN_SERIES.match(series_id)
        if match and season_number:
            context.setdefault("seasonId", f"GN_SEASON_{match.group(1)}_DE_{season_number}")

    def context(self, subject_id: str) -> Dict[str, str]:
        return dict(self._context.get(subject_id, {}))

    def subject_id(self, content_id: str) -> Optional[str]:
        """Bookmark subjectId for any content_id form, or None if unknown."""
        for prefix in ("movie:", "episode:"):
            if content_id.startswith(prefix):
                return content_id[len(prefix):] or None
        if content_id.startswith(("GN_", "DMM_")):
            return content_id
        return self._guid_to_subject.get(content_id)
