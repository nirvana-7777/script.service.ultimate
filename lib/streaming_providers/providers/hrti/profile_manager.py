# streaming_providers/providers/hrti/profile_manager.py
"""
Account profiles (user/profile_list, profile_update, profile_delete).

The selection is local: it decides which profile's lists are read. No request
for switching a profile on the server was captured.

create is not offered: the web app sends a pin_code, which the interface has no
field for.
"""

from typing import Any, Dict, List, Optional

from ...base.errors import ItemNotFoundError, OperationFailedError
from ...base.managers.profiles import ProfileManager
from ...base.models.profile import Profile
from .constants import HRTiDefaults

_LABEL = HRTiDefaults.PROVIDER_LABEL


def _text(value: Any) -> str:
    """Empty strings arrive as {}."""
    return value if isinstance(value, str) else ""


def _to_profile(data: Dict[str, Any]) -> Profile:
    return Profile(
        profile_id=str(data["id"]),
        name=_text(data.get("first_name")),
        profile_type="kids" if str(data.get("is_kids")) == "1" else "adult",
        avatar_id=_text(data.get("avatar")) or None,
    )


class HRTiProfileManager(ProfileManager):
    def __init__(self, auth: Any):
        self._auth = auth

    def get_profiles(self) -> List[Profile]:
        return [_to_profile(p) for p in self._auth.profile_list()]

    def get_active_profile_id(self) -> Optional[str]:
        return self._auth.profile_id if self._auth.is_logged_in else None

    def _find(self, profile_id: str) -> Dict[str, Any]:
        for profile in self._auth.profile_list():
            if str(profile.get("id")) == str(profile_id):
                return profile
        raise ItemNotFoundError(f"{_LABEL}: unknown profile '{profile_id}'")

    def select_profile(self, profile_id: str) -> None:
        profile = self._find(profile_id)
        if str(profile.get("profile_lock")) == "1":
            raise OperationFailedError(f"{_LABEL}: locked profiles are not supported")
        self._auth.set_profile_id(str(profile_id))

    def _send(self, method: str, action: str, suffix: str, **kw: Any) -> None:
        data = self._auth.user_call(method, f"user/{action}", suffix, **kw)
        if not isinstance(data, dict) or data.get("message") != "ok" or data.get("error"):
            raise OperationFailedError(f"{_LABEL}: {action} rejected")

    def update_profile(self, profile_id: str, **changes: Any) -> Profile:
        current = self._find(profile_id)
        name = changes.get("name")
        kind = changes.get("profile_type")
        # the server gets the whole profile, unchanged fields included
        self._send("put", "profile_update", f"/id/{profile_id}/format/json", json={
            "id": str(profile_id),
            "is_kids": str(current.get("is_kids")) == "1" if kind is None else kind == "kids",
            "profile_lock": str(current.get("profile_lock")) == "1",
            "first_name": _text(current.get("first_name")) if name is None else name,
            "last_name": _text(current.get("last_name")),
            "rating": current.get("rating"),
            "avatar": _text(current.get("avatar")),
        })
        return _to_profile(self._find(profile_id))

    def delete_profile(self, profile_id: str) -> None:
        if str(self._find(profile_id).get("is_default")) == "1":
            raise OperationFailedError(f"{_LABEL}: the default profile cannot be deleted")
        self._send("delete", "profile_delete", f"/id/{profile_id}/format/json")
        if self._auth.selected_profile_id == str(profile_id):
            self._auth.set_profile_id(None)
