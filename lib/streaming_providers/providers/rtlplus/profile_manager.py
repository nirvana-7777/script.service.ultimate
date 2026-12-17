"""RTL+ account profiles (users.rtlde.bedrock.tech)."""

from typing import Any, Dict, List, Optional

from ...base.errors import ItemNotFoundError, OperationFailedError
from ...base.managers.profiles import ProfileManager
from ...base.models.profile import Profile

# Sent when no birthdate is known.
_DEFAULT_BIRTHDATE = "1970-01-01"


def _to_profile(data: Dict[str, Any]) -> Profile:
    return Profile(
        profile_id=str(data["uid"]),
        name=data.get("username") or "",
        profile_type=data.get("profile_type") or "adult",
        birthdate=data.get("birthdate"),
        avatar_id=data.get("avatar_id"),
        gender=data.get("gender"),
    )


class RTLPlusProfileManager(ProfileManager):
    def __init__(self, provider):
        self._provider = provider

    @property
    def _auth(self):
        return self._provider.authenticator

    def get_profiles(self) -> List[Profile]:
        self._require_login()
        try:
            return [_to_profile(p) for p in self._auth.get_user_profiles()]
        except Exception as exc:
            raise OperationFailedError(f"RTL+: profile list failed: {exc}") from exc

    def get_active_profile_id(self) -> Optional[str]:
        return self._auth.get_selected_profile_id()

    def select_profile(self, profile_id: str) -> None:
        self._find(profile_id)
        try:
            self._auth.switch_profile(profile_id)
        except Exception as exc:
            raise OperationFailedError(f"RTL+: profile switch failed: {exc}") from exc
        self._provider.reset_profile_state()

    def create_profile(self, name: str, profile_type: str = "adult",
                       birthdate: Optional[str] = None,
                       avatar_id: Optional[str] = None,
                       gender: Optional[str] = None) -> Profile:
        before = {p.profile_id for p in self.get_profiles()}
        body = {
            "username": name, "profile_type": profile_type,
            "birthdate": birthdate or _DEFAULT_BIRTHDATE, "avatar_id": avatar_id,
        }
        if gender:
            body["gender"] = gender
        self._send("post", None, body)
        # The response body is not relied on: the new uid is found by diff.
        for profile in self.get_profiles():
            if profile.profile_id not in before:
                return profile
        raise OperationFailedError("RTL+: profile was not created")

    def update_profile(self, profile_id: str, **changes) -> Profile:
        current = self._find(profile_id)
        merged = current.to_dict()
        merged.update(changes)
        # PUT replaces the profile, so unchanged fields are sent back too.
        self._send("put", profile_id, {
            "username": merged["name"], "profile_type": merged["profile_type"],
            "birthdate": merged["birthdate"] or _DEFAULT_BIRTHDATE,
            "gender": merged["gender"], "avatar_id": merged["avatar_id"],
        })
        return self._find(profile_id)

    def delete_profile(self, profile_id: str) -> None:
        self._find(profile_id)
        self._send("delete", profile_id)

    def _require_login(self) -> None:
        self._provider.get_user_bearer_token()
        if not self._auth.has_user_session():
            raise OperationFailedError("RTL+ profiles require a user login")

    def _find(self, profile_id: str) -> Profile:
        for profile in self.get_profiles():
            if profile.profile_id == profile_id:
                return profile
        raise ItemNotFoundError(f"RTL+: unknown profile '{profile_id}'")

    def _send(self, method: str, profile_id: Optional[str], body: Optional[Dict] = None) -> None:
        self._require_login()
        config = self._provider.rtl_config
        url = config.get_profiles_url(self._auth.get_user_id_from_token())
        if profile_id:
            url = f"{url}/{profile_id}"
        headers = config.get_profiles_headers(
            self._auth.get_bearer_token(), self._auth.get_bedrock_token()
        )
        kwargs: Dict[str, Any] = {"headers": headers, "operation": "api"}
        if body is not None:
            headers["content-type"] = "application/json"
            kwargs["json"] = body
        try:
            response = getattr(self._provider.http_manager, method)(url, **kwargs)
            response.raise_for_status()
        except Exception as exc:
            raise OperationFailedError(f"RTL+: profile {method} failed: {exc}") from exc
