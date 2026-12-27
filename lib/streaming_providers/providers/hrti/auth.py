# streaming_providers/providers/hrti/auth.py
"""
HRTi authentication (Spectar platform).

  1. POST config/identify            -> device uuid (once, persisted)
  2. PUT  config/identify            -> session_id (refreshed every 12 h)
  3. POST user/login {email}         -> a code is mailed
  4. POST user/login {email, code}   -> session_token, secure_streaming_token

access_token is never sent by the server. The web app computes it as
SHA1(uuid + session_token).

The code is only ever requested on explicit user action (request_code). A
missing login raises AuthError; nothing here sends mail on its own.
"""

import hashlib
import threading
import time
from typing import Any, Dict, List, Optional

from ...base.errors import (
    AuthError,
    CredentialsError,
    OperationFailedError,
    RateLimitError,
    ServerError,
    SessionExpiredError,
)
from ...base.utils.logger import logger
from .constants import HRTiDefaults
from .errors import safe_errors

_LABEL = HRTiDefaults.PROVIDER_LABEL

# SessionManager masks keys containing "token" / "device_id" in its logs,
# hence the key names.
_DEVICE = "spectar_device_id"
_SID = "api_sid_token"
_SID_TIME = "api_sid_time"
_SESSION = "session_token"
_STREAM = "secure_streaming_token"
_PROFILE = "profile_id"


def compute_access_token(device_id: str, session_token: str) -> str:
    return hashlib.sha1((device_id + session_token).encode("utf-8")).hexdigest()


class SessionStore:
    """session.json[hrti] (no country). Read-modify-write so keys written by
    others survive."""

    def __init__(self, session_manager: Any = None):
        if session_manager is None:
            from ...base.auth.session_manager import SessionManager

            session_manager = SessionManager()
        self._sm = session_manager

    def load(self) -> Dict[str, Any]:
        return dict(self._sm.load_session(HRTiDefaults.PROVIDER_NAME, None) or {})

    def save(self, changes: Dict[str, Optional[str]]) -> None:
        data = self.load()
        for key, value in changes.items():
            if value is None:
                data.pop(key, None)
            else:
                data[key] = value
        if not self._sm.save_session(HRTiDefaults.PROVIDER_NAME, data, None):
            logger.warning(f"{_LABEL}: could not persist the session")


class HRTiAuth:
    def __init__(self, *, http_manager: Any, store: Any = None, clock=time.time):
        self.http_manager = http_manager
        self._store = store
        self._clock = clock
        self._data: Optional[Dict[str, Any]] = None
        self._last_code_request = 0.0
        self._lock = threading.RLock()

    # -- storage -------------------------------------------------------
    def _state(self) -> Dict[str, Any]:
        with self._lock:
            if self._data is None:
                if self._store is None:
                    self._store = SessionStore()
                self._data = self._store.load()
            return self._data

    def _update(self, **changes: Optional[str]) -> None:
        with self._lock:
            state = self._state()
            for key, value in changes.items():
                if value is None:
                    state.pop(key, None)
                else:
                    state[key] = value
            self._store.save(changes)

    # -- device / session id -------------------------------------------
    def _identify_url(self) -> str:
        return f"{HRTiDefaults.API_URL}/config/identify/format/json"

    def _new_device_id(self) -> str:
        with safe_errors("identify"):
            resp = self.http_manager.post(
                self._identify_url(),
                json_data={
                    "application_publication_id": HRTiDefaults.APPLICATION_PUBLICATION_ID
                },
                headers=HRTiDefaults.api_headers(),
                operation="auth",
            )
            device_id = resp.json()["uuid"]
        self._update(**{_DEVICE: device_id})
        return device_id

    def _put_identify(self, device_id: str) -> Any:
        with safe_errors("identify session"):
            return self.http_manager.put(
                self._identify_url(),
                json={
                    "uuid": device_id,
                    "application_version": HRTiDefaults.APPLICATION_VERSION,
                    "app_platform": HRTiDefaults.APP_PLATFORM,
                    "app_platform_version": HRTiDefaults.APP_PLATFORM_VERSION,
                },
                headers=HRTiDefaults.api_headers(),
                operation="auth",
                raise_for_status=False,
            )

    def session_id(self, force: bool = False) -> str:
        with self._lock:
            state = self._state()
            age = self._clock() - float(state.get(_SID_TIME) or 0)
            if not force and state.get(_SID) and age < HRTiDefaults.SESSION_ID_TTL:
                return state[_SID]
            device_id = state.get(_DEVICE) or self._new_device_id()
            resp = self._put_identify(device_id)
            if resp.status_code == 406:        # server no longer knows the uuid
                resp = self._put_identify(self._new_device_id())
            if resp.status_code >= 400:
                raise ServerError(f"{_LABEL}: identify failed (HTTP {resp.status_code})")
            with safe_errors("identify session"):
                session_id = resp.json()["session_id"]
            self._update(**{_SID: session_id, _SID_TIME: str(self._clock())})
            return session_id

    # -- login by mailed code ------------------------------------------
    def _login(self, body: Dict[str, str]) -> Dict[str, Any]:
        url = (
            f"{HRTiDefaults.API_URL}/user/login/session_id/{self.session_id()}"
            f"/language/{HRTiDefaults.LANGUAGE}/format/json"
        )
        with safe_errors("login"):
            resp = self.http_manager.post(
                url,
                json_data=body,
                headers=HRTiDefaults.api_headers(),
                operation="auth",
                raise_for_status=False,
            )
        if resp.status_code == 429:
            raise RateLimitError(f"{_LABEL}: too many login attempts")
        if resp.status_code >= 500:
            raise ServerError(f"{_LABEL}: login failed (HTTP {resp.status_code})")
        with safe_errors("login"):
            data = resp.json()
        error = data.get("error")
        message = error.get("message") if isinstance(error, dict) else error
        if resp.status_code >= 400 or message:
            raise CredentialsError(message or f"{_LABEL}: login rejected")
        return data

    def request_code(self, email: str) -> None:
        with self._lock:
            wait = self._last_code_request + HRTiDefaults.CODE_REQUEST_COOLDOWN - self._clock()
            if wait > 0:
                raise RateLimitError(
                    f"{_LABEL}: a code was just sent", retry_after=int(wait) + 1
                )
            data = self._login({"email": email, "auto_login": "false"})
            if data.get("message") != "verification_code_sent":
                raise ServerError(f"{_LABEL}: no code was sent")
            self._last_code_request = self._clock()

    def submit_code(self, email: str, code: str) -> None:
        with self._lock:
            data = self._login(
                {"email": email, "verification_code": code, "auto_login": "false"}
            )
            session_token = data.get("session_token")
            stream_token = data.get("secure_streaming_token")
            if not session_token or not stream_token:
                raise ServerError(f"{_LABEL}: login answer without tokens")
            self._update(**{_SESSION: session_token, _STREAM: stream_token})

    def logout(self) -> None:
        """Free the device slot upstream (best effort), then forget the login.
        The device uuid is kept."""
        with self._lock:
            if self.is_logged_in:
                try:
                    self.http_manager.post(
                        f"{HRTiDefaults.API_URL}/user/logout/session_id/{self.session_id()}"
                        f"/access_token/{self.get_access_token()}/format/json",
                        headers=HRTiDefaults.api_headers(),
                        operation="auth",
                    )
                except Exception as exc:  # deliberate: local logout must succeed
                    logger.warning(f"{_LABEL}: upstream logout failed ({type(exc).__name__})")
            self.invalidate()

    # -- AuthProtocol --------------------------------------------------
    @property
    def is_logged_in(self) -> bool:
        return bool(self._state().get(_SESSION))

    def get_access_token(self) -> str:
        with self._lock:
            session_token = self._state().get(_SESSION)
            if not session_token:
                raise AuthError(
                    f"{_LABEL}: not logged in. Request a code in the provider settings."
                )
            if not self._state().get(_DEVICE):
                self.session_id()
            return compute_access_token(self._state()[_DEVICE], session_token)

    # -- calls with session id and token in the path ---------------------
    def user_call(self, method: str, path: str, suffix: str = "", **kw: Any) -> Any:
        """<path>/session_id/../access_token/..<suffix>; the session id is
        renewed once when the server refuses it."""
        for force in (False, True):
            session_id = self.session_id(force=force)
            url = (
                f"{HRTiDefaults.API_URL}/{path}/session_id/{session_id}"
                f"/access_token/{self.get_access_token()}{suffix}"
            )
            with safe_errors(path):
                resp = getattr(self.http_manager, method)(
                    url, headers=self.build_headers(), operation="api",
                    raise_for_status=False, **kw
                )
                if resp.status_code == 429:
                    raise RateLimitError(f"{_LABEL}: {path} rate limited")
                if resp.status_code in (401, 403, 406):
                    continue
                if resp.status_code >= 400:
                    raise ServerError(f"{_LABEL}: {path} HTTP {resp.status_code}")
                return resp.json()
        raise SessionExpiredError(f"{_LABEL}: the server refused the session. Log in again.")

    # -- profiles ------------------------------------------------------
    @property
    def selected_profile_id(self) -> Optional[str]:
        """The profile chosen by the user, None = the account's default."""
        return self._state().get(_PROFILE)

    def set_profile_id(self, profile_id: Optional[str]) -> None:
        self._update(**{_PROFILE: profile_id})

    def profile_list(self) -> List[Dict[str, Any]]:
        data = self.user_call("get", "user/profile_list", "/format/json")
        profiles = data.get("profile") if isinstance(data, dict) else None
        if not profiles:
            raise ServerError(f"{_LABEL}: no profiles in the answer")
        return profiles

    def default_profile_id(self) -> str:
        for profile in self.profile_list():
            if str(profile.get("is_default")) == "1":
                return str(profile["id"])
        raise ServerError(f"{_LABEL}: no default profile")

    @property
    def profile_id(self) -> str:
        return self.selected_profile_id or self.default_profile_id()

    # -- user_content (watchlist and watch positions) --------------------
    def require_default_profile(self) -> None:
        """user_content calls name no profile, so they are refused while
        another than the default profile is selected."""
        selected = self.selected_profile_id
        if selected and selected != self.default_profile_id():
            raise OperationFailedError(
                f"{_LABEL}: watchlist and watch positions only work with the default profile"
            )

    def user_content(self, method: str, action: str, suffix: str = "/format/json",
                     **kw: Any) -> List[Dict[str, Any]]:
        """All entries of the user."""
        self.require_default_profile()
        data = self.user_call(method, f"user_content/{action}", suffix, **kw)
        if not isinstance(data, list):
            raise OperationFailedError(f"{_LABEL}: user_content {action} rejected")
        return data

    def build_headers(self) -> Dict[str, str]:
        # The API authenticates through the URL, not through headers.
        return HRTiDefaults.api_headers()

    def invalidate(self) -> None:
        self._update(**{_SESSION: None, _STREAM: None, _PROFILE: None})
