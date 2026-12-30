# streaming_providers/providers/prime/auth.py
"""
Variant A auth: refresh token + device serial, from registration.py or imported.

Only the refresh token, device ids and the current access token are persisted
-- never the ADP token, private key or website cookies.
"""

import threading
import time
import uuid
from typing import Any, Dict, Optional

from ...base.errors import AuthError, BadRequestError, ServerError, error_from_exception
from ...base.utils.logger import logger
from .constants import PrimeConfig, PrimeDefaults

_P = PrimeDefaults.PROVIDER_LABEL


class SessionTokenStore:
    """SessionManager adapter. Key names contain "token"/"device_id" so they are masked."""

    def __init__(self, country: str, session_manager: Any = None):
        self._sm = session_manager
        self._country = country

    def _manager(self) -> Any:
        if self._sm is None:
            from ...base.auth.session_manager import SessionManager

            self._sm = SessionManager()
        return self._sm

    def load(self) -> Dict[str, Any]:
        data = self._manager().load_session(PrimeDefaults.PROVIDER_NAME, self._country)
        return dict(data) if isinstance(data, dict) else {}

    def save(self, data: Dict[str, Any]) -> None:
        if not self._manager().save_session(PrimeDefaults.PROVIDER_NAME, data, self._country):
            logger.warning(f"{_P}: could not persist the session")


class PrimeAuth:
    def __init__(self, *, http_manager: Any, config: PrimeConfig, store: Any):
        self._http = http_manager
        self._config = config
        self._store = store
        self._lock = threading.RLock()
        self._data: Optional[Dict[str, Any]] = None
        self._rejected: Optional[AuthError] = None   # permanent until new import

    # -- state ------------------------------------------------------------
    def _state(self) -> Dict[str, Any]:
        with self._lock:
            if self._data is None:
                self._data = self._store.load()
            return self._data

    @property
    def has_tokens(self) -> bool:
        data = self._state()
        return bool(data.get("refresh_token") and data.get("device_id"))

    @property
    def device_id(self) -> str:
        device = self._state().get("device_id")
        if not device:
            raise AuthError(f"{_P}: not signed in. Import tokens in the provider settings.")
        return device

    @property
    def expires_at(self) -> float:
        return float(self._state().get("expires_at") or 0)

    # -- AuthProtocol ------------------------------------------------------
    def get_access_token(self, force_refresh: bool = False) -> str:
        with self._lock:
            data = self._state()
            if (
                not force_refresh
                and data.get("access_token")
                and time.time() < self.expires_at - PrimeDefaults.TOKEN_REFRESH_BUFFER_SECONDS
            ):
                return data["access_token"]
            if not self.has_tokens:
                raise AuthError(f"{_P}: not signed in. Import tokens in the provider settings.")
            if self._rejected is not None:
                raise AuthError(str(self._rejected))
            try:
                fresh = self._refresh(data["refresh_token"], data["device_id"])
            except AuthError as exc:
                self._rejected = exc
                raise
            data = {**data, **fresh}
            self._data = data
            self._store.save(data)
            return data["access_token"]

    def build_headers(self) -> Dict[str, str]:
        return self._config.api_headers(self.get_access_token())

    def invalidate(self) -> None:
        """Drop the access token only; the refresh token is the account link (see logout)."""
        with self._lock:
            data = self._state()
            data.pop("access_token", None)
            data.pop("expires_at", None)
            self._store.save(data)

    # -- import / logout ---------------------------------------------------
    def import_tokens(self, payload: Any) -> None:
        """
        Accepts {"refresh_token", "device_id"} or the whole amazon_token.json of
        the registration script ({"refresh", "deviceid", ...}). The token is
        verified with one refresh BEFORE it replaces the stored session.
        """
        if not isinstance(payload, dict):
            raise BadRequestError(f"{_P}: expected a JSON object")
        refresh = str(payload.get("refresh_token") or payload.get("refresh") or "").strip()
        device = str(payload.get("device_id") or payload.get("deviceid") or "").strip().lower()
        if not refresh or not device:
            raise BadRequestError(
                f"{_P}: refresh_token and device_id are required "
                f"(the refresh token only works with the device it was issued to)"
            )
        with self._lock:
            fresh = self._refresh(refresh, device)
            keep = {k: v for k, v in self._state().items() if k == "link_device_id"}
            data = {**keep, "refresh_token": refresh, "device_id": device, **fresh}
            self._data = data
            self._rejected = None
            self._store.save(data)
        logger.info(f"{_P}: tokens imported")

    def logout(self) -> None:
        with self._lock:
            data = self._state()
            self._data = {k: v for k, v in data.items() if k == "link_device_id"}
            self._rejected = None
            self._store.save(self._data)

    # -- registration --------------------------------------------------------
    def link_device_id(self) -> str:
        """Client identity for sign-ins: created once, survives logout, so
        signing in again does not add another device to the account."""
        with self._lock:
            data = self._state()
            if not data.get("link_device_id"):
                data["link_device_id"] = uuid.uuid4().hex
                self._store.save(data)
            return data["link_device_id"]

    def adopt(self, tokens: Dict[str, Any]) -> None:
        with self._lock:
            keep = {k: v for k, v in self._state().items() if k == "link_device_id"}
            self._data = {**keep, **tokens}
            self._rejected = None
            self._store.save(self._data)

    # -- internals ----------------------------------------------------------
    def _refresh(self, refresh_token: str, device_id: str) -> Dict[str, Any]:
        form = {
            "domain": "DeviceLegacy",
            "device_type": PrimeDefaults.DEVICE_TYPE,
            "device_serial": device_id,
            "app_name": PrimeDefaults.APP_NAME,
            "app_version": PrimeDefaults.APP_VERSION,
            "device_model": PrimeDefaults.DEVICE_MODEL,
            "os_version": PrimeDefaults.OS_VERSION,
            "software_version": PrimeDefaults.SOFTWARE_VERSION,
            "source_token_type": "refresh_token",
            "requested_token_type": "access_token",
            "source_token": refresh_token,
        }
        try:
            body = self._http.post(
                PrimeDefaults.API_URL + PrimeDefaults.PATH_TOKEN,
                data=form,
                headers=self._config.token_headers(),
                operation="auth",
            ).json()
        except Exception as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            # 400 = invalid_grant on this endpoint
            if status in (400, 401, 403):
                raise AuthError(f"{_P}: refresh token rejected (HTTP {status})") from exc
            raise error_from_exception(exc) from exc
        if not isinstance(body, dict) or not body.get("access_token"):
            raise ServerError(f"{_P}: token response without access_token")
        fresh = {
            "access_token": body["access_token"],
            "expires_at": time.time() + float(body.get("expires_in") or 3600),
        }
        if body.get("refresh_token"):
            fresh["refresh_token"] = body["refresh_token"]
        return fresh
