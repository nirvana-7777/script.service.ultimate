# streaming_providers/providers/prime/provider.py
"""
Amazon Prime Video (DE marketplace): live TV, movies, series, live events.

Sign-in by device code, or token import. Widevine only. A ProxyConfig
does NOT apply to the license / manifest / segment requests of the player.
Limitations: see README.md.
"""

import threading
import time
from datetime import datetime
from typing import Any, ClassVar, Dict, List, Optional

from ...base.errors import AuthError, BadRequestError
from ...base.managed_provider import ManagedProvider
from ...base.models import Event
from ...base.models.auth import AuthState
from ...base.models.proxy_models import ProxyConfig
from ...base.settings.resolution import normalize_resolution
from .api import PrimeApi
from .auth import PrimeAuth, SessionTokenStore
from .channel_manager import PrimeChannelManager
from .epg_manager import PrimeEpgManager
from .constants import PrimeConfig, PrimeDefaults
from .events import PrimeEvents
from .registration import PrimeRegistration
from .stations import PrimeStations
from .vod_manager import PrimeVodManager

__all__ = ["PrimeProvider"]


class PrimeProvider(ManagedProvider):
    PROVIDER_LABEL: ClassVar[str] = PrimeDefaults.PROVIDER_LABEL
    PROVIDER_LOGO: ClassVar[str] = PrimeDefaults.PROVIDER_LOGO
    SUPPORTED_AUTH_TYPES: ClassVar[List[str]] = [PrimeDefaults.AUTH_TYPE]
    SUPPORTED_COUNTRIES: ClassVar[List[str]] = list(PrimeDefaults.SUPPORTED_COUNTRIES)

    DRM_IN_MANAGERS: ClassVar[bool] = True         # license URL belongs to the title
    HEADERS_FROM_MANAGERS: ClassVar[bool] = True   # CDN gets the device UA, no token

    @property
    def provider_name(self) -> str:
        return PrimeDefaults.PROVIDER_NAME

    def __init__(self, country: str = "DE", config: Optional[Dict] = None,
                 proxy_config: Optional[ProxyConfig] = None, token_store: Any = None,
                 preferred_resolution: Optional[str] = None):
        super().__init__(country=country)
        self.country = self.country.lower()
        if self.country != "de":
            raise NotImplementedError(f"prime: unsupported country {country!r}")
        self.provider_config = PrimeConfig(
            config, resolution=normalize_resolution(preferred_resolution))
        self.http_manager = self._setup_http_manager(
            provider_name=PrimeDefaults.PROVIDER_NAME,
            proxy_config=proxy_config,
            user_agent=self.provider_config.user_agent,
            timeout=self.provider_config.timeout,
        )
        self.auth = PrimeAuth(
            http_manager=self.http_manager,
            config=self.provider_config,
            store=token_store or SessionTokenStore(self.country),
        )
        self._api = PrimeApi(http_manager=self.http_manager, auth=self.auth,
                             config=self.provider_config)
        self._registration = PrimeRegistration(
            http_manager=self.http_manager, config=self.provider_config)
        self._pending_link: Optional[Dict[str, Any]] = None    # in memory only
        self._link_lock = threading.Lock()
        self._manifest_cache: Dict = {}
        self._events = PrimeEvents(self._api)
        self._stations = PrimeStations(self._api)
        self._init_managers()

    def _build_channels(self):
        return PrimeChannelManager(
            http_manager=self.http_manager, auth=self.auth, country=self.country,
            config=self.provider_config, api=self._api, stations=self._stations,
            manifest_cache=self._manifest_cache,
        )

    def _build_epg(self):
        return PrimeEpgManager(
            http_manager=self.http_manager, auth=self.auth, country=self.country,
            config=self.provider_config, stations=self._stations,
        )

    def _build_vod(self):
        return PrimeVodManager(
            http_manager=self.http_manager, auth=self.auth, country=self.country,
            config=self.provider_config, api=self._api,
            manifest_cache=self._manifest_cache,
        )

    # -- events (not delegated by ManagedProvider) -------------------------
    def get_events(self, start_time: Optional[datetime] = None,
                   end_time: Optional[datetime] = None, **kwargs) -> List[Event]:
        return self._events.get(start_time, end_time)

    # -- sign-in (routes/providers.py) --------------------------------------
    def start_link(self, method: str = "code") -> Dict[str, Any]:
        if method != "code":
            raise BadRequestError("prime: method must be 'code'")
        with self._link_lock:
            device = self.auth.link_device_id()
            self._pending_link = pending = self._registration.start_code(device)
        return {"method": method, "url": pending["url"],
                "code": pending["public_code"], "interval": pending["interval"],
                "expires_in": int(pending["expires_at"] - time.time())}

    def complete_link(self, redirect_url: Optional[str] = None) -> str:
        """"pending" (code not entered yet) or "logged_in".
        redirect_url belongs to the generic route contract; prime ignores it."""
        with self._link_lock:
            pending = self._pending_link
            if not pending or time.time() > pending["expires_at"]:
                self._pending_link = None
                raise BadRequestError("prime: no sign-in in progress (or it expired)")
            now = time.time()
            if now - pending.get("polled_at", 0) < pending["interval"]:
                return "pending"
            pending["polled_at"] = now
            try:
                tokens = self._registration.poll_code(pending)
            except AuthError:
                self._pending_link = None       # code refused: start again
                raise
            if tokens is None:
                return "pending"
            self._pending_link = None
            self.auth.adopt(tokens)
        self._clear_caches()
        return "logged_in"

    # -- token import --------------------------------------------------------
    def import_tokens(self, payload: Dict) -> None:
        self.auth.import_tokens(payload)
        self._clear_caches()

    def logout(self) -> None:
        with self._link_lock:
            self._pending_link = None
        self.auth.logout()
        self._clear_caches()

    def _clear_caches(self) -> None:
        self._manifest_cache.clear()
        self._events.clear_cache()
        self._stations.clear_cache()

    # -- auth status for the config page -------------------------------------
    def _calculate_auth_state(self, context):
        return AuthState.AUTHENTICATED if self.auth.has_tokens else AuthState.NOT_AUTHENTICATED

    def _calculate_readiness(self, context):
        if self.auth.has_tokens:
            return True, "Signed in"
        return False, "Sign in to use Prime Video"

    def get_auth_details(self, context) -> Dict[str, Any]:
        return {"has_tokens": self.auth.has_tokens}
