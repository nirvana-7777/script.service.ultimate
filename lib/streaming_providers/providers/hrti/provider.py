# streaming_providers/providers/hrti/provider.py
"""
HRTi provider: linear TV, radio, EPG, catchup and VOD. Login by emailed code. See README.md.

Known limitations: bookmarks for VOD only; the license URL carries the
stream token, which lives as long as inputstream.adaptive keeps the DRM config;
a ProxyConfig applies to Python requests only, not to license, manifest or
segment fetches inside Kodi.
"""

from typing import Any, ClassVar, Dict, List, Optional, Tuple

from ...base.managed_provider import ManagedProvider
from ...base.models.auth import AuthState
from ...base.models.proxy_models import ProxyConfig
from .auth import HRTiAuth
from .bookmarks_manager import HRTiBookmarksManager
from .catchup_manager import HRTiCatchupManager
from .channel_manager import HRTiChannelManager
from .constants import HRTiDefaults
from .epg_manager import HRTiEpgManager
from .favorites_manager import HRTiFavoritesManager
from .profile_manager import HRTiProfileManager
from .vod_manager import HRTiVodManager

__all__ = ["HRTiProvider"]


class HRTiProvider(ManagedProvider):
    PROVIDER_LABEL: ClassVar[str] = HRTiDefaults.PROVIDER_LABEL
    PROVIDER_LOGO: ClassVar[str] = HRTiDefaults.PROVIDER_LOGO
    SUPPORTED_AUTH_TYPES: ClassVar[List[str]] = ["email_code"]
    SUPPORTED_COUNTRIES: ClassVar[List[str]] = list(HRTiDefaults.SUPPORTED_COUNTRIES)

    # manifest and DRM come from the same channel/list entry
    DRM_IN_MANAGERS: ClassVar[bool] = True
    # the CDN gets browser headers only, never API headers or tokens
    HEADERS_FROM_MANAGERS: ClassVar[bool] = True
    # catchup uses the same license endpoint as live
    CATCHUP_DRM_FROM_LIVE: ClassVar[bool] = True

    @property
    def provider_name(self) -> str:
        return HRTiDefaults.PROVIDER_NAME

    def __init__(
        self,
        country: str = "HR",
        config: Optional[Dict] = None,
        proxy_config: Optional[ProxyConfig] = None,
        preferred_resolution: Optional[str] = None,
    ):
        super().__init__(country=country)
        if self.country.upper() not in HRTiDefaults.SUPPORTED_COUNTRIES:
            raise NotImplementedError(f"HRTi does not support country '{country}'")
        self.country = self.country.lower()
        self.provider_config = dict(config or {})
        self.http_manager = self._setup_http_manager(
            provider_name=HRTiDefaults.PROVIDER_NAME,
            proxy_config=proxy_config,
            user_agent=HRTiDefaults.USER_AGENT,
            timeout=HRTiDefaults.TIMEOUT,
        )
        self.auth = HRTiAuth(http_manager=self.http_manager)
        self._init_managers()

    def _build_channels(self):
        return HRTiChannelManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
        )

    def _build_vod(self):
        return HRTiVodManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
        )

    def _build_favorites(self):
        return HRTiFavoritesManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
        )

    def _build_bookmarks(self):
        return HRTiBookmarksManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
            titles=self.vod.titles,
            duration=self.vod.duration,
        )

    def _build_profiles(self):
        return HRTiProfileManager(self.auth)

    def _build_epg(self):
        return HRTiEpgManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
        )

    def _build_catchup(self):
        return HRTiCatchupManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
            channels=self.channels,
        )

    # -- login by mailed code (routes: /api/providers/<p>/auth/code) ----
    def request_login_code(self, email: str) -> None:
        self.auth.request_code(email)

    def submit_login_code(self, email: str, code: str) -> None:
        self.auth.submit_code(email, code)
        self.channels.clear_cache()
        self.vod.clear_cache()

    def logout(self) -> None:
        self.auth.logout()
        self.channels.clear_cache()
        self.vod.clear_cache()

    # -- auth status (no network) ---------------------------------------
    def _calculate_auth_state(self, context: Any) -> AuthState:
        return AuthState.AUTHENTICATED if self.auth.is_logged_in else AuthState.NOT_AUTHENTICATED

    def _calculate_readiness(self, context: Any) -> Tuple[bool, str]:
        if self.auth.is_logged_in:
            return True, "Logged in"
        return False, "Login with an emailed code required"
