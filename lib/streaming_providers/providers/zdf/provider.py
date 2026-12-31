# streaming_providers/providers/zdf/provider.py
"""
ZDF provider (live TV of ZDF, ZDFneo, ZDFinfo, 3sat, phoenix, KiKA, ARTE).

Capabilities: channels, events (announced / running one-off live streams) and VOD (Mediathek: movies, series, genres, channels),
favourites (Merkliste) and bookmarks (Weiterschauen) with an OPTIONAL account.
Clear HLS streams, no DRM, no EPG (the generic XMLTV path answers EPG), no
catchup. Everything except favourites / bookmarks works anonymously and keeps
doing so: without credentials nothing logs in.

Known limitations:
  * The VOD folder "Kinder" is read from the server-rendered page
    zdf.de/kinder (no API); a layout change breaks only that folder.
  * Streams are geo-limited to Germany; a ProxyConfig only affects the
    Python-side API calls. The manifest and segment fetches are made by
    inputstream.adaptive inside Kodi and do not use it.
  * The api-auth client tokens are public, expiring web-player tokens that
    auth.py fetches from zdf.de; the static config values (api_token /
    list_token / app_id) are only the fallback if that fetch fails.
"""

from datetime import datetime
from typing import ClassVar, Dict, List, Optional, Tuple

from ...base.managed_provider import ManagedProvider
from ...base.models import Event
from ...base.models.proxy_models import ProxyConfig
from .auth import ZdfAuth
from .channel_manager import ZdfChannelManager
from .constants import ZdfConfig, ZdfDefaults
from .event_manager import ZdfEventManager
from .bookmarks_manager import ZdfBookmarksManager
from .favorites_manager import ZdfFavoritesManager
from .vod_manager import ZdfVodManager

__all__ = ["ZdfProvider"]


class ZdfProvider(ManagedProvider):
    PROVIDER_LABEL: ClassVar[str] = ZdfDefaults.PROVIDER_LABEL
    PROVIDER_LOGO: ClassVar[str] = ZdfDefaults.PROVIDER_LOGO
    SUPPORTED_AUTH_TYPES: ClassVar[List[str]] = ["user_credentials"]   # OPTIONAL: favourites / bookmarks only
    SUPPORTED_COUNTRIES: ClassVar[List[str]] = list(ZdfDefaults.SUPPORTED_COUNTRIES)

    # Decision 1 (§11): clear streams, no DRM at all -> no folded DRM, no _build_drm().
    DRM_IN_MANAGERS: ClassVar[bool] = False
    # Decision 2 (§10): the manager's CDN headers (UA/Origin/Referer, no tokens)
    # are what the player must send for the playlist and segments.
    HEADERS_FROM_MANAGERS: ClassVar[bool] = True

    @property
    def provider_name(self) -> str:
        return ZdfDefaults.PROVIDER_NAME

    def __init__(
        self,
        country: str = "DE",
        config: Optional[Dict] = None,
        proxy_config: Optional[ProxyConfig] = None,
        preferred_resolution: Optional[str] = None,
    ):
        super().__init__(country=country)
        self.country = self.country.lower()
        if self.country.upper() not in ZdfDefaults.SUPPORTED_COUNTRIES:
            raise NotImplementedError(f"{ZdfDefaults.PROVIDER_LABEL}: unsupported country {country!r}")

        # 1. ONE config, shared with auth and the manager
        self.provider_config = ZdfConfig(config or {})
        # 2. HTTP
        self.http_manager = self._setup_http_manager(
            provider_name=ZdfDefaults.PROVIDER_NAME,
            proxy_config=proxy_config,
            user_agent=self.provider_config.user_agent,
            timeout=self.provider_config.timeout,
        )
        # 3. auth: lazy, no network here (tokens are fetched on first use)
        self.auth = ZdfAuth(
            http_manager=self.http_manager,
            config=self.provider_config,
            credentials_loader=self._load_stored_credentials,
        )
        # 4. caches (provider-owned, borrowed by the manager)
        self._ptmd_cache: Dict[str, Tuple[str, float]] = {}
        self._vod_ptmd_cache: Dict[str, Tuple[str, float]] = {}
        self._vod_kids_cache: Dict[str, Tuple[float, list]] = {}
        # 4b. events: not a ManagedProvider manager (no ABC), owned and used directly
        self.event_manager = ZdfEventManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
            ptmd_cache=self._ptmd_cache,
        )
        # 5. managers -- must be the last line
        self._init_managers()

    def _build_channels(self) -> ZdfChannelManager:
        return ZdfChannelManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
            ptmd_cache=self._ptmd_cache,
        )

    def _build_vod(self) -> ZdfVodManager:
        return ZdfVodManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
            ptmd_cache=self._vod_ptmd_cache,
            kids_cache=self._vod_kids_cache,
        )

    def _build_favorites(self) -> ZdfFavoritesManager:
        return ZdfFavoritesManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
        )

    def _build_bookmarks(self) -> ZdfBookmarksManager:
        return ZdfBookmarksManager(
            http_manager=self.http_manager,
            auth=self.auth,
            country=self.country,
            config=self.provider_config,
        )

    # ------------------------------------------------------------------
    # Events (one-off live streams; played through the channel manifest path)
    # ------------------------------------------------------------------
    def get_events(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        **kwargs,
    ) -> List[Event]:
        return self.event_manager.get_events(
            start_time=start_time,
            end_time=end_time,
            force_refresh=kwargs.get("force_refresh", False),
        )

    # ------------------------------------------------------------------
    # Optional account
    # ------------------------------------------------------------------
    def _load_stored_credentials(self):
        """Credentials from the settings store, read lazily at the first login."""
        from ...base.settings.settings_manager import SettingsManager

        manager = SettingsManager(config_dir=None, enable_kodi_integration=True)
        try:
            return manager.get_provider_credentials(ZdfDefaults.PROVIDER_NAME, self.country)
        except TypeError:       # older settings manager without the country parameter
            return manager.get_provider_credentials(ZdfDefaults.PROVIDER_NAME)

    def set_user_credentials(self, username: str, password: str) -> bool:
        """Use this account for favourites / bookmarks and log in once; True on success."""
        from types import SimpleNamespace

        self.auth.set_credentials(SimpleNamespace(username=username, password=password))
        try:
            self.auth.get_user_token()
        except Exception:
            return False
        return True
