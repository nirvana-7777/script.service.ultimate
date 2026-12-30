# streaming_providers/providers/prime/constants.py
"""Single source of truth for hosts, ids, headers and limits of the prime provider."""

from typing import Optional


class PrimeDefaults:
    PROVIDER_NAME = "prime"
    PROVIDER_LABEL = "Prime Video"
    PROVIDER_LOGO = "https://www.primevideo.com/favicon.ico"
    SUPPORTED_COUNTRIES = ("DE",)
    AUTH_TYPE = "token_import"

    # --- Hosts / paths (German marketplace) -----------------------------
    API_URL = "https://api.amazon.de"
    ATV_URL = "https://atv-ps-eu.primevideo.com"
    MARKET_ID = "A1PA6795UKMFR9"
    LOCALE = "de_DE"
    PATH_TOKEN = "/auth/token"
    PATH_REGISTER = "/auth/register"
    PATH_CODEPAIR = "/auth/create/codepair"
    SIGNIN_URL = "https://www.amazon.de/ap/signin"
    RETURN_URL = "https://www.amazon.de/ap/maplanding"
    CODE_URL = "https://www.amazon.de/code"
    FIRS_URL = "https://firs-ta-g7g.amazon.com"
    PATH_FIRS = "/FirsProxy/registerAssociatedDevice"
    # device type of the app that signs in; the player device is DEVICE_TYPE
    PARENT_DEVICE_TYPE = "A1MPSLFC7L5AFK"
    LINK_TTL = 600.0
    MIN_POLL_SECONDS = 5.0
    PATH_RESOURCES = "/cdp/catalog/GetPlaybackResources"
    PATH_LANDING = (
        "/cdp/switchblade/android/getDataByJvmTransform/v1/dv-android/landing/initial/v1.kt"
    )
    PATH_DETAIL = "/cdp/mobile/getDataByTransform/v1/dv-android/detail/v2/user/v2.5.js"

    # --- Device identity -------------------------------------------------
    DEVICE_TYPE = "A43PXU4ZN2AL1"
    APP_NAME = "com.amazon.avod.thirdpartyclient"
    APP_VERSION = "404000357"
    SOFTWARE_VERSION = "130050002"
    DEVICE_MODEL = "mdarcy/nvidia/SHIELD Android TV"
    OS_VERSION = (
        "NVIDIA/mdarcy/mdarcy:11/RQ1A.210105.003/7094531_2971.7725:user/release-keys"
    )
    # README §10 exception: NOT taken from providers/globals.py. The imported
    # tokens belong to this registered device; the User-Agent is part of that
    # fixed app identity and must not float with browser releases.
    USER_AGENT = "Dalvik/2.1.0 (Linux; U; Android 11; SHIELD Android TV RQ1A.210105.003)"

    # --- Timing / limits -------------------------------------------------
    TIMEOUT = 30
    TOKEN_REFRESH_BUFFER_SECONDS = 300
    MANIFEST_CACHE_TTL = 5.0
    EVENTS_CACHE_TTL = 900.0
    MAX_EVENT_PAGES = 20          # per landing stream
    MAX_EVENTS = 200
    WORKERS = 6


class PrimeConfig:
    def __init__(self, config_dict: Optional[dict] = None):
        config = config_dict or {}
        self.timeout = config.get("timeout", PrimeDefaults.TIMEOUT)
        # "uhd" (default, as the source script) or "sd" for players without L1.
        self.max_quality = str(config.get("max_quality", "uhd")).lower()
        self.user_agent = PrimeDefaults.USER_AGENT

    def api_headers(self, access_token: Optional[str] = None) -> dict:
        headers = {
            "User-Agent": self.user_agent,
            "Accept-Charset": "utf-8",
            "X-Requested-With": PrimeDefaults.APP_NAME,
            "x-gasc-enabled": "true",
        }
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        return headers

    def token_headers(self) -> dict:
        return {
            "User-Agent": self.user_agent,
            "Accept-Charset": "utf-8",
            "Accept-Language": "en-US",
            "x-amzn-identity-auth-domain": "api.amazon.de",
        }

    def stream_headers(self) -> dict:
        """CDN headers: never the bearer token."""
        return {"User-Agent": self.user_agent}
