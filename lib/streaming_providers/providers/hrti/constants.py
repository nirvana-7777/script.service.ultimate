# streaming_providers/providers/hrti/constants.py
"""Single source of truth for HRTi URLs, header values and limits."""

from ..globals import get_identity

_IDENTITY = get_identity("linux", "chrome")


class HRTiDefaults:
    PROVIDER_NAME = "hrti"
    PROVIDER_LABEL = "HRTi"
    PROVIDER_LOGO = (
        "https://upload.wikimedia.org/wikipedia/en/thumb/9/9e/"
        "Logo_of_the_HRT.svg/960px-Logo_of_the_HRT.svg.png"
    )
    SUPPORTED_COUNTRIES = ("HR",)

    WEBSITE = "https://hrti.hrt.hr"
    API_URL = "https://prd-hrti.spectar.tv/client_api.php"
    LANGUAGE = "hr"

    # Values sent by the web app to config/identify
    APPLICATION_PUBLICATION_ID = "web"
    APPLICATION_VERSION = "v1.0-1800-g6e3a3e69"
    APP_PLATFORM = "Chrome"
    APP_PLATFORM_VERSION = f"{_IDENTITY.chrome_major}.0.0.0"
    USER_AGENT = _IDENTITY.user_agent

    TIMEOUT = 30
    SESSION_ID_TTL = 12 * 60 * 60      # the web app re-identifies after 12 h
    CODE_REQUEST_COOLDOWN = 60         # never mail codes in a loop
    CHANNEL_CACHE_TTL = 30             # stream URLs are signed, keep it short

    WIDEVINE_PRIORITY = 1

    CATCHUP_HOST = "hrti-catchup.morescreens.com"
    # Snapshot of the web app's channel data (2026-12-26)
    CATCHUP_TV_HOURS = 168
    CATCHUP_RADIO_HOURS = 72
    CATCHUP_HOURS_BY_CHANNEL = {
        "202903": 0,       # HRT Specijal 1
        "202905": 0,       # HRT Specijal 2
        "7455": 168,       # HR3
        "278099": 168,     # seasonal radio
    }

    EPG_DAY_URL = "https://prd-static-hrti.spectar.tv/uploads/epg_daily_dump/{day}_1.json"
    EPG_PAST_DAYS = 7
    EPG_FUTURE_DAYS = 7
    EPG_CACHE_TTL = 60 * 60            # schedules move during the day

    @classmethod
    def api_headers(cls) -> dict:
        return {**cls.stream_headers(), "Accept": "application/json, text/plain, */*"}

    @classmethod
    def stream_headers(cls) -> dict:
        return {
            "User-Agent": cls.USER_AGENT,
            "Origin": cls.WEBSITE,
            "Referer": f"{cls.WEBSITE}/",
        }
