# streaming_providers/providers/hrti/constants.py
"""Single source of truth for HRTi URLs, header values and limits."""

from ..globals import get_identity

_IDENTITY = get_identity("linux", "chrome")


class HRTiDefaults:
    PROVIDER_NAME = "hrti"
    PROVIDER_LABEL = "HRTi"
    PROVIDER_LOGO = (
        "https://hrti-static.hrt.hr/image_transform.php/transform/1/"
        "app_branding_logo/web/instance_id/1/img_format/png/lang/en/tasks/thumbnail_w/"
        "img_compression/90/format/thumbnail/width/256"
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

    # provider-wide maximum; the per-channel window comes from channel/list
    CATCHUP_MAX_HOURS = 168

    # public catalogue; "rev-..." is the web app's asset revision and may change
    CATALOGUE_URL = (
        "https://hrti-static.hrt.hr/rev-1797937157/client_api.php/vod_catalog/search"
        "/instance_id/1/language/en/application_id/web/application_version/0.0.0"
        "/device_configuration/empty/http_proto/https/partner_id/2/format/json"
    )
    IMAGE_URL = (
        "https://hrti-static.hrt.hr/rev-1797937157/image_transform.php/transform/1"
        "/instance_id/1/img_format/webp/lang/en/video_id/{video_id}/tasks/thumbnail_w"
        "/img_compression/80/format/{kind}/width/{width}"
    )
    DETAIL_CACHE_TTL = 60 * 60
    DETAIL_CACHE_SIZE = 500
    DETAIL_WORKERS = 4                 # parallel title requests per page
    # category ids and names from menu/list. 87 is verified in use; radio (79) is
    # left out because its playback was never captured.
    VOD_CATEGORIES = (
        (5, "Movies"),
        (87, "Series"),
        (88, "Documentaries"),
        (11, "Juhuhu"),
        (92, "Categories"),
    )
    VOD_ROWS_PER_PAGE = 5
    VOD_ROW_LIMIT = 100                # VERIFY: the web app asks for 10

    # personal lists of one profile; answers without session or token
    PERSONAL_LISTING_URL = (
        "https://hrti.hrt.hr/client_api.php/vod_catalog/search/instance_id/1"
        "/application_version/0.0.0/device_configuration/empty/language/en"
        "/application_id/web/package_ids/false/personal_listing_id/{listing_id}"
        "/profile_id/{profile_id}"
    )
    WATCHLIST_LISTING_ID = 356         # "Watch later" (video)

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
