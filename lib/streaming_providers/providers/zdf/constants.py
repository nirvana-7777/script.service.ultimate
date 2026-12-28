# streaming_providers/providers/zdf/constants.py
"""
ZDF constants -- the SINGLE SOURCE OF TRUTH for every URL, header value,
identifier and default of this provider (README §4, §10).

Identity rule: ONE id, used everywhere
    directory name == AVAILABLE_PROVIDERS key == provider_name
    == PROVIDER_NAME == credentials / session / enable-setting key
Never rename it after release.

Upstream flow (all against api.zdf.de, no user account, no DRM):
    0. GET  https://www.zdf.de/  -> videoToken + appToken (auth.py, cached)
    1. GET  /graphql  getActiveLiveStreams (persisted query)  -> channel list
    2. POST /graphql  VideoByCanonical (only if the ptmd path is not cached)
    3. GET  /tmd/2/<player>/live/ptmd/<id>                    -> HLS manifest URL

The ``api-auth`` bearer values are the PUBLIC, expiring client tokens of the
ZDF web player, not user credentials. auth.py fetches them from the web page;
the static values below are only the FALLBACK when that fetch fails (they
stop working when ZDF rotates them). Override via the provider config dict
(``api_token`` / ``list_token`` / ``app_id``). Tokens must never be logged.
"""

import json
from typing import Optional

from ..globals import get_identity


class ZdfDefaults:
    PROVIDER_NAME = "zdf"
    PROVIDER_LABEL = "ZDF"              # shown in the UI, without country
    PROVIDER_LOGO = "https://thumb.wikimedia.org/wikipedia/commons/thumb/c/c1/ZDF_logo.svg/1280px-ZDF_logo.svg.png"                  # no verified logo URL available

    # Single entry: the registry pins the construction country to "DE"
    # (UPPERCASE); the provider lower-cases it for the storage managers.
    SUPPORTED_COUNTRIES = ("DE",)

    # --- Hosts / paths -------------------------------------------------
    BASE_URL = "https://api.zdf.de"
    ORIGIN = "https://www.zdf.de"
    REFERER = "https://www.zdf.de/"
    PATH_GRAPHQL = "/graphql"

    # --- GraphQL (channel list = persisted query) -------------------------
    LIST_OPERATION = "getActiveLiveStreams"
    LIST_QUERY_HASH = "b2a5abbc0551e5206f26c571d9ed3a413c45513ec099785ad9280718c9d82423"
    CLIENT_LIBRARY = {"name": "@apollo/client", "version": "4.1.9"}

    # --- PTMD (playout metadata) -----------------------------------------
    # The channel list delivers e.g. "/tmd/2/{playerId}/live/ptmd/247onAir-203";
    # the web player substitutes the placeholder with this id.
    PLAYER_ID = "ngplayer_2_5"
    PLAYER_ID_PLACEHOLDER = "{playerId}"
    # Real 24/7 channels point to ".../live/ptmd/247onAir-<n>". Event streams
    # (sports, services) and test items do not, and are not channels.
    LIVE247_MARKER = "/live/ptmd/247onAir-"

    # --- HLS selection -------------------------------------------------------
    # The 24/7 channels were only seen with HLS formitaeten (no DASH), so
    # HLS is returned. A formitaet counts as HLS when its mimeType contains
    # "mpegurl" or its type contains "m3u8". Matching is case-insensitive.
    HLS_MIME_MARKER = "mpegurl"
    HLS_TYPE_MARKER = "m3u8"
    # Preferred quality entries, best first. "auto" is the master ZDF itself
    # lists first (and the one the web player / other clients use).
    HLS_QUALITY_ORDER = ("auto", "veryhigh", "high", "hd", "med", "low")
    AUDIO_CLASS_PREFERRED = "main"      # not "ad" (audio description)
    AUDIO_LANGUAGE_PREFERRED = "deu"

    # --- Token source ---------------------------------------------------------
    # The page embeds the tokens in Next.js "flight" chunks:
    #   self.__next_f.push([1,"...\"videoToken\":{\"apiToken\":\"..\",\"expiresAt\":\"..\"}..."])
    # videoToken -> GraphQL POST + PTMD ("api"), appToken -> channel list ("app").
    WEB_URL = "https://www.zdf.de/"
    TOKEN_KIND_API = "api"
    TOKEN_KIND_LIST = "app"
    FLIGHT_TOKEN_NAMES = {"videoToken": "api", "appToken": "app"}
    # Refresh this long before the token really expires.
    TOKEN_REFRESH_BUFFER_SECONDS = 300
    # After a failed token fetch use the static fallback and do not retry
    # before this many seconds have passed.
    TOKEN_FETCH_BACKOFF_SECONDS = 60

    # --- Optional user login (bookmarks / favourites) -----------------------
    # Browsing and playback stay anonymous. The login is only used by the
    # favourites (Merkliste) and, later, the playback history (bookmarks).
    PATH_LOGIN = "/identity/login"
    PATH_USERINFO = "/identity/userinfo"
    PATH_USERDETAILS = "/identity/userdetails"
    # The login answer has no expiry; the token is a JWT (``exp`` claim). This
    # is only the fallback lifetime if the claim is missing.
    USER_TOKEN_FALLBACK_SECONDS = 3600
    USER_TOKEN_REFRESH_BUFFER_SECONDS = 120
    FAVOURITE_TYPE_SMART_COLLECTION = "SMART_COLLECTION"
    # SmartCollection teaser by id (title, canonical, images) -- persisted query.
    SC_TEASER_OPERATION = "getSCTeaserDataById"
    SC_TEASER_QUERY_HASH = "4231625d53fcfd16fdf2a254d6391e92b33bbcdfd2583eb8b8f3028248915780"
    MOVIE_COLLECTION_TYPE = "MOVIE"
    # A movie's smart collection id is "<uuid>-movie".
    MOVIE_ID_SUFFIX = "-movie"

    # --- Bookmarks = playback history ("Weiterschauen") ---------------------
    # read   GET   /usage-data/user-histories/<userId>/seamless-view-entries
    # write  PATCH /usage-data/user-histories/<userId>/playbackHistory/entries  -> 204
    PATH_SEAMLESS = "/usage-data/user-histories/{user_id}/seamless-view-entries"
    PATH_PLAYBACK = "/usage-data/user-histories/{user_id}/playbackHistory/entries"
    SEAMLESS_LIMIT = 100
    # History keeps only the video UUID (externalId). The web client resolves
    # UUIDs with this persisted query (videosByIds), POST, appToken + app id.
    # VERIFY: that videosByIds also answers when the smart-collection filter is empty.
    VIDEOS_BY_IDS_OPERATION = "getNotificationsForBookmarks"
    VIDEOS_BY_IDS_QUERY_HASH = "abf9f528fc1239d0bb06c48a041200282d561bfbcfce4ca5109a39ed65db002b"
    VIDEOS_BY_IDS_CHUNK = 50
    # Entries below this position are "opened and closed again" (1-3 s in real data).
    MIN_BOOKMARK_SECONDS = 10

    # --- Events ---------------------------------------------------------------
    # Events come from the SAME getActiveLiveStreams list as the channels (it
    # reaches weeks ahead, e.g. into the next Vierschanzentournee): everything
    # that is not a 24/7 channel but announced / running as LIVE. The list has no
    # pictures, so they are resolved in ONE videosByIds request per chunk.
    EVENT_LIST_TTL = 60.0
    EVENT_IMAGE_CACHE_MAX = 500
    CHANNEL_IMAGE_LAYOUT_ORDER = ("dim384X216", "dim768X432", "original")
    EVENT_IMAGE_LAYOUT_ORDER = ("dim768X432", "dim1280X720", "dim640X720", "dim384X216", "original")

    # --- Fallback client identity (override via config, never log) --------------
    LIST_TOKEN = "aa3noh4ohz9eeboo8shiesheec9ciequ9Quah7el"
    API_TOKEN = "ahBaeMeekaiy5ohsai4bee4ki6Oopoi5quailieb"
    APP_ID = "ffw-mt-web-37e8d3ae"

    # --- Headers -------------------------------------------------------
    # UA is derived from the central registry so it cannot go stale. ZDF's
    # page / GraphQL / PTMD endpoints only read the UA as a plausibility
    # signal (no sec-ch-ua checks observed), so macOS Chrome is a safe
    # impersonation target. VERIFY: re-confirm no WAF appeared if this
    # provider ever starts failing on the page fetch.
    USER_AGENT = get_identity("macos", "chrome").user_agent
    ACCEPT_LIST = "application/graphql-response+json,application/json;q=0.9"
    ACCEPT_PTMD = "application/vnd.de.zdf.v1.0+json"
    ACCEPT_LANGUAGE = "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"
    TIMEOUT = 30
    # Logos must not hold up the channel list.
    LOGO_TIMEOUT = 5

    # --- Caches --------------------------------------------------------
    # canonical -> resolved ptmd path (filled by get_channels, so most zaps
    # need no VideoByCanonical round-trip).
    PTMD_PATH_CACHE_TTL = 300.0

    # --- VOD (getMetaCollectionContent / seasonByCanonical) ---------------
    # Lists: persisted-query GET, same api-auth (appToken) headers as the
    # channel list. The hash was identical in two web builds; if ZDF ever
    # rotates it the request fails with a GraphQL error -> update it here.
    META_OPERATION = "getMetaCollectionContent"
    META_QUERY_HASH = "77ceb45f1cfe90fa13484080ad21346dccf64bc5d7667c160b3a26d8cc02b24f"
    META_PAGE_SIZE = 48
    # `input.appId` of the web client. It changes with every web build
    # (zdf-web-7953932d, zdf-web-8dcaa512, ...); override via config["web_app_id"].
    # VERIFY: whether the server checks it at all.
    WEB_APP_ID = "zdf-web-8dcaa512"
    AB_GROUP = "gruppe-e"
    USER_SEGMENT = "segment_v3_7"
    EPISODES_PAGE_SIZE = 24
    # Search: persisted-query GET; no appId / user block, `group` = abGroup.
    # `first` was 6 for the web client's "top results" preview.
    SEARCH_OPERATION = "getSearchResults"
    SEARCH_QUERY_HASH = "fb8c23affbd23934ef96960924570f8a0f4f6ad441f803f0bc7e78d9167e8777"
    SEARCH_MODE = "TOP_RESULTS"
    SEARCH_PAGE_SIZE = 24
    # A video can offer several media (sign-language "DGS" variant, audio
    # description, ...); the plain one is "DEFAULT".
    VOD_MEDIA_PREFERRED = "DEFAULT"
    # Marker of the sign-language variant in a ptmd path ("..._dgs/3"); fallback
    # for responses that do not carry vodMediaType.
    VOD_MEDIA_DGS = "DGS"
    DGS_PATH_MARKER = "dgs"
    SEASONS_PAGE_SIZE = 100
    # VOD ptmd paths do not change; keep them long, but bounded.
    VOD_PTMD_CACHE_TTL = 6 * 3600.0
    VOD_PTMD_CACHE_MAX = 2000
    # Image layouts, best first, for logo/teaser pictures.
    IMAGE_LAYOUT_ORDER = ("dim1280X720", "dim768X432", "dim640X720", "dim384X216", "original")

    # "Kinder" is a curated page, not a MetaCollection: its lanes are read from
    # the server-rendered page data (same source format as the tokens).
    KIDS_URL = "https://www.zdf.de/kinder"
    KIDS_PAGE_CANONICAL = "curated-collection-zdftivi-startseite-100"
    KIDS_LANE_TYPE = "StaticHorizontalCluster"
    KIDS_PAGE_TTL = 600.0

    # Root of the VOD tree (static: the /kategorien page lists the same
    # collections; scraping it buys nothing but breakage). Curated
    # collections (Nachrichten, Sport, Barrierefrei), A-Z and Live&TV are
    # NOT supported yet -- they use other queries.
    VOD_ROOT_COLLECTIONS = (
        ("pub-form-10010", "Serien"),
        ("pub-form-10004", "Filme"),
        ("pub-form-10003", "Dokus"),
        ("pub-form-10009", "Reportagen"),
        ("pub-form-10013", "Magazine"),
        ("pub-form-10055", "Shows"),
        ("genre-10029", "Kultur"),
    )
    # "Sender": MetaCollections of type CONTENT_OWNER.
    VOD_CHANNEL_COLLECTIONS = (
        ("content-owner-zdf", "ZDF"),
        ("content-owner-detail-neo", "ZDFneo"),
        ("content-owner-detail-info", "ZDFinfo"),
        ("content-owner-detail-zdftivi", "ZDFtivi"),
        ("content-owner-kika", "KiKA"),
        ("content-owner-3sat", "3sat"),
        ("content-owner-phoenix", "phoenix"),
        ("content-owner-arte", "ARTE"),
        ("content-owner-funk", "funk"),
        ("content-owner-ard", "ARD"),
    )
    # "Genres & mehr": the 41 tiles of "Noch mehr zum Streamen entdecken".
    VOD_GENRE_COLLECTIONS = (
        ("genre-10094", "Abenteuer"), ("genre-10015", "Action"),
        ("pub-form-10075", "Animation"), ("genre-10016", "Architektur"),
        ("genre-10017", "Bildung"), ("genre-10018", "Comedy"),
        ("genre-10954", "Coming-Of-Age"), ("genre-10019", "Drama"),
        ("genre-10020", "Ernährung"), ("genre-10021", "Fantasy"),
        ("fsk-fsk16", "FSK 16"), ("genre-10022", "Geschichte"),
        ("genre-10023", "Gesellschaft"), ("genre-10024", "Gesundheit"),
        ("pub-form-10005", "Gottesdienste"), ("genre-10025", "Horror"),
        ("genre-10026", "Kochen"), ("genre-10027", "Komödie"),
        ("pub-form-10008", "Konzerte"), ("genre-10028", "Krimi"),
        ("genre-10030", "Märchen"), ("genre-10031", "Medical Fiction"),
        ("genre-10032", "Musik"), ("genre-10280", "Mystery"),
        ("genre-10282", "Natur"), ("genre-10283", "Politik"),
        ("pub-form-10014", "Portraits"), ("genre-10284", "Ratgeber"),
        ("genre-10285", "Reise"), ("genre-10955", "Romance"),
        ("genre-10286", "Royals"), ("genre-10287", "Satire"),
        ("genre-10288", "Science Fiction"), ("genre-10289", "Sex"),
        ("genre-10291", "Stars"), ("pub-form-10056", "Talk"),
        ("genre-10292", "Thriller"), ("genre-10293", "True Crime"),
        ("genre-10294", "Umwelt"), ("genre-10295", "Wirtschaft"),
        ("genre-10296", "Wissen"),
    )

    # --- Cosmetics -----------------------------------------------------
    # `tvService` of the list is used as channel name; these fix the spelling.
    CHANNEL_NAME_OVERRIDES = {
        "KI.KA": "KiKA",
        "PHOENIX": "phoenix",
        "arte": "ARTE",
    }


# Minimal query: only the fields the provider reads (all of them appear in the
# web player's own VideoByCanonical request).
VIDEO_BY_CANONICAL_QUERY = """
query VideoByCanonical($canonical: String!) {
  videoByCanonical(canonical: $canonical) {
    id
    canonical
    title
    currentMediaType
    currentMedia {
      nodes {
        ptmdTemplate
        ... on LiveMedia {
          geoLocation
          tvService
          encryption
          liveMediaType
        }
        ... on VodMedia {
          vodMediaType
        }
        id
      }
    }
  }
}
"""

# The smart collection a video belongs to (its id is what the Merkliste stores;
# for a movie it carries the "-movie" suffix). Both fields appear in the web
# client's own GetVideoMetaByCanonical answer.
VIDEO_SMART_COLLECTION_QUERY = """
query VideoSmartCollection($canonical: String!) {
  videoByCanonical(canonical: $canonical) {
    id
    canonical
    smartCollection { id canonical }
  }
}
"""

# Seasons of a series (own query: the web client gets the list from server-side
# rendered data). VERIFY: the API accepts this ad-hoc query text; it uses only
# fields of the web client's own seasonByCanonical query.
SEASONS_QUERY = """
query seasonsByCanonical($canonical: String!, $first: Int = 100, $seasonFilterBy: SeasonsConnectionFilterByInput) {
  smartCollectionByCanonical(canonical: $canonical) {
    id
    title
    ... on ISeriesSmartCollection {
      seasons(first: $first, filterBy: $seasonFilterBy) {
        nodes { id title number countEpisodes }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}
"""

# Episodes of ONE season: the web client's seasonByCanonical operation, reduced
# to the fields the provider reads (field names and variable names unchanged;
# the client-only `responseMetadata @client` fragment is left out).
SEASON_EPISODES_QUERY = """
query seasonByCanonical(
  $canonical: String!, $seasonIndex: Int = 0, $episodesPageSize: Int = 24,
  $episodesAfter: Cursor, $seasonFilterBy: SeasonsConnectionFilterByInput,
  $episodesSortBy: [VideosConnectionSortByInput!],
  $episodesFilterBy: VideosConnectionFilterByInput
) {
  smartCollectionByCanonical(canonical: $canonical) {
    id
    title
    ... on ISeriesSmartCollection {
      seasons(first: 1, offset: $seasonIndex, filterBy: $seasonFilterBy) {
        nodes {
          id title number countEpisodes
          episodes(first: $episodesPageSize, after: $episodesAfter,
                   sortBy: $episodesSortBy, filterBy: $episodesFilterBy) {
            nodes {
              id canonical title editorialDate productionYear
              availability { fskBlocked vod { visibleTo visibleFrom endDate fsk } }
              teaser {
                title description
                imageWithoutLogo { altText layouts { dim1280X720 dim768X432 dim640X720 dim384X216 original } }
              }
              episodeInfo { seasonNumber episodeNumber }
              structuralMetadata { isChildrenContent }
              streamingOptions { ad ut fskMetaCollection { id canonical title } }
              currentMedia { nodes { ptmdTemplate ... on VodMedia { duration geoLocation vodMediaType } } }
              longInfoText
            }
            pageInfo { hasNextPage endCursor }
          }
        }
      }
    }
  }
}
"""


class ZdfConfig:
    """
    Per-instance configuration.

    ONE instance is created by the provider and SHARED with auth and the
    manager. Never rebuild a second config from a subset of values.
    """

    def __init__(self, config_dict: Optional[dict] = None):
        config = config_dict or {}
        self.base_url = config.get("base_url", ZdfDefaults.BASE_URL)
        self.user_agent = config.get("user_agent", ZdfDefaults.USER_AGENT)
        self.timeout = config.get("timeout", ZdfDefaults.TIMEOUT)
        self.api_token = config.get("api_token", ZdfDefaults.API_TOKEN)
        self.list_token = config.get("list_token", ZdfDefaults.LIST_TOKEN)
        self.app_id = config.get("app_id", ZdfDefaults.APP_ID)
        self.web_app_id = config.get("web_app_id", ZdfDefaults.WEB_APP_ID)

    # ----- URL / query builders -----------------------------------------
    def url(self, path: str, **fmt) -> str:
        return f"{self.base_url}{path.format(**fmt)}"

    def list_query_params(self) -> dict:
        """Query string of the persisted-query GET (compact JSON, like the web client)."""
        extensions = {
            "clientLibrary": ZdfDefaults.CLIENT_LIBRARY,
            "persistedQuery": {"version": 1, "sha256Hash": ZdfDefaults.LIST_QUERY_HASH},
        }
        return {
            "operationName": ZdfDefaults.LIST_OPERATION,
            "variables": "{}",
            "extensions": json.dumps(extensions, separators=(",", ":")),
        }

    def meta_query_params(self, collection_id: str, after, first: int) -> dict:
        """Query string of the getMetaCollectionContent persisted-query GET."""
        variables = {
            "collectionId": collection_id,
            "input": {
                "appId": self.web_app_id,
                "pagination": {"first": first, "after": after},
                "user": {
                    "abGroup": ZdfDefaults.AB_GROUP,
                    "userSegment": ZdfDefaults.USER_SEGMENT,
                },
                "tabId": None,
            },
        }
        extensions = {
            "clientLibrary": ZdfDefaults.CLIENT_LIBRARY,
            "persistedQuery": {"version": 1, "sha256Hash": ZdfDefaults.META_QUERY_HASH},
        }
        return {
            "operationName": ZdfDefaults.META_OPERATION,
            "variables": json.dumps(variables, separators=(",", ":"), ensure_ascii=False),
            "extensions": json.dumps(extensions, separators=(",", ":")),
        }

    def sc_teaser_query_params(self, smart_collection_id: str) -> dict:
        """Query string of the getSCTeaserDataById persisted-query GET."""
        extensions = {
            "clientLibrary": ZdfDefaults.CLIENT_LIBRARY,
            "persistedQuery": {"version": 1, "sha256Hash": ZdfDefaults.SC_TEASER_QUERY_HASH},
        }
        return {
            "operationName": ZdfDefaults.SC_TEASER_OPERATION,
            "variables": json.dumps({"smartCollectionId": smart_collection_id}, separators=(",", ":")),
            "extensions": json.dumps(extensions, separators=(",", ":")),
        }

    def videos_by_ids_body(self, video_ids) -> dict:
        """POST body of the getNotificationsForBookmarks persisted query, used for videosByIds."""
        return {
            "operationName": ZdfDefaults.VIDEOS_BY_IDS_OPERATION,
            "variables": {
                "videoFilterFromSmartCollections": {
                    "smartCollectionIdIn": [],
                    "editorialDateAfter": "2099-01-01T00:00:00Z",   # nothing: we only want videosByIds
                },
                "videoIds": list(video_ids),
            },
            "extensions": {
                "clientLibrary": ZdfDefaults.CLIENT_LIBRARY,
                "persistedQuery": {"version": 1, "sha256Hash": ZdfDefaults.VIDEOS_BY_IDS_QUERY_HASH},
            },
        }

    def videos_from_collections_body(self, smart_collection_ids) -> dict:
        """
        POST body of the getNotificationsForBookmarks persisted query used for
        videosFromSmartCollections: the videos of the given collections. The date
        filter is set far back so that it does not hide anything.
        """
        return {
            "operationName": ZdfDefaults.VIDEOS_BY_IDS_OPERATION,
            "variables": {
                "videoFilterFromSmartCollections": {
                    "smartCollectionIdIn": list(smart_collection_ids),
                    "editorialDateAfter": "1970-01-01T00:00:00Z",
                },
                "videoIds": [],
            },
            "extensions": {
                "clientLibrary": ZdfDefaults.CLIENT_LIBRARY,
                "persistedQuery": {"version": 1, "sha256Hash": ZdfDefaults.VIDEOS_BY_IDS_QUERY_HASH},
            },
        }

    def search_query_params(self, query: str, after, first: int) -> dict:
        """Query string of the getSearchResults persisted-query GET."""
        variables = {
            "query": query,
            "mode": ZdfDefaults.SEARCH_MODE,
            "group": ZdfDefaults.AB_GROUP,
            "first": first,
            "after": after,
        }
        extensions = {
            "clientLibrary": ZdfDefaults.CLIENT_LIBRARY,
            "persistedQuery": {"version": 1, "sha256Hash": ZdfDefaults.SEARCH_QUERY_HASH},
        }
        return {
            "operationName": ZdfDefaults.SEARCH_OPERATION,
            "variables": json.dumps(variables, separators=(",", ":"), ensure_ascii=False),
            "extensions": json.dumps(extensions, separators=(",", ":")),
        }

    # ----- Header builders ------------------------------------------------
    # The token always comes from auth.py (fresh or fallback), never from here.
    def _base_headers(self) -> dict:
        return {
            "User-Agent": self.user_agent,
            "Accept-Language": ZdfDefaults.ACCEPT_LANGUAGE,
            "Origin": ZdfDefaults.ORIGIN,
            "Referer": ZdfDefaults.REFERER,
        }

    def page_headers(self) -> dict:
        """Plain page fetch of the token source (no api-auth)."""
        return {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml",
            "Accept-Language": ZdfDefaults.ACCEPT_LANGUAGE,
        }

    def list_headers(self, token: str) -> dict:
        """Persisted-query GET (channel list): appToken + app id."""
        headers = self._base_headers()
        headers["Accept"] = ZdfDefaults.ACCEPT_LIST
        headers["Content-Type"] = "application/json"
        headers["api-auth"] = f"Bearer {token}"
        headers["zdf-app-id"] = self.app_id
        return headers

    def graphql_headers(self, token: str) -> dict:
        """VideoByCanonical POST: videoToken."""
        headers = self._base_headers()
        headers["Accept"] = "*/*"
        headers["Content-Type"] = "application/json"
        headers["api-auth"] = f"Bearer {token}"
        return headers

    def ptmd_headers(self, token: str) -> dict:
        """PTMD GET: videoToken."""
        headers = self._base_headers()
        headers["Accept"] = ZdfDefaults.ACCEPT_PTMD
        headers["api-auth"] = f"Bearer {token}"
        return headers

    def identity_headers(self, app_token: str, user_token: Optional[str] = None) -> dict:
        """
        /identity/* calls. api-auth = the anonymous appToken (as in the web
        client's login request); the user's JWT travels in ``authorization``.
        """
        headers = self._base_headers()
        headers["Accept"] = ZdfDefaults.ACCEPT_PTMD     # application/vnd.de.zdf.v1.0+json
        headers["api-auth"] = f"Bearer {app_token}"
        if user_token:
            headers["authorization"] = f"Bearer {user_token}"
        return headers

    def stream_headers(self) -> dict:
        """
        Headers for manifest / segment fetches by the player (CDN).

        Deliberately WITHOUT api-auth / zdf-app-id: the CDN does not need them
        and sending them would leak the client token to the edge.
        """
        return {
            "User-Agent": self.user_agent,
            "Origin": ZdfDefaults.ORIGIN,
            "Referer": ZdfDefaults.REFERER,
        }