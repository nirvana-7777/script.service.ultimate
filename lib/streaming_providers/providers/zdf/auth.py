# streaming_providers/providers/zdf/auth.py
"""
ZDF auth -- Variant A (README §9): lazy, no network in __init__.

ZDF live TV needs no user account. The API wants two expiring, public client
tokens of the web player, which the start page embeds in its Next.js flight
data (`videoToken` for GraphQL POST + PTMD, `appToken` for the channel list).

Behaviour:
  * tokens are fetched on first use and cached with their expiry; they are
    renewed TOKEN_REFRESH_BUFFER_SECONDS before they run out. One lock makes
    concurrent callers share a single fetch.
  * if the page fetch or parse fails, the static fallback tokens of the config
    are used and no new fetch is tried for TOKEN_FETCH_BACKOFF_SECONDS (no
    request storm while zdf.de is down or its page layout changed).
  * `refresh_after_rejection()` is the one-shot recovery for a request the API
    refused: drop the cache, fetch again, and say whether the tokens changed.
    The manager retries exactly once, and only if they did.

Optional user login (favourites / bookmarks only -- everything else stays
anonymous): POST /identity/login (grant_type=password, form-encoded, api-auth =
appToken) -> JWT; user id from GET /identity/userinfo. The JWT is cached until
its ``exp`` claim, a login failure with bad credentials is PERMANENT until
set_credentials() (no retry storm against the identity service).

Satisfies AuthProtocol: get_access_token() / build_headers() / invalidate().
Tokens are never logged.
"""

import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple

from ...base.errors import AuthError
from ...base.utils.logger import logger
from ...base.utils.transport import transport_errors
from .constants import ZdfDefaults
from .models import jwt_expiry, parse_flight_tokens, parse_login_token


class ZdfAuth:
    def __init__(
        self,
        *,
        http_manager: Any,
        config: Any,
        credentials: Any = None,
        credentials_loader: Optional[Callable[[], Any]] = None,
    ):
        self._http = http_manager
        self._config = config
        self._lock = threading.RLock()
        self._tokens: Dict[str, Tuple[str, float]] = {}   # kind -> (token, expires_at)
        self._retry_after = 0.0
        # optional user account
        self._credentials = credentials
        self._credentials_loader = credentials_loader
        self._user_token: Optional[str] = None
        self._user_expires_at = 0.0
        self._user_id: Optional[str] = None
        self._login_rejected = False

    # ------------------------------------------------------------------
    # Token handling
    # ------------------------------------------------------------------
    def _is_fresh(self, kind: str) -> bool:
        entry = self._tokens.get(kind)
        return bool(entry) and entry[1] - time.time() > ZdfDefaults.TOKEN_REFRESH_BUFFER_SECONDS

    def _fetch_tokens(self) -> None:
        resp = self._http.get(
            ZdfDefaults.WEB_URL,
            headers=self._config.page_headers(),
            operation="api",
        )
        tokens = parse_flight_tokens(resp.text)
        if not tokens:
            raise ValueError("no videoToken / appToken found in the zdf.de page")
        self._tokens.update(tokens)

    def _token(self, kind: str) -> str:
        with self._lock:
            if self._is_fresh(kind):
                return self._tokens[kind][0]
            now = time.time()
            if now >= self._retry_after:
                try:
                    self._fetch_tokens()
                except Exception as exc:       # network, parse, anything: fall back
                    self._retry_after = now + ZdfDefaults.TOKEN_FETCH_BACKOFF_SECONDS
                    logger.warning(
                        f"{ZdfDefaults.PROVIDER_LABEL}: token fetch failed, "
                        f"using fallback tokens: {exc!r}"
                    )
            if self._is_fresh(kind):
                return self._tokens[kind][0]
            if kind == ZdfDefaults.TOKEN_KIND_LIST:
                return self._config.list_token
            return self._config.api_token

    def get_access_token(self) -> str:
        """The videoToken (GraphQL POST and PTMD)."""
        return self._token(ZdfDefaults.TOKEN_KIND_API)

    def invalidate(self) -> None:
        """Drop cached tokens (and the fetch back-off); the next use refetches."""
        with self._lock:
            self._tokens.clear()
            self._retry_after = 0.0

    def refresh_after_rejection(self) -> bool:
        """
        Called after the API refused a request. Refetch and report whether
        either token actually changed (False = retrying would be pointless).
        """
        with self._lock:
            before = (self.get_access_token(), self._token(ZdfDefaults.TOKEN_KIND_LIST))
            self.invalidate()
            after = (self.get_access_token(), self._token(ZdfDefaults.TOKEN_KIND_LIST))
            return before != after

    # ------------------------------------------------------------------
    # Headers
    # ------------------------------------------------------------------
    def build_headers(self) -> Dict[str, str]:
        """Default API headers (GraphQL POST)."""
        return self._config.graphql_headers(self.get_access_token())

    def build_list_headers(self) -> Dict[str, str]:
        """Persisted-query GET: appToken + app id."""
        return self._config.list_headers(self._token(ZdfDefaults.TOKEN_KIND_LIST))

    def build_ptmd_headers(self) -> Dict[str, str]:
        return self._config.ptmd_headers(self.get_access_token())

    # ------------------------------------------------------------------
    # Optional user account (favourites / bookmarks)
    # ------------------------------------------------------------------
    def _creds(self) -> Any:
        if self._credentials is None and self._credentials_loader is not None:
            try:
                self._credentials = self._credentials_loader()
            except Exception as exc:                  # a broken store is "no account"
                logger.warning(f"{ZdfDefaults.PROVIDER_LABEL}: credentials not readable: {exc!r}")
        c = self._credentials
        if c and getattr(c, "username", None) and getattr(c, "password", None):
            return c
        return None

    @property
    def has_user_credentials(self) -> bool:
        return self._creds() is not None

    def set_credentials(self, credentials: Any) -> None:
        """Replace the account and drop the current user session (and a permanent rejection)."""
        with self._lock:
            self._credentials = credentials
            self._login_rejected = False
            self.invalidate_user()

    def invalidate_user(self) -> None:
        with self._lock:
            self._user_token = None
            self._user_expires_at = 0.0
            self._user_id = None

    def _user_fresh(self) -> bool:
        return bool(self._user_token) and (
            self._user_expires_at - time.time() > ZdfDefaults.USER_TOKEN_REFRESH_BUFFER_SECONDS
        )

    def get_user_token(self) -> str:
        """The user's JWT; logs in lazily. AuthError without / with rejected credentials."""
        with self._lock:
            if self._user_fresh():
                return self._user_token
            creds = self._creds()
            if creds is None:
                raise AuthError(f"{ZdfDefaults.PROVIDER_LABEL}: no account configured")
            if self._login_rejected:
                raise AuthError(f"{ZdfDefaults.PROVIDER_LABEL}: login was rejected, check the credentials")
            self._login(creds)
            return self._user_token

    def _login(self, creds: Any) -> None:
        url = self._config.url(ZdfDefaults.PATH_LOGIN)
        headers = self._config.identity_headers(self._token(ZdfDefaults.TOKEN_KIND_LIST))
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        with transport_errors("login", ZdfDefaults.PROVIDER_LABEL):
            try:
                resp = self._http.post(
                    url,
                    data={
                        "grant_type": "password",
                        "username": creds.username,
                        "password": creds.password,
                    },
                    headers=headers,
                    operation="auth",
                )
            except AuthError:
                self._login_rejected = True
                raise
            except Exception as exc:
                status = getattr(getattr(exc, "response", None), "status_code", None)
                if status in (400, 401, 403):     # VERIFY which one ZDF answers for a wrong password
                    self._login_rejected = True
                    raise AuthError(f"{ZdfDefaults.PROVIDER_LABEL}: login rejected ({status})") from exc
                raise
            try:
                token = parse_login_token(resp.json())
            except ValueError as exc:
                raise AuthError(f"{ZdfDefaults.PROVIDER_LABEL}: {exc}") from exc
        self._user_token = token
        self._user_expires_at = (
            jwt_expiry(token) or time.time() + ZdfDefaults.USER_TOKEN_FALLBACK_SECONDS
        )
        self._user_id = None
        logger.info(f"{ZdfDefaults.PROVIDER_LABEL}: user logged in")

    def get_user_id(self) -> str:
        """The account id (needed for /usage-data/user-histories/<id>/...), cached per login."""
        with self._lock:
            token = self.get_user_token()
            if self._user_id:
                return self._user_id
            with transport_errors("userinfo", ZdfDefaults.PROVIDER_LABEL):
                resp = self._http.get(
                    self._config.url(ZdfDefaults.PATH_USERINFO),
                    headers=self._config.identity_headers(
                        self._token(ZdfDefaults.TOKEN_KIND_LIST), token
                    ),
                    operation="api",
                )
                user_id = (resp.json() or {}).get("id")
            if not user_id:
                raise AuthError(f"{ZdfDefaults.PROVIDER_LABEL}: userinfo has no id")
            self._user_id = user_id
            return user_id

    def build_user_headers(self) -> Dict[str, str]:
        """Headers of an authenticated /identity or /usage-data call."""
        return self._config.identity_headers(
            self._token(ZdfDefaults.TOKEN_KIND_LIST), self.get_user_token()
        )
