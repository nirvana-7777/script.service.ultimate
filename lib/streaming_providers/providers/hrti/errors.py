# streaming_providers/providers/hrti/errors.py
"""Error mapping that never repeats the request URL.

HRTi carries session_id and access_token in the URL path, and requests puts the
URL into its exception text, so base.utils.transport.transport_errors (which
quotes that text) is not usable here.
"""

from contextlib import contextmanager

from ...base.errors import ProviderError, RateLimitError, ServerError


@contextmanager
def safe_errors(what: str):
    try:
        yield
    except ProviderError:
        raise
    except Exception as exc:  # deliberate: map everything, quote nothing
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status == 429:
            raise RateLimitError(f"HRTi: {what} rate limited") from None
        detail = f"HTTP {status}" if status else type(exc).__name__
        raise ServerError(f"HRTi: {what} failed ({detail})") from None
