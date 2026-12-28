import base64
import binascii
import re

_B64_STD_ALPHABET = re.compile(r'^[A-Za-z0-9+/]*={0,2}$')
_B64_URL_ALPHABET = re.compile(r'^[A-Za-z0-9\-_]*={0,2}$')

def normalize_base64(value: str) -> str:
    """
    Normalise a base64 string that may be:
      - URL-safe (uses '-' and '_')
      - missing trailing '=' padding
      - wrapped in whitespace / quotes / newlines
    Returns a standard, correctly padded base64 string.
    Raises ValueError if the input cannot be normalised.
    """
    if value is None:
        raise ValueError("server_certificate is missing (None)")

    # 1. strip whitespace, quotes, and PEM-style line breaks
    s = value.strip().strip('"').strip("'")
    s = re.sub(r'\s+', '', s)

    if not s:
        raise ValueError("server_certificate is empty")

    # 2. detect and convert URL-safe alphabet
    if _B64_URL_ALPHABET.match(s) and not _B64_STD_ALPHABET.match(s):
        s = s.replace('-', '+').replace('_', '/')

    # 3. validate alphabet (after conversion)
    if not _B64_STD_ALPHABET.match(s):
        raise ValueError(
            f"server_certificate contains invalid base64 characters: {s[:32]!r}..."
        )

    # 4. add missing padding
    remainder = len(s) % 4
    if remainder:
        s += '=' * (4 - remainder)

    # 5. final sanity check: must decode
    try:
        base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"server_certificate is not valid base64: {exc}") from exc

    return s