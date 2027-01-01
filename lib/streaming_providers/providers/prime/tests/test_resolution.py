import inspect
from urllib.parse import parse_qs, urlsplit

import pytest

from streaming_providers import AVAILABLE_PROVIDERS
from streaming_providers.providers.prime import PrimeProvider


@pytest.mark.parametrize("name", sorted(AVAILABLE_PROVIDERS))
def test_every_provider_accepts_preferred_resolution(name):
    # the registry always passes it: a provider without it would not be created
    signature = inspect.signature(AVAILABLE_PROVIDERS[name].__init__)
    assert "preferred_resolution" in signature.parameters


@pytest.mark.parametrize("given, quality, codec", [
    (None, "SD", None), ("hd", "HD", "H264"),
    ("UHD", "UHD", "H264,H265"), ("8k", "SD", None),
])
def test_prime_obeys(monkeypatch, given, quality, codec):
    monkeypatch.setattr(PrimeProvider, "_setup_http_manager", lambda self, **kw: None)
    provider = PrimeProvider(preferred_resolution=given)
    monkeypatch.setattr(type(provider.auth), "device_id", "abc")
    url = provider._api.resources_url("a", "PlaybackUrls", provider.vod._resolution({}))
    query = parse_qs(urlsplit(url).query)
    assert query["deviceVideoQualityOverride"] == [quality]
    assert query.get("deviceVideoCodecOverride", [None]) == [codec]
    assert provider.vod._resolution({"drm_variant": "software"}) == "SD"
