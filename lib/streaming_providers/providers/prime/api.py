# streaming_providers/providers/prime/api.py
"""The one request helper: auth header, 401 -> refresh -> one retry, typed errors."""

from typing import Any, Dict, Optional
from urllib.parse import urlencode

from ...base.errors import (
    AuthError,
    EntitlementError,
    NotFoundError,
    ServerError,
    error_from_exception,
)
from .constants import PrimeConfig, PrimeDefaults

_P = PrimeDefaults.PROVIDER_LABEL


class PrimeApi:
    def __init__(self, *, http_manager: Any, auth: Any, config: PrimeConfig):
        self._http = http_manager
        self._auth = auth
        self._config = config

    def _get(self, url: str, operation: str = "api") -> Dict[str, Any]:
        for attempt in (1, 2):
            headers = self._auth.build_headers()
            try:
                body = self._http.get(url, headers=headers, operation=operation).json()
            except Exception as exc:
                status = getattr(getattr(exc, "response", None), "status_code", None)
                if status == 401 and attempt == 1:
                    self._auth.invalidate()
                    continue
                if status == 401:
                    raise AuthError(f"{_P}: access token rejected") from exc
                raise error_from_exception(exc) from exc
            if not isinstance(body, dict):
                raise ServerError(f"{_P}: unexpected response")
            return body
        raise AuthError(f"{_P}: access token rejected")

    # -- catalogue -------------------------------------------------------
    def _catalog_params(self) -> Dict[str, str]:
        return {
            "deviceTypeID": PrimeDefaults.DEVICE_TYPE,
            "firmware": "fmw:22-app:3.0.351.3955",
            "softwareVersion": "351",
            "priorityLevel": "2",
            "format": "json",
            "featureScheme": "mobile-android-features-v13-hdr",
            "deviceID": self._auth.device_id,
            "version": "1",
            "screenWidth": "sw1600dp",
            "osLocale": PrimeDefaults.LOCALE,
            "uxLocale": PrimeDefaults.LOCALE,
            "supportsPKMZ": "false",
            "isLiveEventsV2OverrideEnabled": "true",
            "swiftPriorityLevel": "critical",
            "supportsCategories": "true",
        }

    def _resource(self, url: str) -> Dict[str, Any]:
        resource = self._get(url).get("resource")
        if not isinstance(resource, dict):
            raise ServerError(f"{_P}: catalogue response without resource")
        return resource

    def landing(self, page_type: str, page_id: str, token: Optional[str] = None) -> Dict[str, Any]:
        params = self._catalog_params()
        params.update({"pageType": page_type, "pageId": page_id})
        if token:
            params["serviceToken"] = token
        return self._resource(
            f"{PrimeDefaults.ATV_URL}{PrimeDefaults.PATH_LANDING}?{urlencode(params)}"
        )

    def detail(self, title_id: str) -> Dict[str, Any]:
        params = self._catalog_params()
        params.update({"itemId": title_id, "capabilities": ""})
        return self._resource(
            f"{PrimeDefaults.ATV_URL}{PrimeDefaults.PATH_DETAIL}?{urlencode(params)}"
        )

    # -- playback --------------------------------------------------------
    def resources_url(self, asin: str, desired: str, resolution: str,
                      material: str = "Feature") -> str:
        params = {
            "asin": asin,
            "deviceTypeID": PrimeDefaults.DEVICE_TYPE,
            "firmware": "1",
            "deviceID": self._auth.device_id,
            "marketplaceID": PrimeDefaults.MARKET_ID,
            "format": "json",
            "version": "2",
            "gascEnabled": "false",
            "resourceUsage": "ImmediateConsumption",
            "consumptionType": "Streaming",
            "deviceDrmOverride": "CENC",
            "deviceStreamingTechnologyOverride": "DASH",
            "deviceProtocolOverride": "Https",
            "deviceBitrateAdaptationsOverride": "CVBR,CBR",
            "audioTrackId": "all",
            "languageFeature": "MLFv2",
            "videoMaterialType": material,
            "desiredResources": desired,
            "supportedDRMKeyScheme": "DUAL_KEY",
        }
        if resolution == "UHD":
            params["deviceVideoCodecOverride"] = "H264,H265"
        elif resolution == "HD":
            params["deviceVideoCodecOverride"] = "H264"
        params["deviceVideoQualityOverride"] = resolution
        return f"{PrimeDefaults.ATV_URL}{PrimeDefaults.PATH_RESOURCES}?{urlencode(params)}"

    def manifest_url(self, asin: str, resolution: str, material: str = "Feature") -> str:
        data = self._get(self.resources_url(asin, "PlaybackUrls", resolution, material),
                         operation="manifest")
        error = data.get("error") or (data.get("errorsByResource") or {}).get("PlaybackUrls")
        if error:
            code = str(error.get("errorCode") or error.get("type") or "") if isinstance(error, dict) else ""
            if "NoRights" in code or "NotEntitled" in code:
                raise EntitlementError(f"{_P}: not included in your subscription", code=code)
            reason = str(error.get("message") or "")[:200] if isinstance(error, dict) else ""
            raise ServerError(f"{_P}: playback refused ({code or 'unknown'}) {reason}".rstrip(),
                              code=code or None)
        playback = data.get("playbackUrls") or {}
        url_sets = playback.get("urlSets") or {}
        default = playback.get("defaultUrlSetId")
        order = ([default] if default in url_sets else []) + [k for k in url_sets if k != default]
        for key in order:
            node = url_sets[key]
            cdn = (node.get("urls") or {}).get("manifest", node)
            info = cdn.get("avUrlInfoList") or [cdn]
            url = (info[0] or {}).get("url") or cdn.get("url")
            if url:
                return url
        raise NotFoundError(f"{_P}: no manifest for {asin}")
