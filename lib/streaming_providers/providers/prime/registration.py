# streaming_providers/providers/prime/registration.py
"""
Sign-in and device registration (ported from the standalone script).

The user types a short code at amazon.de/code, then the device is registered.

Passwords, OTPs and passkeys only ever go to Amazon's own pages. The ADP token
and private key live for the duration of the registration and are not stored.
"""

import base64
import hashlib
import json
import time
import uuid
import xml.etree.ElementTree as ET
from typing import Any, Dict, Optional

try:  # Kodi ships pycryptodome as Cryptodome
    from Cryptodome.Hash import SHA256
    from Cryptodome.PublicKey import RSA
    from Cryptodome.Signature import pkcs1_15
except ImportError:
    from Crypto.Hash import SHA256
    from Crypto.PublicKey import RSA
    from Crypto.Signature import pkcs1_15

from ...base.errors import AuthError, BadRequestError, ServerError, error_from_exception
from .constants import PrimeConfig, PrimeDefaults

_P = PrimeDefaults.PROVIDER_LABEL


def new_device_id() -> str:
    return uuid.uuid4().hex


def adp_headers(method: str, path: str, body: str, adp_token: str, private_key: str) -> Dict[str, str]:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    payload = f"{method}\n{path}\n{stamp}\n{body}\n{adp_token}".encode("utf-8")
    pem_body = "".join(
        line.strip() for line in private_key.splitlines() if not line.startswith("-----")
    )
    key = RSA.import_key(base64.b64decode(pem_body))
    signature = base64.b64encode(pkcs1_15.new(key).sign(SHA256.new(payload))).decode("ascii")
    return {
        "x-adp-token": adp_token,
        "x-adp-alg": "SHA256WithRSA:1.0",
        "x-adp-signature": f"{signature}:{stamp}",
    }


def _device_metadata(device_id: str, device_type: str) -> Dict[str, str]:
    return {
        "device_os_family": "android",
        "device_type": device_type,
        "device_serial": device_id,
        "manufacturer": "NVIDIA",
        "model": "SHIELD Android TV",
        "os_version": "30",
        "product": "mdarcy",
    }


class PrimeRegistration:
    def __init__(self, *, http_manager: Any, config: PrimeConfig):
        self._http = http_manager
        self._config = config

    # -- transport ---------------------------------------------------------
    def _post(self, url: str, body: str, headers: Dict[str, str],
              content_type: str = "application/json", raw: bool = False,
              quiet: bool = False) -> Any:
        headers = {
            **self._config.token_headers(),
            "Content-Type": content_type,
            "X-Amzn-RequestId": str(uuid.uuid4()),
            **headers,
        }
        # quiet: a 4xx is an expected answer (code poll), do not log it as error
        extra = {"raise_for_status": False} if quiet else {}
        try:
            response = self._http.post(url, data=body, headers=headers,
                                       operation="auth", **extra)
            status = getattr(response, "status_code", 200) if quiet else 200
            if status in (400, 401, 403):
                raise AuthError(f"{_P}: Amazon rejected the sign-in (HTTP {status})",
                                status=status)
            if status >= 400:
                raise ServerError(f"{_P}: HTTP {status}", status=status)
            return response.text if raw else response.json()
        except (AuthError, ServerError):
            raise
        except Exception as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            if status in (400, 401, 403):
                raise AuthError(f"{_P}: Amazon rejected the sign-in (HTTP {status})",
                                status=status) from exc
            raise error_from_exception(exc) from exc

    # -- step 0: get a sign-in code ------------------------------------------
    def start_code(self, device_id: str) -> Dict[str, Any]:
        body = json.dumps({
            "code_data": {
                "device_serial": device_id,
                "device_type": PrimeDefaults.PARENT_DEVICE_TYPE,
                "domain": "Device",     # the endpoint rejects DeviceLegacy
            },
            "code_properties": {"code_duration": "600", "code_length": "5"},
        })
        data = self._post(PrimeDefaults.API_URL + PrimeDefaults.PATH_CODEPAIR, body, {})
        try:
            public, private = data["public_code"], data["private_code"]
            expires = time.time() + float(data["expires_in"])
            interval = float(data.get("polling_interval_in_seconds") or 0)
        except (KeyError, TypeError, ValueError) as exc:
            raise ServerError(f"{_P}: unexpected code response") from exc
        return {
            "device_id": device_id, "public_code": public,
            "private_code": private, "url": PrimeDefaults.CODE_URL,
            "interval": max(interval, PrimeDefaults.MIN_POLL_SECONDS), "expires_at": expires,
        }

    # -- step 1: parent registration ----------------------------------------
    def poll_code(self, pending: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """One poll. None = the user has not entered the code yet."""
        try:
            success = self._register(pending["device_id"], {
                "code_pair": {"public_code": pending["public_code"],
                              "private_code": pending["private_code"]},
            }, quiet=True)
        except AuthError as exc:
            if exc.status == 401:       # Amazon's "not confirmed yet"
                return None
            raise
        return self._finish(pending["device_id"], success)

    def _register(self, device_id: str, proof: Dict[str, Any],
                  quiet: bool = False) -> Dict[str, Any]:
        parent = PrimeDefaults.PARENT_DEVICE_TYPE
        body = json.dumps({
            "auth_data": {"use_global_authentication": "true", **proof},
            "registration_data": {
                "domain": "DeviceLegacy",
                "device_type": parent,
                "device_serial": device_id,
                "app_name": PrimeDefaults.APP_NAME,
                "app_version": PrimeDefaults.APP_VERSION,
                "device_model": PrimeDefaults.DEVICE_MODEL,
                "os_version": PrimeDefaults.OS_VERSION,
                "software_version": PrimeDefaults.SOFTWARE_VERSION,
            },
            "requested_token_type": [
                "bearer", "mac_dms", "store_authentication_cookie", "website_cookies"],
            "requested_extensions": ["device_info", "customer_info"],
            "cookies": {"domain": ".amazon.de", "website_cookies": []},
            "device_metadata": _device_metadata(device_id, parent),
        })
        data = self._post(PrimeDefaults.API_URL + PrimeDefaults.PATH_REGISTER, body,
                          {"Accept-Language": "de-DE"}, quiet=quiet)
        success = ((data or {}).get("response") or {}).get("success")
        if not success:
            raise AuthError(f"{_P}: registration refused")
        return success

    # -- steps 2 and 3: player device, then its refresh token -----------------
    def _finish(self, device_id: str, success: Dict[str, Any]) -> Dict[str, Any]:
        mac = (success.get("tokens") or {}).get("mac_dms") or {}
        if not mac.get("adp_token") or not mac.get("device_private_key"):
            raise ServerError(f"{_P}: registration without device credentials")
        pid = hashlib.sha256(device_id.encode()).hexdigest().upper()[23:31]
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?><request><parameters>'
            f"<deviceType>{PrimeDefaults.DEVICE_TYPE}</deviceType>"
            f"<deviceSerialNumber>{device_id}</deviceSerialNumber>"
            f"<pid>{pid}</pid><deregisterExisting>true</deregisterExisting>"
            f"<softwareVersion>{PrimeDefaults.APP_VERSION}</softwareVersion>"
            f"<softwareComponentId>{PrimeDefaults.APP_NAME}</softwareComponentId>"
            "</parameters></request>"
        )
        answer = self._post(
            PrimeDefaults.FIRS_URL + PrimeDefaults.PATH_FIRS, xml,
            adp_headers("POST", PrimeDefaults.PATH_FIRS, xml,
                        mac["adp_token"], mac["device_private_key"]),
            content_type="text/xml", raw=True,
        )
        try:
            root = ET.fromstring(answer)
        except ET.ParseError as exc:
            raise ServerError(f"{_P}: player device registration failed") from exc
        adp, key = root.findtext("adp_token"), root.findtext("device_private_key")
        if not adp or not key:
            raise ServerError(f"{_P}: player device registration failed")

        body = json.dumps({
            "app_name": PrimeDefaults.APP_NAME,
            "app_version": PrimeDefaults.SOFTWARE_VERSION,
            "source_token_type": "dms_token",
            "source_token": "source_token",
            "requested_token_type": "refresh_token",
            "device_metadata": _device_metadata(device_id, PrimeDefaults.DEVICE_TYPE),
            "map_version": {
                "current_version": "20241101N",
                "package_name": PrimeDefaults.APP_NAME,
                "platform": "Android",
                "client_metrics_integrated": True,
            },
        }, separators=(",", ":"))
        data = self._post(
            PrimeDefaults.API_URL + PrimeDefaults.PATH_TOKEN, body,
            adp_headers("POST", PrimeDefaults.PATH_TOKEN, body, adp, key),
        )
        if not isinstance(data, dict) or not data.get("refresh_token") or not data.get("access_token"):
            raise ServerError(f"{_P}: token exchange failed")
        return {
            "device_id": device_id,
            "refresh_token": data["refresh_token"],
            "parent_refresh_token": success["tokens"]["bearer"]["refresh_token"],
            "access_token": data["access_token"],
            "expires_at": time.time() + float(data.get("expires_in") or 3600),
        }
