#!/usr/bin/env python3
"""
Stream route shared helpers and orchestration.

This module contains the core logic that all content types (channels, events,
VOD, recordings) share. Individual content type modules define only their
route decorators and call the helpers defined here.

Architecture
============
All content types share identical transport-level operations: resolve a
manifest URL, fetch DRM configs, optionally rewrite the manifest through a
media proxy. The typed route handlers are thin wrappers around two shared
helpers:

  _build_drm_header(content_type, provider, content_id, ...)
      Fetches DRM configs via the correct manager method and attaches them as a
      base64-encoded response header. Non-fatal — logs a warning on failure.
      Returns the fetched DRMConfig list (or [] on failure) so callers that
      also need the configs don't have to fetch them a second time.

  _resolve_stream_unified(content_type, provider, content_id, ...)
      The single place that understands how to turn (type, provider, id) into a
      manifest response — redirect, proxied rewrite, or decrypted rewrite.
      receiver_side selects who decrypts (client vs. server); every content
      type's route handler calls this directly with an explicit value.

  _build_ts_stream_url / _redirect_to_ts_proxy
      Optional MPEG-TS conversion (mpegts-proxy.py, TS_PROXY_URL). Every
      content type's .../stream/index.ts answers with a 302 to the proxy,
      which mirrors the backend's route layout and calls back into the normal
      stream route with client_drm=false&highest_quality_only=true. Nothing
      else in this module knows about TS.
"""

import base64
import json
import re
import time
from urllib.parse import quote, urlencode, urljoin, urlsplit

from bottle import redirect, request, response
from streaming_providers.base.stream_format import (
    StreamFormat,
    absolutize_hls_playlist,
    content_type_for,
    detect_format,
)
from streaming_providers.base.utils import logger
from streaming_providers.base.utils.proxy_url import decode_url, encode_url
from streaming_providers.base.utils.manifest_utils import ManifestUtils

# ---------------------------------------------------------------------------
# Content-type constants — single source of truth used by helpers and routes
# ---------------------------------------------------------------------------
CONTENT_TYPE_CHANNEL = "channel"
CONTENT_TYPE_EVENT = "event"
CONTENT_TYPE_VOD = "vod"
CONTENT_TYPE_RECORDING = "recording"


def setup_stream_routes(app, manager, service):
    """Register all stream routes from submodules."""
    from .channels import setup_channel_routes
    from .events import setup_event_routes
    from .vod import setup_vod_routes
    from .recordings import setup_recording_routes

    # Build the shared helpers once and hand the same dict to every submodule,
    # rather than each submodule creating its own independent closure set.
    helpers = make_helpers(manager, service)

    setup_channel_routes(app, manager, service, helpers)
    setup_event_routes(app, manager, service, helpers)
    setup_vod_routes(app, manager, service, helpers)
    setup_recording_routes(app, manager, service, helpers)

    # =========================================================================
    # ORIGINAL MANIFEST ENDPOINT (shared across content types)
    # =========================================================================

    @app.route("/api/providers/<provider>/<content_type>/<content_id>/manifest/original")
    def get_original_manifest(provider, content_type, content_id):
        """
        Fetch and return the original manifest content without modifications.
        The server fetches the manifest and returns it as-is.

        Supported content_type values:
            - channels
            - events
            - vod
            - recordings

        Example:
            GET /api/providers/rtlplus/channels/123/manifest/original
            GET /api/providers/discovery_de/vod/movie123/manifest/original
        """
        try:
            country = request.query.get("country")

            _get_manifest_url = helpers["_get_manifest_url"]

            # Map content_type string to constant
            content_type_map = {
                "channels": CONTENT_TYPE_CHANNEL,
                "events": CONTENT_TYPE_EVENT,
                "vod": CONTENT_TYPE_VOD,
                "recordings": CONTENT_TYPE_RECORDING,
            }

            if content_type not in content_type_map:
                response.status = 400
                return {"error": f"Invalid content_type: {content_type}"}

            ct_const = content_type_map[content_type]

            # Get the upstream manifest URL
            manifest_url = _get_manifest_url(
                ct_const, provider, content_id, country=country
            )

            if not manifest_url:
                response.status = 404
                return {"error": f'Manifest not available for {content_type} "{content_id}" from provider "{provider}"'}

            # Use service.fetch_manifest_for_rewriter to fetch manifest
            manifest_text, _, _, _, _ = service.fetch_manifest_for_rewriter(
                provider, content_id, manifest_url
            )

            # Return unmodified manifest (DASH or HLS — sniffed from the content)
            response.content_type = content_type_for(detect_format(manifest_text))
            return manifest_text

        except ValueError as e:
            logger.error(f"Original manifest error for {provider}/{content_type}/{content_id}: {e}")
            response.status = 404
            return {"error": str(e)}
        except Exception as e:
            logger.error(f"Original manifest error for {provider}/{content_type}/{content_id}: {e}")
            response.status = 500
            return {"error": f"Failed to fetch manifest: {str(e)}"}

    @app.route("/api/providers/<provider>/<content_type>/<content_id>/manifest/url")
    def get_original_manifest_url(provider, content_type, content_id):
        """
        Return the upstream manifest URL and the headers the provider expects,
        without fetching or rewriting the manifest. Lets a client fetch the
        original manifest itself.

        Example:
            GET /api/providers/rtlplus/channels/123/manifest/url

        ?timeshift=true (channels only) returns the URL of the provider's DVR
        window variant, for clients that play the upstream manifest directly
        (pause / rewind / restart inside live TV). 400 when the provider has
        no timeshift window; ignored for other content types.

        ?start_time=&end_time= (channels only, epoch seconds) returns the
        unproxied catchup URL for that window instead (restart of a running
        programme: the scheduled end may still be in the future). Resolved
        through get_catchup_manifest, like the catchup stream route.
        """
        try:
            country = request.query.get("country")
            timeshift = request.query.get("timeshift", "false").lower() == "true"

            content_type_map = {
                "channels": CONTENT_TYPE_CHANNEL,
                "events": CONTENT_TYPE_EVENT,
                "vod": CONTENT_TYPE_VOD,
                "recordings": CONTENT_TYPE_RECORDING,
            }
            if content_type not in content_type_map:
                response.status = 400
                return {"error": f"Invalid content_type: {content_type}"}

            ct_const = content_type_map[content_type]

            timeshift_kwargs = {}
            if timeshift and ct_const == CONTENT_TYPE_CHANNEL:
                if not getattr(manager.get_provider(provider), "timeshift_window", 0):
                    response.status = 400
                    return {"error": f'Timeshift is not supported by provider "{provider}"'}
                timeshift_kwargs["timeshift"] = True

            catchup_window = None
            if ct_const == CONTENT_TYPE_CHANNEL:
                try:
                    start_time = int(request.query.get("start_time", ""))
                    end_time = int(request.query.get("end_time", ""))
                    if 0 < start_time < end_time:
                        catchup_window = (start_time, end_time)
                except ValueError:
                    pass  # not a catchup request

            if catchup_window:
                manifest_url = manager.get_catchup_manifest(
                    provider_name=provider,
                    channel_id=content_id,
                    start_time=catchup_window[0],
                    end_time=catchup_window[1],
                    epg_id=request.query.get("epg_id"),
                    country=country,
                    drm_variant=request.query.get("drm_variant", "auto"),
                )
            else:
                manifest_url = helpers["_get_manifest_url"](
                    ct_const, provider, content_id, country=country, **timeshift_kwargs
                )
            if not manifest_url:
                response.status = 404
                return {"error": f'Manifest not available for {content_type} "{content_id}" from provider "{provider}"'}

            # Resolve headers AFTER the URL: providers may establish a session/token
            # while resolving the manifest URL (same order as fetch_manifest_for_rewriter
            # and _generate_m3u_noproxy_raw_content).
            provider_instance = manager.get_provider(provider)
            manifest_headers = (
                provider_instance.get_manifest_headers(content_id) if provider_instance else {}
            )
            segment_headers = (
                provider_instance.get_segment_headers(content_id) if provider_instance else {}
            )

            return {
                "manifest_url": manifest_url,
                "manifest_headers": manifest_headers or {},
                "segment_headers": segment_headers or {},
            }

        except ValueError as e:
            logger.error(f"Original manifest URL error for {provider}/{content_type}/{content_id}: {e}")
            response.status = 404
            return {"error": str(e)}
        except Exception as e:
            logger.error(f"Original manifest URL error for {provider}/{content_type}/{content_id}: {e}")
            response.status = 500
            return {"error": str(e)}


def _serialize_drm_configs(drm_configs) -> dict:
    """
    Merge a list of DRMConfig objects (or plain dicts) into a single dict,
    keyed by DRM scheme (e.g. 'org.w3.clearkey', 'none').

    Shared by every call site that needs to turn a list of DRM configs into
    the merged dict shape used for the response header and for ClearKey
    keyid lookups.
    """
    merged = {}
    for config in drm_configs:
        config_dict = config.to_dict() if hasattr(config, "to_dict") else config
        merged.update(config_dict)
    return merged


def make_helpers(manager, service):
    """
    Factory function that creates helper functions with manager and service
    closures. Returns a dict of helpers for submodules to use.
    """

    # =========================================================================
    # INTERNAL HELPERS (with manager and service closed over)
    # =========================================================================

    def _get_stream_info(
            content_type: str,
            provider: str,
            content_id: str,
            drm_variant: str = "auto",
            **kwargs,
    ):
        """
        Dispatch to the correct manager *_stream_info method based on content
        type. Returns a ResolvedStream: the manifest's detected format
        (StreamFormat or None) plus its DRM configs. Raises ValueError for an
        unknown provider/content type; re-raises other exceptions.
        """
        kwargs.setdefault("drm_variant", drm_variant)
        if content_type == CONTENT_TYPE_CHANNEL:
            return manager.get_channel_stream_info(
                provider_name=provider, channel_id=content_id, **kwargs
            )
        elif content_type == CONTENT_TYPE_EVENT:
            return manager.get_event_stream_info(
                provider_name=provider, event_id=content_id, **kwargs
            )
        elif content_type == CONTENT_TYPE_VOD:
            return manager.get_vod_stream_info(
                provider_name=provider, vod_id=content_id, **kwargs
            )
        elif content_type == CONTENT_TYPE_RECORDING:
            return manager.get_recording_stream_info(
                provider_name=provider, recording_id=content_id, **kwargs
            )
        else:
            raise ValueError(f"Unknown content_type '{content_type}'")

    def _get_drm_configs(
            content_type: str,
            provider: str,
            content_id: str,
            drm_variant: str = "auto",
            **kwargs,
    ):
        """
        Return the list of DRMConfig objects (may be empty) for any content
        type — a thin wrapper over _get_stream_info that keeps the historic
        list return type. Raises ValueError for unknown provider; re-raises
        other exceptions.

        Args:
            drm_variant: 'auto' (provider default) or 'software' (prefer ClearKey).
                         Passed through to the provider via **kwargs so individual
                         providers can select an appropriate DRM scheme.
        """
        return list(
            _get_stream_info(
                content_type, provider, content_id, drm_variant=drm_variant, **kwargs
            ).drm_configs
        )

    def _get_manifest_url(
            content_type: str,
            provider: str,
            content_id: str,
            drm_variant: str = "auto",
            **kwargs,
    ) -> str:
        """
        Dispatch manifest URL retrieval to the correct manager method.
        Returns the raw upstream manifest URL (before any proxy rewriting).

        Args:
            drm_variant: 'auto' or 'software'.  Passed through so providers that
                         expose separate ClearKey manifest URLs can return the
                         correct one.
        """
        kwargs.setdefault("drm_variant", drm_variant)
        if content_type == CONTENT_TYPE_CHANNEL:
            return manager.get_channel_manifest(
                provider_name=provider, channel_id=content_id, **kwargs
            )
        elif content_type == CONTENT_TYPE_EVENT:
            return manager.get_event_manifest(
                provider_name=provider, event_id=content_id, **kwargs
            )
        elif content_type == CONTENT_TYPE_VOD:
            return manager.get_vod_manifest(
                provider_name=provider, vod_id=content_id, **kwargs
            )
        elif content_type == CONTENT_TYPE_RECORDING:
            return manager.get_recording_manifest(
                provider_name=provider, recording_id=content_id, **kwargs
            )
        else:
            raise ValueError(f"Unknown content_type '{content_type}'")

    def _attach_drm_header(
            content_type: str,
            provider: str,
            content_id: str,
            country=None,
            # catchup-specific — only used for channels
            is_catchup: bool = False,
            start_time: int = None,
            end_time: int = None,
            epg_id: str = None,
            drm_variant: str = "auto",
    ):
        """
        Resolve stream info (format + DRM configs), serialise the configs to
        JSON and attach them as a base64-encoded response header
        (x-kodi-drm-configs). When the manifest format is known it is also
        attached as x-kodi-stream-format ("dash" / "hls"). Non-fatal: logs a
        warning and returns None on any error.

        Args:
            drm_variant: 'auto' or 'software'.  Forwarded to the DRM config
                         fetch so the provider can return ClearKey configs when
                         the software-DRM variant is requested.

        Returns:
            The ResolvedStream that was fetched, or None on failure. Callers
            that need the configs or the format reuse this instead of
            resolving a second time.
        """
        try:
            if is_catchup and content_type == CONTENT_TYPE_CHANNEL:
                stream_info = manager.get_catchup_stream_info(
                    provider_name=provider,
                    channel_id=content_id,
                    start_time=start_time,
                    end_time=end_time,
                    epg_id=epg_id,
                    country=country,
                    drm_variant=drm_variant,
                )
            else:
                stream_info = _get_stream_info(
                    content_type, provider, content_id,
                    country=country, drm_variant=drm_variant,
                )

            merged = _serialize_drm_configs(stream_info.drm_configs)

            encoded = base64.b64encode(
                json.dumps(merged).encode("utf-8")
            ).decode("ascii")

            response.headers["x-kodi-drm-configs"] = encoded
            if stream_info.stream_format is not None:
                response.headers["x-kodi-stream-format"] = stream_info.stream_format.value
            return stream_info

        except Exception as e:
            logger.warning(
                f"Could not build x-kodi-drm-configs header for "
                f"{content_type} {provider}/{content_id} (variant={drm_variant}): {e}"
            )
            return None

    def _drop_drm_header():
        """
        Remove x-kodi-drm-configs from the response. Called on the branches
        where the media proxy decrypts server-side (ClearKey, receiver_side
        False): the client receives plaintext segments, so it needs no DRM
        config and must not be handed the ClearKey keys.
        """
        response.headers.pop("x-kodi-drm-configs", None)

    def _build_drm_header(
            content_type: str,
            provider: str,
            content_id: str,
            country=None,
            # catchup-specific — only used for channels
            is_catchup: bool = False,
            start_time: int = None,
            end_time: int = None,
            epg_id: str = None,
            drm_variant: str = "auto",
    ):
        """
        Back-compat wrapper around _attach_drm_header: same response headers,
        but returns only the list of DRMConfig objects ([] on failure).
        """
        stream_info = _attach_drm_header(
            content_type, provider, content_id,
            country=country,
            is_catchup=is_catchup,
            start_time=start_time,
            end_time=end_time,
            epg_id=epg_id,
            drm_variant=drm_variant,
        )
        return list(stream_info.drm_configs) if stream_info else []

    def _build_stream_headers(
            content_type: str,
            provider: str,
            content_id: str,
            country=None,
            # catchup-specific — only used for channels
            is_catchup: bool = False,
            start_time: int = None,
            end_time: int = None,
            epg_id: str = None,
    ):
        """
        Fetch manifest and segment headers from the provider, serialise to JSON
        and attach as a base64-encoded response header (x-kodi-stream-headers).
        Non-fatal: logs a warning and returns None on any error.

        Payload structure:
            {
                "manifest": { <header-name>: <value>, ... },
                "segment":  { <header-name>: <value>, ... }
            }
        Both keys are always present (empty dict if the provider returns nothing).
        """
        try:
            provider_instance = manager.get_provider(provider)
            if not provider_instance:
                return None

            kwargs = {}
            if country:
                kwargs["country"] = country
            if is_catchup and content_type == CONTENT_TYPE_CHANNEL:
                kwargs.update(
                    start_time=start_time,
                    end_time=end_time,
                    epg_id=epg_id,
                )

            manifest_headers = provider_instance.get_manifest_headers(content_id, **kwargs)
            segment_headers = provider_instance.get_segment_headers(content_id, **kwargs)

            payload = {
                "manifest": manifest_headers or {},
                "segment": segment_headers or {},
            }

            encoded = base64.b64encode(
                json.dumps(payload).encode("utf-8")
            ).decode("ascii")

            response.headers["x-kodi-stream-headers"] = encoded
            return encoded

        except Exception as e:
            logger.warning(
                f"Could not build x-kodi-stream-headers header for "
                f"{content_type} {provider}/{content_id}: {e}"
            )
            return None

    def _stream_needs_headers(
            content_type: str,
            provider: str,
            content_id: str,
            country=None,
            # catchup-specific — forwarded so providers can return catchup-appropriate headers
            is_catchup: bool = False,
            start_time: int = None,
            end_time: int = None,
            epg_id: str = None,
    ) -> bool:
        """
        Returns True if the provider requires manifest or segment headers for
        this content — meaning a plain redirect would lose those headers and
        playback would likely fail.

        Catchup context (is_catchup, start_time, end_time, epg_id) is forwarded
        to the provider so it can return headers appropriate for the DVR/catchup
        endpoint rather than the live endpoint.  Without this, providers that use
        different auth tokens for catchup would return live headers here and the
        proxy decision could be wrong.
        """
        try:
            provider_instance = manager.get_provider(provider)
            if not provider_instance:
                return False
            kwargs = {}
            if country:
                kwargs["country"] = country
            if is_catchup and content_type == CONTENT_TYPE_CHANNEL:
                kwargs.update(
                    start_time=start_time,
                    end_time=end_time,
                    epg_id=epg_id,
                )
            manifest_headers = provider_instance.get_manifest_headers(content_id, **kwargs) or {}
            segment_headers = provider_instance.get_segment_headers(content_id, **kwargs) or {}
            return bool(manifest_headers or segment_headers)
        except Exception as e:
            logger.warning(
                f"Could not check stream headers for {content_type} {provider}/{content_id}: {e}"
            )
            return False  # assume no headers needed; let the redirect attempt proceed

    def _inject_base_url(manifest_text: str, manifest_url: str) -> str:
        """Inject BaseURL element into MPD if none exists."""
        existing = ManifestUtils.extract_base_urls(manifest_text)
        if existing:
            return manifest_text

        # Strip the filename, keep the directory — e.g.
        # https://cdn.example.com/live/stream/index.mpd
        # → https://cdn.example.com/live/stream/
        base_url = urljoin(manifest_url, ".")

        base_url_element = f"<BaseURL>{base_url}</BaseURL>"
        return re.sub(
            r"(<MPD\b[^>]*>)",
            rf"\1\n  {base_url_element}",
            manifest_text,
            count=1,
        )

    def _validate_catchup_window(provider: str, content_id: str, start_time: int):
        """
        Checks start_time against the channel's catchup_hours window.
        Returns an error dict (suitable for a 400 response) if the channel
        doesn't support catchup or the window has been exceeded; None if valid.

        Extracted from channels.py's _handle_channel_stream so
        _resolve_stream_unified can apply the same check for every
        receiver_side value — previously the decrypted-stream path skipped
        this validation entirely, letting catchup requests outside the
        provider's DVR window through when the standard path would reject
        them with a 400.
        """
        channels = manager.get_channels(provider_name=provider, fetch_manifests=False)
        channel_obj = next((c for c in channels if c.channel_id == content_id), None)

        catchup_hours = (
            getattr(channel_obj, "catchup_hours", None)
            or getattr(channel_obj, "catchup_window", 0)
        ) if channel_obj else 0

        if not catchup_hours:
            logger.warning(
                f"CATCHUP: rejecting {provider}/{content_id} — "
                f"catchup_hours=0 or attribute not found on channel model"
            )
            return {"error": f'Catchup not supported for channel "{content_id}"'}

        age_seconds = int(time.time()) - start_time
        if age_seconds > catchup_hours * 3600:
            return {"error": f"Content outside catchup window (max {catchup_hours} hours)"}

        return None

    def _redirect_or_fetch(content_type: str, provider: str, content_id: str,
                            country, drm_variant: str, timeshift: bool = False):
        """
        Shared tail behavior for every "no proxy involved" outcome: check
        requires_manifest_context and either fetch + inject BaseURL, or do a
        plain redirect. Extracted so no_proxy=True, receiver_side=True's
        non-proxied branch, and receiver_side=False's unencrypted/no-proxy-needed branch all
        get identical, correct behavior instead of three independently
        maintained copies (previously the playable path had none of this at
        all and always redirected unconditionally).

        timeshift: forwarded to the provider's manifest resolution so it can
        ask its origin for the DVR window (live channels only; the caller has
        already checked that the provider supports it).
        """
        provider_instance = manager.get_provider(provider)
        timeshift_kwargs = {"timeshift": True} if timeshift else {}

        if provider_instance is None:
            logger.warning(
                f"_redirect_or_fetch: manager.get_provider('{provider}') returned None — "
                "cannot check requires_manifest_context; falling back to redirect"
            )

        if provider_instance and getattr(provider_instance, 'requires_manifest_context', False):
            logger.debug(
                f"Provider {provider} requires manifest context — fetching manifest directly "
                f"for {content_type}/{content_id}"
            )
            try:
                manifest_url = _get_manifest_url(
                    content_type, provider, content_id,
                    country=country, drm_variant=drm_variant,
                    **timeshift_kwargs,
                )
                if not manifest_url:
                    response.status = 404
                    return {
                        "error": (
                            f'Manifest not available for {content_type} '
                            f'"{content_id}" from provider "{provider}"'
                        )
                    }

                manifest_text, _, _, _, effective_url = service.fetch_manifest_for_rewriter(
                    provider, content_id, manifest_url
                )
                manifest_format = detect_format(manifest_text)
                if manifest_format is StreamFormat.HLS:
                    # HLS has no <BaseURL>: make every relative reference
                    # absolute so segments don't resolve against our server.
                    manifest_text = absolutize_hls_playlist(
                        manifest_text, effective_url,
                        inherit_query=bool(getattr(
                            provider_instance, "inherit_manifest_query_on_segments", True
                        )),
                    )
                else:
                    # Inject the upstream manifest URL as a BaseURL so the player can
                    # resolve relative segment URLs correctly. Without this, segments
                    # resolve against the local server URL and all requests fail.
                    manifest_text = _inject_base_url(manifest_text, effective_url)

                response.content_type = content_type_for(manifest_format)
                return manifest_text

            except Exception as e:
                logger.error(
                    f"Failed to fetch manifest for {content_type}/{content_id} "
                    f"from {provider}: {e}"
                )
                response.status = 502
                return {"error": f"Failed to fetch manifest: {str(e)}"}
        else:
            manifest_url = _get_manifest_url(
                content_type, provider, content_id,
                country=country, drm_variant=drm_variant,
                **timeshift_kwargs,
            )
            if not manifest_url:
                response.status = 404
                return {
                    "error": (
                        f'Manifest not available for {content_type} '
                        f'"{content_id}" from provider "{provider}"'
                    )
                }
            logger.debug(f"Redirecting to manifest: {manifest_url}")
            return redirect(manifest_url)

    def _header_context(
            content_type: str,
            country,
            is_catchup: bool,
            start_time,
            end_time,
            epg_id,
    ) -> dict:
        """Provider header context, the same keyword set _stream_needs_headers
        passes to get_manifest_headers / get_segment_headers."""
        kwargs = {}
        if country:
            kwargs["country"] = country
        if is_catchup and content_type == CONTENT_TYPE_CHANNEL:
            kwargs.update(start_time=start_time, end_time=end_time, epg_id=epg_id)
        return kwargs

    def _proxied_hls_playlist(
            content_type: str,
            provider: str,
            content_id: str,
            upstream_url: str,
            country,
            is_catchup: bool,
            start_time,
            end_time,
            epg_id,
    ):
        """Serve one upstream playlist rewritten for the media proxy (Option A).

        Nested playlists (variants, audio/subtitle renditions, I-frame playlists)
        point back at THIS endpoint: the current URL with the query unchanged plus
        `playlist=<base64url upstream URL>`. Everything that selects the stream
        (country, catchup times, drm_variant, ...) therefore rides along in the
        query and no extra state or route is needed. Segment, init and key URLs
        become media-proxy URLs inside service.get_proxied_hls_playlist.

        Assumes the backend is reachable only by trusted clients (LAN): the
        `playlist` value is not signed, exactly like the DASH proxy tokens. If this
        endpoint is ever exposed externally it needs signing, otherwise a crafted
        value makes the backend send provider headers to an arbitrary host.
        """
        parts = request.urlparts
        # Whatever extension the client used, nested playlists are .m3u8.
        path = re.sub(r"index\.mpd$", "index.m3u8", parts.path)
        base = f"{parts.scheme}://{parts.netloc}{path}"
        carried = [(k, v) for k, v in request.query.allitems() if k != "playlist"]

        def build_playlist_url(url: str) -> str:
            return f"{base}?{urlencode(carried + [('playlist', encode_url(url))])}"

        return service.get_proxied_hls_playlist(
            provider, content_id, upstream_url,
            build_playlist_url=build_playlist_url,
            # The output embeds `base` and the carried query, so they scope the cache.
            cache_scope=f"{base}?{urlencode(carried)}",
            header_kwargs=_header_context(
                content_type, country, is_catchup, start_time, end_time, epg_id
            ),
        )

    def _serve_hls_variant(
            content_type: str,
            provider: str,
            content_id: str,
            playlist_ref: str,
            country,
            is_catchup: bool,
            start_time,
            end_time,
            epg_id,
    ):
        """A `?playlist=` request: a nested playlist the player fetched from a
        rewritten master. Skips format/DRM resolution and catchup-window
        validation on purpose: the initial request already did both, and a live
        playlist refresh must not fail because the window edge moved."""
        try:
            upstream_url = decode_url(playlist_ref)
        except ValueError:
            response.status = 400
            return {"error": "Invalid playlist reference"}
        if urlsplit(upstream_url).scheme not in ("http", "https"):
            response.status = 400
            return {"error": "Invalid playlist reference"}
        return _proxied_hls_playlist(
            content_type, provider, content_id, upstream_url,
            country, is_catchup, start_time, end_time, epg_id,
        )

    def _hls_needs_media_proxy(
            provider: str,
            content_type: str,
            content_id: str,
            country,
            is_catchup: bool,
            start_time,
            end_time,
            epg_id,
    ) -> bool:
        """Should this HLS stream go through the backend + media proxy?

        - provider with an HTTP/geo proxy (needs_proxy): yes — a redirect would
          leave from a different IP.
        - header-gated CDN: only for providers that opt in with
          `hls_requires_proxy = True` AND actually return headers. Unlike DASH, a
          plain "needs headers" is deliberately NOT enough: HLS playlists that work
          through the redirect (ZDF/KiKA sends a Referer but plays fine) must keep
          doing so until header KODIPROPs are proven insufficient on a device.
        """
        if manager.needs_proxy(provider):
            return True
        provider_instance = manager.get_provider(provider)
        if provider_instance and getattr(provider_instance, "hls_requires_proxy", False):
            return _stream_needs_headers(
                content_type, provider, content_id, country,
                is_catchup=is_catchup, start_time=start_time,
                end_time=end_time, epg_id=epg_id,
            )
        return False

    def _serve_hls_passthrough(
            content_type: str,
            provider: str,
            content_id: str,
            country,
            drm_variant: str,
            is_catchup: bool,
            start_time,
            end_time,
            epg_id,
            is_unencrypted: bool,
            no_proxy: bool = False,
    ):
        """
        HLS entry point (the DASH routing in _resolve_stream_unified — ClearKey
        rewrite, proxied manifest — never runs for HLS: MPDRewriter cannot parse a
        playlist).

        Two outcomes:
          * proxied (Option A): when _hls_needs_media_proxy says so, a media proxy
            is configured and no_proxy is not set, the playlist is fetched through
            the provider's HTTP manager and rewritten (service.get_proxied_hls_playlist).
            Segments go through the media proxy, nested playlists come back to this
            endpoint via `?playlist=`.
          * passthrough (phase 1): otherwise the upstream playlist is redirected to
            (or, for requires_manifest_context providers, fetched and absolutised by
            _redirect_or_fetch).

        Encrypted or undecidable HLS (AES-128, SAMPLE-AES, Widevine, FairPlay) is
        passed on as it is; the client's player and the x-kodi-drm-configs header have
        to cope with it.
        """
        if not is_unencrypted:
            logger.debug(
                f"HLS {provider}/{content_id}: not verified clear — passing the "
                f"playlist through unchanged"
            )

        wants_proxy = not no_proxy and _hls_needs_media_proxy(
            provider, content_type, content_id, country,
            is_catchup, start_time, end_time, epg_id,
        )
        if wants_proxy and service.media_proxy_url:
            if is_catchup:
                manifest_url = manager.get_catchup_manifest(
                    provider_name=provider,
                    channel_id=content_id,
                    start_time=start_time,
                    end_time=end_time,
                    epg_id=epg_id,
                    country=country,
                    drm_variant=drm_variant,
                )
                if not manifest_url:
                    response.status = 404
                    return {
                        "error": f'Catchup manifest not available for channel "{content_id}"'
                    }
            else:
                manifest_url = _get_manifest_url(
                    content_type, provider, content_id,
                    country=country, drm_variant=drm_variant,
                )
                if not manifest_url:
                    response.status = 404
                    return {
                        "error": (
                            f'Manifest not available for {content_type} '
                            f'"{content_id}" from provider "{provider}"'
                        )
                    }
            return _proxied_hls_playlist(
                content_type, provider, content_id, manifest_url,
                country, is_catchup, start_time, end_time, epg_id,
            )
        if wants_proxy:
            logger.warning(
                f"HLS {provider}/{content_id}: needs the media proxy but MEDIA_PROXY_URL "
                f"is not set — redirecting to the upstream playlist; playback may fail"
            )

        if is_catchup:
            manifest_url = manager.get_catchup_manifest(
                provider_name=provider,
                channel_id=content_id,
                start_time=start_time,
                end_time=end_time,
                epg_id=epg_id,
                country=country,
                drm_variant=drm_variant,
            )
            if not manifest_url:
                response.status = 404
                return {
                    "error": f'Catchup manifest not available for channel "{content_id}"'
                }
            logger.debug(f"Redirecting to HLS catchup playlist: {manifest_url}")
            return redirect(manifest_url)

        return _redirect_or_fetch(content_type, provider, content_id, country, drm_variant)

    def _resolve_stream_unified(
            content_type: str,
            provider: str,
            content_id: str,
            country=None,
            # catchup-specific — only used for channels
            is_catchup: bool = False,
            start_time: int = None,
            end_time: int = None,
            epg_id: str = None,
            drm_variant: str = "auto",
            receiver_side: bool = False,
            no_proxy: bool = False,
            highest_quality_only: bool = False,
            timeshift: bool = False,
    ):
        """
        Single resolver for every stream endpoint — replaces the former
        _resolve_stream / _resolve_decrypted_stream split (and the later
        mode="auto"/"playable" split before that). Every content type's
        route handler (channels.py, events.py, vod.py, recordings.py) calls
        this directly with an explicit receiver_side; the two wrapper
        functions this replaced have been removed.

        Routing is entirely data-driven: whenever content has ClearKey DRM and
        a media proxy is configured, the proxy is used to inject correct
        ClearKey signaling — this is mandatory regardless of who decrypts,
        because plain proxy passthrough leaves the original manifest's
        ContentProtection untouched (not stripped, but also not necessarily
        correct — some providers' raw manifests don't carry adequate ClearKey
        signaling on their own). receiver_side is the only caller-facing
        choice, and it only controls who does the decrypting, not whether the
        proxy gets involved:

        Args:
            drm_variant: 'auto' (provider decides) or 'software'. Selects
                         which upstream DRM/quality variant to request (e.g. a
                         provider's L1 vs L3 Widevine stream) — orthogonal to
                         receiver_side.
            receiver_side: True  - client decrypts (ClearKey signaled in the
                                    manifest, receiver-side rewrite). This is
                                    the /stream/index.mpd contract. Content
                                    that's encrypted with something other than
                                    ClearKey (e.g. Widevine-only) is passed
                                    through via proxy/redirect for the client's
                                    own DRM stack to handle — this mode never
                                    rejects content outright.
                           False - server decrypts, plaintext segments served
                                    (the /stream/proxied/ contract). Requires
                                    MEDIA_PROXY_URL whenever ClearKey is
                                    present. Content that's neither ClearKey
                                    nor unencrypted is rejected with a 400,
                                    since the server has no way to decrypt it
                                    — applies equally to live/VOD and catchup.
                           Unencrypted content is unaffected by this flag
                           either way — there's nothing to decrypt, so it
                           always takes the same proxy/redirect path.
            no_proxy: Orthogonal override, independent of receiver_side —
                      forces a redirect/fetch even for providers or content
                      that would normally be proxied, skipping ClearKey
                      handling and the software-DRM-availability check
                      entirely. Always wins over receiver_side, the same way
                      it did as a bare `no_proxy` flag on the pre-merge
                      _resolve_stream.
            highest_quality_only: Honored wherever the underlying service call
                           supports it (get_proxied_manifest, get_decrypted_manifest,
                           get_decrypted_catchup_manifest). get_proxied_catchup_manifest
                           has no such parameter today, so it's a no-op for
                           catchup content that turns out unencrypted. Meaningless
                           when no_proxy=True (plain redirect, no rewriter involved).
            timeshift: Live channels only. Ask the provider for the manifest
                       variant that exposes its DVR window (pause / rewind /
                       restart inside the window). Plain live playback never
                       sets it, so its manifest and cache entries stay
                       untouched. Ignored for catchup and for HLS (not
                       implemented there yet); 400 when the provider has no
                       timeshift window.
        """
        # --- Nested HLS playlist (?playlist=...): handled before everything else,
        # see _serve_hls_variant. ---
        playlist_ref = request.query.get("playlist")
        if playlist_ref:
            return _serve_hls_variant(
                content_type, provider, content_id, playlist_ref,
                country, is_catchup, start_time, end_time, epg_id,
            )

        # --- Catchup window validation (channels only), before anything else —
        # previously duplicated between channels.py (for auto/noproxy) and
        # _resolve_decrypted_stream (for decrypt); now the single source of truth
        # for every mode, so channels.py no longer needs its own copy. ---
        if is_catchup and content_type == CONTENT_TYPE_CHANNEL:
            window_error = _validate_catchup_window(provider, content_id, start_time)
            if window_error:
                response.status = 400
                return window_error

        # --- Timeshift (live channels only). Catchup already addresses a
        # fixed point in time, so the flag means nothing there. ---
        if timeshift and (is_catchup or content_type != CONTENT_TYPE_CHANNEL):
            timeshift = False
        if timeshift:
            provider_instance = manager.get_provider(provider)
            if not getattr(provider_instance, "timeshift_window", 0):
                response.status = 400
                return {"error": f'Timeshift is not supported by provider "{provider}"'}

        # --- DRM header (best-effort, never fatal). Also returns the DRM
        # configs it fetched so the branches below can reuse them instead of
        # fetching from the provider a second time. ---
        stream_info = _attach_drm_header(
            content_type, provider, content_id,
            country=country,
            is_catchup=is_catchup,
            start_time=start_time,
            end_time=end_time,
            epg_id=epg_id,
            drm_variant=drm_variant,
        )
        drm_configs_for_header = list(stream_info.drm_configs) if stream_info else []
        # None = unknown (resolution failed or manifest unfetchable) → the
        # DASH routing below, i.e. exactly the behaviour before HLS existed.
        stream_format = stream_info.stream_format if stream_info else None
        # --- Stream headers (best-effort, never fatal) ---
        _build_stream_headers(
            content_type, provider, content_id,
            country=country,
            is_catchup=is_catchup,
            start_time=start_time,
            end_time=end_time,
            epg_id=epg_id,
        )

        drm_dict = _serialize_drm_configs(drm_configs_for_header)
        keyids = (
            drm_dict.get("org.w3.clearkey", {})
            .get("license", {})
            .get("keyids", {})
        )
        is_unencrypted = "none" in drm_dict

        # ==================================================================
        # HLS: own routing (proxied playlist rewrite or passthrough); none of the
        # DASH routing below applies.
        # ==================================================================
        if stream_format is StreamFormat.HLS:
            return _serve_hls_passthrough(
                content_type, provider, content_id, country, drm_variant,
                is_catchup, start_time, end_time, epg_id, is_unencrypted,
                no_proxy=no_proxy,
            )

        # ==================================================================
        # Catchup path (channel-specific)
        # ==================================================================
        if is_catchup:
            if no_proxy:
                manifest_url = manager.get_catchup_manifest(
                    provider_name=provider,
                    channel_id=content_id,
                    start_time=start_time,
                    end_time=end_time,
                    epg_id=epg_id,
                    country=country,
                    drm_variant=drm_variant,
                )
                if not manifest_url:
                    response.status = 404
                    return {
                        "error": f'Catchup manifest not available for channel "{content_id}"'
                    }
                logger.debug(f"Redirecting to catchup manifest: {manifest_url}")
                return redirect(manifest_url)

            if keyids:
                # Deliberately NOT gated on manager.needs_proxy(provider) — that
                # flag answers a different question (does this provider's
                # manifest/segment fetching need proxying for header/CORS/token
                # reasons) than "does this content's ClearKey need signaling
                # injected" (a per-content fact, not a per-provider one). A
                # provider can have needs_proxy=False while still returning
                # ClearKey content whose manifest doesn't carry adequate
                # signaling on its own — plain passthrough leaves the original
                # ContentProtection untouched, which isn't reliably sufficient
                # for the client to decrypt. So: ClearKey + a configured proxy
                # → always inject, independent of needs_proxy.
                #
                # receiver_side is a separate axis entirely — it only decides
                # who decrypts (client vs server) once we're already here; it
                # never decides whether to use the proxy. MPDRewriter requires
                # media_proxy_url for the injection regardless of receiver_side
                # (see get_decrypted_catchup_manifest / MPDRewriter — segment
                # URLs route through the proxy either way, only the "proxy" vs
                # "decrypt" endpoint differs).
                if service.media_proxy_url:
                    if not receiver_side:
                        _drop_drm_header()
                    return service.get_decrypted_catchup_manifest(
                        provider, content_id,
                        start_time=start_time, end_time=end_time,
                        keyids=keyids, epg_id=epg_id,
                        receiver_side=receiver_side,
                        highest_quality_only=highest_quality_only,
                    )
                elif receiver_side:
                    # No proxy configured, but the client can decrypt on its
                    # own — best effort: redirect and hope the raw manifest
                    # carries adequate signaling.
                    manifest_url = manager.get_catchup_manifest(
                        provider_name=provider,
                        channel_id=content_id,
                        start_time=start_time,
                        end_time=end_time,
                        epg_id=epg_id,
                        country=country,
                        drm_variant=drm_variant,
                    )
                    if not manifest_url:
                        response.status = 404
                        return {
                            "error": f'Catchup manifest not available for channel "{content_id}"'
                        }
                    return redirect(manifest_url)
                else:
                    # Server was supposed to decrypt but has nothing to
                    # decrypt with.
                    response.status = 503
                    return {"error": "Media proxy not configured (MEDIA_PROXY_URL not set)"}

            elif is_unencrypted:
                if manager.needs_proxy(provider):
                    return service.get_proxied_catchup_manifest(
                        provider, content_id, start_time, end_time, epg_id, country
                    )
                manifest_url = manager.get_catchup_manifest(
                    provider_name=provider,
                    channel_id=content_id,
                    start_time=start_time,
                    end_time=end_time,
                    epg_id=epg_id,
                    country=country,
                    drm_variant=drm_variant,
                )
                if not manifest_url:
                    response.status = 404
                    return {
                        "error": f'Catchup manifest not available for channel "{content_id}"'
                    }
                logger.debug(f"Redirecting to catchup manifest: {manifest_url}")
                return redirect(manifest_url)

            else:
                # Encrypted, not ClearKey (Widevine / PlayReady / other).
                # Same reasoning as the live path: the server cannot decrypt
                # these schemes, receiver_side carries no information, and the
                # client negotiates the license via the x-kodi-drm-configs
                # header. Both receiver_side values take the same path.
                if manager.needs_proxy(provider):
                    return service.get_proxied_catchup_manifest(
                        provider, content_id, start_time, end_time, epg_id, country
                    )
                manifest_url = manager.get_catchup_manifest(
                    provider_name=provider,
                    channel_id=content_id,
                    start_time=start_time,
                    end_time=end_time,
                    epg_id=epg_id,
                    country=country,
                    drm_variant=drm_variant,
                )
                if not manifest_url:
                    response.status = 404
                    return {
                        "error": f'Catchup manifest not available for channel "{content_id}"'
                    }
                logger.debug(f"Redirecting to catchup manifest: {manifest_url}")
                return redirect(manifest_url)

        # ==================================================================
        # Live / event / vod / recording path
        # ==================================================================
        if no_proxy:
            return _redirect_or_fetch(
                content_type, provider, content_id, country, drm_variant,
                timeshift=timeshift,
            )

        if keyids:
            # Deliberately NOT gated on manager.needs_proxy(provider) — that
            # flag answers a different question (does this provider's
            # manifest/segment fetching need proxying for header/CORS/token
            # reasons) than "does this content's ClearKey need signaling
            # injected" (a per-content fact, not a per-provider one). A
            # provider can have needs_proxy=False while still returning
            # ClearKey content whose manifest doesn't carry adequate signaling
            # on its own — plain passthrough leaves the original
            # ContentProtection untouched, which isn't reliably sufficient for
            # the client to decrypt. So: ClearKey + a configured proxy →
            # always inject, independent of needs_proxy.
            #
            # receiver_side is a separate axis entirely — it only decides who
            # decrypts (client vs server) once we're already here; it never
            # decides whether to use the proxy. MPDRewriter requires
            # media_proxy_url for the injection regardless of receiver_side
            # (see get_decrypted_manifest / MPDRewriter — segment URLs route
            # through the proxy either way, only the "proxy" vs "decrypt"
            # endpoint differs).
            if service.media_proxy_url:
                logger.debug(
                    f"ClearKey DRM detected for {provider}/{content_id} "
                    f"(variant={drm_variant}) — using "
                    f"{'receiver-side' if receiver_side else 'server-side'} rewrite"
                )
                if not receiver_side:
                    _drop_drm_header()
                return service.get_decrypted_manifest(
                    provider, content_id, keyids,
                    receiver_side=receiver_side,
                    drm_variant=drm_variant,
                    highest_quality_only=highest_quality_only,
                    timeshift=timeshift,
                )
            elif receiver_side:
                # No proxy configured, but the client can decrypt on its own —
                # best effort: redirect/fetch and hope the raw manifest
                # carries adequate signaling.
                return _redirect_or_fetch(
                    content_type, provider, content_id, country, drm_variant,
                    timeshift=timeshift,
                )
            else:
                # Server was supposed to decrypt but has nothing to decrypt with.
                response.status = 503
                return {"error": "Media proxy not configured (MEDIA_PROXY_URL not set)"}

        elif is_unencrypted:
            needs_headers = _stream_needs_headers(content_type, provider, content_id, country)
            needs_proxy = manager.needs_proxy(provider)

            if (needs_headers or needs_proxy) and service.media_proxy_url:
                return service.get_proxied_manifest(
                    provider, content_id,
                    highest_quality_only=highest_quality_only,
                    timeshift=timeshift,
                )
            elif (needs_headers or needs_proxy) and not service.media_proxy_url:
                logger.warning(
                    f"Provider {provider}/{content_id} needs proxy/headers but MEDIA_PROXY_URL is not set; "
                    "falling back to redirect (playback may fail)"
                )
                return _redirect_or_fetch(
                    content_type, provider, content_id, country, drm_variant,
                    timeshift=timeshift,
                )
            else:
                return _redirect_or_fetch(
                    content_type, provider, content_id, country, drm_variant,
                    timeshift=timeshift,
                )

        else:
            # Encrypted, not ClearKey (Widevine / PlayReady / other non-ClearKey).
            #
            # The server has no CDM and cannot decrypt these schemes, so
            # client_drm / receiver_side carries no information here — there is
            # no server-side option to prefer. The client consumes the DRM
            # config from the x-kodi-drm-configs response header (populated by
            # _build_drm_header above) and negotiates the license itself.
            # Therefore both receiver_side values take the same path: hand the
            # client a playable manifest, proxy if the provider needs it,
            # redirect/fetch otherwise.
            #
            # The one exception is drm_variant=software combined with
            # receiver_side=True: that combination explicitly asked for
            # server-decryptable content, and none exists for this channel.
            # An honest 400 is correct there.
            if receiver_side and drm_variant == "software":
                logger.warning(
                    f"Software DRM requested but no ClearKey keys found for "
                    f"{provider}/{content_id}"
                )
                response.status = 400
                return {"error": "Software DRM not available for this content"}

            if manager.needs_proxy(provider):
                return service.get_proxied_manifest(
                    provider, content_id,
                    highest_quality_only=highest_quality_only,
                    timeshift=timeshift,
                )
            return _redirect_or_fetch(
                content_type, provider, content_id, country, drm_variant,
                timeshift=timeshift,
            )

    # =========================================================================
    # TS PROXY (optional MPEG-TS converter — see mpegts-proxy.py)
    # =========================================================================

    # Backend content type -> path segment used by the stream routes (and
    # mirrored by the TS proxy).
    _TS_PATH_SEGMENT = {
        CONTENT_TYPE_CHANNEL: "channels",
        CONTENT_TYPE_EVENT: "events",
        CONTENT_TYPE_VOD: "vod",
        CONTENT_TYPE_RECORDING: "recordings",
    }

    def _build_ts_stream_url(content_type: str, provider: str, content_id: str,
                             country=None):
        """Direct URL of the TS proxy for this content (no redirect hop), or
        None when TS_PROXY_URL is unset. The proxy mirrors this backend's
        stream route, so the URL is the backend path with a .ts extension."""
        base = getattr(service, "ts_proxy_url", "") or ""
        if not base:
            return None
        url = (
            f"{base}/api/providers/{quote(provider, safe='')}"
            f"/{_TS_PATH_SEGMENT[content_type]}/{quote(str(content_id), safe='')}"
            f"/stream/index.ts"
        )
        if country:
            url += "?" + urlencode({"country": country})
        return url

    def _redirect_to_ts_proxy(content_type: str, provider: str, content_id: str):
        """Backs every .../stream/index.ts: 302 to the TS proxy, query string
        forwarded as-is (the proxy accepts country, drm_variant, no_proxy,
        start_time/end_time/epg_id, start and name; it forces client_drm and
        highest_quality_only itself).

        Deliberately not wrapped in @tracked: the proxy calls this backend's
        normal stream route right back, and THAT request is the tracked
        playback — tracking the redirect too would count every play twice."""
        target = _build_ts_stream_url(content_type, provider, content_id)
        if target is None:
            response.status = 503
            return {
                "error": "TS proxy not configured (TS_PROXY_URL not set)",
                "hint": "Run mpegts-proxy and set TS_PROXY_URL to its client-visible base URL.",
            }
        query = request.query_string
        # 302 explicitly: bottle's default is 303 on HTTP/1.1, which some
        # simple players handle worse than the classic 302.
        redirect(f"{target}?{query}" if query else target, 302)

    # Return all helpers as a dict for submodules to use
    return {
        "CONTENT_TYPE_CHANNEL": CONTENT_TYPE_CHANNEL,
        "CONTENT_TYPE_EVENT": CONTENT_TYPE_EVENT,
        "CONTENT_TYPE_VOD": CONTENT_TYPE_VOD,
        "CONTENT_TYPE_RECORDING": CONTENT_TYPE_RECORDING,
        "_get_drm_configs": _get_drm_configs,
        "_get_manifest_url": _get_manifest_url,
        "_build_drm_header": _build_drm_header,
        "_attach_drm_header": _attach_drm_header,
        "_get_stream_info": _get_stream_info,
        "_build_stream_headers": _build_stream_headers,
        "_stream_needs_headers": _stream_needs_headers,
        "_inject_base_url": _inject_base_url,
        "_validate_catchup_window": _validate_catchup_window,
        "_resolve_stream_unified": _resolve_stream_unified,
        "_serialize_drm_configs": _serialize_drm_configs,
        "_build_ts_stream_url": _build_ts_stream_url,
        "_redirect_to_ts_proxy": _redirect_to_ts_proxy,
    }