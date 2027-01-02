# Prime Video provider (`prime`, DE)

Live TV with programme guide, movies, series and live events of your own Prime account. `_template_v2` based.
No search, catchup, bookmarks or favorites.

This uses the undocumented API of the Android TV app. It is not supported by
Amazon, can break at any time, and may violate Amazon's terms of use: the account
could be restricted. Use it at your own risk.

## Sign in

Config page, or the API. Password, OTP and passkey are entered only on Amazon's
own pages.

Enter the shown code at amazon.de/code (confirmed 2026-12-30). If it fails,
use token import.

```bash
B=http://<backend>:<port>/api/providers/prime/auth
curl -X POST $B/link -H 'Content-Type: application/json' -d '{}'
curl -X POST $B/link/complete -H 'Content-Type: application/json' -d '{}'
```

Repeat the second call every `interval` seconds until the status is `logged_in`.
A pending sign-in lives 10 minutes in memory. Signing in again reuses the same
device id. If registration fails half-way, remove the stray device in your
Amazon account.

### Token import

Existing `amazon_token.json` of the script:

```bash
curl -X POST http://<backend>:<port>/api/providers/prime/auth/tokens \
     -H 'Content-Type: application/json' --data @amazon_token.json
curl -X DELETE http://<backend>:<port>/api/providers/prime/auth/tokens   # log out
```

Needed: `refresh_token` + `device_id` (script names `refresh` + `deviceid` work
too). The token only works with its device id. Stored in `session.json` under
`prime.de`: refresh token, device id, access token, expiry.
ADP token, private key and cookies in the file are ignored.
Log out removes the local tokens; it does **not** deregister the device (do that
in your Amazon account).

The API is unauthenticated: keep it on a trusted LAN, and delete copies of
`amazon_token.json` you no longer need.

## Playback

* DASH + Widevine. The player's CDM talks to Amazon's license server directly.
* Quality: from `resolution.json` in the config dir, e.g. `{"prime": "UHD"}`.
  `SD` (default), `HD` (H264) or `UHD` (H264/H265). Read when the provider is
  created, so restart after a change. Devices without hardware-backed Widevine
  (L1) may be refused above SD; `drm_variant=software` always asks for SD.
* The access token is embedded in the DRM config: a licence renewal after it
  expires (about 1 h) can fail. Starting the title again fixes it.
* A proxy configured in the backend does not apply to the player's requests.
* The User-Agent is the registered device's (exception to template §10).

## Live TV

Channels and guide come from the app's Live-TV page (cached 10 minutes; the
guide reaches only a few hours ahead). Only channels marked as included or free
are listed. Channel ids are `station_<id>`.

## Catalogue

`Filme` / `Serien` -> categories and titles, paged by Amazon (`size` is ignored).
Only titles marked as included are listed. A title card shows less metadata than
the source script, which fetched details for every title.

## Events

Sports page, cached 15 minutes, at most 200. Name, start, end and entitlement
come from the event card (no details requests); events with
`isEntitled: false` and free-with-ads offers of third parties are left out.
Event ids are `event_<id>` and are played with `videoMaterialType=LiveStreaming`
(`Feature` is rejected). The Widevine license for live events is not verified.

## Not yet verified against the live service

* The tests use fake responses, not a live Amazon service.
* Live TV playback and its Widevine license on a device. Confirmed so far: the
  channel page and DASH manifest URLs (2027-01-01).
* Paging of the Live-TV page.
* Category label field (fallback: `Kategorie N`).
* Error codes for "not included" (`NoRights` / `NotEntitled`).
* License request (`widevine2Challenge={CHA-B64U}`, `req_headers` encoding) on a
  device, and whether the backend's PSSH extraction is enough without `init_data`.
* HTTP 400/401/403 from `/auth/token` treated as "refresh token rejected".
