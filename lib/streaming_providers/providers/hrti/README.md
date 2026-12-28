# HRTi (Spectar / More Screens platform)

Re-implemented December 2026 from browser captures. Linear TV, radio, EPG, catchup and VOD.

## Platform facts

| Topic | Finding | Status |
|---|---|---|
| Device id | `POST config/identify` returns `uuid` | captured |
| Session id | `PUT config/identify`; web app renews after 12 h | captured / app code |
| Login | `user/login` `{email}`, then `{email, verification_code}` | captured |
| Wrong code | HTTP 406, `error.status` 9 | captured |
| `access_token` | `SHA1(uuid + session_token)`, computed by the client | verified against a capture |
| Stream token | equals `secure_streaming_token` | verified |
| Stale uuid | identify answers 406; the app fetches a new uuid | app code only |
| Device limit | 10 per account | captured |
| EPG | static `epg_daily_dump/DD-MM-YYYY_1.json`, all channels, `spectar_epg` format | URL captured; history and horizon unverified |
| Catchup | `channel/list` `catchup.url` plus `delay=<s>`, window from `catchup.duration` | captured; `delay` = now minus programme start |

## Decisions

* **Token model:** server-validated, no expiry known. On 401/403/406 from
  `channel/list`: renew the session id once, retry once, then
  `SessionExpiredError`. The stored login is kept, because the real expiry
  signal is unknown. Repair runs under the channel cache lock.
* **Client identity:** `spectar_device_id` survives logout. One deviation from
  template §5.1: it is replaced when identify answers 406, as the web app does.
* **Required endpoints:** identify, login and channel list raise on any failure.
  Upstream logout is best effort.
* **Never mail a code automatically.** Only `request_login_code` does, at most
  once per 60 s.
* **No guest fallback.** Guest login exists (uuid as user and password); whether
  guests may play TV is untested.
* **Errors and logs:** tokens are in URL paths, so `errors.safe_errors` replaces
  `transport_errors`.

## Changes against the previous provider

New login (users must log in again), new stored keys, new channel ids, no
bookmarks for now, the old username/password settings are unused.

## Unverified, to check on a device

1. Login end to end, then a restart without a new code.
2. HRT 1 plays: the Widevine request headers were never captured.
3. HR1 (clear HLS) plays.
4. What an expired session really returns.
5. Manifest behaviour from outside Croatia.
6. EPG: daily files 7 days back and ahead exist and load without login.
7. Catchup playback: TV (DASH, live license) and radio (HLS).

## Known leak outside this provider

`base/network/http_manager.py` logs the full URL at ERROR on connection and
proxy errors (and at DEBUG per request). For HRTi that includes `access_token`.
The fix belongs in the base (mask path segments after `access_token/` and
`session_id/`) and is not part of this change.

## VOD

Catalogue categories 5, 87, 88, 11, 92 (ids from menu/list; only 87 is verified
to return playable rows), their rows, series, seasons, episodes; playback through
`video/get_streaming_url`. Search uses `vod_catalog/search/.../content_types/<type>/all/<term>` (paging captured for episodes only). Unverified: image formats other than poster, whether the category answer carries the video objects
(else one request per title), the row limit of 100, and `rev-...` changing.

## Profiles and favorites

Profiles: list, select (local), rename / kids flag, delete. Without a selection
the default profile is used. No create (needs a PIN).

Favorites: the video watchlist (listing 356), read per profile. Entry ids for
removing come from `user_content/list`. The `user_content` calls name no
profile, so changes are refused for a non-default profile.
Unverified: update_profile with an avatar, delete on a device.
Not included: TV watch later (4449) and the audio lists (359, 5242).

## Bookmarks

VOD positions through `user_content` (`type: watched`), default profile only.
Unverified: whether a second save replaces the entry or adds one (reading takes
the newest, deleting removes all), and what the web app sends at the end of a
title. TV positions are not handled.
