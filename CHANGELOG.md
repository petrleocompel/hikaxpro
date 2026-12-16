# Changelog

## v3.0.0b1
- **feat**: add typed transport, authentication, permission and ISAPI errors, plus `connect_or_raise()` and `request_checked()`.
- **fix**: stop automatic requests after a refused login, limit session renewal and clear stale cookies on logout.
- **fix**: bound connection and read timeouts, disable redirects and remove raw login details from client errors and logs.
- **feat**: add device information, capabilities, configuration, AC power, battery and output status reads.
- **docs**: document changed error contracts and the staged Home Assistant migration in [V3.md](docs/V3.md).

## v2.4.0
- **feat**: add opt-in read-only `log_search()` for one page of panel log history (`POST /ISAPI/ContentMgmt/logSearch`).

## v2.3.1
- **fix**: stop unbounded 401 reconnect recursion when re-auth fails (hikaxpro_hacs#212)
- **fix**: null-safe `connect()` when session capabilities are unavailable
- **fix**: keep only the `WebSession` cookie value from `Set-Cookie` (drop Path/HttpOnly attributes)

## v2.3.0
- **feat**: add `X-Userlevel` header to specify user type
- **chore**: dependency upgrade (minor)

## v2.2.1
- **feat**: add more endpoint constants (`OutputControl`)

## v2.2.0
- **feat**: add support for more endpoint constants
- **feat**: add support for session login version 2.0

## v2.1.3
- **fix**: SessionLogin model XML (attribute names), parsing irreversible attribute (#1)

## v2.1.2
- **fix**: add missing zones endpoint constant

## Earlier
See git history for releases before structured changelog entries.
